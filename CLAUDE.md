# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

A SuuntoPlus BLE device app that controls a Nuki Smart Lock 4 from a Suunto
watch, following the SuuntoPlus Editor project shape (`manifest.json`,
`main.js`, `ext*.js`, `t.html`, `data.json`). It ships alongside a Python
"Mac harness" (`scripts/nuki_mac.py`) that implements the same Nuki BLE
pairing/encryption protocol as a reference and PC fallback.

The watch app can now pair with a lock directly (long-press DOWN, no PC
needed) and send real encrypted `LockAction` commands — see
`docs/on-watch-pairing-plan.md` for the implementation plan and current
real-hardware validation status (everything is covered by mocked-BLE JS
tests; physical-watch validation is still pending — see that doc's status
checklist before assuming a given piece works on real hardware).

## Commands

```sh
npm test                  # runs all JS test files (protocol, crypto, main-simulator, main-pairing, main-lockaction, ui-template)
npm run check              # alias for npm test
npm run test:real          # physical-lock E2E: lock action only (NUKI_REAL_E2E=1), requires paired lock
npm run test:real:cycle    # physical-lock E2E: unlock then lock (NUKI_REAL_E2E=1, NUKI_REAL_E2E_UNLOCK=1)

npm run nuki:state         # read lock state via scripts/nuki_mac.py
npm run nuki:lock          # send real lock action via scripts/nuki_mac.py
npm run nuki:unlock        # send real unlock action via scripts/nuki_mac.py
```

Run a single JS test directly, e.g. `node tests/protocol.test.js`.

Python tests (not wired into `npm test`):

```sh
python3 -m unittest tests.nuki_mac_protocol_test
python3 -m unittest tests.nuki_real_e2e   # requires NUKI_REAL_E2E=1 and a paired physical lock to actually run
```

There is no separate lint or build step; `build/` contains SuuntoPlus
Editor's compiled `.dev` artifacts and is not hand-edited.

## Architecture

### Watch app (SuuntoPlus runtime, plain ES5 JS, no modules/bundler)

The runtime is **Duktape** (confirmed via a "Duktape BLE API" error string in
the SuuntoPlus Developer Tools reference doc's system-event log example) —
an embeddable ES5.1-ish engine with **no native crypto and no RNG**. The only
host APIs available to `main.js`/`ext*.js` are `localStorage`
(`getObject`/`setObject`/`getItem`/`setItem`), `evalFile`, and `appConn`'s
BLE functions (`connect`, `regUuid`, `enaCharNotf`, `readChar`, `writeChar`).

The SuuntoPlus runtime loads `main.js` and calls lifecycle hooks
(`onLoad`, `onExerciseStart`, `onEvent`, `evaluate`, `getUserInterface`) that
it discovers by name — there's no explicit export wiring. **Important:** the
SuuntoPlus build tooling (`@suunto-internal/suuntoplus-tools`'s static
checker) rejects any *other* top-level `function name(){}` declaration in
`main.js` with "Defining global function 'X' is not allowed" — it only
permits declarations for the documented lifecycle hook names. Every other
helper in `main.js` must be a `var name = function(){...};` expression
instead (the checker only inspects `FunctionDeclaration` AST nodes); this is
why `main.js` is full of `var x = function() {...};` rather than
`function x() {...}`.

`ext1.js` through `ext5.js` are loaded lazily at runtime via `loadExt(ix)`,
which calls the host-provided `evalFile(...)` — each file is a single
function literal (no top-level statements) because the runtime evals and
immediately invokes it:

- `ext1.js` — opens the BLE connection (`appConn.connect`), matching on the
  Apple iBeacon manufacturer payload containing the Nuki Keyturner service
  UUID. `appConn.connect`'s `searchParam` format is documented in the
  SuuntoPlus reference doc: first byte selects which advertised field to
  match (`255` = manufacturer data, `9` = complete local name, `8` = short
  local name, etc.). An earlier version also filtered on complete local name
  `"Nuki"`, but real locks advertise a longer name (e.g. `Nuki_44793FEC`), so
  that filter could never match on real hardware — confirmed and fixed by
  scanning a physical lock with `scripts/nuki_mac.py scan` and comparing its
  actual advertised name/manufacturer-data bytes against the filter.
- `ext2.js` — registers the encrypted user I/O characteristic (`a92ee202-...`,
  service `a92ee200-...`) via `appConn.regUuid` as app-chosen characteristic
  id `1`.
- `ext3.js` — pure protocol helpers with no BLE/host/crypto dependency:
  CRC-CCITT, 20-byte BLE chunking, unencrypted Nuki command framing/parsing,
  `KeyturnerStates(0x000C)` payload parsing, and fragment-reassembly helpers
  for both the unencrypted pairing characteristic (`popPairingFrame`, fixed
  length per command id) and the encrypted user-IO characteristic
  (`popEncryptedFrame`, variable length from a length field). This is the
  file `tests/protocol.test.js` exercises directly.
- `ext4.js` — NaCl-equivalent crypto ported to plain ES5 from the public
  domain `tweetnacl-js` algorithms: X25519 scalar multiplication, HSalsa20
  key derivation (`crypto_box_beforenm` equivalent, exposed as `before`),
  XSalsa20-Poly1305 secretbox (`secretbox`/`secretboxOpen`), SHA-256/HMAC-
  SHA256, and a SHA-256-counter-mode PRNG (`randomBytes`/`addEntropy`) since
  the runtime has none — see "PRNG caveat" below. Also has the Nuki
  encrypted-command framing (`encryptedCommand`/`decryptCommand`, mirroring
  `scripts/nuki_mac.py`'s `encrypted_command`/`decrypt_command`) and
  `padName`. Verified against RFC/NIST/NaCl known-answer vectors and
  cross-checked byte-for-byte against `pynacl` output in
  `tests/crypto.test.js` — this is the file to extend if you touch the
  crypto, and it must stay independent of `ext3.js` (only `main.js` depends
  on both).
- `ext5.js` — registers the pairing characteristic (`a92ee101-...`, service
  `a92ee100-...`) via `appConn.regUuid` as app-chosen characteristic id `2`,
  mirroring `ext2.js`'s one-file-one-characteristic convention. Only loaded
  when pairing is actually triggered, not on every connect.

`main.js` is a state machine (`STATE_*` for BLE setup/send phases, `STATUS_*`
for externally-visible phase codes, `ERROR_*`, `EVENT_*` for BLE callback
event IDs) driven by `evaluate()`, which the SuuntoPlus runtime calls
repeatedly, and `bleEventHandler`, which the host calls on BLE events
(`characteristicId, eventId, data` — characteristic id `1` = user IO, `2` =
pairing IO, dispatched throughout `bleEventHandler`). Three independent
sub-flows share the same `state`/chunk-writer machinery but track their own
progress via separate step variables, since `state` itself just means "what
should `evaluate()` actively do right now" (usually `STATE_WAIT` while any
of the three is waiting on a BLE response):

- **Simulator/real lock actions** — watch button presses arrive via
  `onEvent` (`eventId` 1 = unlock, 2 = lock, 3 = start pairing — wired to
  Up/Down-short-press/Down-long-press in `t.html`) and set `pendingAction`,
  consumed on the next `evaluate()` tick by `startLockAction()`. In
  simulator mode it fakes success synchronously; in real mode it kicks off
  `actionStep` (`ACTION_AWAIT_CHALLENGE` → `ACTION_AWAIT_STATUS`), exchanging
  encrypted frames with the lock via `ext4.js`'s `encryptedCommand`/
  `decryptCommand` over characteristic `1`.
- **On-watch pairing** — `requestPairing()` sets `pairingRequested`,
  consumed by `startPairing()`, which steps through `pairingStep`
  (`PAIRING_AWAIT_NUKI_KEY` → `..._CHALLENGE_1` → `..._CHALLENGE_2` →
  `..._AUTH_ID` → `..._STATUS`) over characteristic `2`, mirroring
  `scripts/nuki_mac.py`'s `cmd_pair` step-by-step but event-driven instead of
  `await`-sequential. On success it persists credentials via
  `localStorage.setObject('nuki', ...)` and returns to `STATE_READY` (no
  re-registration needed — pairing can only be triggered from an
  already-`STATE_READY` connection, so char `1`/user-IO is already live).
- **Generalized chunk writer** — `queueChunksOnChar(bytes, charId,
  nextState)`/`writeNextChunk()` parameterize the outgoing-write machinery by
  target characteristic id and by what state to enter once all chunks are
  sent (`pendingChunkCharId`/`pendingChunkNextState`), since both pairing and
  real lock actions need multi-step round trips rather than the old
  fire-and-forget completion.

Both `pairingStep` and `actionStep` share a single `inFlightTicks` watchdog
in `evaluate()` (`INFLIGHT_TIMEOUT_TICKS`, a deliberately generous, not yet
empirically-tuned placeholder) that aborts a stalled handshake/action back to
`STATUS_BLOCKED` rather than hanging forever.

All host interaction is through globals injected by the SuuntoPlus runtime
that don't exist outside it: `appConn` (BLE), `localStorage` (app settings),
`evalFile`, `enabledZappId`. The JS tests stub these globals with Node's
`vm` module to run `main.js`/`ext*.js` unmodified in a fake host context:

- `tests/main-simulator.test.js` — original simulator-mode connect/lock/
  unlock flow, unchanged.
- `tests/main-pairing.test.js` — drives the full on-watch pairing handshake
  against a "fake lock" peer built from the *same* `ext4.js`/`ext3.js`
  loaded independently (acting as the lock's side of the protocol), verifying
  every HMAC/frame byte-for-byte and asserting persisted credentials; also
  covers the pairing timeout path.
- `tests/main-lockaction.test.js` — same approach for the real encrypted
  challenge/`LockAction` round trip, plus missing-credentials, lock-reports-
  failure, action-timeout, and simulator-mode-unaffected cases.

That's the pattern to follow for further `main.js` tests: write chunks are
captured into a per-characteristic log by a mock `appConn.writeChar`, drained
via alternating `evaluate()`/`bleHandler(charId, EVENT_WRITE_DONE, [])`
calls, and responses are delivered as chunked `bleHandler(charId,
EVENT_NOTIFICATION, chunk)` calls via `protocol.chunk20`.

`t.html` is the watch UI template (SuuntoPlus `<uiView>` XML-ish format,
not real HTML). It binds to `main.js` outputs (`status`, `phase`, `error`,
etc., declared in `manifest.json`'s `out` array) via `<eval>` nodes and
wires button taps to `onEvent` via `$.put(.../Event, ...)`.
`tests/ui-template.test.js` extracts the `outputFormat="script ..."`
function out of the raw template string and unit-tests it — it does not
render the template.

Numeric output codes (`status`/`phase`/`error`) are documented in detail in
README.md; `STATE_*`/`STATUS_*`/`ERROR_*`/`EVENT_*` constants at the top of
`main.js` are the source of truth.

### Mac harness (`scripts/nuki_mac.py`)

A standalone asyncio script using `bleak` (BLE) and `pynacl` (NaCl
crypto) to perform the *full* Nuki pairing handshake and encrypted command
flow against a real lock — this is the reference implementation `ext4.js`/
`main.js`'s on-watch pairing and `LockAction` flows were ported from, and it
remains a useful PC fallback. Key pieces:

- `cmd_pair` — does the Nuki SDK-generic pairing handshake (ECDH key
  exchange, challenge/response auth) and writes resulting credentials to
  `secrets/nuki_credentials.json` (gitignored). Mirrored by `main.js`'s
  `startPairing`/`handlePairingNotification`.
- `encrypted_command` / `decrypt_command` — XSalsa20-Poly1305
  (`crypto_secretbox`) framing for the encrypted user I/O characteristic.
  Mirrored by `ext4.js`'s `encryptedCommand`/`decryptCommand`.
  `pad_name`/`pairingAppId` generation are mirrored too (see `ext4.js`'s
  `padName` and `main.js`'s `randomAppId`).
- `FrameCollector` — reassembles BLE notification fragments into full Nuki
  frames for both the unencrypted pairing characteristic and the encrypted
  user I/O characteristic, and surfaces them via an `asyncio.Queue`.
  Mirrored by `ext3.js`'s `popPairingFrame`/`popEncryptedFrame`.
- `cmd_state` / `cmd_action` — read `KeyturnerStates` and send a real
  `LockAction(0x000D)` (challenge fetch -> encrypted command -> wait for
  `CMD_STATUS` success), respectively. Mirrored by `main.js`'s
  `startLockAction`/`sendEncryptedLockAction`/`handleDecryptedUserIoCommand`.

If you change the protocol logic on one side, check whether the other needs
the same change — they're independent implementations of the same wire
protocol, not a shared library.

## PRNG caveat

`ext4.js`'s `randomBytes`/`addEntropy` are a SHA-256-counter-mode PRNG, not
an OS CSPRNG — the runtime exposes no native randomness source (confirmed:
`Math.random` isn't documented anywhere in the SuuntoPlus reference doc).
This is a real, narrow security weakness (nonce reuse in XSalsa20-Poly1305
is catastrophic; a predictable X25519 private key breaks pairing
confidentiality) inherent to the platform, not an oversight — keep this in
mind before treating the pairing/encryption flow as equivalent in strength
to `scripts/nuki_mac.py`'s `os.urandom`-backed version. See
`docs/on-watch-pairing-plan.md` for more detail.

## Numeric protocol UUIDs

Nuki Keyturner service: `a92ee200-5501-11e4-916c-0800200c9a66`. Encrypted
user I/O characteristic: `a92ee202-5501-11e4-916c-0800200c9a66` (`ext2.js`,
app-chosen id `1`). Pairing service `a92ee100-...` / characteristic
`a92ee101-...` (`ext5.js`, app-chosen id `2`). Full protocol reference:
`docs/20250108NukiSmartLockAPI2_3_0.pdf`.
