# On-Watch Nuki Pairing + Real Encrypted LockAction

## Context

Today, getting real (non-simulator) lock control working requires pairing on a
computer (`python3 scripts/nuki_mac.py pair`) and manually copying the
resulting `authorization_id`/`app_id`/`shared_key_hex` into the SuuntoPlus
app's settings. The user wants the **watch itself** to perform the Nuki
pairing handshake directly over BLE — no PC, no manual credential entry —
persisting credentials on-watch, and then using them to send real encrypted
`LockAction` commands (replacing the current stub that always returns
`ERROR_CRYPTO_NOT_IMPLEMENTED`).

This requires porting Nuki's crypto (X25519 ECDH, HSalsa20 key derivation,
HMAC-SHA256, XSalsa20-Poly1305) into pure ES5 JS, since the watch runtime
(Duktape, confirmed via the SuuntoPlus Developer Tools reference doc's BLE
error-log example) exposes **no crypto and no RNG** — only `localStorage`,
`evalFile`, and `appConn` BLE functions. `Math.random` is not documented
anywhere in the SuuntoPlus Developer Tools reference doc.

The user also asked to make pairing an explicit, code-triggered action with
its own UI panel rather than something that fires automatically — the doc's
`uiViewSet`/long-press button mechanisms (`pushButton longType="lock"`,
`onLongPressStart`) support this directly.

## 1. Crypto module — new `ext4.js`

Single function-literal module (same pattern as `ext1-3.js`), loaded once in
`onLoad` via `crypto = loadExt(4)()`. Contains, ported function-by-function
from the public-domain `tweetnacl-js` algorithms (translated to this
project's `var`-based ES5 style, no renaming of internal structure, so the
port stays diffable against the original for review):

1. **X25519** (`crypto_scalarmult`, `crypto_scalarmult_base`) — Montgomery
   ladder over 16x16-bit-limb field elements. Highest-risk piece; reuse
   tweetnacl's known-correct field arithmetic rather than inventing one.
2. **HSalsa20** key derivation (what `crypto_box_beforenm` does to turn the
   raw X25519 shared point into a usable 32-byte key) — needs a 32-bit
   add/xor/rotl Salsa20 core. `ext3.js` already uses `<<`/`>>`/`&` freely; the
   crypto code additionally needs unsigned `>>>` for rotl, which isn't
   exercised anywhere yet — validate this works on real Duktape early via a
   tiny standalone smoke test in the simulator, before investing in the full
   port.
3. **XSalsa20-Poly1305** (`crypto_secretbox`/`_open`) for ongoing encrypted
   user-IO traffic. XSalsa20 reuses the HSalsa20 core from step 2; Poly1305
   is a separate one-time-MAC, also mechanical to port.
4. **SHA-256 + HMAC-SHA256** — only needed for the pairing handshake's
   authenticator steps, not for steady-state `LockAction`.
5. **PRNG for nonces/private keys.** No native RNG exists. Recommendation:
   seed a small xorshift/PCG-style PRNG from whatever weak entropy is
   available — `/Dev/Time` (system clock, subscribed as an `in` resource),
   BLE event timing jitter (e.g. microsecond deltas between `evaluate()`
   calls), and optionally `onAccelerometer` sensor noise — mixed through
   SHA-256 to whiten it. This is **not** as strong as an OS CSPRNG and must
   be called out to the user as a real (if narrow) security tradeoff: nonce
   reuse in XSalsa20-Poly1305 is catastrophic, and a predictable X25519
   private key breaks pairing's confidentiality. Flag this explicitly in the
   PR/commit description once implemented, not just buried in code comments.

### Verification before touching hardware

- `tests/crypto.test.js` (new): load `ext4.js` via the same
  `vm.runInContext('(' + source + ')')()` pattern `tests/protocol.test.js`
  already uses for `ext3.js`. Assert against fixed known-answer vectors: RFC
  7748 §5.2 (X25519), RFC 4231 (HMAC-SHA256), NIST SHA-256("abc"), and the
  classic NaCl `crypto_secretbox` test vector.
- Cross-check 3-5 hand-picked fixed inputs against `scripts/nuki_mac.py`'s
  pynacl output (one-off Python REPL session using
  `nacl.bindings.crypto_scalarmult_base`/`crypto_box_beforenm`/
  `nacl.secret.SecretBox`), hardcode the resulting hex as literals in
  `tests/crypto.test.js` — keeps `npm test` hermetic, no Python dependency
  at JS test time.
- Do not proceed past 100%-green crypto unit tests.

## 2. UI: explicit pairing trigger + status panel

Per the user's request, pairing is **not** automatic — it's an explicit
action with visible status, using mechanisms already in the SuuntoPlus
reference doc:

- Add `longType="lock"` + `onLongPressStart` to the existing Down button in
  `t.html`, firing a new event id (e.g. `3`) distinct from the existing
  short-press Up=unlock(1)/Down=lock(2). `onEvent` in `main.js` gets a new
  branch: `eventId == 3` → `requestPairing()`, only meaningful when not
  already paired/mid-pairing.
- Add a second panel via `uiViewSet` (documented `next`/`previous`/`navigate`
  navigation) showing pairing-specific status: instructions ("hold Nuki
  button 5s, then long-press DOWN") plus a live `phase`/`error` readout
  during the handshake. Given only two physical buttons are already double-
  booked (short=lock action, long=pair trigger), keep navigation simple —
  e.g. long-press Up switches panels — or, as a lower-complexity fallback if
  panel navigation proves awkward with only two buttons, render pairing
  status as a conditional state of the *existing* single view (swap the
  "Lock status" text for "PAIRING..."/error detail when `phase` is in the
  new pairing range) rather than a true second `uiViewSet` panel. Decide
  during implementation based on how navigation feels in the simulator;
  either satisfies "additional panel" in spirit (a distinct, code-driven UI
  state for pairing), but true `uiViewSet` is the literal interpretation and
  should be attempted first.
- New `STATUS_PAIRING = 12` phase code, surfaced through the existing
  `phase` output. Update `README.md`'s phase-code table to document it.

## 3. Pairing state machine in `main.js`

New constants (numbering flexible, must not collide with existing `0-4, 99`):
`STATE_REGISTER_PAIRING_IO`, `STATE_PAIRING_REQUEST_NUKI_KEY`,
`STATE_PAIRING_SEND_OWN_KEY`, `STATE_PAIRING_SEND_AUTHENTICATOR`,
`STATE_PAIRING_SEND_AUTH_DATA`, `STATE_PAIRING_SEND_CONFIRM`,
`STATE_PAIRING_WAIT`; `STATUS_PAIRING = 12`; `ERROR_PAIRING_FAILED`,
`ERROR_PAIRING_TIMEOUT`.

Mirrors `cmd_pair` in `scripts/nuki_mac.py` step-by-step (request Nuki's
public key → derive shared key via X25519+HSalsa20 → send own public key →
receive challenge → send HMAC authenticator → receive 2nd challenge → send
auth data → receive auth_id → send confirm → receive status), but
event-driven instead of `await`-sequential:

- **Register the pairing characteristic**: new `ext5.js` (mirrors `ext2.js`'s
  one-file-one-`regUuid` convention), registering `PAIRING_IO`
  (`a92ee101-...`, service `a92ee100-...`) as `characteristicId = 2` on the
  *same* `connection` `ext1.js` already opens (no second `appConn.connect`
  needed — pairing IO and user IO are both served by the one physical
  device/GATT connection). Triggered only when `requestPairing()` was called
  (eventId 3), not automatically.
- **Generalize the chunk writer**: `writeNextChunk()`/`queueChunks()`
  currently hardcode `characteristicId = 1`. Parameterize by characteristic
  id (`pendingChunkCharId`) and by "what state to enter once writing
  finishes" (`pendingChunkNextState`), since pairing writes target char `2`
  and need different post-write states than the existing single caller
  (`evaluate()`'s `pendingAction` branch) assumes.
- **Frame reassembly for pairing IO**: new pure helper in `ext3.js` (parallel
  to `parseUnencryptedCommand`), e.g. `feedPairingFrame(buffer, data)`,
  mirroring `FrameCollector._pop_unencrypted`'s fixed-length-per-command
  table (`CMD_PUBLIC_KEY`/`CMD_CHALLENGE`=36 bytes, `CMD_AUTH_ID`=88 bytes,
  `CMD_STATUS`=5 bytes, error report `0x0012`=7 bytes) — BLE indications
  arrive in ≤20-byte fragments and must be reassembled before parsing.
- **`bleEventHandler`**: `EVENT_NOTIFICATION`/`EVENT_INDICATION` branch on
  `characteristicId` — `2` feeds the new pairing reassembly buffer and
  dispatches to the next `STATE_PAIRING_*` step; `1` keeps existing
  behavior unchanged.
- On final `CMD_STATUS` success: persist
  `localStorage.setObject('nuki', {authorizationId, appId, sharedKeyHex,
  simulatorMode: 0})`, then fall through to the existing
  `STATE_REGISTER_USER_IO` → `STATE_ENABLE_INDICATIONS` → `STATE_READY`
  flow (now that credentials exist).
- **Timeout**: add a tick counter incremented each `evaluate()` call while in
  any pairing state, reset on every pairing-IO BLE event; exceeding a
  threshold (value TBD empirically on real hardware, default generous) →
  `STATUS_BLOCKED` + `ERROR_PAIRING_TIMEOUT`, falls back to idle/ready so the
  user can retry via the long-press trigger again.
- Keep `manifest.json`'s settings-based manual credential entry as a
  fallback/override — `readCredentials()`'s existing settings-driven path is
  unchanged; on-watch pairing only fires when explicitly triggered, and its
  result is just another way to populate the same `localStorage` credentials.

## 4. Wiring real `LockAction`

Replace `buildEncryptedLockAction()`'s `ERROR_CRYPTO_NOT_IMPLEMENTED` stub,
mirroring `cmd_action` in `scripts/nuki_mac.py`:

- New `encryptedCommand(authId, sharedKey, commandId, payload)` /
  `decryptCommand(sharedKey, frame)` in `ext4.js` (crypto-adjacent, keeps
  `ext3.js` independent of `ext4.js`), porting `encrypted_command`/
  `decrypt_command` byte-for-byte (24-byte nonce + 4-byte LE auth_id +
  2-byte LE length + ciphertext), using the new PRNG for the nonce.
- New states: request challenge (`CMD_REQUEST_DATA`/`CMD_CHALLENGE`) → on
  decrypted response, build `LockAction` payload (`action + appId LE32 + 0x00
  + challenge`) → send encrypted `CMD_LOCK_ACTION` → wait for `CMD_STATUS`
  success (this can no longer be the single synchronous call it is today;
  it becomes a small sub-state-machine like pairing).
- New reassembly helper for incoming encrypted USER_IO frames (mirrors
  `FrameCollector.feed_user`), replacing the simulator-only 2-byte fallback
  path in `parseStateNotification` for real mode.
- Reuses the existing `chunk20`/`STATE_SEND_NEXT_CHUNK`/`writeNextChunk()`
  machinery (already generalized for char-id targeting in section 3) for
  outgoing writes on char id `1`.

## 5. Test strategy

Extend the existing `vm`-based stubbing pattern from
`tests/main-simulator.test.js`:

- `tests/crypto.test.js` — pure `ext4.js` KAT + pynacl cross-check vectors
  (section 1).
- `tests/main-pairing.test.js` — richer `appConn` mock that, for
  `characteristicId=2`, computes the lock's side of the handshake using the
  same `ext4.js` (acting as "the lock"), drives `bleHandler(2,
  EVENT_NOTIFICATION, ...)` after each watch write, and asserts the state
  machine reaches `STATUS_READY` with credentials persisted via a mock
  `localStorage.setObject`. Also test the timeout/failure path.
- `tests/main-lockaction.test.js` — same approach for the encrypted
  challenge/`LockAction` round trip on char id `1`.
- Keep `tests/protocol.test.js`, `tests/main-simulator.test.js`,
  `tests/ui-template.test.js` passing unmodified (simulator-mode behavior
  untouched).
- Update `package.json`'s `test` script to append the three new files, and
  update `CLAUDE.md`'s "Commands" section to match (currently says "three JS
  test files").

## 6. Sequencing / risk gates

1. Crypto primitive KATs green (section 1) — zero hardware.
2. Mocked-BLE pairing + LockAction state machine tests green (section 5) —
   validates protocol sequencing/framing without risking the physical lock.
3. Re-run `python3 scripts/nuki_mac.py pair` fresh against the physical lock
   as a sanity baseline immediately before watch testing (confirms the lock
   still behaves as `nuki_mac.py` assumes).
4. Real watch, pairing only — isolate from LockAction testing in the same
   session so failures are attributable to one or the other. Nuki 4 supports
   multiple paired "users," so a failed watch pairing attempt shouldn't
   displace the existing Mac-harness pairing — confirm this before risking
   the primary credential.
5. Real watch, real `LockAction`, only after pairing produces sane-looking
   persisted credentials.

**Key risks to call out to the user when implementation starts:**
- The PRNG is software-only entropy, not an OS CSPRNG — real (if narrow)
  weakness, not hidden in code comments.
- A malformed `CMD_AUTH_DATA`/`CMD_AUTH_ID_CONFIRM` write (e.g. mis-porting
  `pad_name`'s 32-byte padding or the `auth_data[:-32]` slicing in
  `cmd_pair`) could leave the lock in a confusing paired/half-paired state
  recoverable only via the official Nuki app.
- `EVENT_INDICATION = 115` is undocumented in the reference doc but already
  used in `main.js`; existing code already treats it identically to
  `EVENT_NOTIFICATION (106)`, so no new risk, just worth empirical
  confirmation on hardware.

## Critical files

- `main.js`, `ext3.js` (existing, to extend)
- `scripts/nuki_mac.py` (protocol reference — read in full before porting
  any frame/crypto logic)
- `tests/main-simulator.test.js` (stubbing pattern to replicate)
- `manifest.json`, `t.html` (UI/settings changes)
- New: `ext4.js` (crypto), `ext5.js` (pairing-IO regUuid),
  `tests/crypto.test.js`, `tests/main-pairing.test.js`,
  `tests/main-lockaction.test.js`

## Status

All sections implemented and covered by `npm test` (`protocol`, `crypto`,
`main-simulator`, `main-pairing`, `main-lockaction`, `ui-template` — all
green):

- [x] §1 `ext4.js` crypto primitives (X25519, HSalsa20, XSalsa20-Poly1305
      secretbox, SHA-256/HMAC-SHA256, entropy-pool PRNG, `encryptedCommand`/
      `decryptCommand`/`padName`) — verified against RFC 7748/RFC 4231/NIST/
      NaCl known-answer vectors and cross-checked byte-for-byte against
      `pynacl` output in `tests/crypto.test.js`.
- [x] §2 UI: long-press DOWN (`onLongPressStart`, eventId 3) triggers
      pairing explicitly; a conditional status line in `t.html` shows
      `PAIRING...` during the handshake (chose the conditional-text fallback
      over a true `uiViewSet` panel — simpler given only two physical
      buttons are already double-booked for lock/unlock + pairing-trigger).
- [x] §3 Pairing state machine in `main.js` (`ext5.js` for char-2
      registration, generalized `queueChunksOnChar`/`writeNextChunk`,
      `popPairingFrame` reassembly in `ext3.js`, full `pairingStep` dispatch
      mirroring `cmd_pair`, credential persistence, inflight timeout
      watchdog).
- [x] §4 Real `LockAction` flow in `main.js` (`actionStep` dispatch,
      `popEncryptedFrame` reassembly in `ext3.js`, challenge fetch + encrypted
      command send + status wait).
- [x] §5 Test strategy: `tests/crypto.test.js`, `tests/main-pairing.test.js`
      (full handshake against a from-scratch "fake lock" peer, byte-verified
      HMACs, plus timeout path), `tests/main-lockaction.test.js` (happy
      path, lock-reports-failure, missing-credentials, timeout, and
      simulator-mode-unaffected cases). `package.json`'s `test` script and
      `CLAUDE.md` updated to match.
- [ ] §6 Real-hardware sequencing/risk gates — **not started**. Everything
      above is validated against mocked BLE peers only. Before trying this
      against a physical lock: re-run `python3 scripts/nuki_mac.py pair` as
      a baseline sanity check, then test pairing-only on a real watch
      (isolated from LockAction testing), then real `LockAction` only after
      pairing produces sane-looking persisted credentials. Confirm Nuki 4's
      multi-user pairing support before risking the primary
      Mac-harness-paired credential. The PRNG weakness (software entropy
      pool, not an OS CSPRNG) and the undocumented `EVENT_INDICATION=115`
      event id remain real open risks to validate empirically.

## Status

- [x] `ext4.js` crypto primitives written (X25519, HSalsa20/XSalsa20-Poly1305
      secretbox, SHA-256/HMAC-SHA256, entropy-pool PRNG) — pending KAT
      verification in `tests/crypto.test.js` before anything else proceeds.
- [ ] Everything else in this plan.
