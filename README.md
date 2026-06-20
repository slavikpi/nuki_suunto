# Nuki Lock SuuntoPlus App

This project is a SuuntoPlus BLE device app scaffold for controlling a Nuki Smart
Lock 4 directly from a Suunto watch.

## Current state

- The app follows the SuuntoPlus Editor project shape: `manifest.json`,
  `main.js`, `ext*.js`, `t.html`, and `data.json`.
- BLE discovery targets real Nuki advertisements by the Apple iBeacon
  manufacturer payload containing the Nuki Keyturner UUID
  `a92ee200-5501-11e4-916c-0800200c9a66` (an earlier exact-name filter on
  `Nuki` was removed -- real locks advertise a longer name like
  `Nuki_44793FEC`, not the bare string `Nuki`, so an exact/complete-name
  match never matched on real hardware).
- The app registers the encrypted user-specific data I/O characteristic
  `a92ee202-5501-11e4-916c-0800200c9a66`.
- Watch buttons are wired through the SuuntoPlus `onEvent` pattern:
  - Up (short press): unlock
  - Down (short press): lock
  - Down (long press): start on-watch pairing
- The UI shows lock state as text (`OPEN`, `CLOSED`, `OPENING`, `CLOSING`,
  `UNKNOWN`) and keeps numeric outputs available in the simulator Output panel.
  A separate status line shows `PAIRING...` while a pairing handshake is in
  progress.
- Nuki CRC-CCITT framing helpers and 20-byte BLE write chunking live in
  `ext3.js`. NaCl-equivalent crypto (X25519, HSalsa20, XSalsa20-Poly1305,
  SHA-256/HMAC) ported to plain ES5 lives in `ext4.js`. The pairing
  characteristic registration lives in `ext5.js`.
- The watch can now perform the full Nuki pairing handshake itself (long-press
  DOWN, with the lock in pairing mode) and send real encrypted `LockAction`
  commands, without any PC/Mac step -- see "Connect A Suunto Watch To Nuki"
  below. This has been validated against a mocked BLE peer in
  `tests/main-pairing.test.js`/`tests/main-lockaction.test.js` and the crypto
  primitives are cross-checked against `pynacl` in `tests/crypto.test.js`, but
  it has **not yet been validated against a physical lock from the watch**
  (see `docs/on-watch-pairing-plan.md` for the implementation plan and
  remaining real-hardware validation steps).
- Mac-side pairing and actuation (`scripts/nuki_mac.py`) remain available as
  the reference implementation and as a PC fallback: `state`,
  `unlock --execute`, and `lock --execute` complete successfully against the
  physical Nuki 4.

## Connect A Suunto Watch To Nuki

This is the full development flow for connecting the Suunto app to a Nuki lock.

1. Install the SuuntoPlus Editor extension in VS Code and open this folder.

2. Run the SuuntoPlus simulator from VS Code first. With `Simulator
   mode=1` (the `data.json` default), the buttons update the UI locally with
   no real BLE traffic:

   - UP shows `OPEN`
   - DOWN shows `CLOSED`
   - `Phase / Error` should finish as `11 / 0`

3. Deploy the app to the Suunto watch from the SuuntoPlus Apps view.

4. On the watch, start an exercise that includes the Nuki Lock SuuntoPlus app.
   The app scans for Nuki BLE advertisements, registers the encrypted user I/O
   characteristic, and enables indications. Wait until `Phase / Error` is
   `3 / 0` before pressing a button -- pressing too early shows `6 / 4`.

5. Pair the watch directly with the lock (no PC/phone needed): put the Nuki
   lock into pairing mode by pressing its own button for about 5 seconds,
   then long-press the watch's DOWN button. `Phase` shows `12` (`PAIRING...`)
   while the handshake runs. On success, `Phase / Error` returns to `3 / 0`
   (`STATUS_COMPLETE` briefly shows as `11 / 0` first) and credentials are
   stored on-watch -- no settings to copy by hand. This step has been
   exercised against a simulated lock in `tests/main-pairing.test.js` but not
   yet against a physical lock from the watch; if it doesn't work, fall back
   to the Mac harness pairing flow below and enter credentials manually.

6. With real credentials present, UP/DOWN now send a real encrypted
   `LockAction` (challenge fetch, then encrypted command, per
   `tests/main-lockaction.test.js`) instead of the simulator fake.

### Alternative: pair from a computer first

If on-watch pairing isn't working yet, pair from a Mac/PC instead and copy
credentials into the app settings manually:

1. Put the lock into pairing mode (hold its button ~5s), then run:

   ```sh
   python3 scripts/nuki_mac.py pair
   ```

   This writes credentials to `secrets/nuki_credentials.json`.

2. Prove the credentials and BLE link from the computer:

   ```sh
   npm run nuki:state
   npm run nuki:lock
   npm run nuki:unlock
   npm run nuki:lock
   ```

   The final command leaves the lock closed.

3. Copy the harness credentials into SuuntoPlus app settings:

   - `authorization_id` -> `Nuki authorization ID`
   - `app_id` -> `Nuki app ID`
   - `shared_key_hex` -> `Nuki shared key hex`
   - `Simulator mode` -> `0` for real watch BLE testing

This path remains useful as a fallback and for `npm run test:real`, which
always goes through the Mac harness regardless of what's paired on the watch.

## Simulator Outputs

The Suunto UI shows lock status as text. The simulator Output panel also shows
the numeric values used by tests and debugging.

`status` is the real Nuki `lockState` value when a `KeyturnerStates(0x000C)`
payload is received. The app accepts a CRC-valid Nuki command frame, or a
two-byte simulator payload containing `nukiState, lockState`.

Numeric `status` values:

- `1`: locked
- `2`: unlocking
- `3`: unlocked
- `4`: locking
- `5`: unlatched
- `6`: unlocked lock 'n' go
- `7`: unlatching
- `252`: calibration
- `253`: boot run
- `254`: motor blocked
- `255`: undefined

`phase` is the app connection/configuration state:

- `0`: disconnected / connecting
- `1`: connected
- `2`: configuring BLE characteristic
- `3`: ready
- `4`: action requested
- `5`: sending BLE chunks
- `6`: blocked or error
- `11`: command complete
- `12`: pairing in progress (shown as `PAIRING...` on the watch UI)

`Simulator mode` defaults to `1` in `data.json`. In that mode, UP/DOWN update
the display locally (`OPEN` / `CLOSED`) and finish with `phase=11,error=0`.
The numeric `status` output remains `3` for open and `1` for closed. Set
Simulator mode to `0` when testing the real encrypted Nuki flow, or pair
on-watch (long-press DOWN), which sets it automatically.

Errors:

- `1`: missing Nuki credentials (not yet paired)
- `2`: reserved (previously "watch-side NaCl encryption not implemented" --
  no longer used now that `ext4.js` implements it; kept numbered for output
  compatibility)
- `3`: disconnected
- `4`: action requested before BLE was ready
- `5`: pairing handshake failed (bad/unexpected response from the lock)
- `6`: pairing handshake timed out
- `7`: real `LockAction` failed (lock reported non-zero status)
- `8`: real `LockAction` timed out waiting for a response

## Status

The watch-side NaCl-equivalent crypto (X25519, HSalsa20, XSalsa20-Poly1305,
SHA-256/HMAC, all ported to plain ES5 in `ext4.js`) and the on-watch pairing
and real `LockAction` state machines in `main.js` are implemented and covered
by JS unit/integration tests (`npm test`), including a mocked-BLE pairing
handshake and a mocked-BLE encrypted `LockAction` round trip. None of this
has been validated against a physical lock from the watch yet -- see
`docs/on-watch-pairing-plan.md` for the implementation plan, the sequencing
of remaining real-hardware validation steps, and known risks (in particular,
the on-watch PRNG is software-only entropy, not an OS CSPRNG, since the
SuuntoPlus/Duktape runtime exposes no native randomness source).

## Development

Open this folder in VS Code with the SuuntoPlus Editor extension installed. Use
the SuuntoPlus Apps view to simulate, build, or deploy the app to a connected
watch.

## Mac Nuki Harness

`scripts/nuki_mac.py` is the reference implementation the watch's pairing and
encryption flow (`ext4.js`/`main.js`) was ported from, and remains useful as
a PC fallback for pairing/actuation and as a sanity check against a physical
lock before testing the same flow from the watch.

```sh
python3 scripts/nuki_mac.py scan
python3 scripts/nuki_mac.py services
python3 scripts/nuki_mac.py pair
python3 scripts/nuki_mac.py state
python3 scripts/nuki_mac.py lock --execute
python3 scripts/nuki_mac.py unlock --execute
```

Pairing credentials are saved under `secrets/`, which is gitignored.

## Real E2E Test

Run the guarded physical-lock integration test with:

```sh
npm run test:real
```

This reads the current lock state, sends a real encrypted lock action through
the Mac harness, reads state again, and passes only when the final Nuki
`lockState` is `1` (`locked`).

For a fuller unlock-then-lock cycle:

```sh
npm run test:real:cycle
```

The cycle test intentionally unlocks the physical lock before re-locking it.
