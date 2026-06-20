# Nuki Lock SuuntoPlus App

This project is a SuuntoPlus BLE device app scaffold for controlling a Nuki Smart
Lock 4 directly from a Suunto watch.

## Current state

- The app follows the SuuntoPlus Editor project shape: `manifest.json`,
  `main.js`, `ext*.js`, `t.html`, and `data.json`.
- BLE discovery targets real Nuki advertisements by complete local name prefix
  `Nuki` and the Apple iBeacon manufacturer payload that contains the Nuki
  Keyturner UUID `a92ee200-5501-11e4-916c-0800200c9a66`.
- The app registers the encrypted user-specific data I/O characteristic
  `a92ee202-5501-11e4-916c-0800200c9a66`.
- Watch buttons are wired through the SuuntoPlus `onEvent` pattern:
  - Up: unlock
  - Down: lock
- The UI shows lock state as text (`OPEN`, `CLOSED`, `OPENING`, `CLOSING`,
  `UNKNOWN`) and keeps numeric outputs available in the simulator Output panel.
- Nuki CRC-CCITT framing helpers and 20-byte BLE write chunking are started in
  `ext3.js`.
- Mac-side pairing and actuation have been proven against the physical Nuki 4:
  `state`, `unlock --execute`, and `lock --execute` complete successfully.

## Connect A Suunto Watch To Nuki

This is the full development flow for connecting the Suunto app to a Nuki lock.

1. Install the SuuntoPlus Editor extension in VS Code and open this folder.

2. Pair the Mac harness with the Nuki lock. Put the lock into pairing mode by
   pressing the Nuki button for about 5 seconds, then run:

   ```sh
   python3 scripts/nuki_mac.py pair
   ```

   Pairing writes credentials to `secrets/nuki_credentials.json`.

3. Prove the credentials and BLE link from the Mac:

   ```sh
   npm run nuki:state
   npm run nuki:lock
   npm run nuki:unlock
   npm run nuki:lock
   ```

   The final command leaves the lock closed.

4. Copy the harness credentials into SuuntoPlus app settings:

   - `authorization_id` -> `Nuki authorization ID`
   - `app_id` -> `Nuki app ID`
   - `shared_key_hex` -> `Nuki shared key hex`
   - `Simulator mode` -> `1` for simulator-only UI testing, `0` for real watch
     BLE testing

5. Run the SuuntoPlus simulator from VS Code. With `Simulator mode=1`, the
   buttons update the UI locally:

   - UP shows `OPEN`
   - DOWN shows `CLOSED`
   - `Phase / Error` should finish as `11 / 0`

6. Deploy the app to the Suunto watch from the SuuntoPlus Apps view.

7. On the watch, start an exercise that includes the Nuki Lock SuuntoPlus app.
   The app scans for Nuki BLE advertisements, registers the encrypted user I/O
   characteristic, and enables indications.

8. Wait until `Phase / Error` is `3 / 0` before pressing a button. Pressing too
   early shows `6 / 4`.

9. Current watch limitation: real Nuki actuation still blocks with `6 / 2`
   because XSalsa20-Poly1305 encryption has not yet been ported into the watch
   app. Use the Mac harness and `npm run test:real` for physical end-to-end
   verification until that crypto layer is added.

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

`Simulator mode` defaults to `1` in `data.json`. In that mode, UP/DOWN update
the display locally (`OPEN` / `CLOSED`) and finish with `phase=11,error=0`.
The numeric `status` output remains `3` for open and `1` for closed. Set
Simulator mode to `0` when testing the real encrypted Nuki flow.

Errors:

- `1`: missing Nuki credentials in app settings
- `2`: watch-side NaCl encryption is not implemented yet
- `3`: disconnected
- `4`: action requested before BLE was ready

## Important limitation

The app does not yet send a real Nuki actuator command. Nuki `LockAction(0x000D)`
requires the lock challenge flow plus NaCl `crypto_secretbox_xsalsa20poly1305`
encryption using stored authorization credentials. The v0 code blocks at that
point with `phase=6,error=2` instead of sending an invalid command.

Next implementation step: add the Nuki pairing/encryption module or a compact
watch-compatible NaCl implementation, then replace `buildEncryptedLockAction()`
in `main.js` with the real challenge and encrypted `LockAction` flow.

## Development

Open this folder in VS Code with the SuuntoPlus Editor extension installed. Use
the SuuntoPlus Apps view to simulate, build, or deploy the app to a connected
watch.

## Mac Nuki Harness

Use `scripts/nuki_mac.py` to prove the BLE protocol against the physical lock
before porting the full crypto flow into the watch app.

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
