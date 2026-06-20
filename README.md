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
- The UI intentionally shows numeric status/error codes to keep the package
  compatible with all SuuntoPlus display font sets.
- Nuki CRC-CCITT framing helpers and 20-byte BLE write chunking are started in
  `ext3.js`.
- Mac-side pairing and actuation have been proven against the physical Nuki 4:
  `state`, `unlock --execute`, and `lock --execute` complete successfully.

## App status codes

The Suunto UI shows numeric status and error values.

Status:

- `0`: disconnected / connecting
- `1`: connected
- `2`: configuring BLE characteristic
- `3`: ready
- `4`: action requested
- `5`: sending BLE chunks
- `6`: blocked or error
- `7`: locked
- `8`: unlocked
- `9`: locking
- `10`: unlocking
- `11`: command complete

Errors:

- `1`: missing Nuki credentials in app settings
- `2`: watch-side NaCl encryption is not implemented yet
- `3`: disconnected
- `4`: action requested before BLE was ready

## Important limitation

The app does not yet send a real Nuki actuator command. Nuki `LockAction(0x000D)`
requires the lock challenge flow plus NaCl `crypto_secretbox_xsalsa20poly1305`
encryption using stored authorization credentials. The v0 code blocks at that
point with `status=6,error=2` instead of sending an invalid command.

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
