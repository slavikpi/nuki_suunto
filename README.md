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

## Important limitation

The app does not yet send a real Nuki actuator command. Nuki `LockAction(0x000D)`
requires the lock challenge flow plus NaCl `crypto_secretbox_xsalsa20poly1305`
encryption using stored authorization credentials. The v0 code blocks at that
point instead of sending an invalid command.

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
```

Pairing credentials are saved under `secrets/`, which is gitignored.
