# Project Documents

## Nuki Smart Lock API v2.3.0

- Local file: `docs/20250108NukiSmartLockAPI2_3_0.pdf`
- Source copied from: `~/Downloads/20250108NukiSmartLockAPI2_3_0.pdf`
- Document date: January 8, 2025
- Relevance: Bluetooth LE protocol documentation for Nuki Smart Lock pairing,
  encryption, and lock control commands, including `LockAction(0x000D)`.

## On-Watch Nuki Pairing + Real Encrypted LockAction (implementation plan)

- Local file: `docs/on-watch-pairing-plan.md`
- Relevance: implementation plan for moving Nuki pairing and real encrypted
  `LockAction` from the Mac/PC harness (`scripts/nuki_mac.py`) onto the watch
  itself, including the ES5 crypto port (X25519, HSalsa20, XSalsa20-Poly1305,
  SHA-256/HMAC) needed since the SuuntoPlus/Duktape runtime exposes no native
  crypto or RNG. Tracks implementation status at the bottom of the file.
