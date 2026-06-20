const assert = require('assert');
const fs = require('fs');
const path = require('path');

const source = fs.readFileSync(path.join(__dirname, '..', 'ext4.js'), 'utf8');
const factory = new Function(`return (${source});`)();
const nukiCrypto = factory();

function hexToBytes(hex) {
  const out = [];
  for (let i = 0; i < hex.length; i += 2) out.push(parseInt(hex.substr(i, 2), 16));
  return out;
}

function bytesToHex(bytes) {
  return bytes.map((b) => (b & 0xff).toString(16).padStart(2, '0')).join('');
}

function strToBytes(str) {
  return Array.from(Buffer.from(str, 'utf8'));
}

// --- SHA-256 NIST vector: SHA-256("abc") ---
assert.strictEqual(
  bytesToHex(nukiCrypto.sha256(strToBytes('abc'))),
  'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'
);
assert.strictEqual(
  bytesToHex(nukiCrypto.sha256([])),
  'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'
);

// --- HMAC-SHA256 cross-check against pynacl/hashlib (key = 0..31, msg = 'hello nuki') ---
assert.strictEqual(
  bytesToHex(nukiCrypto.hmacSha256(
    Array.from({ length: 32 }, (_, i) => i),
    strToBytes('hello nuki')
  )),
  '189ad82a70a8554891c3b6730deb11d489001acb0224fe63eebeb35d73646c3a'
);

// --- RFC 4231 test case 1: HMAC-SHA256 ---
assert.strictEqual(
  bytesToHex(nukiCrypto.hmacSha256(
    hexToBytes('0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b'),
    strToBytes('Hi There')
  )),
  'b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7'
);

// --- X25519 cross-check against pynacl (crypto_scalarmult_base / crypto_scalarmult / crypto_box_beforenm) ---
const privA = Array.from({ length: 32 }, (_, i) => i);
const privB = Array.from({ length: 32 }, (_, i) => 0xff - i);

const pubA = new Array(32);
nukiCrypto.crypto_scalarmult_base(pubA, privA);
assert.strictEqual(pubA.length, 32);
assert.strictEqual(
  bytesToHex(pubA),
  '8f40c5adb68f25624ae5b214ea767a6ec94d829d3d7b5e1ad1ba6f3e2138285f'
);

const pubB = new Array(32);
nukiCrypto.crypto_scalarmult_base(pubB, privB);
assert.strictEqual(pubB.length, 32);
assert.strictEqual(
  bytesToHex(pubB),
  '3ebcb692149344dc54e58160cf90bed9eea1dd14e81c8e91de557af7d7afd915'
);

const sharedAB = new Array(32);
nukiCrypto.crypto_scalarmult(sharedAB, privA, pubB);
assert.strictEqual(sharedAB.length, 32);
assert.strictEqual(
  bytesToHex(sharedAB),
  '30217d6b363560f68fb70fa011e752866351584ea7e24649dac3168430ce1c3d'
);

const sharedBA = new Array(32);
nukiCrypto.crypto_scalarmult(sharedBA, privB, pubA);
assert.deepStrictEqual(sharedBA, sharedAB);

const beforenmAB = nukiCrypto.before(pubB, privA);
assert.strictEqual(beforenmAB.length, 32);
assert.strictEqual(
  bytesToHex(beforenmAB),
  '2dc39d490d3bb7156139c58f1584d4f1a18f93e8d11dfe43b5d8dc9cfc2a6ac4'
);

// --- secretbox cross-check against pynacl (key = 0..31, nonce = 0..23, msg = 'hello world, this is nuki') ---
const secretboxKey = Array.from({ length: 32 }, (_, i) => i);
const nonce24 = Array.from({ length: 24 }, (_, i) => i);
const plaintext = strToBytes('hello world, this is nuki');

const ciphertext = nukiCrypto.secretbox(plaintext, nonce24, secretboxKey);
assert.strictEqual(
  bytesToHex(ciphertext),
  '1a01cad4aed4655037f82eca5ad53c6e369a5423a8ead57fc950eb1248fb22fe21852facac4b4a847e'
);

const decrypted = nukiCrypto.secretboxOpen(ciphertext, nonce24, secretboxKey);
assert.deepStrictEqual(decrypted, plaintext);

// Tampered ciphertext must fail to decrypt.
const tampered = ciphertext.slice();
tampered[0] ^= 1;
assert.strictEqual(nukiCrypto.secretboxOpen(tampered, nonce24, secretboxKey), undefined);

// --- pad_name cross-check against scripts/nuki_mac.py's pad_name('SuuntoNuki') ---
assert.strictEqual(
  bytesToHex(nukiCrypto.padName('SuuntoNuki')),
  '5375756e746f4e756b6900000000000000000000000000000000000000000000'
);

// --- decryptCommand cross-check against a frame produced by
// scripts/nuki_mac.py's encrypted_command(auth_id=0x01020304,
// shared_key=bytes(range(32)), CMD_REQUEST_DATA, payload=CMD_KEYTURNER_STATES
// as LE16) with os.urandom patched to bytes(range(24)) for determinism. ---
const decryptKey = Array.from({ length: 32 }, (_, i) => i);
const referenceFrame = hexToBytes(
  '000102030405060708090a0b0c0d0e0f1011121314151617040302011a003327bcb5e7dffc00703662a1891a3bc55afc3a4ec6caae10a2c8'
);
const decoded = nukiCrypto.decryptCommand(decryptKey, referenceFrame);
assert.ok(decoded, 'decryptCommand should decode the reference frame');
assert.strictEqual(decoded.commandId, 0x0001); // CMD_REQUEST_DATA
assert.deepStrictEqual(decoded.payload, [0x0c, 0x00]); // CMD_KEYTURNER_STATES as LE16

// Tampered encrypted frame must fail to decrypt.
const tamperedFrame = referenceFrame.slice();
tamperedFrame[tamperedFrame.length - 1] ^= 1;
assert.strictEqual(nukiCrypto.decryptCommand(decryptKey, tamperedFrame), undefined);

// --- encryptedCommand/decryptCommand round trip (own RNG, structural check) ---
const roundTripKey = Array.from({ length: 32 }, (_, i) => (i * 7) & 0xff);
const roundTripFrame = nukiCrypto.encryptedCommand(0x01020304, roundTripKey, 0x000d, [1, 2, 3]);
assert.ok(roundTripFrame.length >= 30 + 16);
const roundTripDecoded = nukiCrypto.decryptCommand(roundTripKey, roundTripFrame);
assert.ok(roundTripDecoded);
assert.strictEqual(roundTripDecoded.commandId, 0x000d);
assert.deepStrictEqual(roundTripDecoded.payload, [1, 2, 3]);

console.log('crypto tests ok');
