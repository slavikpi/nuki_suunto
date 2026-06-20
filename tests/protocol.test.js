const assert = require('assert');
const fs = require('fs');
const path = require('path');

const source = fs.readFileSync(path.join(__dirname, '..', 'ext3.js'), 'utf8');
const factory = new Function(`return (${source});`)();
const protocol = factory();

assert.strictEqual(protocol.crc16(Array.from(Buffer.from('123456789'))), 0x29b1);

assert.deepStrictEqual(
  protocol.unencryptedCommand(protocol.CMD_REQUEST_DATA, [protocol.CMD_CHALLENGE & 0xff, protocol.CMD_CHALLENGE >> 8]),
  [0x01, 0x00, 0x04, 0x00, 0xb0, 0x3e]
);

const keyturnerFrame = protocol.unencryptedCommand(protocol.CMD_KEYTURNER_STATES, [0x02, 0x03]);
assert.deepStrictEqual(protocol.parseUnencryptedCommand(keyturnerFrame), {
  commandId: protocol.CMD_KEYTURNER_STATES,
  payload: [0x02, 0x03]
});
assert.strictEqual(protocol.parseUnencryptedCommand([0x0c, 0x00, 0x02, 0x03, 0x00, 0x00]), undefined);

assert.deepStrictEqual(protocol.chunk20([]), []);
assert.deepStrictEqual(protocol.chunk20([1, 2, 3]), [[1, 2, 3]]);
assert.deepStrictEqual(
  protocol.chunk20(Array.from({ length: 21 }, (_, index) => index)),
  [
    Array.from({ length: 20 }, (_, index) => index),
    [20]
  ]
);

assert.deepStrictEqual(
  protocol.lockActionPlainPayload(
    protocol.ACTION_UNLOCK,
    0x01020304,
    [0xaa, 0xbb]
  ),
  [0x01, 0x04, 0x03, 0x02, 0x01, 0x00, 0xaa, 0xbb]
);

assert.deepStrictEqual(protocol.parseKeyturnerStates([0x02, 0x01]), {
  nukiState: 2,
  lockState: 1,
  appStatus: 1
});
assert.deepStrictEqual(protocol.parseKeyturnerStates([0x02, 0x02]).appStatus, 2);
assert.deepStrictEqual(protocol.parseKeyturnerStates([0x02, 0x03]).appStatus, 3);
assert.deepStrictEqual(protocol.parseKeyturnerStates([0x02, 0x04]).appStatus, 4);

console.log('protocol tests ok');
