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

assert.deepStrictEqual(protocol.chunk20([]), []);
assert.deepStrictEqual(protocol.chunk20([1, 2, 3]), [[1, 2, 3]]);
assert.deepStrictEqual(
  protocol.chunk20(Array.from({ length: 21 }, (_, index) => index)),
  [
    Array.from({ length: 20 }, (_, index) => index),
    [20]
  ]
);

console.log('protocol tests ok');
