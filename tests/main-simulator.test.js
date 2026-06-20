const assert = require('assert');
const fs = require('fs');
const path = require('path');
const vm = require('vm');

const files = {
  1: fs.readFileSync(path.join(__dirname, '..', 'ext1.js'), 'utf8'),
  2: fs.readFileSync(path.join(__dirname, '..', 'ext2.js'), 'utf8'),
  3: fs.readFileSync(path.join(__dirname, '..', 'ext3.js'), 'utf8'),
  4: fs.readFileSync(path.join(__dirname, '..', 'ext4.js'), 'utf8'),
  5: fs.readFileSync(path.join(__dirname, '..', 'ext5.js'), 'utf8')
};

const context = {
  appConn: {
    connect(_zappId, handler) {
      context.bleHandler = handler;
      return 7;
    },
    enaCharNotf() {},
    regUuid() {},
    writeChar() {
      throw new Error('simulator mode must not write BLE chunks');
    }
  },
  enabledZappId: 1,
  evalFile(filePath) {
    const match = /ext(\d+)\.js/.exec(filePath);
    return vm.runInContext(`(${files[match[1]]})`, context);
  },
  localStorage: {
    getObject() {
      return { simulatorMode: '1' };
    }
  },
  console
};
vm.createContext(context);
vm.runInContext(fs.readFileSync(path.join(__dirname, '..', 'main.js'), 'utf8'), context);

const output = {};
context.onLoad({}, output);
context.evaluate({}, output);
context.bleHandler(1, 100, []);
context.evaluate({}, output);
context.bleHandler(1, 107, []);
context.evaluate({}, output);
context.bleHandler(1, 109, []);
context.evaluate({}, output);

assert.strictEqual(output.phase, 3);
assert.strictEqual(output.error, 0);

context.onEvent({}, output, 2);
context.evaluate({}, output);

assert.strictEqual(output.status, 1);
assert.strictEqual(output.nukiState, 2);
assert.strictEqual(output.phase, 11);
assert.strictEqual(output.error, 0);

context.onEvent({}, output, 1);
context.evaluate({}, output);

assert.strictEqual(output.status, 3);
assert.strictEqual(output.nukiState, 2);
assert.strictEqual(output.phase, 11);
assert.strictEqual(output.error, 0);

console.log('main simulator tests ok');
