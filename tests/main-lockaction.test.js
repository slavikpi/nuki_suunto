const assert = require('assert');
const fs = require('fs');
const path = require('path');
const vm = require('vm');

const EVENT_CONNECTED = 100;
const EVENT_WRITE_DONE = 104;
const EVENT_NOTIFICATION = 106;
const EVENT_UUID_REGISTERED = 107;
const EVENT_CONFIG_DONE = 109;

const files = {
  1: fs.readFileSync(path.join(__dirname, '..', 'ext1.js'), 'utf8'),
  2: fs.readFileSync(path.join(__dirname, '..', 'ext2.js'), 'utf8'),
  3: fs.readFileSync(path.join(__dirname, '..', 'ext3.js'), 'utf8'),
  4: fs.readFileSync(path.join(__dirname, '..', 'ext4.js'), 'utf8'),
  5: fs.readFileSync(path.join(__dirname, '..', 'ext5.js'), 'utf8')
};

function loadModule(source) {
  return new Function(`return (${source});`)();
}
const protocol = loadModule(files[3])();
const crypto = loadModule(files[4])();

const AUTH_ID = 0x01020304;
const APP_ID = 0x0a0b0c0d;
const SHARED_KEY = Array.from({ length: 32 }, (_, i) => (i * 13 + 1) & 0xff);
const SHARED_KEY_HEX = SHARED_KEY.map((b) => b.toString(16).padStart(2, '0')).join('');

function freshContext(initialCredentials) {
  let storedCredentials = initialCredentials;
  const context = {
    appConn: {
      connect(_zappId, handler) {
        context.bleHandler = handler;
        return 7;
      },
      enaCharNotf() {},
      regUuid() {},
      writeChar(_conn, charId, bytes) {
        context.writeLog[charId] = (context.writeLog[charId] || []).concat(bytes);
      }
    },
    writeLog: {},
    enabledZappId: 1,
    evalFile(filePath) {
      const match = /ext(\d+)\.js/.exec(filePath);
      return vm.runInContext(`(${files[match[1]]})`, context);
    },
    localStorage: {
      getObject(key) {
        assert.strictEqual(key, 'nuki');
        return storedCredentials;
      },
      setObject(key, value) {
        assert.strictEqual(key, 'nuki');
        storedCredentials = value;
      }
    },
    console
  };
  vm.createContext(context);
  vm.runInContext(fs.readFileSync(path.join(__dirname, '..', 'main.js'), 'utf8'), context);
  return context;
}

function bringToReady(context, output) {
  context.onLoad({}, output);
  context.evaluate({}, output);
  context.bleHandler(1, EVENT_CONNECTED, []);
  context.evaluate({}, output);
  context.bleHandler(1, EVENT_UUID_REGISTERED, []);
  context.evaluate({}, output);
  context.bleHandler(1, EVENT_CONFIG_DONE, []);
  context.evaluate({}, output);
  assert.strictEqual(output.phase, 3, 'expected STATE_READY phase');
}

function pumpWrites(context, output, charId, expectedLength, maxIterations) {
  context.writeLog[charId] = [];
  for (let i = 0; i < maxIterations; i++) {
    context.evaluate({}, output);
    context.bleHandler(charId, EVENT_WRITE_DONE, []);
    if (context.writeLog[charId].length >= expectedLength) {
      break;
    }
  }
  assert.strictEqual(context.writeLog[charId].length, expectedLength, 'unexpected written length for char ' + charId);
  return context.writeLog[charId];
}

function deliverEncryptedFrame(context, charId, frameBytes) {
  protocol.chunk20(frameBytes).forEach((chunk) => {
    context.bleHandler(charId, EVENT_NOTIFICATION, chunk);
  });
}

// --- happy path: unlock completes successfully ---
(function() {
  const context = freshContext({
    authorizationId: AUTH_ID,
    appId: APP_ID,
    sharedKeyHex: SHARED_KEY_HEX,
    simulatorMode: 0
  });
  const output = {};
  bringToReady(context, output);

  context.onEvent({}, output, 1); // unlock
  assert.strictEqual(output.phase, 4, 'expected STATUS_ACTION_REQUESTED');

  const reqFrame = pumpWrites(context, output, 1, 56, 10);
  const reqDecoded = crypto.decryptCommand(SHARED_KEY, reqFrame);
  assert.ok(reqDecoded);
  assert.strictEqual(reqDecoded.commandId, protocol.CMD_REQUEST_DATA);
  assert.deepStrictEqual(reqDecoded.payload, [protocol.CMD_CHALLENGE & 0xff, protocol.CMD_CHALLENGE >> 8]);

  const challenge = Array.from({ length: 32 }, (_, i) => (i * 9 + 5) & 0xff);
  deliverEncryptedFrame(context, 1, crypto.encryptedCommand(AUTH_ID, SHARED_KEY, protocol.CMD_CHALLENGE, challenge));

  const lockActionFrame = pumpWrites(context, output, 1, 92, 10);
  const lockActionDecoded = crypto.decryptCommand(SHARED_KEY, lockActionFrame);
  assert.ok(lockActionDecoded);
  assert.strictEqual(lockActionDecoded.commandId, protocol.CMD_LOCK_ACTION);
  assert.strictEqual(lockActionDecoded.payload[0], protocol.ACTION_UNLOCK);
  const sentAppId = lockActionDecoded.payload[1] | (lockActionDecoded.payload[2] << 8) | (lockActionDecoded.payload[3] << 16) | (lockActionDecoded.payload[4] * 0x1000000);
  assert.strictEqual(sentAppId, APP_ID);
  assert.strictEqual(lockActionDecoded.payload[5], 0);
  assert.deepStrictEqual(lockActionDecoded.payload.slice(6), challenge);

  deliverEncryptedFrame(context, 1, crypto.encryptedCommand(AUTH_ID, SHARED_KEY, protocol.CMD_STATUS, [0]));
  context.evaluate({}, output);

  assert.strictEqual(output.phase, 11, 'expected STATUS_COMPLETE');
  assert.strictEqual(output.error, 0);
})();

// --- failure path: lock reports a non-zero status ---
(function() {
  const context = freshContext({
    authorizationId: AUTH_ID,
    appId: APP_ID,
    sharedKeyHex: SHARED_KEY_HEX,
    simulatorMode: 0
  });
  const output = {};
  bringToReady(context, output);

  context.onEvent({}, output, 2); // lock
  pumpWrites(context, output, 1, 56, 10);
  const challenge = Array.from({ length: 32 }, (_, i) => i);
  deliverEncryptedFrame(context, 1, crypto.encryptedCommand(AUTH_ID, SHARED_KEY, protocol.CMD_CHALLENGE, challenge));
  pumpWrites(context, output, 1, 92, 10);
  deliverEncryptedFrame(context, 1, crypto.encryptedCommand(AUTH_ID, SHARED_KEY, protocol.CMD_STATUS, [1]));
  context.evaluate({}, output);

  assert.strictEqual(output.phase, 6, 'expected STATUS_BLOCKED');
  assert.strictEqual(output.error, 7, 'expected ERROR_ACTION_FAILED');
})();

// --- missing credentials: blocked immediately, no BLE writes ---
(function() {
  const context = freshContext({ authorizationId: '', appId: '', sharedKeyHex: '', simulatorMode: 0 });
  const output = {};
  bringToReady(context, output);

  context.onEvent({}, output, 1);
  context.evaluate({}, output);

  assert.strictEqual(output.phase, 6, 'expected STATUS_BLOCKED');
  assert.strictEqual(output.error, 1, 'expected ERROR_MISSING_CREDENTIALS');
  assert.ok(!context.writeLog[1] || context.writeLog[1].length === 0, 'no BLE writes expected');
})();

// --- timeout path: challenge requested but lock never responds ---
(function() {
  const context = freshContext({
    authorizationId: AUTH_ID,
    appId: APP_ID,
    sharedKeyHex: SHARED_KEY_HEX,
    simulatorMode: 0
  });
  const output = {};
  bringToReady(context, output);

  context.onEvent({}, output, 1);
  pumpWrites(context, output, 1, 56, 10);
  for (let i = 0; i < 700; i++) {
    context.evaluate({}, output);
  }

  assert.strictEqual(output.phase, 6, 'expected STATUS_BLOCKED after action timeout');
  assert.strictEqual(output.error, 8, 'expected ERROR_ACTION_TIMEOUT');
})();

// --- simulator mode is unaffected by any of the above ---
(function() {
  const context = freshContext({ authorizationId: '', appId: '', sharedKeyHex: '', simulatorMode: '1' });
  const output = {};
  bringToReady(context, output);

  context.onEvent({}, output, 1); // unlock
  context.evaluate({}, output);

  assert.strictEqual(output.phase, 11, 'expected STATUS_COMPLETE in simulator mode');
  assert.strictEqual(output.status, 3, 'expected OPEN status in simulator mode');
  assert.ok(!context.writeLog[1] || context.writeLog[1].length === 0, 'simulator mode must not write BLE chunks');
})();

console.log('main lockaction tests ok');
