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

// Independent copies of the protocol/crypto modules, used to play the role
// of "the lock" -- entirely separate from the instances main.js loads
// inside the vm context below.
function loadModule(source) {
  return new Function(`return (${source});`)();
}
const protocol = loadModule(files[3])();
const crypto = loadModule(files[4])();

let storedCredentials;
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

const output = {};
context.onLoad({}, output);
context.evaluate({}, output);
context.bleHandler(1, EVENT_CONNECTED, []);
context.evaluate({}, output);
context.bleHandler(1, EVENT_UUID_REGISTERED, []);
context.evaluate({}, output);
context.bleHandler(1, EVENT_CONFIG_DONE, []);
context.evaluate({}, output);

assert.strictEqual(output.phase, 3, 'expected STATE_READY phase before pairing');

function pumpWrites(charId, expectedLength, maxIterations) {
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

function deliverFrame(charId, frameBytes) {
  protocol.chunk20(frameBytes).forEach((chunk) => {
    context.bleHandler(charId, EVENT_NOTIFICATION, chunk);
  });
}

// --- trigger pairing (long-press DOWN -> eventId 3) ---
storedCredentials = undefined; // no credentials yet
context.onEvent({}, output, 3);
context.evaluate({}, output);
assert.strictEqual(output.phase, 12, 'expected STATUS_PAIRING phase');

// Pairing characteristic registration handshake (mirrors char-1 setup).
context.evaluate({}, output);
context.bleHandler(2, EVENT_UUID_REGISTERED, []);
context.evaluate({}, output);
context.bleHandler(2, EVENT_CONFIG_DONE, []);

// --- step 1: watch requests the lock's public key ---
const reqFrame = pumpWrites(2, 6, 10);
const reqParsed = protocol.parseUnencryptedCommand(reqFrame);
assert.strictEqual(reqParsed.commandId, protocol.CMD_REQUEST_DATA);
assert.deepStrictEqual(reqParsed.payload, [protocol.CMD_PUBLIC_KEY & 0xff, protocol.CMD_PUBLIC_KEY >> 8]);

const nukiPrivateKey = Array.from({ length: 32 }, (_, i) => (i * 3 + 1) & 0xff);
const nukiPublicKey = crypto.scalarmultBase(nukiPrivateKey);
deliverFrame(2, protocol.unencryptedCommand(protocol.CMD_PUBLIC_KEY, nukiPublicKey));

// --- step 2: watch sends its own public key ---
const ownKeyFrame = pumpWrites(2, 36, 10);
const ownKeyParsed = protocol.parseUnencryptedCommand(ownKeyFrame);
assert.strictEqual(ownKeyParsed.commandId, protocol.CMD_PUBLIC_KEY);
const watchPublicKey = ownKeyParsed.payload;
assert.strictEqual(watchPublicKey.length, 32);

const sharedKey = crypto.before(watchPublicKey, nukiPrivateKey);
const challenge1 = Array.from({ length: 32 }, (_, i) => (i * 5 + 2) & 0xff);
deliverFrame(2, protocol.unencryptedCommand(protocol.CMD_CHALLENGE, challenge1));

// --- step 3: watch sends the authenticator for challenge 1 ---
const authFrame = pumpWrites(2, 36, 10);
const authParsed = protocol.parseUnencryptedCommand(authFrame);
assert.strictEqual(authParsed.commandId, protocol.CMD_AUTH_AUTHENTICATOR);
const expectedAuth1 = crypto.hmacSha256(sharedKey, watchPublicKey.concat(nukiPublicKey).concat(challenge1));
assert.deepStrictEqual(authParsed.payload, expectedAuth1);

const challenge2 = Array.from({ length: 32 }, (_, i) => (i * 7 + 3) & 0xff);
deliverFrame(2, protocol.unencryptedCommand(protocol.CMD_CHALLENGE, challenge2));

// --- step 4: watch sends CMD_AUTH_DATA (auth(32) + trimmed auth_data(69)) ---
const authDataFrame = pumpWrites(2, 105, 20);
const authDataParsed = protocol.parseUnencryptedCommand(authDataFrame);
assert.strictEqual(authDataParsed.commandId, protocol.CMD_AUTH_DATA);
assert.strictEqual(authDataParsed.payload.length, 101);
const auth2 = authDataParsed.payload.slice(0, 32);
const trimmedAuthData = authDataParsed.payload.slice(32);
assert.strictEqual(trimmedAuthData.length, 69);
assert.strictEqual(trimmedAuthData[0], 0);
const sentAppId = trimmedAuthData[1] | (trimmedAuthData[2] << 8) | (trimmedAuthData[3] << 16) | (trimmedAuthData[4] * 0x1000000);
const fullAuthData = trimmedAuthData.concat(challenge2);
const expectedAuth2 = crypto.hmacSha256(sharedKey, fullAuthData);
assert.deepStrictEqual(auth2, expectedAuth2);

const authId = 0x01020304;
const lockUuid = Array.from({ length: 16 }, (_, i) => i);
const nukiNonce = Array.from({ length: 32 }, (_, i) => (i * 11 + 4) & 0xff);
const authIdLe = [authId & 0xff, (authId >> 8) & 0xff, (authId >> 16) & 0xff, (authId >>> 24) & 0xff];
const authIdPayload = new Array(32).fill(0).concat(authIdLe).concat(lockUuid).concat(nukiNonce);
deliverFrame(2, protocol.unencryptedCommand(protocol.CMD_AUTH_ID, authIdPayload));

// --- step 5: watch confirms with HMAC(auth_id_le + nonce) ---
const confirmFrame = pumpWrites(2, 40, 10);
const confirmParsed = protocol.parseUnencryptedCommand(confirmFrame);
assert.strictEqual(confirmParsed.commandId, protocol.CMD_AUTH_ID_CONFIRM);
const expectedConfirm = crypto.hmacSha256(sharedKey, authIdLe.concat(nukiNonce));
assert.deepStrictEqual(confirmParsed.payload, expectedConfirm.concat(authIdLe));

deliverFrame(2, protocol.unencryptedCommand(protocol.CMD_STATUS, [0]));
context.evaluate({}, output);

assert.strictEqual(output.phase, 11, 'expected STATUS_COMPLETE after pairing');
assert.strictEqual(output.error, 0);
assert.ok(storedCredentials, 'credentials should have been persisted');
assert.strictEqual(storedCredentials.authorizationId, authId);
assert.strictEqual(storedCredentials.appId, sentAppId);
assert.strictEqual(storedCredentials.sharedKeyHex.length, 64);
assert.strictEqual(storedCredentials.simulatorMode, 0);
const persistedSharedKey = Buffer.from(storedCredentials.sharedKeyHex, 'hex');
assert.deepStrictEqual(Array.from(persistedSharedKey), sharedKey);

// --- timeout path: trigger pairing again, then let it stall with no response ---
storedCredentials = { authorizationId: '', appId: '', sharedKeyHex: '', simulatorMode: '1' };
context.onEvent({}, output, 3);
assert.strictEqual(output.phase, 12, 'expected STATUS_PAIRING phase on retrigger');
pumpWrites(2, 6, 10);
for (let i = 0; i < 700; i++) {
  context.evaluate({}, output);
}
assert.strictEqual(output.phase, 6, 'expected STATUS_BLOCKED after pairing timeout');
assert.strictEqual(output.error, 6, 'expected ERROR_PAIRING_TIMEOUT');

console.log('main pairing tests ok');
