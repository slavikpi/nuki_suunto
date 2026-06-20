var STATE_CONNECT = 0,
  STATE_REGISTER_USER_IO = 1,
  STATE_ENABLE_INDICATIONS = 2,
  STATE_READY = 3,
  STATE_SEND_NEXT_CHUNK = 4,
  STATE_REGISTER_PAIRING_IO = 10,
  STATE_ENABLE_PAIRING_INDICATIONS = 11,
  STATE_PAIRING_SEND_REQUEST = 12,
  STATE_WAIT = 99;

var STATUS_DISCONNECTED = 0,
  STATUS_CONNECTED = 1,
  STATUS_CONFIGURING = 2,
  STATUS_READY = 3,
  STATUS_ACTION_REQUESTED = 4,
  STATUS_SENDING = 5,
  STATUS_BLOCKED = 6,
  STATUS_LOCKED = 7,
  STATUS_UNLOCKED = 8,
  STATUS_LOCKING = 9,
  STATUS_UNLOCKING = 10,
  STATUS_COMPLETE = 11,
  STATUS_PAIRING = 12;

var ERROR_MISSING_CREDENTIALS = 1,
  ERROR_CRYPTO_NOT_IMPLEMENTED = 2,
  ERROR_DISCONNECTED = 3,
  ERROR_NOT_READY = 4,
  ERROR_PAIRING_FAILED = 5,
  ERROR_PAIRING_TIMEOUT = 6,
  ERROR_ACTION_FAILED = 7,
  ERROR_ACTION_TIMEOUT = 8;

var EVENT_CONNECTED = 100,
  EVENT_DISCONNECTED = 101,
  EVENT_WRITE_DONE = 104,
  EVENT_WRITE_FAILED = 105,
  EVENT_NOTIFICATION = 106,
  EVENT_UUID_REGISTERED = 107,
  EVENT_UUID_FAILED = 108,
  EVENT_CONFIG_DONE = 109,
  EVENT_CONFIG_FAILED = 110,
  EVENT_CONNECT_FAILED = 112,
  EVENT_INDICATION = 115;

// "What are we waiting for" sub-state for an in-flight pairing handshake,
// independent of `state` (which tracks what evaluate() should actively do
// right now -- usually STATE_WAIT while a pairing step is in flight).
var PAIRING_AWAIT_NUKI_KEY = 1,
  PAIRING_AWAIT_CHALLENGE_1 = 2,
  PAIRING_AWAIT_CHALLENGE_2 = 3,
  PAIRING_AWAIT_AUTH_ID = 4,
  PAIRING_AWAIT_STATUS = 5;

var ACTION_AWAIT_CHALLENGE = 1,
  ACTION_AWAIT_STATUS = 2;

// How many evaluate() ticks an in-flight pairing/action step may go without
// a BLE response before it's abandoned. evaluate() call frequency on real
// hardware is not documented; this is a deliberately generous placeholder
// to be tuned empirically on a watch.
var INFLIGHT_TIMEOUT_TICKS = 600;

var connection,
  registered,
  pairingRegistered,
  state,
  protocol,
  crypto,
  pendingChunks,
  pendingChunkIndex,
  pendingChunkCharId,
  pendingChunkNextState,
  pendingAction,
  pairingRequested,
  pairingStep,
  pairingBuffer,
  pairingPrivateKey,
  pairingPublicKey,
  pairingNukiPublicKey,
  pairingSharedKey,
  pairingAppId,
  pairingAuthId,
  actionStep,
  userIoBuffer,
  inFlightTicks,
  phaseCode,
  lockStatusCode,
  nukiStateCode,
  actionCode,
  errorCode,
  eventCode,
  credentials;

// Note: all helpers below are `var name = function(...) {}` expressions
// rather than `function name(...) {}` declarations. The SuuntoPlus build
// tooling's static check only permits top-level function *declarations* for
// the documented lifecycle hooks (onLoad/onEvent/evaluate/etc.); any other
// top-level function declaration is rejected as "Defining global function
// 'X' is not allowed". Function expressions assigned to `var` are exempt.

var loadExt = function(ix) {
  return evalFile('{file_path}/ext' + ix + '.js');
};

var setStatus = function(status, action, error, event) {
  phaseCode = status;
  actionCode = action;
  errorCode = error;
  eventCode = event;
};

var setLockStatus = function(stateInfo) {
  if (!stateInfo) {
    return;
  }
  nukiStateCode = stateInfo.nukiState;
  lockStatusCode = stateInfo.lockState;
};

var readCredentials = function() {
  var stored = localStorage.getObject('nuki');
  if (!stored) {
    stored = {
      authorizationId: '',
      appId: '',
      sharedKeyHex: '',
      simulatorMode: 1
    };
  }
  stored.authorizationId = parseInt(stored.authorizationId, 10) || 0;
  stored.appId = parseInt(stored.appId, 10) || 0;
  stored.simulatorMode = parseInt(stored.simulatorMode, 10) ? 1 : 0;
  return stored;
};

var hexToBytes = function(hex) {
  var out = [];
  for (var i = 0; i < hex.length; i += 2) {
    out.push(parseInt(hex.substr(i, 2), 16));
  }
  return out;
};

var bytesToHexLocal = function(bytes) {
  var out = '';
  for (var i = 0; i < bytes.length; i++) {
    var h = (bytes[i] & 0xff).toString(16);
    out += h.length < 2 ? '0' + h : h;
  }
  return out;
};

var leBytes = function(value, length) {
  var out = [];
  for (var i = 0; i < length; i++) {
    out.push(value & 0xff);
    value = Math.floor(value / 256);
  }
  return out;
};

var leToInt = function(bytes) {
  var value = 0;
  for (var i = bytes.length - 1; i >= 0; i--) {
    value = value * 256 + (bytes[i] & 0xff);
  }
  return value;
};

var randomAppId = function() {
  var bytes = crypto.randomBytes(4);
  var value = leToInt(bytes) % 0x7ffffffe;
  return value + 1;
};

var requestAction = function(action) {
  actionCode = action;
  if (state != STATE_READY || pairingStep || actionStep) {
    pendingAction = 0;
    setStatus(STATUS_BLOCKED, action, ERROR_NOT_READY, eventCode);
    return;
  }
  pendingAction = action;
  setStatus(STATUS_ACTION_REQUESTED, action, 0, eventCode);
};

var requestUnlock = function() {
  requestAction(protocol.ACTION_UNLOCK);
};

var requestLock = function() {
  requestAction(protocol.ACTION_LOCK);
};

var requestPairing = function() {
  if (state != STATE_READY || pairingStep || actionStep) {
    setStatus(STATUS_BLOCKED, actionCode, ERROR_NOT_READY, eventCode);
    return;
  }
  pairingRequested = 1;
  setStatus(STATUS_PAIRING, actionCode, 0, eventCode);
};

var queueChunksOnChar = function(bytes, charId, nextState) {
  pendingChunks = protocol.chunk20(bytes);
  pendingChunkIndex = 0;
  pendingChunkCharId = charId;
  pendingChunkNextState = nextState;
  state = STATE_SEND_NEXT_CHUNK;
};

var writeNextChunk = function() {
  if (!pendingChunks || pendingChunkIndex >= pendingChunks.length) {
    pendingChunks = undefined;
    pendingChunkIndex = 0;
    state = pendingChunkNextState;
    pendingChunkNextState = undefined;
    return;
  }
  setStatus(STATUS_SENDING, actionCode, 0, eventCode);
  appConn.writeChar(connection, pendingChunkCharId, pendingChunks[pendingChunkIndex]);
  pendingChunkIndex++;
  state = STATE_WAIT;
};

var parseStateNotification = function(data) {
  var frame = protocol.parseUnencryptedCommand(data);
  if (frame && frame.commandId == protocol.CMD_KEYTURNER_STATES) {
    return protocol.parseKeyturnerStates(frame.payload);
  }

  if (data && data.length == 2) {
    return protocol.parseKeyturnerStates(data);
  }

  return undefined;
};

/* ---------- real (non-simulator) LockAction flow, char id 1 ---------- */

var startLockAction = function(action) {
  credentials = readCredentials();

  if (credentials && credentials.simulatorMode) {
    nukiStateCode = 2;
    lockStatusCode = action == protocol.ACTION_LOCK ? 1 : 3;
    setStatus(STATUS_COMPLETE, action, 0, eventCode);
    return;
  }

  if (!credentials || !credentials.authorizationId || !credentials.appId || !credentials.sharedKeyHex) {
    setStatus(STATUS_BLOCKED, action, ERROR_MISSING_CREDENTIALS, eventCode);
    return;
  }

  if (!crypto) {
    crypto = loadExt(4)();
  }

  actionStep = ACTION_AWAIT_CHALLENGE;
  inFlightTicks = 0;
  var requestBytes = crypto.encryptedCommand(
    credentials.authorizationId,
    hexToBytes(credentials.sharedKeyHex),
    protocol.CMD_REQUEST_DATA,
    [protocol.CMD_CHALLENGE & 0xff, protocol.CMD_CHALLENGE >> 8]
  );
  setStatus(STATUS_ACTION_REQUESTED, action, 0, eventCode);
  queueChunksOnChar(requestBytes, 1, STATE_WAIT);
};

var sendEncryptedLockAction = function(challenge) {
  var payload = [actionCode & 0xff]
    .concat(leBytes(credentials.appId, 4))
    .concat([0])
    .concat(challenge);
  var frame = crypto.encryptedCommand(
    credentials.authorizationId,
    hexToBytes(credentials.sharedKeyHex),
    protocol.CMD_LOCK_ACTION,
    payload
  );
  actionStep = ACTION_AWAIT_STATUS;
  queueChunksOnChar(frame, 1, STATE_WAIT);
};

var handleDecryptedUserIoCommand = function(decoded) {
  if (decoded.commandId == protocol.CMD_KEYTURNER_STATES) {
    setLockStatus(protocol.parseKeyturnerStates(decoded.payload));
    setStatus(actionStep ? STATUS_ACTION_REQUESTED : STATUS_READY, actionCode, 0, eventCode);
    return;
  }

  if (decoded.commandId == protocol.CMD_CHALLENGE && actionStep == ACTION_AWAIT_CHALLENGE) {
    sendEncryptedLockAction(decoded.payload);
    return;
  }

  if (decoded.commandId == protocol.CMD_STATUS && actionStep == ACTION_AWAIT_STATUS) {
    var ok = decoded.payload && decoded.payload.length && decoded.payload[0] == 0;
    actionStep = 0;
    if (ok) {
      setStatus(STATUS_COMPLETE, actionCode, 0, eventCode);
    } else {
      setStatus(STATUS_BLOCKED, actionCode, ERROR_ACTION_FAILED, eventCode);
    }
    state = STATE_READY;
  }
};

var handleUserIoNotification = function(data) {
  if (credentials && credentials.simulatorMode) {
    setLockStatus(parseStateNotification(data));
    setStatus(STATUS_READY, actionCode, 0, eventCode);
    return;
  }

  userIoBuffer = protocol.appendBytes(userIoBuffer, data);

  var popped;
  while ((popped = protocol.popEncryptedFrame(userIoBuffer))) {
    userIoBuffer = popped.rest;
    if (!credentials || !credentials.sharedKeyHex) {
      continue;
    }
    if (!crypto) {
      crypto = loadExt(4)();
    }
    var decoded = crypto.decryptCommand(hexToBytes(credentials.sharedKeyHex), popped.frame);
    if (decoded) {
      inFlightTicks = 0;
      handleDecryptedUserIoCommand(decoded);
    }
  }
};

/* ---------- on-watch Nuki pairing flow, char id 2 ---------- */

var sendPairingRequestPublicKey = function() {
  pairingStep = PAIRING_AWAIT_NUKI_KEY;
  var bytes = protocol.unencryptedCommand(protocol.CMD_REQUEST_DATA, [protocol.CMD_PUBLIC_KEY & 0xff, protocol.CMD_PUBLIC_KEY >> 8]);
  queueChunksOnChar(bytes, 2, STATE_WAIT);
};

var startPairing = function() {
  if (!crypto) {
    crypto = loadExt(4)();
  }

  pairingBuffer = [];
  pairingPrivateKey = crypto.randomBytes(32);
  pairingPublicKey = crypto.scalarmultBase(pairingPrivateKey);
  pairingAppId = randomAppId();
  inFlightTicks = 0;

  if (!pairingRegistered) {
    state = STATE_REGISTER_PAIRING_IO;
  } else {
    sendPairingRequestPublicKey();
  }
};

var abortPairing = function(error) {
  pairingStep = 0;
  pendingChunks = undefined;
  setStatus(STATUS_BLOCKED, actionCode, error, eventCode);
  state = STATE_READY;
};

var handlePairingNotification = function(data) {
  pairingBuffer = protocol.appendBytes(pairingBuffer, data);
  var popped = protocol.popPairingFrame(pairingBuffer);
  if (!popped) {
    return;
  }
  pairingBuffer = popped.rest;

  var parsed = protocol.parseUnencryptedCommand(popped.frame);
  if (!parsed) {
    abortPairing(ERROR_PAIRING_FAILED);
    return;
  }

  inFlightTicks = 0;

  if (parsed.commandId == protocol.CMD_PUBLIC_KEY && pairingStep == PAIRING_AWAIT_NUKI_KEY) {
    pairingNukiPublicKey = parsed.payload;
    pairingSharedKey = crypto.before(pairingNukiPublicKey, pairingPrivateKey);
    pairingStep = PAIRING_AWAIT_CHALLENGE_1;
    var ownKeyFrame = protocol.unencryptedCommand(protocol.CMD_PUBLIC_KEY, pairingPublicKey);
    queueChunksOnChar(ownKeyFrame, 2, STATE_WAIT);
    return;
  }

  if (parsed.commandId == protocol.CMD_CHALLENGE && pairingStep == PAIRING_AWAIT_CHALLENGE_1) {
    var auth1 = crypto.hmacSha256(pairingSharedKey, pairingPublicKey.concat(pairingNukiPublicKey).concat(parsed.payload));
    pairingStep = PAIRING_AWAIT_CHALLENGE_2;
    var authFrame = protocol.unencryptedCommand(protocol.CMD_AUTH_AUTHENTICATOR, auth1);
    queueChunksOnChar(authFrame, 2, STATE_WAIT);
    return;
  }

  if (parsed.commandId == protocol.CMD_CHALLENGE && pairingStep == PAIRING_AWAIT_CHALLENGE_2) {
    var clientNonce = crypto.randomBytes(32);
    var authData = [0]
      .concat(leBytes(pairingAppId, 4))
      .concat(crypto.padName('SuuntoNuki'))
      .concat(clientNonce)
      .concat(parsed.payload);
    var auth2 = crypto.hmacSha256(pairingSharedKey, authData);
    // Mirrors scripts/nuki_mac.py's cmd_pair: the transmitted CMD_AUTH_DATA
    // payload is the HMAC plus auth_data with the trailing challenge bytes
    // dropped (the lock already knows the challenge it just sent).
    var authDataTrimmed = authData.slice(0, authData.length - parsed.payload.length);
    pairingStep = PAIRING_AWAIT_AUTH_ID;
    var authDataFrame = protocol.unencryptedCommand(protocol.CMD_AUTH_DATA, auth2.concat(authDataTrimmed));
    queueChunksOnChar(authDataFrame, 2, STATE_WAIT);
    return;
  }

  if (parsed.commandId == protocol.CMD_AUTH_ID && pairingStep == PAIRING_AWAIT_AUTH_ID) {
    // payload layout (84 bytes): 32-byte authenticator, 4-byte auth_id LE,
    // 16-byte lock uuid, 32-byte nonce -- matches nuki_mac.py's
    // struct.unpack("<32s4s16s32s", payload[:84]).
    var authIdLe = parsed.payload.slice(32, 36);
    var nukiNonce = parsed.payload.slice(52, 84);
    pairingAuthId = leToInt(authIdLe);
    var confirmAuth = crypto.hmacSha256(pairingSharedKey, authIdLe.concat(nukiNonce));
    pairingStep = PAIRING_AWAIT_STATUS;
    var confirmFrame = protocol.unencryptedCommand(protocol.CMD_AUTH_ID_CONFIRM, confirmAuth.concat(authIdLe));
    queueChunksOnChar(confirmFrame, 2, STATE_WAIT);
    return;
  }

  if (parsed.commandId == protocol.CMD_STATUS && pairingStep == PAIRING_AWAIT_STATUS) {
    pairingStep = 0;
    var ok = parsed.payload && parsed.payload.length && parsed.payload[0] == 0;
    if (!ok) {
      abortPairing(ERROR_PAIRING_FAILED);
      return;
    }
    credentials = {
      authorizationId: pairingAuthId,
      appId: pairingAppId,
      sharedKeyHex: bytesToHexLocal(pairingSharedKey),
      simulatorMode: 0
    };
    localStorage.setObject('nuki', credentials);
    setStatus(STATUS_COMPLETE, actionCode, 0, eventCode);
    state = STATE_READY;
  }

  // Any other (commandId, pairingStep) combination is an out-of-sequence
  // notification; ignored, relying on the timeout watchdog if the
  // handshake has actually stalled.
};

var flushOutputs = function(output) {
  output.con = phaseCode > STATUS_DISCONNECTED ? 1 : 0;
  output.status = lockStatusCode;
  output.phase = phaseCode;
  output.nukiState = nukiStateCode;
  output.action = actionCode;
  output.error = errorCode;
  output.event = eventCode;
};

var bleEventHandler = function(characteristicId, eventId, data) {
  eventCode = eventId;

  switch (eventId) {
    case EVENT_CONNECTED:
      setStatus(STATUS_CONNECTED, actionCode, 0, eventId);
      state = registered ? STATE_ENABLE_INDICATIONS : STATE_REGISTER_USER_IO;
      break;

    case EVENT_UUID_REGISTERED:
      if (characteristicId == 2) {
        pairingRegistered = 1;
        state = STATE_ENABLE_PAIRING_INDICATIONS;
      } else {
        registered = 1;
        setStatus(STATUS_CONFIGURING, actionCode, 0, eventId);
        state = STATE_ENABLE_INDICATIONS;
      }
      break;

    case EVENT_CONFIG_DONE:
      if (characteristicId == 2) {
        state = STATE_PAIRING_SEND_REQUEST;
      } else {
        setStatus(STATUS_READY, actionCode, 0, eventId);
        state = STATE_READY;
      }
      break;

    case EVENT_NOTIFICATION:
    case EVENT_INDICATION:
      if (characteristicId == 2) {
        handlePairingNotification(data);
      } else {
        handleUserIoNotification(data);
      }
      break;

    case EVENT_WRITE_DONE:
      state = STATE_SEND_NEXT_CHUNK;
      break;

    case EVENT_DISCONNECTED:
      pairingStep = 0;
      actionStep = 0;
      pendingChunks = undefined;
      setStatus(STATUS_DISCONNECTED, actionCode, ERROR_DISCONNECTED, eventId);
      state = STATE_WAIT;
      break;

    case EVENT_CONNECT_FAILED:
    case EVENT_UUID_FAILED:
    case EVENT_CONFIG_FAILED:
    case EVENT_WRITE_FAILED:
      if (pairingStep) {
        abortPairing(ERROR_PAIRING_FAILED);
      } else if (actionStep) {
        actionStep = 0;
        pendingChunks = undefined;
        setStatus(STATUS_BLOCKED, actionCode, ERROR_ACTION_FAILED, eventId);
        state = STATE_READY;
      } else {
        setStatus(STATUS_BLOCKED, actionCode, eventId, eventId);
        state = STATE_READY;
      }
      break;
  }
};

function evaluate(input, output) {
  if (pairingStep || actionStep) {
    inFlightTicks++;
    if (inFlightTicks > INFLIGHT_TIMEOUT_TICKS) {
      inFlightTicks = 0;
      pendingChunks = undefined;
      if (pairingStep) {
        pairingStep = 0;
        setStatus(STATUS_BLOCKED, actionCode, ERROR_PAIRING_TIMEOUT, eventCode);
      } else {
        actionStep = 0;
        setStatus(STATUS_BLOCKED, actionCode, ERROR_ACTION_TIMEOUT, eventCode);
      }
      state = STATE_READY;
    }
  } else {
    inFlightTicks = 0;
  }

  if (pairingRequested && state == STATE_READY) {
    pairingRequested = 0;
    startPairing();
  }

  if (pendingAction && state == STATE_READY) {
    var action = pendingAction;
    pendingAction = 0;
    startLockAction(action);
  }

  switch (state) {
    case STATE_CONNECT:
      connection = loadExt(1)(bleEventHandler);
      setStatus(STATUS_DISCONNECTED, 0, 0, 0);
      state = STATE_WAIT;
      break;

    case STATE_REGISTER_USER_IO:
      loadExt(2)(connection);
      state = STATE_WAIT;
      break;

    case STATE_ENABLE_INDICATIONS:
      appConn.enaCharNotf(connection, 1);
      state = STATE_WAIT;
      break;

    case STATE_REGISTER_PAIRING_IO:
      loadExt(5)(connection);
      state = STATE_WAIT;
      break;

    case STATE_ENABLE_PAIRING_INDICATIONS:
      appConn.enaCharNotf(connection, 2);
      state = STATE_WAIT;
      break;

    case STATE_PAIRING_SEND_REQUEST:
      sendPairingRequestPublicKey();
      break;

    case STATE_SEND_NEXT_CHUNK:
      writeNextChunk();
      break;
  }

  flushOutputs(output);
}

function onLoad(input, output) {
  protocol = loadExt(3)();
  connection = undefined;
  registered = 0;
  pairingRegistered = 0;
  pendingChunks = undefined;
  pendingChunkIndex = 0;
  pendingChunkCharId = 1;
  pendingChunkNextState = STATE_READY;
  pendingAction = 0;
  pairingRequested = 0;
  pairingStep = 0;
  pairingBuffer = [];
  actionStep = 0;
  userIoBuffer = [];
  inFlightTicks = 0;
  lockStatusCode = 0;
  nukiStateCode = 0;
  credentials = readCredentials();
  setStatus(0, 0, 0, 0);
  state = STATE_CONNECT;
  flushOutputs(output);
}

function onExerciseStart(input, output) {
  flushOutputs(output);
}

function onEvent(input, output, eventId) {
  if (eventId == 1) {
    requestUnlock();
  } else if (eventId == 2) {
    requestLock();
  } else if (eventId == 3) {
    requestPairing();
  }
  flushOutputs(output);
}

function getUserInterface() {
  return {
    template: 't'
  };
}
