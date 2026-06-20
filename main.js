var STATE_CONNECT = 0,
  STATE_REGISTER_USER_IO = 1,
  STATE_ENABLE_INDICATIONS = 2,
  STATE_READY = 3,
  STATE_SEND_NEXT_CHUNK = 4,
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
  STATUS_COMPLETE = 11;

var ERROR_MISSING_CREDENTIALS = 1,
  ERROR_CRYPTO_NOT_IMPLEMENTED = 2,
  ERROR_DISCONNECTED = 3,
  ERROR_NOT_READY = 4;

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

var connection,
  registered,
  state,
  protocol,
  pendingChunks,
  pendingChunkIndex,
  pendingAction,
  phaseCode,
  lockStatusCode,
  nukiStateCode,
  actionCode,
  errorCode,
  eventCode,
  credentials;

function loadExt(ix) {
  return evalFile('{file_path}/ext' + ix + '.js');
}

function setStatus(status, action, error, event) {
  phaseCode = status;
  actionCode = action;
  errorCode = error;
  eventCode = event;
}

function setLockStatus(stateInfo) {
  if (!stateInfo) {
    return;
  }
  nukiStateCode = stateInfo.nukiState;
  lockStatusCode = stateInfo.lockState;
}

function readCredentials() {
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
}

function requestUnlock() {
  requestAction(protocol.ACTION_UNLOCK);
}

function requestLock() {
  requestAction(protocol.ACTION_LOCK);
}

function requestAction(action) {
  actionCode = action;
  if (state != STATE_READY) {
    pendingAction = 0;
    setStatus(STATUS_BLOCKED, action, ERROR_NOT_READY, eventCode);
    return;
  }
  pendingAction = action;
  setStatus(STATUS_ACTION_REQUESTED, action, 0, eventCode);
}

function buildEncryptedLockAction(action) {
  credentials = readCredentials();
  if (credentials && credentials.simulatorMode) {
    nukiStateCode = 2;
    lockStatusCode = action == protocol.ACTION_LOCK ? 1 : 3;
    setStatus(STATUS_COMPLETE, action, 0, eventCode);
    return undefined;
  }

  if (!credentials || !credentials.authorizationId || !credentials.appId || !credentials.sharedKeyHex) {
    setStatus(STATUS_BLOCKED, action, ERROR_MISSING_CREDENTIALS, eventCode);
    return undefined;
  }

  // Nuki LockAction requires a challenge and XSalsa20-Poly1305 encryption.
  // This guard keeps v0 from sending an invalid actuator command.
  setStatus(STATUS_BLOCKED, action, ERROR_CRYPTO_NOT_IMPLEMENTED, eventCode);
  return undefined;
}

function queueChunks(bytes) {
  pendingChunks = protocol.chunk20(bytes);
  pendingChunkIndex = 0;
  state = STATE_SEND_NEXT_CHUNK;
}

function writeNextChunk() {
  if (!pendingChunks || pendingChunkIndex >= pendingChunks.length) {
    pendingChunks = undefined;
    pendingChunkIndex = 0;
    setStatus(STATUS_COMPLETE, actionCode, 0, eventCode);
    state = STATE_READY;
    return;
  }
  setStatus(STATUS_SENDING, actionCode, 0, eventCode);
  appConn.writeChar(connection, 1, pendingChunks[pendingChunkIndex]);
  pendingChunkIndex++;
  state = STATE_WAIT;
}

function parseStateNotification(data) {
  var frame = protocol.parseUnencryptedCommand(data);
  if (frame && frame.commandId == protocol.CMD_KEYTURNER_STATES) {
    return protocol.parseKeyturnerStates(frame.payload);
  }

  if (data && data.length == 2) {
    return protocol.parseKeyturnerStates(data);
  }

  return undefined;
}

function flushOutputs(output) {
  output.con = phaseCode > STATUS_DISCONNECTED ? 1 : 0;
  output.status = lockStatusCode;
  output.phase = phaseCode;
  output.nukiState = nukiStateCode;
  output.action = actionCode;
  output.error = errorCode;
  output.event = eventCode;
}

var bleEventHandler = function(characteristicId, eventId, data) {
  eventCode = eventId;

  switch (eventId) {
    case EVENT_CONNECTED:
      setStatus(STATUS_CONNECTED, actionCode, 0, eventId);
      state = registered ? STATE_ENABLE_INDICATIONS : STATE_REGISTER_USER_IO;
      break;

    case EVENT_UUID_REGISTERED:
      registered = 1;
      setStatus(STATUS_CONFIGURING, actionCode, 0, eventId);
      state = STATE_ENABLE_INDICATIONS;
      break;

    case EVENT_CONFIG_DONE:
      setStatus(STATUS_READY, actionCode, 0, eventId);
      state = STATE_READY;
      break;

    case EVENT_NOTIFICATION:
    case EVENT_INDICATION:
      setLockStatus(parseStateNotification(data));
      setStatus(STATUS_READY, actionCode, 0, eventId);
      break;

    case EVENT_WRITE_DONE:
      state = STATE_SEND_NEXT_CHUNK;
      break;

    case EVENT_DISCONNECTED:
      setStatus(STATUS_DISCONNECTED, actionCode, ERROR_DISCONNECTED, eventId);
      state = STATE_WAIT;
      break;

    case EVENT_CONNECT_FAILED:
    case EVENT_UUID_FAILED:
    case EVENT_CONFIG_FAILED:
    case EVENT_WRITE_FAILED:
      setStatus(STATUS_BLOCKED, actionCode, eventId, eventId);
      state = STATE_READY;
      break;
  }
};

function evaluate(input, output) {
  if (pendingAction && state == STATE_READY) {
    var command = buildEncryptedLockAction(pendingAction);
    pendingAction = 0;
    if (command) {
      queueChunks(command);
    }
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
  pendingChunks = undefined;
  pendingChunkIndex = 0;
  pendingAction = 0;
  lockStatusCode = 0;
  nukiStateCode = 0;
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
  }
  flushOutputs(output);
}

function getUserInterface() {
  return {
    template: 't'
  };
}
