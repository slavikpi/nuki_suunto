var STATE_CONNECT = 0,
  STATE_REGISTER_USER_IO = 1,
  STATE_ENABLE_INDICATIONS = 2,
  STATE_READY = 3,
  STATE_SEND_NEXT_CHUNK = 4,
  STATE_WAIT = 99;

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
  statusCode,
  actionCode,
  errorCode,
  eventCode,
  credentials;

function loadExt(ix) {
  return evalFile('{file_path}/ext' + ix + '.js');
}

function setStatus(status, action, error, event) {
  statusCode = status;
  actionCode = action;
  errorCode = error;
  eventCode = event;
}

function readCredentials() {
  var stored = localStorage.getObject('nuki');
  if (!stored) {
    stored = {
      authorizationId: '',
      appId: '',
      sharedKeyHex: ''
    };
  }
  stored.authorizationId = parseInt(stored.authorizationId, 10) || 0;
  stored.appId = parseInt(stored.appId, 10) || 0;
  return stored;
}

function requestUnlock() {
  pendingAction = protocol.ACTION_UNLOCK;
  setStatus(4, 1, 0, 0);
}

function requestLock() {
  pendingAction = protocol.ACTION_LOCK;
  setStatus(4, 2, 0, 0);
}

function buildEncryptedLockAction(action) {
  credentials = readCredentials();
  if (!credentials || !credentials.authorizationId || !credentials.appId || !credentials.sharedKeyHex) {
    setStatus(6, action, 1, 0);
    return undefined;
  }

  // Nuki LockAction requires a challenge and XSalsa20-Poly1305 encryption.
  // This guard keeps v0 from sending an invalid actuator command.
  setStatus(6, action, 2, 0);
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
    setStatus(3, actionCode, 0, 0);
    state = STATE_READY;
    return;
  }
  appConn.writeChar(connection, 1, pendingChunks[pendingChunkIndex]);
  pendingChunkIndex++;
  state = STATE_WAIT;
}

function flushOutputs(output) {
  output.con = statusCode > 1 ? 1 : 0;
  output.status = statusCode;
  output.action = actionCode;
  output.error = errorCode;
  output.event = eventCode;
}

var bleEventHandler = function(characteristicId, eventId, data) {
  eventCode = eventId;

  switch (eventId) {
    case EVENT_CONNECTED:
      setStatus(1, actionCode, 0, eventId);
      state = registered ? STATE_ENABLE_INDICATIONS : STATE_REGISTER_USER_IO;
      break;

    case EVENT_UUID_REGISTERED:
      registered = 1;
      state = STATE_ENABLE_INDICATIONS;
      break;

    case EVENT_CONFIG_DONE:
      setStatus(3, actionCode, 0, eventId);
      state = STATE_READY;
      break;

    case EVENT_NOTIFICATION:
    case EVENT_INDICATION:
      setStatus(3, actionCode, 0, eventId);
      break;

    case EVENT_WRITE_DONE:
      state = STATE_SEND_NEXT_CHUNK;
      break;

    case EVENT_DISCONNECTED:
      setStatus(0, actionCode, 3, eventId);
      state = STATE_WAIT;
      break;

    case EVENT_CONNECT_FAILED:
    case EVENT_UUID_FAILED:
    case EVENT_CONFIG_FAILED:
    case EVENT_WRITE_FAILED:
      setStatus(6, actionCode, eventId, eventId);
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
      setStatus(0, 0, 0, 0);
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
