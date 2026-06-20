function() {
  var crc16 = function(bytes) {
    var crc = 0xffff;
    for (var i = 0; i < bytes.length; i++) {
      crc ^= bytes[i] << 8;
      for (var bit = 0; bit < 8; bit++) {
        crc = (crc & 0x8000) ? ((crc << 1) ^ 0x1021) : (crc << 1);
        crc &= 0xffff;
      }
    }
    return crc;
  };

  var le16 = function(out, value) {
    out.push(value & 0xff, (value >> 8) & 0xff);
  };

  var le32 = function(out, value) {
    out.push(value & 0xff, (value >> 8) & 0xff, (value >> 16) & 0xff, (value >> 24) & 0xff);
  };

  var chunk20 = function(bytes) {
    var chunks = [];
    for (var i = 0; i < bytes.length; i += 20) {
      chunks.push(bytes.slice(i, i + 20));
    }
    return chunks;
  };

  var unencryptedCommand = function(commandId, payload) {
    var frame = [];
    le16(frame, commandId);
    for (var i = 0; payload && i < payload.length; i++) {
      frame.push(payload[i] & 0xff);
    }
    le16(frame, crc16(frame));
    return frame;
  };

  var lockActionPlainPayload = function(action, appId, challenge) {
    var payload = [action & 0xff];
    le32(payload, appId || 0);
    payload.push(0);
    for (var i = 0; challenge && i < challenge.length; i++) {
      payload.push(challenge[i] & 0xff);
    }
    return payload;
  };

  var parseKeyturnerStates = function(payload) {
    if (!payload || payload.length < 2) {
      return {
        nukiState: 0,
        lockState: 0,
        appStatus: 0
      };
    }

    var lockState = payload[1] & 0xff;
    var appStatus = 0;
    if (lockState == 1) {
      appStatus = 7;
    } else if (lockState == 2) {
      appStatus = 10;
    } else if (lockState == 3) {
      appStatus = 8;
    } else if (lockState == 4) {
      appStatus = 9;
    } else {
      appStatus = 3;
    }

    return {
      nukiState: payload[0] & 0xff,
      lockState: lockState,
      appStatus: appStatus
    };
  };

  return {
    crc16: crc16,
    chunk20: chunk20,
    unencryptedCommand: unencryptedCommand,
    lockActionPlainPayload: lockActionPlainPayload,
    parseKeyturnerStates: parseKeyturnerStates,
    ACTION_UNLOCK: 1,
    ACTION_LOCK: 2,
    CMD_REQUEST_DATA: 0x0001,
    CMD_CHALLENGE: 0x0004,
    CMD_KEYTURNER_STATES: 0x000c,
    CMD_LOCK_ACTION: 0x000d,
    CMD_STATUS: 0x000e
  };
}
