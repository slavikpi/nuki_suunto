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

  var parseUnencryptedCommand = function(frame) {
    if (!frame || frame.length < 4) {
      return undefined;
    }

    var bytes = [];
    for (var i = 0; i < frame.length; i++) {
      bytes.push(frame[i] & 0xff);
    }

    var body = bytes.slice(0, bytes.length - 2);
    var actual = bytes[bytes.length - 2] | (bytes[bytes.length - 1] << 8);
    if (crc16(body) != actual) {
      return undefined;
    }

    return {
      commandId: bytes[0] | (bytes[1] << 8),
      payload: bytes.slice(2, bytes.length - 2)
    };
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

  var PAIRING_FRAME_LENGTHS = {
    0x0003: 36, // CMD_PUBLIC_KEY
    0x0004: 36, // CMD_CHALLENGE
    0x0007: 88, // CMD_AUTH_ID
    0x000e: 5,  // CMD_STATUS
    0x0012: 7   // error report
  };

  var appendBytes = function(buffer, data) {
    var out = buffer.slice();
    for (var i = 0; data && i < data.length; i++) {
      out.push(data[i] & 0xff);
    }
    return out;
  };

  // Mirrors scripts/nuki_mac.py's FrameCollector._pop_unencrypted: pairing
  // frames are unencrypted and have a fixed length per command id, but
  // arrive over BLE in <=20-byte fragments that must be reassembled first.
  var popPairingFrame = function(buffer) {
    if (!buffer || buffer.length < 2) {
      return undefined;
    }
    var commandId = buffer[0] | (buffer[1] << 8);
    var expected = PAIRING_FRAME_LENGTHS[commandId];
    if (expected === undefined) {
      return undefined;
    }
    if (buffer.length < expected) {
      return undefined;
    }
    return {
      frame: buffer.slice(0, expected),
      rest: buffer.slice(expected)
    };
  };

  // Mirrors scripts/nuki_mac.py's FrameCollector.feed_user: encrypted
  // user-IO frames are variable length (24-byte nonce + 4-byte auth_id +
  // 2-byte LE ciphertext length + ciphertext), also arriving in
  // <=20-byte fragments that must be reassembled before decryption.
  var popEncryptedFrame = function(buffer) {
    if (!buffer || buffer.length < 30) {
      return undefined;
    }
    var length = buffer[28] | (buffer[29] << 8);
    var total = 30 + length;
    if (buffer.length < total) {
      return undefined;
    }
    return {
      frame: buffer.slice(0, total),
      rest: buffer.slice(total)
    };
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
    return {
      nukiState: payload[0] & 0xff,
      lockState: lockState,
      appStatus: lockState
    };
  };

  return {
    crc16: crc16,
    chunk20: chunk20,
    unencryptedCommand: unencryptedCommand,
    parseUnencryptedCommand: parseUnencryptedCommand,
    lockActionPlainPayload: lockActionPlainPayload,
    parseKeyturnerStates: parseKeyturnerStates,
    appendBytes: appendBytes,
    popPairingFrame: popPairingFrame,
    popEncryptedFrame: popEncryptedFrame,
    ACTION_UNLOCK: 1,
    ACTION_LOCK: 2,
    CMD_REQUEST_DATA: 0x0001,
    CMD_PUBLIC_KEY: 0x0003,
    CMD_CHALLENGE: 0x0004,
    CMD_AUTH_AUTHENTICATOR: 0x0005,
    CMD_AUTH_DATA: 0x0006,
    CMD_AUTH_ID: 0x0007,
    CMD_KEYTURNER_STATES: 0x000c,
    CMD_LOCK_ACTION: 0x000d,
    CMD_STATUS: 0x000e,
    CMD_AUTH_ID_CONFIRM: 0x001e
  };
}
