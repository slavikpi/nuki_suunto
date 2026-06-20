function(evHandler) {
  return appConn.connect(
    enabledZappId,
    evHandler,
    [8, 0x4e, 0x75, 0x6b, 0x69]
  );
}
