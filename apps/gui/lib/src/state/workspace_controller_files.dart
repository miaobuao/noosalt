part of 'workspace_controller.dart';

mixin _WorkspaceControllerFiles on _WorkspaceControllerBase {
  Future<VfsStatDto> vfsStat(
    BigInt pid,
    String path, {
    BigInt? nodeId,
    bool shellScoped = false,
  }) => gateway.vfsStat(
    nodeId: nodeId ?? _requireActiveNodeId(),
    pid: pid,
    path: path,
    shellScoped: shellScoped,
  );

  Future<List<VfsDirEntryDto>> vfsReaddir(
    BigInt pid,
    String path, {
    BigInt? nodeId,
    bool shellScoped = false,
  }) => gateway.vfsReaddir(
    nodeId: nodeId ?? _requireActiveNodeId(),
    pid: pid,
    path: path,
    shellScoped: shellScoped,
  );

  Future<Uint8List> vfsRead(
    BigInt pid,
    String path, {
    BigInt? nodeId,
    bool shellScoped = false,
  }) => gateway.vfsRead(
    nodeId: nodeId ?? _requireActiveNodeId(),
    pid: pid,
    path: path,
    shellScoped: shellScoped,
  );

  Future<void> vfsWrite(
    BigInt pid,
    String path,
    List<int> data, {
    BigInt? nodeId,
    bool shellScoped = false,
  }) => gateway.vfsWrite(
    nodeId: nodeId ?? _requireActiveNodeId(),
    pid: pid,
    path: path,
    data: data,
    shellScoped: shellScoped,
  );

  Future<void> vfsWriteWithPolicy(
    BigInt pid,
    String path,
    List<int> data,
    VfsWritePolicyDto writePolicy, {
    BigInt? nodeId,
    bool shellScoped = false,
  }) => gateway.vfsWriteWithPolicy(
    nodeId: nodeId ?? _requireActiveNodeId(),
    pid: pid,
    path: path,
    data: data,
    writePolicy: writePolicy,
    shellScoped: shellScoped,
  );

  Future<void> vfsMkdir(
    BigInt pid,
    String path, {
    VfsWritePolicyDto? writePolicy,
    BigInt? nodeId,
    bool shellScoped = false,
  }) => gateway.vfsMkdir(
    nodeId: nodeId ?? _requireActiveNodeId(),
    pid: pid,
    path: path,
    writePolicy: writePolicy,
    shellScoped: shellScoped,
  );

  Future<void> vfsRemove(
    BigInt pid,
    String path, {
    BigInt? nodeId,
    bool shellScoped = false,
  }) => gateway.vfsRemove(
    nodeId: nodeId ?? _requireActiveNodeId(),
    pid: pid,
    path: path,
    shellScoped: shellScoped,
  );

  Future<void> vfsRename(
    BigInt pid,
    String from,
    String to, {
    BigInt? nodeId,
    bool shellScoped = false,
  }) => gateway.vfsRename(
    nodeId: nodeId ?? _requireActiveNodeId(),
    pid: pid,
    from: from,
    to: to,
    shellScoped: shellScoped,
  );

  Future<BigInt> vfsOpen(
    BigInt pid,
    String path, {
    bool writable = false,
    BigInt? nodeId,
  }) =>
      gateway.vfsOpen(
        nodeId: nodeId ?? _requireActiveNodeId(),
        pid: pid,
        path: path,
        writable: writable,
      );

  Future<VfsReadChunkDto> vfsReadRange(
    BigInt pid,
    BigInt handleId,
    BigInt offset,
    BigInt len, {
    BigInt? nodeId,
  }) =>
      gateway.vfsReadRange(
        nodeId: nodeId ?? _requireActiveNodeId(),
        pid: pid,
        handleId: handleId,
        offset: offset,
        len: len,
      );

  Future<String?> vfsWriteCas(
    BigInt pid,
    String path,
    List<int> data, {
    String? expectedVersionHex,
    BigInt? nodeId,
  }) =>
      gateway.vfsWriteCas(
        nodeId: nodeId ?? _requireActiveNodeId(),
        pid: pid,
        path: path,
        data: data,
        expectedVersionHex: expectedVersionHex,
      );

  Future<VfsWriteSessionDto> vfsBeginWrite(
    BigInt pid,
    String path, {
    String? expectedVersionHex,
    BigInt? totalSize,
    BigInt? nodeId,
  }) =>
      gateway.vfsBeginWrite(
        nodeId: nodeId ?? _requireActiveNodeId(),
        pid: pid,
        path: path,
        expectedVersionHex: expectedVersionHex,
        totalSize: totalSize,
      );

  Future<VfsWriteChunkAckDto> vfsWriteChunk(
    BigInt pid,
    String sessionId,
    BigInt offset,
    List<int> data, {
    BigInt? nodeId,
  }) =>
      gateway.vfsWriteChunk(
        nodeId: nodeId ?? _requireActiveNodeId(),
        pid: pid,
        sessionId: sessionId,
        offset: offset,
        data: data,
      );

  Future<String?> vfsCommitWrite(
    BigInt pid,
    String sessionId, {
    BigInt? nodeId,
  }) =>
      gateway.vfsCommitWrite(
        nodeId: nodeId ?? _requireActiveNodeId(),
        pid: pid,
        sessionId: sessionId,
      );

  Future<void> vfsAbortWrite(
    BigInt pid,
    String sessionId, {
    BigInt? nodeId,
  }) =>
      gateway.vfsAbortWrite(
        nodeId: nodeId ?? _requireActiveNodeId(),
        pid: pid,
        sessionId: sessionId,
      );

  Future<void> vfsClose(
    BigInt pid,
    BigInt handleId, {
    BigInt? nodeId,
  }) =>
      gateway.vfsClose(
        nodeId: nodeId ?? _requireActiveNodeId(),
        pid: pid,
        handleId: handleId,
      );

  Future<List<VfsFileTipDto>> vfsReadTips(
    BigInt pid,
    String path, {
    BigInt? nodeId,
  }) =>
      gateway.vfsReadTips(
        nodeId: nodeId ?? _requireActiveNodeId(),
        pid: pid,
        path: path,
      );

  Future<Uint8List> vfsReadVersion(
    BigInt pid,
    String path,
    String versionHex, {
    BigInt? nodeId,
  }) =>
      gateway.vfsReadVersion(
        nodeId: nodeId ?? _requireActiveNodeId(),
        pid: pid,
        path: path,
        versionHex: versionHex,
      );

  Future<String?> vfsMergeWrite(
    BigInt pid,
    String path,
    List<String> parentVersionHexes,
    List<int> data, {
    BigInt? nodeId,
  }) =>
      gateway.vfsMergeWrite(
        nodeId: nodeId ?? _requireActiveNodeId(),
        pid: pid,
        path: path,
        parentVersionHexes: parentVersionHexes,
        data: data,
      );

  Future<List<VfsMountDto>> vfsListMounts(
    BigInt pid, {
    BigInt? nodeId,
  }) =>
      gateway.vfsListMounts(
        nodeId: nodeId ?? _requireActiveNodeId(),
        pid: pid,
      );

  Future<List<FileVersionDto>> vfsFileHistory(
    BigInt pid,
    String path, {
    BigInt? nodeId,
  }) =>
      gateway.vfsFileHistory(
        nodeId: nodeId ?? _requireActiveNodeId(),
        pid: pid,
        path: path,
      );

  Future<void> vfsCreateLog(
    BigInt pid,
    String path, {
    int flags = 0,
    BigInt? nodeId,
  }) => gateway.vfsCreateLog(
    nodeId: nodeId ?? _requireActiveNodeId(),
    pid: pid,
    path: path,
    flags: flags,
  );

  Future<VfsLogEventDto> vfsAppendLog(
    BigInt pid,
    String path,
    List<int> body, {
    BigInt? nodeId,
  }) => gateway.vfsAppendLog(
    nodeId: nodeId ?? _requireActiveNodeId(),
    pid: pid,
    path: path,
    body: body,
  );

  Future<String> vfsMutateLog(
    BigInt pid,
    String path,
    String ownerHex,
    String nonceHex,
    List<String> parentRecordHexes,
    VfsLogMutationOpDto op, {
    BigInt? nodeId,
  }) => gateway.vfsMutateLog(
    nodeId: nodeId ?? _requireActiveNodeId(),
    pid: pid,
    path: path,
    ownerHex: ownerHex,
    nonceHex: nonceHex,
    parentRecordHexes: parentRecordHexes,
    op: op,
  );

  Future<VfsLogReadPageDto> vfsReadLog(
    BigInt pid,
    String path, {
    String? cursor,
    int limit = 50,
    VfsLogReadDirectionDto direction = VfsLogReadDirectionDto.forward,
    BigInt? nodeId,
  }) => gateway.vfsReadLog(
    nodeId: nodeId ?? _requireActiveNodeId(),
    pid: pid,
    path: path,
    cursor: cursor,
    limit: limit,
    direction: direction,
  );

  Future<ShellExecDto> shellExec(
    BigInt pid,
    String command, {
    String? cwd,
    bool readOnly = false,
    BigInt? nodeId,
  }) =>
      gateway.shellExec(
        nodeId: nodeId ?? _requireActiveNodeId(),
        pid: pid,
        cwd: cwd,
        command: command,
        readOnly: readOnly,
      );

  Future<ShellPtyOpenDto> shellPtyOpen(
    BigInt pid, {
    String? initialCwd,
    int rows = 24,
    int cols = 80,
    BigInt? nodeId,
  }) =>
      gateway.shellPtyOpen(
        nodeId: nodeId ?? _requireActiveNodeId(),
        pid: pid,
        initialCwd: initialCwd,
        rows: rows,
        cols: cols,
      );

  Future<ShellPtyPollDto> shellPtyWrite(
    BigInt pid,
    BigInt ptyId,
    List<int> input, {
    BigInt? nodeId,
  }) =>
      gateway.shellPtyWrite(
        nodeId: nodeId ?? _requireActiveNodeId(),
        pid: pid,
        ptyId: ptyId,
        input: input,
      );

  Future<void> shellPtyResize(
    BigInt pid,
    BigInt ptyId,
    int rows,
    int cols, {
    BigInt? nodeId,
  }) =>
      gateway.shellPtyResize(
        nodeId: nodeId ?? _requireActiveNodeId(),
        pid: pid,
        ptyId: ptyId,
        rows: rows,
        cols: cols,
      );

  Future<List<ShellCommandRecordDto>> shellPtyTranscript(
    BigInt pid,
    BigInt ptyId, {
    BigInt? nodeId,
  }) =>
      gateway.shellPtyTranscript(
        nodeId: nodeId ?? _requireActiveNodeId(),
        pid: pid,
        ptyId: ptyId,
      );

  Future<void> shellPtyClose(
    BigInt pid,
    BigInt ptyId, {
    BigInt? nodeId,
  }) =>
      gateway.shellPtyClose(
        nodeId: nodeId ?? _requireActiveNodeId(),
        pid: pid,
        ptyId: ptyId,
      );

  Future<void> shellReset(
    BigInt pid, {
    BigInt? nodeId,
  }) =>
      gateway.shellReset(
        nodeId: nodeId ?? _requireActiveNodeId(),
        pid: pid,
      );

  Future<ServiceConnectionInfoDto> srvConnect(
    BigInt pid,
    String serviceId, {
    String? versionRange,
    BigInt? nodeId,
  }) =>
      gateway.srvConnect(
        nodeId: nodeId ?? _requireActiveNodeId(),
        pid: pid,
        serviceId: serviceId,
        versionRange: versionRange,
      );

  Future<ServiceCallResponseDto> srvCall(
    BigInt pid,
    String connectionId,
    String method,
    String paramsJson, {
    Uint8List? binaryPayload,
    BigInt? nodeId,
  }) =>
      gateway.srvCall(
        nodeId: nodeId ?? _requireActiveNodeId(),
        pid: pid,
        connectionId: connectionId,
        method: method,
        paramsJson: paramsJson,
        binaryPayload: binaryPayload,
      );

  Future<void> srvDisconnect(
    BigInt pid,
    String connectionId, {
    BigInt? nodeId,
  }) =>
      gateway.srvDisconnect(
        nodeId: nodeId ?? _requireActiveNodeId(),
        pid: pid,
        connectionId: connectionId,
      );

  Future<HostAssetSourceInfoDto> sysInspectHostAssetSource({
    required BigInt callerPid,
    required String slot,
    required String path,
    BigInt? nodeId,
  }) => gateway.sysInspectHostAssetSource(
    nodeId: nodeId ?? _requireActiveNodeId(),
    callerPid: callerPid,
    slot: slot,
    path: path,
  );

  Future<HostAssetInfoDto> sysCommitHostAssetFromVfs({
    required BigInt callerPid,
    required String slot,
    required String path,
    required String expectedSourcePin,
    BigInt? nodeId,
  }) async {
    final info = await gateway.sysCommitHostAssetFromVfs(
      nodeId: nodeId ?? _requireActiveNodeId(),
      callerPid: callerPid,
      slot: slot,
      path: path,
      expectedSourcePin: expectedSourcePin,
    );
    _hostAssets[info.slot] = info;
    _safeNotify();
    return info;
  }

  Future<HostAssetInfoDto> hostSetAssetBytes({
    required BigInt callerPid,
    required String slot,
    required String fileName,
    required List<int> bytes,
    BigInt? nodeId,
  }) async {
    final info = await gateway.hostSetAssetBytes(
      nodeId: nodeId ?? _requireActiveNodeId(),
      callerPid: callerPid,
      slot: slot,
      fileName: fileName,
      bytes: bytes,
    );
    _hostAssets[info.slot] = info;
    _safeNotify();
    return info;
  }

  Future<void> hostClearAsset({
    required BigInt callerPid,
    required String slot,
    BigInt? nodeId,
  }) async {
    await gateway.hostClearAsset(
      nodeId: nodeId ?? _requireActiveNodeId(),
      callerPid: callerPid,
      slot: slot,
    );
    if (_hostAssets.remove(slot) != null) {
      _safeNotify();
    }
  }

  Future<HostAssetInfoDto?> hostGetAssetMeta({
    required BigInt callerPid,
    required String slot,
    BigInt? nodeId,
    bool updateCache = true,
  }) async {
    final info = await gateway.hostGetAssetMeta(
      nodeId: nodeId ?? _requireActiveNodeId(),
      callerPid: callerPid,
      slot: slot,
    );
    if (updateCache) {
      final prev = _hostAssets[slot];
      if (info != prev) {
        if (info == null) {
          _hostAssets.remove(slot);
        } else {
          _hostAssets[info.slot] = info;
        }
        _safeNotify();
      }
    }
    return info;
  }

  Future<VfsReadChunkDto> hostReadAssetRange({
    required BigInt callerPid,
    required String slot,
    required BigInt offset,
    required BigInt len,
    BigInt? nodeId,
  }) => gateway.hostReadAssetRange(
    nodeId: nodeId ?? _requireActiveNodeId(),
    callerPid: callerPid,
    slot: slot,
    offset: offset,
    len: len,
  );

  Future<SafeRasterImageDto> mediaSanitizeRaster({
    required List<int> bytes,
    SafeImageBoundsDto? bounds,
  }) => gateway.mediaSanitizeRaster(bytes: bytes, bounds: bounds);

  Future<SafeRasterImageDto> mediaReadSafeImage({
    required BigInt callerPid,
    required String path,
    SafeImageBoundsDto? bounds,
    BigInt? nodeId,
  }) => gateway.mediaReadSafeImage(
    nodeId: nodeId ?? _requireActiveNodeId(),
    callerPid: callerPid,
    path: path,
    bounds: bounds,
  );

  Future<void> procCheckSecurityAction({
    required BigInt pid,
    required SecurityActionGroupDto group,
    BigInt? nodeId,
  }) => gateway.procCheckSecurityAction(
    nodeId: nodeId ?? _requireActiveNodeId(),
    pid: pid,
    group: group,
  );
}
