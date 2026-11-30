part of 'workspace_controller.dart';

mixin _WorkspaceControllerSpaces on _WorkspaceControllerBase {
  Future<void> applyRoute(WorkspaceRoutePath route) async {
    final session = activeAccount;
    if (session == null ||
        initializing ||
        session.nodeId == null ||
        !session.isInitialized) {
      session?.pendingRoute = route;
      return;
    }
    if (route == currentRoutePath) {
      return;
    }
    session.desktopAutoSelectedOnce = true;
    await _runSessionBusy(
      session,
      () => _applyResolvedRoute(session, route),
    );
  }

  @override
  Future<void> _applyResolvedRoute(
    AccountSession session,
    WorkspaceRoutePath route,
  ) async {
    switch (route) {
      case WorkspaceRootRoute():
        session.selectedSpace = null;
      case WorkspaceSpaceRoute(:final spaceHex):
        final matchingSpace =
            session.spaces.where((s) => s.spaceHex == spaceHex);
        session.selectedSpace =
            matchingSpace.isNotEmpty ? matchingSpace.first : null;
    }
  }

  void clearSelectedSpace() {
    final session = activeAccount;
    if (session == null) {
      return;
    }
    session.pendingAutoSelectDomainHex = null;
    if (session.selectedSpace == null) {
      return;
    }
    session.desktopAutoSelectedOnce = true;
    session.selectedSpace = null;
    _safeNotify();
  }

  Future<void> createSpace(String name) async {
    final session = activeAccount;
    final id = session?.nodeId;
    if (session == null || id == null) {
      return;
    }
    await _runSessionBusy(session, () async {
      await gateway.createSpace(nodeId: id, name: name.trim());
      await _refreshSession(session);
      session.spaceEventSeq++;
    });
  }

  Future<void> removeSpace(String spaceHex) async {
    final session = activeAccount;
    final id = session?.nodeId;
    if (session == null || id == null) {
      return;
    }
    final normalized = spaceHex.trim().toLowerCase();
    if (normalized.isEmpty) {
      return;
    }
    await _runSessionBusy(session, () async {
      await gateway.removeSpace(nodeId: id, spaceHex: normalized);
      if (session.selectedSpace?.spaceHex.toLowerCase() == normalized) {
        session.selectedSpace = null;
      }
      await _refreshSession(session);
      session.spaceEventSeq++;
    });
  }

  void _replaceSpaceSummary(AccountSession session, SpaceSummaryDto updated) {
    session.spaces = [
      for (final s in session.spaces)
        if (s.spaceHex == updated.spaceHex) updated else s,
    ];
    if (session.selectedSpace?.spaceHex == updated.spaceHex) {
      session.selectedSpace = updated;
    }
    session.spaceEventSeq++;
  }

  Future<SpaceSummaryDto?> setSpaceIcon(
    String spaceHex,
    String fileName,
    Uint8List bytes,
  ) async {
    final session = activeAccount;
    final id = session?.nodeId;
    if (session == null || id == null) {
      return null;
    }
    return _runBusyResult<SpaceSummaryDto>(() async {
      final updated = await gateway.setSpaceIcon(
        nodeId: id,
        spaceHex: spaceHex,
        fileName: fileName,
        bytes: bytes,
      );
      if (!_disposed && !session.disposed && session.nodeId == id) {
        _replaceSpaceSummary(session, updated);
      }
      return updated;
    }, session: session);
  }

  Future<SpaceSummaryDto?> clearSpaceIcon(String spaceHex) async {
    final session = activeAccount;
    final id = session?.nodeId;
    if (session == null || id == null) {
      return null;
    }
    return _runBusyResult<SpaceSummaryDto>(() async {
      final updated = await gateway.clearSpaceIcon(
        nodeId: id,
        spaceHex: spaceHex,
      );
      if (!_disposed && !session.disposed && session.nodeId == id) {
        _replaceSpaceSummary(session, updated);
      }
      return updated;
    }, session: session);
  }

  Future<void> triggerSync() async {
    final session = activeAccount;
    final id = session?.nodeId;
    if (session == null || id == null) {
      return;
    }
    _triggerPulse(session);
    await _runSessionBusy(session, () async {
      await gateway.triggerSync(nodeId: id);
      await _refreshSession(session);
      session.spaceEventSeq++;
    });
  }

  Future<Uint8List> readSysAsset(String path) =>
      gateway.readSysAsset(path: path);

  Future<List<BigInt>> procKill(BigInt pid, {BigInt? nodeId}) async {
    final resolvedNodeId = nodeId ?? _requireActiveNodeId();
    return gateway.procKill(nodeId: resolvedNodeId, pid: pid);
  }

  Future<HttpHostPolicyDecisionDto> procCheckHttpTarget({
    required BigInt pid,
    required HttpSchemeDto scheme,
    required String host,
    required int port,
    BigInt? nodeId,
  }) =>
      gateway.procCheckHttpTarget(
        nodeId: nodeId ?? _requireActiveNodeId(),
        pid: pid,
        scheme: scheme,
        host: host,
        port: port,
      );

  Future<List<SpacePickerEntryDto>> portalListSpacePickerEntries({
    required String spaceHex,
    required String subpath,
    BigInt? nodeId,
  }) => gateway.portalListSpacePickerEntries(
    nodeId: nodeId ?? _requireActiveNodeId(),
    spaceHex: spaceHex,
    subpath: subpath,
  );

  Future<PickedHandleOutcomeDto> portalGrantPickedSpaceHandle({
    required BigInt pid,
    required String spaceHex,
    required String subpath,
    required HandleResourceKindDto kind,
    required bool writable,
    required bool persistent,
    String? displayNameOverride,
    BigInt? nodeId,
  }) => gateway.portalGrantPickedSpaceHandle(
    nodeId: nodeId ?? _requireActiveNodeId(),
    pid: pid,
    spaceHex: spaceHex,
    subpath: subpath,
    kind: kind,
    writable: writable,
    persistent: persistent,
    displayNameOverride: displayNameOverride,
  );

  Future<PickedHandleOutcomeDto> portalGrantPickedHostFile({
    required BigInt pid,
    required String fileName,
    required List<int> bytes,
    BigInt? nodeId,
  }) => gateway.portalGrantPickedHostFile(
    nodeId: nodeId ?? _requireActiveNodeId(),
    pid: pid,
    fileName: fileName,
    bytes: bytes,
  );

  Future<PermissionQueryDto> permissionsQuery({
    required BigInt pid,
    required PermissionTargetDto target,
    BigInt? nodeId,
  }) => gateway.permissionsQuery(
    nodeId: nodeId ?? _requireActiveNodeId(),
    pid: pid,
    target: target,
  );

  Future<PermissionRequestOutcomeDto> permissionsPrepareRequest({
    required BigInt pid,
    required PermissionTargetDto target,
    BigInt? nodeId,
  }) => gateway.permissionsPrepareRequest(
    nodeId: nodeId ?? _requireActiveNodeId(),
    pid: pid,
    target: target,
  );

  Future<PermissionCommitDto> permissionsCommitApproval({
    required BigInt pid,
    required String approvalId,
    required PermissionDecisionDto decision,
    BigInt? nodeId,
  }) => gateway.permissionsCommitApproval(
    nodeId: nodeId ?? _requireActiveNodeId(),
    pid: pid,
    approvalId: approvalId,
    decision: decision,
  );

  Future<PermissionCommitDto> permissionsRevokeSelf({
    required BigInt pid,
    required PermissionTargetDto target,
    BigInt? nodeId,
  }) => gateway.permissionsRevokeSelf(
    nodeId: nodeId ?? _requireActiveNodeId(),
    pid: pid,
    target: target,
  );

  Future<List<SubjectPermissionsDto>> permissionsListForActor({
    BigInt? nodeId,
  }) => gateway.permissionsListForActor(
    nodeId: nodeId ?? _requireActiveNodeId(),
  );

  Future<PermissionCommitDto> permissionsSetByHost({
    required String contextDomainHex,
    required String packageRefKey,
    required String unitId,
    required PermissionTargetDto target,
    required PermissionDecisionDto decision,
    BigInt? nodeId,
  }) => gateway.permissionsSetByHost(
    nodeId: nodeId ?? _requireActiveNodeId(),
    contextDomainHex: contextDomainHex,
    packageRefKey: packageRefKey,
    unitId: unitId,
    target: target,
    decision: decision,
  );

  Future<BigInt> mergeAppDataConflicts({
    required String domainHex,
    required String domainLocalKey,
    BigInt? nodeId,
  }) => gateway.mergeAppDataConflicts(
    nodeId: nodeId ?? _requireActiveNodeId(),
    domainHex: domainHex,
    domainLocalKey: domainLocalKey,
  );

  Future<OpenResolutionDto> sysResolveOpen({
    required BigInt callerPid,
    required String path,
    required OpenActionDto action,
    bool forceChooser = false,
    BigInt? nodeId,
  }) =>
      gateway.sysResolveOpen(
        nodeId: nodeId ?? _requireActiveNodeId(),
        callerPid: callerPid,
        path: path,
        action: action,
        forceChooser: forceChooser,
      );

  Future<CommittedOpenDto> sysCommitOpen({
    required BigInt callerPid,
    required BigInt desktopPid,
    required String path,
    required OpenActionDto action,
    required String targetAppId,
    String? targetSourceSpaceHex,
    SaveBindingSpecDto? saveBinding,
    BigInt? nodeId,
  }) =>
      gateway.sysCommitOpen(
        nodeId: nodeId ?? _requireActiveNodeId(),
        callerPid: callerPid,
        desktopPid: desktopPid,
        path: path,
        action: action,
        targetAppId: targetAppId,
        targetSourceSpaceHex: targetSourceSpaceHex,
        saveBinding: saveBinding,
      );

  Future<OpenTargetDto> sysCommitSaveAs({
    required BigInt callerPid,
    required String dirSubpath,
    required String fileName,
    required List<int> data,
    String? targetSpaceHex,
    BigInt? nodeId,
  }) =>
      gateway.sysCommitSaveAs(
        nodeId: nodeId ?? _requireActiveNodeId(),
        callerPid: callerPid,
        dirSubpath: dirSubpath,
        fileName: fileName,
        data: data,
        targetSpaceHex: targetSpaceHex,
      );

  Future<SaveAsStreamSessionDto> sysBeginSaveAs({
    required BigInt callerPid,
    required String dirSubpath,
    required String fileName,
    BigInt? totalSize,
    String? targetSpaceHex,
    BigInt? nodeId,
  }) =>
      gateway.sysBeginSaveAs(
        nodeId: nodeId ?? _requireActiveNodeId(),
        callerPid: callerPid,
        dirSubpath: dirSubpath,
        fileName: fileName,
        totalSize: totalSize,
        targetSpaceHex: targetSpaceHex,
      );

  Future<VfsWriteChunkAckDto> sysWriteSaveAsChunk({
    required BigInt callerPid,
    required String sessionId,
    required BigInt offset,
    required List<int> data,
    BigInt? nodeId,
  }) =>
      gateway.sysWriteSaveAsChunk(
        nodeId: nodeId ?? _requireActiveNodeId(),
        callerPid: callerPid,
        sessionId: sessionId,
        offset: offset,
        data: data,
      );

  Future<OpenTargetDto> sysCommitSaveAsStream({
    required BigInt callerPid,
    required String sessionId,
    BigInt? nodeId,
  }) =>
      gateway.sysCommitSaveAsStream(
        nodeId: nodeId ?? _requireActiveNodeId(),
        callerPid: callerPid,
        sessionId: sessionId,
      );

  Future<void> sysAbortSaveAs({
    required BigInt callerPid,
    required String sessionId,
    BigInt? nodeId,
  }) =>
      gateway.sysAbortSaveAs(
        nodeId: nodeId ?? _requireActiveNodeId(),
        callerPid: callerPid,
        sessionId: sessionId,
      );
}
