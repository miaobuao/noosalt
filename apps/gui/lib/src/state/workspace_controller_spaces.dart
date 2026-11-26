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

  Future<void> selectSpace(SpaceSummaryDto space) async {
    final session = activeAccount;
    if (session == null) {
      return;
    }
    session.pendingAutoSelectDomainHex = null;
    session.error = null;
    session.selectedSpace = space;
    _safeNotify();
  }

  Future<void> createSpace(String name) async {
    final session = activeAccount;
    final id = session?.nodeId;
    if (session == null || id == null) {
      return;
    }
    await _runSessionBusy(session, () async {
      final created = await gateway.createSpace(nodeId: id, name: name.trim());
      session.selectedSpace = created;
      await _refreshSession(session);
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

  Future<LaunchedProcessDto> procSpawnDesktop(
    String spaceHex, {
    TargetKindDto? target,
    bool forceBuiltin = false,
    BigInt? nodeId,
  }) =>
      gateway.procSpawnDesktop(
        nodeId: nodeId ?? _requireActiveNodeId(),
        spaceHex: spaceHex,
        target: target ??
            (forceBuiltin
                ? TargetKindDto.spaceRescue
                : TargetKindDto.spaceGraphical),
      );

  Future<LaunchedProcessDto> procSpawnApp({
    required BigInt desktopPid,
    required String appId,
    String? sourceSpaceHex,
    BigInt? nodeId,
  }) =>
      gateway.procSpawnApp(
        nodeId: nodeId ?? _requireActiveNodeId(),
        desktopPid: desktopPid,
        appId: appId,
        sourceSpaceHex: sourceSpaceHex,
      );

  Future<LaunchedProcessDto> procSpawnStandaloneApp(
    String appId, {
    BigInt? nodeId,
  }) =>
      gateway.procSpawnStandaloneApp(
        nodeId: nodeId ?? _requireActiveNodeId(),
        appId: appId,
      );

  Future<List<ProcessSummaryDto>> procList(
    BigInt pid, {
    BigInt? nodeId,
  }) =>
      gateway.procList(
        nodeId: nodeId ?? _requireActiveNodeId(),
        pid: pid,
      );

  Future<List<BigInt>> procKill(BigInt pid, {BigInt? nodeId}) async {
    final resolvedNodeId = nodeId ?? _requireActiveNodeId();
    return gateway.procKill(nodeId: resolvedNodeId, pid: pid);
  }

  Future<HttpHostPolicyDecisionDto> procCheckHttpTarget({
    required BigInt pid,
    required String scheme,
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

  Future<ApprovedHttpHostDto> procApproveHttpHost({
    required BigInt pid,
    required String host,
    required int port,
    required bool persist,
    BigInt? nodeId,
  }) =>
      gateway.procApproveHttpHost(
        nodeId: nodeId ?? _requireActiveNodeId(),
        pid: pid,
        host: host,
        port: port,
        persist: persist,
      );

  Future<bool> revokeApprovedHttpHost({
    required String contextDomainHex,
    required String packageRefKey,
    required String unitId,
    required String host,
    required int port,
    BigInt? nodeId,
  }) =>
      gateway.revokeApprovedHttpHost(
        nodeId: nodeId ?? _requireActiveNodeId(),
        contextDomainHex: contextDomainHex,
        packageRefKey: packageRefKey,
        unitId: unitId,
        host: host,
        port: port,
      );

  Future<List<ApprovedHttpHostDto>> listApprovedHttpHosts({BigInt? nodeId}) =>
      gateway.listApprovedHttpHosts(nodeId: nodeId ?? _requireActiveNodeId());

  Future<BigInt> mergeAppDataConflicts({
    required String domainHex,
    required String domainLocalKey,
    BigInt? nodeId,
  }) =>
      gateway.mergeAppDataConflicts(
        nodeId: nodeId ?? _requireActiveNodeId(),
        domainHex: domainHex,
        domainLocalKey: domainLocalKey,
      );

  Future<List<VfsMountDto>> procGrantMount({
    required BigInt pid,
    required String mountPoint,
    required String spaceSubpath,
    required bool writable,
    BigInt? nodeId,
  }) =>
      gateway.procGrantMount(
        nodeId: nodeId ?? _requireActiveNodeId(),
        pid: pid,
        mountPoint: mountPoint,
        spaceSubpath: spaceSubpath,
        writable: writable,
      );

  Future<List<VfsMountDto>> procGrantSpaceMount({
    required BigInt pid,
    required String spaceHex,
    required String mountPoint,
    required String spaceSubpath,
    required bool writable,
    BigInt? nodeId,
  }) =>
      gateway.procGrantSpaceMount(
        nodeId: nodeId ?? _requireActiveNodeId(),
        pid: pid,
        spaceHex: spaceHex,
        mountPoint: mountPoint,
        spaceSubpath: spaceSubpath,
        writable: writable,
      );

  Future<List<VfsMountDto>> procRevokeMount({
    required BigInt pid,
    required String mountPoint,
    BigInt? nodeId,
  }) =>
      gateway.procRevokeMount(
        nodeId: nodeId ?? _requireActiveNodeId(),
        pid: pid,
        mountPoint: mountPoint,
      );

  Future<List<PackageSummaryDto>> pkgListInstalled(
    BigInt pid, {
    BigInt? nodeId,
  }) =>
      gateway.pkgListInstalled(
        nodeId: nodeId ?? _requireActiveNodeId(),
        pid: pid,
      );

  Future<List<PackageSummaryDto>> pkgListCatalog(
    BigInt pid, {
    BigInt? nodeId,
  }) =>
      gateway.pkgListCatalog(
        nodeId: nodeId ?? _requireActiveNodeId(),
        pid: pid,
      );

  Future<PackageSummaryDto> pkgInspectCatalog(
    BigInt pid,
    String appId, {
    String? sourceSpaceHex,
    BigInt? nodeId,
  }) =>
      gateway.pkgInspectCatalog(
        nodeId: nodeId ?? _requireActiveNodeId(),
        pid: pid,
        sourceSpaceHex: sourceSpaceHex,
        appId: appId,
      );

  Future<PackageInstallOutcomeDto> pkgInstallOrUpdate({
    required BigInt pid,
    String? sourceSpaceHex,
    required String appId,
    required List<AppMountSpecDto> approvedMounts,
    List<String> approvedCapabilities = const [],
    PackageAvailabilityDto availability = PackageAvailabilityDto.spaceScoped,
    required int installedAtMs,
    String? expectedSourceHashHex,
    BigInt? nodeId,
  }) async {
    final resolvedNodeId = nodeId ?? _requireActiveNodeId();
    final outcome = await gateway.pkgInstallOrUpdate(
      nodeId: resolvedNodeId,
      pid: pid,
      sourceSpaceHex: sourceSpaceHex,
      appId: appId,
      approvedMounts: approvedMounts,
      approvedCapabilities: approvedCapabilities,
      availability: availability,
      installedAtMs: BigInt.from(installedAtMs),
      expectedSourceHashHex: expectedSourceHashHex,
    );
    sessionForNode(resolvedNodeId)?.packagesEventSeq++;
    _safeNotify();
    return outcome;
  }

  Future<PackageUninstallOutcomeDto> pkgUninstall(
    BigInt pid,
    String appId, {
    String? sourceSpaceHex,
    BigInt? nodeId,
  }) async {
    final resolvedNodeId = nodeId ?? _requireActiveNodeId();
    final outcome = await gateway.pkgUninstall(
      nodeId: resolvedNodeId,
      pid: pid,
      sourceSpaceHex: sourceSpaceHex,
      appId: appId,
    );
    sessionForNode(resolvedNodeId)?.packagesEventSeq++;
    _safeNotify();
    return outcome;
  }

  Future<OpenResolutionDto> sysResolveOpen({
    required BigInt callerPid,
    required String path,
    required String action,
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
    required String action,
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
    BigInt? nodeId,
  }) =>
      gateway.sysCommitSaveAs(
        nodeId: nodeId ?? _requireActiveNodeId(),
        callerPid: callerPid,
        dirSubpath: dirSubpath,
        fileName: fileName,
        data: data,
      );

  Future<SaveAsStreamSessionDto> sysBeginSaveAs({
    required BigInt callerPid,
    required String dirSubpath,
    required String fileName,
    BigInt? totalSize,
    BigInt? nodeId,
  }) =>
      gateway.sysBeginSaveAs(
        nodeId: nodeId ?? _requireActiveNodeId(),
        callerPid: callerPid,
        dirSubpath: dirSubpath,
        fileName: fileName,
        totalSize: totalSize,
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

  Future<List<BindingEntryDto>> bindingsList(
    BigInt pid, {
    BigInt? nodeId,
  }) =>
      gateway.bindingsList(
        nodeId: nodeId ?? _requireActiveNodeId(),
        pid: pid,
      );

  Future<void> bindingsSet({
    required BigInt pid,
    required BindingScopeDto scope,
    required BindingMatchKindDto matchKind,
    required String key,
    required String targetPackageId,
    String? targetSourceSpaceHex,
    String? targetUnitId,
    BigInt? nodeId,
  }) async {
    final resolvedNodeId = nodeId ?? _requireActiveNodeId();
    await gateway.bindingsSet(
      nodeId: resolvedNodeId,
      pid: pid,
      scope: scope,
      matchKind: matchKind,
      key: key,
      targetPackageId: targetPackageId,
      targetSourceSpaceHex: targetSourceSpaceHex,
      targetUnitId: targetUnitId,
    );
    sessionForNode(resolvedNodeId)?.packagesEventSeq++;
    _safeNotify();
  }

  Future<void> bindingsClear({
    required BigInt pid,
    required BindingScopeDto scope,
    required BindingMatchKindDto matchKind,
    required String key,
    BigInt? nodeId,
  }) async {
    final resolvedNodeId = nodeId ?? _requireActiveNodeId();
    await gateway.bindingsClear(
      nodeId: resolvedNodeId,
      pid: pid,
      scope: scope,
      matchKind: matchKind,
      key: key,
    );
    sessionForNode(resolvedNodeId)?.packagesEventSeq++;
    _safeNotify();
  }
}
