import 'dart:async';
import 'dart:typed_data';

import 'package:flutter/widgets.dart';

import '../bridge/gateway.dart';
import '../rust/api/dto.dart';
import '../ui/navigation/workspace_route.dart';

class WorkspaceController extends ChangeNotifier {
  final ClientGateway gateway;
  final String dataDir;
  final String? keyFile;
  final String? bindAddr;
  final bool noRelay;
  final Locale? localeOverride;

  BigInt? _nodeId;
  NodeStatusDto? status;
  List<SpaceSummaryDto> spaces = const [];
  SpaceSummaryDto? selectedSpace;
  List<MemberDto> members = const [];
  List<ApproverPairingDto> pairings = const [];
  EnrolleePairingDto? enrolleePairing;

  bool initializing = true;
  bool syncingPulse = false;
  bool desktopAutoSelectedOnce = false;
  int spaceEventSeq = 0;
  int packagesEventSeq = 0;
  ClientErrorCodeDto? errorCode;
  String? errorDetail;
  WorkspaceRoutePath? _pendingRoute;

  int _busyCount = 0;
  int _spaceLoadSeq = 0;
  bool _disposed = false;

  StreamSubscription<WatchBatchDto>? _watchSub;
  Timer? _pulseTimer;
  bool _watchRefreshRunning = false;
  bool _watchRefreshPending = false;
  bool _pendingSpaceNotify = false;

  WorkspaceController({
    required this.gateway,
    required this.dataDir,
    this.keyFile,
    this.bindAddr,
    this.noRelay = false,
    this.localeOverride,
  });

  bool get busy => _busyCount > 0;
  bool get hasError => errorCode != null || errorDetail != null;
  bool get isOnboarded => status?.userHex != null;
  BigInt? get nodeId => _nodeId;

  bool get canEditSelectedSpace {
    final r = selectedSpace?.role;
    return r != null && r != MemberRoleDto.viewer;
  }

  List<MemberRoleDto> get invitableRolesForSelectedSpace {
    return switch (selectedSpace?.role) {
      MemberRoleDto.owner => const [
        MemberRoleDto.manager,
        MemberRoleDto.editor,
        MemberRoleDto.viewer,
      ],
      MemberRoleDto.manager => const [
        MemberRoleDto.editor,
        MemberRoleDto.viewer,
      ],
      _ => const [],
    };
  }

  bool get canInviteToSelectedSpace => invitableRolesForSelectedSpace.isNotEmpty;

  int get pendingPairingsCount => pairings
      .where(
        (p) =>
            p.phase == ApproverPairingPhaseDto.challenged ||
            p.phase == ApproverPairingPhaseDto.verified,
      )
      .length;

  WorkspaceRoutePath get currentRoutePath {
    if ((initializing || !isOnboarded) && _pendingRoute != null) {
      return _pendingRoute!;
    }
    final space = selectedSpace;
    if (space == null) {
      return const WorkspaceRoutePath.root();
    }
    return WorkspaceRoutePath(spaceHex: space.spaceHex);
  }

  void _safeNotify() {
    if (!_disposed) {
      notifyListeners();
    }
  }

  void clearError() {
    if (errorCode != null || errorDetail != null) {
      errorCode = null;
      errorDetail = null;
      _safeNotify();
    }
  }

  void _captureError(Object error) {
    if (error is ClientErrorDto) {
      errorCode = error.code;
      errorDetail = error.message;
    } else {
      errorCode = ClientErrorCodeDto.internal;
      errorDetail = error.toString();
    }
  }

  Future<void> bootstrap() async {
    initializing = true;
    errorCode = null;
    errorDetail = null;
    _safeNotify();
    try {
      final openedId = await gateway.openNode(
        dataDir: dataDir,
        keyFile: keyFile,
        bindAddr: bindAddr,
        noRelay: noRelay,
      );
      if (_disposed) {
        await gateway.closeNode(nodeId: openedId);
        return;
      }
      _nodeId = openedId;
      BigInt startCursor = BigInt.zero;
      try {
        startCursor = await gateway.latestCursor(nodeId: openedId);
      } catch (_) {}
      if (_disposed || _nodeId != openedId) {
        return;
      }
      await refreshAll();
      if (_disposed || _nodeId != openedId) {
        return;
      }
      await _startWatchFromCursor(openedId, startCursor);
    } catch (e) {
      _captureError(e);
    } finally {
      initializing = false;
      _safeNotify();
    }
  }

  Future<PreparedRecoveryCardDto?> prepareRecoveryCard() async {
    errorCode = null;
    errorDetail = null;
    _safeNotify();
    try {
      return await gateway.prepareRecoveryCard();
    } catch (e) {
      _captureError(e);
      _safeNotify();
      return null;
    }
  }

  Future<bool> exportRecoveryCardFile(
    String targetPath,
    Uint8List cardBytes,
  ) async {
    await gateway.exportRecoveryCardFile(
      targetPath: targetPath,
      disallowedDataDir: dataDir,
      cardBytes: cardBytes,
    );
    return true;
  }

  Future<bool> createIdentityWithConfirmedCard(
    Uint8List confirmedCardBytes,
  ) async {
    var created = false;
    await _runBusy(() async {
      try {
        final activeNodeId = _nodeId;
        if (activeNodeId != null) {
          await gateway.initializeNodeIdentity(
            nodeId: activeNodeId,
            confirmedRecoveryCard: confirmedCardBytes,
          );
          if (_disposed || _nodeId != activeNodeId) {
            return;
          }
          await refreshAll();
          if (_disposed || _nodeId != activeNodeId) {
            return;
          }
          created = true;
          return;
        }
        await gateway.initNode(
          dataDir: dataDir,
          keyFile: keyFile,
          confirmedRecoveryCard: confirmedCardBytes,
        );
        if (_disposed) {
          return;
        }
        final openedId = await gateway.openNode(
          dataDir: dataDir,
          keyFile: keyFile,
          bindAddr: bindAddr,
          noRelay: noRelay,
        );
        if (_disposed) {
          await gateway.closeNode(nodeId: openedId);
          return;
        }
        _nodeId = openedId;
        BigInt startCursor = BigInt.zero;
        try {
          startCursor = await gateway.latestCursor(nodeId: openedId);
        } catch (_) {}
        if (_disposed || _nodeId != openedId) {
          return;
        }
        await refreshAll();
        if (_disposed || _nodeId != openedId) {
          return;
        }
        await _startWatchFromCursor(openedId, startCursor);
        created = true;
      } finally {
        confirmedCardBytes.fillRange(0, confirmedCardBytes.length, 0);
      }
    });
    return created;
  }

  Future<void> pairAsEnrollee(String bundleHex) async {
    final id = _nodeId;
    if (id == null) {
      return;
    }
    await _runBusy(() async {
      enrolleePairing = await gateway.joinPairing(
        nodeId: id,
        bundleHex: bundleHex.trim(),
      );
      await refreshAll();
    });
  }

  Future<void> resetEnrolleePairing() async {
    final id = _nodeId;
    if (id == null) {
      return;
    }
    await _runBusy(() async {
      await gateway.resetEnrolleePairing(nodeId: id);
      await refreshAll();
    });
  }

  Future<void> refreshAll({bool background = false}) async {
    final id = _nodeId;
    if (id == null || _disposed) {
      return;
    }
    final nextStatus = await gateway.nodeStatus(nodeId: id);
    if (_disposed || _nodeId != id) {
      return;
    }
    status = nextStatus;
    if (nextStatus.userHex == null) {
      enrolleePairing = await gateway.enrolleePairingStatus(nodeId: id);
      spaces = const [];
      selectedSpace = null;
      members = const [];
      pairings = const [];
      return;
    }
    enrolleePairing = null;
    final nextSpaces = await gateway.listSpaces(nodeId: id);
    final nextPairings = await gateway.listPairings(nodeId: id);
    if (_disposed || _nodeId != id) {
      return;
    }
    spaces = nextSpaces;
    pairings = nextPairings;

    if (selectedSpace != null) {
      final matching =
          spaces.where((s) => s.spaceHex == selectedSpace!.spaceHex);
      selectedSpace = matching.isNotEmpty ? matching.first : null;
    }

    if (_pendingRoute != null) {
      final route = _pendingRoute!;
      _pendingRoute = null;
      await _applyResolvedRoute(route);
      return;
    }

    if (selectedSpace != null) {
      await _refreshCurrentSpaceContents();
    } else {
      members = const [];
    }
  }

  Future<void> applyRoute(WorkspaceRoutePath route) async {
    if (initializing || _nodeId == null || !isOnboarded) {
      _pendingRoute = route;
      return;
    }
    if (route == currentRoutePath) {
      return;
    }
    desktopAutoSelectedOnce = true;
    await _runBusy(() => _applyResolvedRoute(route));
  }

  Future<void> _applyResolvedRoute(WorkspaceRoutePath route) async {
    final targetSpaceHex = route.spaceHex;
    if (targetSpaceHex == null || targetSpaceHex.isEmpty) {
      selectedSpace = null;
      members = const [];
      return;
    }
    final matchingSpace = spaces.where((s) => s.spaceHex == targetSpaceHex);
    if (matchingSpace.isEmpty) {
      selectedSpace = null;
      members = const [];
      return;
    }

    final targetSpace = matchingSpace.first;
    final sameSpace = selectedSpace?.spaceHex == targetSpace.spaceHex;
    selectedSpace = targetSpace;
    if (!sameSpace) {
      await _refreshCurrentSpaceContents();
    }
  }

  void clearSelectedSpace() {
    if (selectedSpace == null) {
      return;
    }
    desktopAutoSelectedOnce = true;
    selectedSpace = null;
    members = const [];
    _safeNotify();
  }

  Future<void> _refreshCurrentSpaceContents() async {
    final id = _nodeId;
    final sp = selectedSpace;
    if (id == null || sp == null || _disposed) {
      return;
    }
    final seq = ++_spaceLoadSeq;
    final nextMembers = await gateway.domainMembers(
      nodeId: id,
      domainHex: sp.domainHex,
    );
    if (_disposed || seq != _spaceLoadSeq || selectedSpace?.spaceHex != sp.spaceHex) {
      return;
    }
    members = nextMembers;
  }

  Future<void> selectSpace(SpaceSummaryDto space) async {
    selectedSpace = space;
    await _runBusy(() => _refreshCurrentSpaceContents());
  }

  Future<void> createSpace(String name) async {
    final id = _nodeId;
    if (id == null) {
      return;
    }
    await _runBusy(() async {
      final created = await gateway.createSpace(nodeId: id, name: name.trim());
      selectedSpace = created;
      await refreshAll();
    });
  }

  Future<PairingOfferDto?> createPairingOffer() async {
    final id = _nodeId;
    if (id == null) {
      return null;
    }
    return _runBusyResult(() async {
      final offer = await gateway.createPairingOffer(nodeId: id);
      pairings = await gateway.listPairings(nodeId: id);
      return offer;
    });
  }

  Future<void> approvePairing(String ceremonyHex) async {
    final id = _nodeId;
    if (id == null) {
      return;
    }
    await _runBusy(() async {
      await gateway.approvePairing(nodeId: id, ceremonyHex: ceremonyHex);
      await refreshAll();
    });
  }

  Future<void> rejectPairing(String ceremonyHex) async {
    final id = _nodeId;
    if (id == null) {
      return;
    }
    await _runBusy(() async {
      await gateway.rejectPairing(nodeId: id, ceremonyHex: ceremonyHex);
      await refreshAll();
    });
  }

  Future<void> dismissPairing(String ceremonyHex) async {
    final id = _nodeId;
    if (id == null) {
      return;
    }
    await _runBusy(() async {
      await gateway.dismissPairing(nodeId: id, ceremonyHex: ceremonyHex);
      pairings = await gateway.listPairings(nodeId: id);
    });
  }

  Future<InvitationCreatedDto?> createInvitation(
    MemberRoleDto role,
    String? expectedUserHex,
  ) async {
    final id = _nodeId;
    final sp = selectedSpace;
    if (id == null || sp == null) {
      return null;
    }
    return _runBusyResult(
      () => gateway.createSpaceInvitation(
        nodeId: id,
        spaceHex: sp.spaceHex,
        role: role,
        expectedUserHex: expectedUserHex,
      ),
    );
  }

  Future<SpaceSummaryDto?> claimInvitation(String bundleHex) async {
    final id = _nodeId;
    if (id == null) {
      return null;
    }
    return _runBusyResult<SpaceSummaryDto?>(() async {
      final beforeHexes = spaces.map((s) => s.spaceHex).toSet();
      final claimed = await gateway.claimInvitation(
        nodeId: id,
        bundleHex: bundleHex.trim(),
      );
      if (claimed.phase == InvitationPhaseDto.rejected) {
        errorCode = ClientErrorCodeDto.permissionDenied;
        errorDetail = claimed.phase.name;
        return null;
      }
      await refreshAll();
      SpaceSummaryDto? joined;
      final byDomain = spaces.where((s) => s.domainHex == claimed.domainHex);
      if (byDomain.isNotEmpty) {
        joined = byDomain.first;
      } else {
        final added = spaces.where((s) => !beforeHexes.contains(s.spaceHex));
        if (added.isNotEmpty) {
          joined = added.first;
        }
      }
      if (joined != null) {
        selectedSpace = joined;
        await _refreshCurrentSpaceContents();
      }
      return joined;
    });
  }

  Future<void> triggerSync() async {
    final id = _nodeId;
    if (id == null) {
      return;
    }
    _triggerPulse();
    await _runBusy(() async {
      await gateway.triggerSync(nodeId: id);
      await refreshAll();
      spaceEventSeq++;
    });
  }

  void _triggerPulse() {
    if (_disposed) {
      return;
    }
    syncingPulse = true;
    _safeNotify();
    _pulseTimer?.cancel();
    _pulseTimer = Timer(const Duration(milliseconds: 1200), () {
      syncingPulse = false;
      _safeNotify();
    });
  }

  void _detachWatchSub() {
    final cancelFuture = _watchSub?.cancel();
    _watchSub = null;
    if (cancelFuture != null) {
      unawaited(cancelFuture.catchError((_) {}));
    }
  }

  bool _batchTouchesSpaceData(WatchBatchDto batch) {
    if (batch.lagged) return true;
    for (final ev in batch.events) {
      if (ev.kind == WatchEventKindDto.spaceChanged ||
          ev.kind == WatchEventKindDto.resourceUpdated ||
          ev.kind == WatchEventKindDto.domainConverged ||
          ev.kind == WatchEventKindDto.peerSynced ||
          ev.kind == WatchEventKindDto.operationUpdated ||
          ev.kind == WatchEventKindDto.realtimeDelta) {
        return true;
      }
    }
    return false;
  }

  Future<void> _startWatchFromCursor(BigInt id, BigInt cursor) async {
    if (_disposed || _nodeId != id) {
      return;
    }
    _detachWatchSub();
    if (_disposed || _nodeId != id) {
      return;
    }
    _watchSub = gateway
        .watchEvents(nodeId: id, cursor: cursor)
        .listen(
      (batch) {
        if (_disposed || _nodeId != id) {
          return;
        }
        final fault = batch.fault;
        if (fault != null) {
          errorCode = fault.code;
          errorDetail = fault.message;
          _pulseTimer?.cancel();
          syncingPulse = false;
          _watchRefreshPending = false;
          _detachWatchSub();
          _safeNotify();
          return;
        }
        if (batch.events.isNotEmpty || batch.lagged) {
          if (_batchTouchesSpaceData(batch)) {
            _pendingSpaceNotify = true;
          }
          _triggerPulse();
          _scheduleWatchRefresh();
        }
      },
      onError: (Object error) {
        if (_disposed || _nodeId != id) {
          return;
        }
        _captureError(error);
        _pulseTimer?.cancel();
        syncingPulse = false;
        _watchRefreshPending = false;
        _watchSub = null;
        _safeNotify();
      },
    );
  }

  void _scheduleWatchRefresh() {
    if (_disposed) {
      return;
    }
    if (_watchRefreshRunning) {
      _watchRefreshPending = true;
      return;
    }
    _watchRefreshRunning = true;
    unawaited(() async {
      try {
        do {
          _watchRefreshPending = false;
          if (_nodeId == null || _disposed) {
            break;
          }
          try {
            await refreshAll(background: true);
          } catch (_) {
            // Transient mid-transfer sync states converge on subsequent events.
          }
          if (_pendingSpaceNotify) {
            _pendingSpaceNotify = false;
            spaceEventSeq++;
          }
          _safeNotify();
        } while (_watchRefreshPending && _nodeId != null && !_disposed);
      } finally {
        _watchRefreshRunning = false;
      }
    }());
  }

  Future<void> _runBusy(Future<void> Function() action) async {
    _busyCount++;
    errorCode = null;
    errorDetail = null;
    _safeNotify();
    try {
      await action();
    } catch (e) {
      _captureError(e);
    } finally {
      _busyCount--;
      _safeNotify();
    }
  }

  Future<T?> _runBusyResult<T>(Future<T> Function() action) async {
    _busyCount++;
    errorCode = null;
    errorDetail = null;
    _safeNotify();
    try {
      return await action();
    } catch (e) {
      _captureError(e);
      return null;
    } finally {
      _busyCount--;
      _safeNotify();
    }
  }

  BigInt _requireActiveNodeId() {
    final id = _nodeId;
    if (id == null) {
      throw StateError('Workspace node is not open.');
    }
    return id;
  }

  Future<Uint8List> readSysAsset(String path) => gateway.readSysAsset(path: path);

  Future<LaunchedProcessDto> procSpawnDesktop(
    String spaceHex, {
    bool forceBuiltin = false,
  }) =>
      gateway.procSpawnDesktop(
        nodeId: _requireActiveNodeId(),
        spaceHex: spaceHex,
        forceBuiltin: forceBuiltin,
      );

  Future<LaunchedProcessDto> procSpawnApp({
    required BigInt desktopPid,
    required String appId,
  }) =>
      gateway.procSpawnApp(
        nodeId: _requireActiveNodeId(),
        desktopPid: desktopPid,
        appId: appId,
      );

  Future<List<ProcessSummaryDto>> procList(String spaceHex) =>
      gateway.procList(nodeId: _requireActiveNodeId(), spaceHex: spaceHex);

  Future<List<BigInt>> procKill(BigInt pid) async {
    final id = _nodeId;
    if (id == null) {
      return const <BigInt>[];
    }
    return gateway.procKill(nodeId: id, pid: pid);
  }

  Future<List<VfsMountDto>> procGrantMount({
    required BigInt pid,
    required String mountPoint,
    required String spaceSubpath,
    required bool writable,
  }) =>
      gateway.procGrantMount(
        nodeId: _requireActiveNodeId(),
        pid: pid,
        mountPoint: mountPoint,
        spaceSubpath: spaceSubpath,
        writable: writable,
      );

  Future<List<PackageSummaryDto>> pkgListInstalled(String spaceHex) =>
      gateway.pkgListInstalled(
        nodeId: _requireActiveNodeId(),
        spaceHex: spaceHex,
      );

  Future<List<PackageSummaryDto>> pkgListCatalog(String spaceHex) =>
      gateway.pkgListCatalog(
        nodeId: _requireActiveNodeId(),
        spaceHex: spaceHex,
      );

  Future<PackageSummaryDto> pkgInspectCatalog(String spaceHex, String appId) =>
      gateway.pkgInspectCatalog(
        nodeId: _requireActiveNodeId(),
        spaceHex: spaceHex,
        appId: appId,
      );

  Future<PackageInstallOutcomeDto> pkgInstallOrUpdate({
    required String spaceHex,
    required String appId,
    required List<AppMountSpecDto> approvedMounts,
    List<String> approvedCapabilities = const [],
    required int installedAtMs,
  }) async {
    final outcome = await gateway.pkgInstallOrUpdate(
      nodeId: _requireActiveNodeId(),
      spaceHex: spaceHex,
      appId: appId,
      approvedMounts: approvedMounts,
      approvedCapabilities: approvedCapabilities,
      installedAtMs: BigInt.from(installedAtMs),
    );
    packagesEventSeq++;
    _safeNotify();
    return outcome;
  }

  Future<PackageUninstallOutcomeDto> pkgUninstall(
    String spaceHex,
    String appId,
  ) async {
    final outcome = await gateway.pkgUninstall(
      nodeId: _requireActiveNodeId(),
      spaceHex: spaceHex,
      appId: appId,
    );
    packagesEventSeq++;
    _safeNotify();
    return outcome;
  }

  Future<OpenResolutionDto> sysResolveOpen({
    required BigInt callerPid,
    required String path,
    required String action,
    bool forceChooser = false,
  }) =>
      gateway.sysResolveOpen(
        nodeId: _requireActiveNodeId(),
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
    OpenPrefScopeDto? savePrefScope,
    OpenPrefMatchKindDto? savePrefMatchKind,
  }) =>
      gateway.sysCommitOpen(
        nodeId: _requireActiveNodeId(),
        callerPid: callerPid,
        desktopPid: desktopPid,
        path: path,
        action: action,
        targetAppId: targetAppId,
        savePrefScope: savePrefScope,
        savePrefMatchKind: savePrefMatchKind,
      );

  Future<OpenTargetDto> sysCommitSaveAs({
    required BigInt callerPid,
    required String dirSubpath,
    required String fileName,
    required List<int> data,
  }) =>
      gateway.sysCommitSaveAs(
        nodeId: _requireActiveNodeId(),
        callerPid: callerPid,
        dirSubpath: dirSubpath,
        fileName: fileName,
        data: data,
      );

  Future<List<OpenPrefEntryDto>> prefsListOpenWith(String spaceHex) =>
      gateway.prefsListOpenWith(
        nodeId: _requireActiveNodeId(),
        spaceHex: spaceHex,
      );

  Future<void> prefsClearOpenWith({
    required String spaceHex,
    required OpenPrefScopeDto scope,
    required OpenPrefMatchKindDto matchKind,
    required String key,
  }) =>
      gateway.prefsClearOpenWith(
        nodeId: _requireActiveNodeId(),
        spaceHex: spaceHex,
        scope: scope,
        matchKind: matchKind,
        key: key,
      );

  Future<VfsStatDto> vfsStat(BigInt pid, String path) =>
      gateway.vfsStat(
        nodeId: _requireActiveNodeId(),
        pid: pid,
        path: path,
      );

  Future<List<VfsDirEntryDto>> vfsReaddir(BigInt pid, String path) =>
      gateway.vfsReaddir(
        nodeId: _requireActiveNodeId(),
        pid: pid,
        path: path,
      );

  Future<Uint8List> vfsRead(BigInt pid, String path) =>
      gateway.vfsRead(
        nodeId: _requireActiveNodeId(),
        pid: pid,
        path: path,
      );

  Future<void> vfsWrite(BigInt pid, String path, List<int> data) =>
      gateway.vfsWrite(
        nodeId: _requireActiveNodeId(),
        pid: pid,
        path: path,
        data: data,
      );

  Future<void> vfsMkdir(BigInt pid, String path) =>
      gateway.vfsMkdir(
        nodeId: _requireActiveNodeId(),
        pid: pid,
        path: path,
      );

  Future<void> vfsRemove(BigInt pid, String path) =>
      gateway.vfsRemove(
        nodeId: _requireActiveNodeId(),
        pid: pid,
        path: path,
      );

  Future<void> vfsRename(BigInt pid, String from, String to) =>
      gateway.vfsRename(
        nodeId: _requireActiveNodeId(),
        pid: pid,
        from: from,
        to: to,
      );

  Future<List<VfsMountDto>> vfsListMounts(BigInt pid) =>
      gateway.vfsListMounts(
        nodeId: _requireActiveNodeId(),
        pid: pid,
      );

  Future<List<FileVersionDto>> vfsFileHistory(BigInt pid, String path) =>
      gateway.vfsFileHistory(
        nodeId: _requireActiveNodeId(),
        pid: pid,
        path: path,
      );

  Future<CrdtDocStateDto> crdtOpen(BigInt pid, String path) =>
      gateway.crdtOpen(
        nodeId: _requireActiveNodeId(),
        pid: pid,
        path: path,
      );

  Future<CrdtDocStateDto> crdtApplyEdit(
    BigInt pid,
    String path,
    String editJson,
  ) =>
      gateway.crdtApplyEdit(
        nodeId: _requireActiveNodeId(),
        pid: pid,
        path: path,
        editJson: editJson,
      );

  Future<CrdtShallowExportDto> crdtExportShallowSnapshot(
    BigInt pid,
    String path,
    String destPath,
  ) =>
      gateway.crdtExportShallowSnapshot(
        nodeId: _requireActiveNodeId(),
        pid: pid,
        path: path,
        destPath: destPath,
      );

  Future<ShellExecDto> shellExec(
    BigInt pid,
    String command, {
    String? cwd,
  }) =>
      gateway.shellExec(
        nodeId: _requireActiveNodeId(),
        pid: pid,
        cwd: cwd,
        command: command,
      );

  Future<void> disposeNode() async {
    _pulseTimer?.cancel();
    _watchRefreshPending = false;
    final id = _nodeId;
    _nodeId = null;
    try {
      if (id != null) {
        await gateway.closeNode(nodeId: id);
      }
    } finally {
      _detachWatchSub();
    }
  }

  @override
  void dispose() {
    _disposed = true;
    _pulseTimer?.cancel();
    _watchRefreshPending = false;
    unawaited(disposeNode());
    super.dispose();
  }
}
