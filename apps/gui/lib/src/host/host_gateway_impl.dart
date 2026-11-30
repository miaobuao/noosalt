import 'dart:async';
import 'dart:convert';

import 'package:flutter/foundation.dart';

import '../bridge/web_shell_service.dart';
import '../runtime/host_http_proxy.dart';
import '../runtime/host_rpc_dispatcher.dart';
import '../rust/api/dto.dart';
import '../state/workspace_controller.dart';
import 'trusted_host_gateway.dart';

/// Concrete trusted host implementation of [TrustedHostGateway].
///
/// Sits strictly inside `host/`: owns FRB `ClientGateway` calls,
/// `WorkspaceController` state, and trusted host security modal dispatch.
class HostGatewayImpl implements TrustedHostGateway, HostProcessTransportDelegate {
  final WorkspaceController controller;
  final BigInt nodeId;
  final HostUiDelegate uiDelegate;
  final void Function(int pid, String eventName, Map<String, Object?> payload)?
      onPushKernelEvent;

  late final HostRpcDispatcher _rpcDispatcher;
  final StreamController<Map<String, Object?>> _hostUpdatesCtrl =
      StreamController<Map<String, Object?>>.broadcast();
  final StreamController<List<HostSpaceSummary>> _spacesCtrl =
      StreamController<List<HostSpaceSummary>>.broadcast();
  final StreamController<int> _packagesCtrl = StreamController<int>.broadcast();
  final StreamController<bool> _hostModalCtrl =
      StreamController<bool>.broadcast();
  final StreamController<void> _sessionLockedCtrl =
      StreamController<void>.broadcast();
  final StreamController<Map<String, Object?>> _kernelWmEventsCtrl =
      StreamController<Map<String, Object?>>.broadcast();
  final StreamController<HostDerivedSpawnEvent> _derivedSpawnsCtrl =
      StreamController<HostDerivedSpawnEvent>.broadcast();
  final StreamController<HostProcessEvent> _processEventsCtrl =
      StreamController<HostProcessEvent>.broadcast();
  final StreamController<HostServiceDirectiveEvent> _serviceDirectivesCtrl =
      StreamController<HostServiceDirectiveEvent>.broadcast();

  Map<String, String> _tokens = const {};
  Map<String, Object?> _env = const {};
  bool _isDark = false;
  int _lastPackagesSeq = 0;
  int _lastSpaceSeq = 0;
  bool _lastModalActive = false;
  bool _disposed = false;
  VoidCallback? _unsubServiceEvents;
  VoidCallback? _unsubServiceDirectives;
  final Map<int, String> _domainByPid = <int, String>{};

  HostGatewayImpl({
    required this.controller,
    required this.nodeId,
    required this.uiDelegate,
    required bool useWebShell,
    this.onPushKernelEvent,
  }) {
    _rpcDispatcher = HostRpcDispatcher(
      controller: controller,
      nodeId: nodeId,
      space: controller.selectedSpace,
      uiDelegate: uiDelegate,
      transportDelegate: this,
      useWebShell: useWebShell,
    );
    _lastPackagesSeq = controller.packagesEventSeqForNode(nodeId);
    _lastSpaceSeq = controller.spaceEventSeqForNode(nodeId);
    controller.addListener(_onControllerChanged);
    controller.rootModalDepth.addListener(_onModalDepthChanged);
    _unsubServiceEvents = controller.addServiceEventListener(
      nodeId,
      (ev) => _rpcDispatcher.dispatchServiceEvent(ev),
    );
    _unsubServiceDirectives = controller.addServiceDirectiveListener(
      nodeId,
      _handleServiceDirective,
    );
  }

  void _handleServiceDirective(ServiceBusDirectiveDto dir) {
    if (_disposed) return;
    final kind = switch (dir.kind) {
      ServiceBusDirectiveKindDto.ensureProviderUnit => 'ensure_provider_unit',
      ServiceBusDirectiveKindDto.terminateIdleWorker => 'terminate_idle_worker',
    };
    final unitKind = switch (dir.unitKind) {
      UnitKindDto.surface => 'surface',
      UnitKindDto.service => 'service',
      UnitKindDto.oneshot => 'oneshot',
      null => null,
    };
    _serviceDirectivesCtrl.add(
      HostServiceDirectiveEvent(
        kind: kind,
        requestId: dir.requestId,
        contract: dir.contract,
        appId: dir.appId,
        sourceSpaceHex: dir.sourceSpaceHex,
        unitId: dir.unitId,
        unitKind: unitKind,
        targetSpaceHex: dir.targetSpaceHex,
        callerPid: dir.callerPid?.toInt(),
        callerIsGui: dir.callerIsGui ?? false,
        workerPid: dir.workerPid?.toInt(),
        reason: dir.reason,
      ),
    );
  }

  @visibleForTesting
  HostRpcDispatcher get rpcDispatcher => _rpcDispatcher;

  @override
  Map<String, String> get currentTokens => _tokens;

  @override
  Map<String, Object?> get currentEnv => _env;

  @override
  bool get isDark => _isDark;

  @override
  Stream<Map<String, Object?>> get hostUpdates => _hostUpdatesCtrl.stream;

  @override
  Stream<List<HostSpaceSummary>> get spacesUpdates => _spacesCtrl.stream;

  @override
  Stream<int> get packagesChanged => _packagesCtrl.stream;

  @override
  Stream<bool> get hostModalActiveStream => _hostModalCtrl.stream;

  @override
  Stream<void> get sessionLockedStream => _sessionLockedCtrl.stream;

  @override
  Stream<Map<String, Object?>> get kernelWmEvents => _kernelWmEventsCtrl.stream;

  @override
  Stream<HostDerivedSpawnEvent> get derivedChildSpawns =>
      _derivedSpawnsCtrl.stream;

  @override
  Stream<HostProcessEvent> get processEvents => _processEventsCtrl.stream;

  @override
  Stream<HostServiceDirectiveEvent> get serviceDirectives =>
      _serviceDirectivesCtrl.stream;

  void updateDesignState({
    required Map<String, String> tokens,
    required Map<String, Object?> env,
    required bool isDark,
  }) {
    _tokens = tokens;
    _env = env;
    _isDark = isDark;
    _rpcDispatcher.updateDesignState(tokens: tokens, env: env, isDark: isDark);
    if (!_disposed) {
      _hostUpdatesCtrl.add(<String, Object?>{'env': env, 'tokens': tokens});
    }
  }

  void notifyHostModalActive(bool active) {
    if (_disposed || _lastModalActive == active) return;
    _lastModalActive = active;
    _hostModalCtrl.add(active);
  }

  void notifySessionLocked() {
    if (!_disposed) {
      _sessionLockedCtrl.add(null);
    }
  }

  void _onModalDepthChanged() {
    notifyHostModalActive(controller.rootModalDepth.value > 0);
  }

  void _onControllerChanged() {
    if (_disposed) return;
    _rpcDispatcher.updateSpace(controller.selectedSpace);
    final pkgSeq = controller.packagesEventSeqForNode(nodeId);
    if (pkgSeq != _lastPackagesSeq) {
      _lastPackagesSeq = pkgSeq;
      _packagesCtrl.add(pkgSeq);
    }
    final spaceSeq = controller.spaceEventSeqForNode(nodeId);
    if (spaceSeq != _lastSpaceSeq) {
      _lastSpaceSeq = spaceSeq;
      _rpcDispatcher.broadcastSpaceChanged(spaceSeq);
    }
    _spacesCtrl.add(_mapSpaces(controller.spaces));
  }

  @visibleForTesting
  static HostSpaceSummary mapSpaceSummary(
    SpaceSummaryDto summary,
    DomainSyncProgressDto? progress,
  ) {
    final syncState = switch (progress?.phase) {
      DomainSyncPhaseDto.connecting ||
      DomainSyncPhaseDto.syncingMetadata ||
      DomainSyncPhaseDto.syncingBodies => 'syncing',
      DomainSyncPhaseDto.waitingPeer ||
      DomainSyncPhaseDto.waitingHost => 'offline',
      DomainSyncPhaseDto.idle || null =>
        summary.cryptoReady ? 'synced' : 'syncing',
    };
    return HostSpaceSummary(
      spaceHex: summary.spaceHex,
      name: summary.name,
      role: switch (summary.role) {
        MemberRoleDto.owner => 'Owner',
        MemberRoleDto.manager => 'Manager',
        MemberRoleDto.editor => 'Editor',
        MemberRoleDto.viewer || null => 'Viewer',
      },
      canWrite: summary.role != null && summary.role != MemberRoleDto.viewer,
      isPersonal: summary.isPersonal,
      memberCount: summary.memberCount.toInt(),
      syncState: syncState,
    );
  }

  List<HostSpaceSummary> _mapSpaces(List<SpaceSummaryDto> list) {
    final progressByDomain =
        controller.sessionForNode(nodeId)?.domainSyncProgress ??
        const <String, DomainSyncProgressDto>{};
    return [
      for (final s in list) mapSpaceSummary(s, progressByDomain[s.domainHex]),
    ];
  }

  HostLaunchedProcess _mapProcess(LaunchedProcessDto dto) {
    return HostLaunchedProcess(
      pid: dto.pid.toInt(),
      ppid: dto.ppid?.toInt(),
      appId: dto.appId,
      sourceSpaceHex: dto.sourceSpaceHex,
      name: dto.name,
      iconDataUrl: dto.iconDataUrl,
      scope: dto.scope == DomainKindDto.home ? 'home' : 'space',
      uiKit: dto.uiKit,
      launchType: switch (dto.launchType) {
        LaunchTypeDto.singleton => 'singleton',
        LaunchTypeDto.specified => 'specified',
        LaunchTypeDto.multiton => 'multiton',
      },
      treeHashHex: dto.treeHashHex,
      entryPath: dto.entryPath,
      entryHtml: dto.entryHtml,
      appFiles: [
        for (final f in dto.appFiles)
          HostAppBundleFile(path: f.path, mime: f.mime, bytes: f.bytes),
      ],
      mounts: [
        for (final m in dto.mounts)
          <String, Object?>{
            'mountPoint': m.mountPoint,
            'writable': !m.readonly,
            'source': m.source,
          },
      ],
      capabilities: List<String>.of(dto.capabilities),
      httpHosts: List<String>.of(dto.httpHosts),
    );
  }

  @override
  Future<Uint8List> readSysAsset(String path) =>
      controller.gateway.readSysAsset(path: path);

  @override
  Future<HostLaunchedProcess> spawnWorkbench({required bool safeMode}) async {
    final proc = await controller.gateway.procSpawnWorkbench(
      nodeId: nodeId,
      target: safeMode
          ? TargetKindDto.sessionRescue
          : TargetKindDto.sessionGraphical,
    );
    _rpcDispatcher.registerDesktop(proc);
    return _mapProcess(proc);
  }

  @override
  Future<Map<String, Object?>> sessionSnapshot({
    required int workbenchPid,
  }) async {
    final raw = await controller.gateway.procSessionSnapshotJson(
      nodeId: nodeId,
      workbenchPid: BigInt.from(workbenchPid),
    );
    final decoded = jsonDecode(raw);
    if (decoded is Map<String, dynamic>) {
      return decoded;
    }
    return const <String, Object?>{'wmSeq': 0, 'instances': <Object?>[]};
  }

  @override
  Future<HostLaunchedInstanceResult> spawnInstanceInDomain({
    required int workbenchPid,
    required String appId,
    String? domainHex,
    String? sourceSpaceHex,
  }) async {
    final res = await controller.gateway.procSpawnInstanceInDomain(
      nodeId: nodeId,
      workbenchPid: BigInt.from(workbenchPid),
      targetSpaceHex: domainHex,
      sourceSpaceHex: sourceSpaceHex,
      appId: appId,
      launchOrigin: LaunchOriginDto.launcher,
    );
    final eventMap = jsonDecode(res.eventJson) as Map<String, dynamic>;
    final instMap = eventMap['instance'] is Map
        ? Map<String, dynamic>.from(eventMap['instance'] as Map)
        : const <String, dynamic>{};
    final launched = res.launched;
    final instanceId =
        instMap['instanceId']?.toString() ??
        instMap['instance_id']?.toString() ??
        eventMap['instanceId']?.toString() ??
        eventMap['instance_id']?.toString() ??
        'inst-${launched?.pid ?? 0}';
    final surfaceId =
        instMap['surfaceId']?.toString() ??
        instMap['surface_id']?.toString() ??
        eventMap['surfaceId']?.toString() ??
        eventMap['surface_id']?.toString() ??
        'surf-$instanceId';
    final domainId =
        domainHex ??
        instMap['contextDomainHex']?.toString() ??
        eventMap['domainId']?.toString() ??
        eventMap['domain_id']?.toString() ??
        '';
    final procDto = launched;
    if (procDto != null) {
      _rpcDispatcher.registerChildProcess(
        procDto,
        domainHex: domainId.isNotEmpty ? domainId : null,
      );
      if (domainId.isNotEmpty) {
        _domainByPid[procDto.pid.toInt()] = domainId;
      }
    }
    final instDomainKind = instMap['domainKind']?.toString();
    return HostLaunchedInstanceResult(
      instanceId: instanceId,
      surfaceId: surfaceId,
      domainId: domainId,
      domainKind: procDto != null
          ? (procDto.scope == DomainKindDto.home ? 'home' : 'space')
          : (instDomainKind == 'home' || domainId.isEmpty ? 'home' : 'space'),
      reusedExisting: procDto == null,
      process: procDto != null ? _mapProcess(procDto) : null,
    );
  }

  @override
  Future<List<int>> closeInstance({
    required int workbenchPid,
    required String instanceId,
  }) async {
    final closedJson = await controller.gateway.procCloseInstance(
      nodeId: nodeId,
      workbenchPid: BigInt.from(workbenchPid),
      instanceId: instanceId,
    );
    final killed = <int>[];
    if (closedJson != null && closedJson.isNotEmpty) {
      try {
        final decoded = jsonDecode(closedJson);
        if (decoded is Map<String, dynamic>) {
          final rawPid = decoded['pid'];
          final pidInt = rawPid is num
              ? rawPid.toInt()
              : int.tryParse(rawPid?.toString() ?? '');
          if (pidInt != null) {
            killed.add(pidInt);
            _domainByPid.remove(pidInt);
            _rpcDispatcher.unregisterChildProcess(BigInt.from(pidInt));
          }
        }
      } catch (_) {}
    }
    return killed;
  }

  @override
  Future<List<int>> reportSurfaceCrashed({
    required int pid,
    required String reason,
  }) async {
    await controller.gateway.procReportSurfaceCrashed(
      nodeId: nodeId,
      pid: BigInt.from(pid),
    );
    return <int>[pid];
  }

  @override
  Future<List<HostSpaceSummary>> listSpacesForPid({required int pid}) async {
    final list = await controller.gateway.procListSpacesForPid(
      nodeId: nodeId,
      pid: BigInt.from(pid),
    );
    return _mapSpaces(list);
  }

  @override
  Future<List<Map<String, Object?>>> listInstalledInDomain({
    required int workbenchPid,
    required String domainHex,
  }) async {
    final list = await controller.gateway.procListInstalledInDomain(
      nodeId: nodeId,
      pid: BigInt.from(workbenchPid),
      targetSpaceHex: domainHex,
    );
    return [
      for (final p in list)
        <String, Object?>{
          'appId': p.appId,
          'sourceSpaceHex': p.sourceSpaceHex,
          'name': p.name,
          'version': p.version,
          'entry': p.entry,
          'iconDataUrl': p.iconDataUrl,
          'scope': p.scope == DomainKindDto.home ? 'home' : 'space',
          'description': p.description,
          'uiKit': p.uiKit,
          'launchType': switch (p.launchType) {
            LaunchTypeDto.singleton => 'singleton',
            LaunchTypeDto.specified => 'specified',
            LaunchTypeDto.multiton => 'multiton',
          },
          'sourcePath': p.sourcePath,
          'installStatus': switch (p.installStatus) {
            PackageInstallStatusDto.notInstalled => 'NotInstalled',
            PackageInstallStatusDto.installed => 'Installed',
            PackageInstallStatusDto.updateAvailable => 'UpdateAvailable',
          },
          'installedHashHex': p.installedHashHex,
          'sourceHashHex': p.sourceHashHex,
          'permissionSetHashHex': p.permissionSetHashHex,
          'httpHosts': p.httpHosts,
          'requestedMounts': const <Object?>[],
          'approvedMounts': const <Object?>[],
          'mountReasons': p.mountReasons,
          'requestedCapabilities': p.requestedCapabilities,
          'approvedCapabilities': p.approvedCapabilities,
          'capabilityReasons': p.capabilityReasons,
          'fileHandlers': const <Object?>[],
          'services': const <Object?>[],
          'provides': p.provides,
          'units': [
            for (final u in p.units)
              <String, Object?>{
                'id': u.id,
                'kind': switch (u.kind) {
                  UnitKindDto.surface => 'Surface',
                  UnitKindDto.service => 'Service',
                  UnitKindDto.oneshot => 'Oneshot',
                },
                'activation': switch (u.activation) {
                  UnitActivationDto.manual => 'Manual',
                  UnitActivationDto.onDemand => 'OnDemand',
                },
                'launchType': switch (u.launchType) {
                  LaunchTypeDto.singleton => 'singleton',
                  LaunchTypeDto.specified => 'specified',
                  LaunchTypeDto.multiton => 'multiton',
                },
                'exported': u.exported,
                'provides': u.provides,
              },
          ],
        },
    ];
  }

  @override
  Future<HostLaunchedProcess> spawnServiceUnit({
    required String appId,
    String? sourceSpaceHex,
    required String unitId,
    String? targetSpaceHex,
  }) async {
    final launched = await controller.procSpawnServiceUnit(
      appId: appId,
      sourceSpaceHex: sourceSpaceHex,
      unitId: unitId,
      targetSpaceHex: targetSpaceHex,
      nodeId: nodeId,
    );
    _rpcDispatcher.registerChildProcess(
      launched,
      domainHex: targetSpaceHex,
    );
    if (targetSpaceHex != null && targetSpaceHex.isNotEmpty) {
      _domainByPid[launched.pid.toInt()] = targetSpaceHex;
    }
    return _mapProcess(launched);
  }

  @override
  Future<void> reportProviderLaunchError({
    required String requestId,
    required String errorCode,
    required String message,
  }) async {
    await controller.srvReportProviderLaunchError(
      requestId: requestId,
      errorCode: parseClientErrorCodeWire(errorCode),
      message: message,
      nodeId: nodeId,
    );
  }

  @override
  Future<List<int>> killProcess({required int pid}) async {
    final killed = await controller.gateway.procKill(
      nodeId: nodeId,
      pid: BigInt.from(pid),
    );
    for (final k in killed) {
      _rpcDispatcher.unregisterChildProcess(k);
    }
    return [for (final k in killed) k.toInt()];
  }

  @override
  Future<Object?> dispatchKernelRpc({
    required int pid,
    required String method,
    required Map<String, dynamic> params,
    String? connectionId,
  }) => _rpcDispatcher.dispatch(
    BigInt.from(pid),
    method,
    params,
    connectionId: connectionId,
  );

  @override
  void notifyFocusedPid(int? pid) {
    _rpcDispatcher.syncFocusedPid(pid != null ? BigInt.from(pid) : null);
  }

  @override
  HostHttpTargetPolicy httpTargetPolicyForPid(int pid) =>
      (uri, {bool isRedirect = false}) => _rpcDispatcher.authorizeHttpTarget(
        BigInt.from(pid),
        uri,
        isRedirect: isRedirect,
      );

  @override
  ({String errorCode, String errorMessage}) encodeError(Object error) =>
      _rpcDispatcher.encodeRpcError(error);

  static final RegExp _spacesMountPathRe = RegExp(
    r'^/spaces/([0-9a-fA-F]{64})(?:/|$)',
  );

  static String? _extractSpaceHexFromPath(String? path) {
    if (path == null || path.isEmpty) return null;
    final m = _spacesMountPathRe.firstMatch(path);
    return m?.group(1)?.toLowerCase();
  }

  @override
  Future<LaunchDescriptor> onChildSpawned(
    LaunchedProcessDto launched, {
    OpenTargetDto? initialTarget,
    BigInt? callerPid,
  }) async {
    final targetSpaceHex = _extractSpaceHexFromPath(initialTarget?.displayPath);
    final resolvedDomainId =
        targetSpaceHex ??
        (callerPid != null ? _domainByPid[callerPid.toInt()] : null) ??
        controller.selectedSpace?.spaceHex ??
        (controller.spaces.isNotEmpty ? controller.spaces.first.spaceHex : '');
    if (resolvedDomainId.isNotEmpty) {
      _domainByPid[launched.pid.toInt()] = resolvedDomainId;
    }
    if (!_disposed) {
      _derivedSpawnsCtrl.add(
        HostDerivedSpawnEvent(
          process: _mapProcess(launched),
          pid: launched.pid.toInt(),
          domainId: resolvedDomainId,
          reusedExisting: false,
          callerPid: callerPid?.toInt(),
          launchTarget: initialTarget != null
              ? _rpcDispatcher.openTargetToMap(initialTarget)
              : null,
        ),
      );
    }
    return const LaunchNone();
  }

  @override
  Future<void> onProcessKilled(BigInt pid) async {
    _domainByPid.remove(pid.toInt());
    _rpcDispatcher.unregisterChildProcess(pid);
  }

  @override
  void pushEvent(BigInt pid, String eventName, Map<String, Object?> payload) {
    if (!_disposed) {
      if (eventName == 'wm-event') {
        final inner = payload['payload'];
        if (inner is Map &&
            inner['kind'] == 'window-opened' &&
            inner['reusedExisting'] == true) {
          final procMap = inner['process'];
          final targetMap = inner['target'];
          final reusedPid = procMap is Map ? (procMap['pid'] as num?)?.toInt() : null;
          if (reusedPid != null) {
            final targetDisplayPath = targetMap is Map
                ? targetMap['displayPath']?.toString()
                : null;
            final domainId =
                _extractSpaceHexFromPath(targetDisplayPath) ??
                _domainByPid[reusedPid] ??
                controller.selectedSpace?.spaceHex ??
                (controller.spaces.isNotEmpty
                    ? controller.spaces.first.spaceHex
                    : '');
            if (domainId.isNotEmpty) {
              _domainByPid[reusedPid] = domainId;
            }
            _derivedSpawnsCtrl.add(
              HostDerivedSpawnEvent(
                process: null,
                pid: reusedPid,
                domainId: domainId,
                reusedExisting: true,
                callerPid: (inner['callerPid'] as num?)?.toInt(),
                launchTarget: targetMap is Map
                    ? Map<String, Object?>.from(targetMap)
                    : null,
              ),
            );
          }
        }
      }
      _processEventsCtrl.add(
        HostProcessEvent(
          pid: pid.toInt(),
          eventName: eventName,
          payload: payload,
        ),
      );
    }
    onPushKernelEvent?.call(pid.toInt(), eventName, payload);
  }

  Future<void> dispose() async {
    if (_disposed) return;
    _disposed = true;
    _unsubServiceEvents?.call();
    _unsubServiceDirectives?.call();
    controller.removeListener(_onControllerChanged);
    controller.rootModalDepth.removeListener(_onModalDepthChanged);
    await _rpcDispatcher.dispose();
    await _hostUpdatesCtrl.close();
    await _spacesCtrl.close();
    await _packagesCtrl.close();
    await _hostModalCtrl.close();
    await _sessionLockedCtrl.close();
    await _kernelWmEventsCtrl.close();
    await _derivedSpawnsCtrl.close();
    await _processEventsCtrl.close();
    await _serviceDirectivesCtrl.close();
  }
}
