import 'dart:async';

import '../host/trusted_host_gateway.dart';
import 'compositor_state.dart';
import 'surface_frame_spec.dart';
import 'worker_pool_runtime.dart';

const String _capWm = 'srv:connect:kernel.wm@1';
const String _capSpacesRead = 'srv:connect:kernel.spaces.read@1';
const String _capMediaMicrophone = 'io:media:microphone';
const String _capHostAssetRead = 'srv:connect:kernel.host.assets.read@1';
const String _capHostAssetWrite = 'srv:connect:kernel.host.assets.write@1';

/// Platform-agnostic Stage transport hooks implemented by
/// `compositor_stage_io.dart` (single native WebView + per-PID loopback origins)
/// and `compositor_stage_web.dart` (flat opaque `srcdoc` iframes + upward MessageChannel).
abstract interface class CompositorStageBackend implements WorkerPoolBackend {
  Future<void> mountSurface({
    required String surfaceId,
    required HostLaunchedProcess process,
    required bool isWorkbench,
    Map<String, Object?>? launchTarget,
  });

  Future<void> unmountSurface({
    required String surfaceId,
    required int pid,
  });

  void applyFrame({
    required String shellLayer,
    required List<Map<String, Object?>> surfaces,
    required String? focusTarget,
    String? seatTarget,
  });

  void focusSurface(String target);

  void pushProcessEvent(int pid, String eventName, Map<String, Object?> payload);

  void updateDesignTokens(Map<String, String> tokens, {required bool isDark});

  void registerInterceptedShortcuts(List<Map<String, Object?>> shortcuts);

  Future<Map<String, Object?>> startAudioCapture({required int pid});

  Future<Map<String, Object?>?> stopAudioCapture({required int pid});

  Future<void> cancelAudioCapture({required int pid});
}

/// Pure compositor error carrying an explicit SDK error code (e.g. `StaleFocusGrant`).
class CompositorRpcError implements Exception {
  final String code;
  final String message;

  const CompositorRpcError(this.code, this.message);

  @override
  String toString() => '$code: $message';
}

class _WindowMeta {
  final String? title;
  final String? subtitle;
  final bool dirty;

  const _WindowMeta({this.title, this.subtitle, this.dirty = false});

  @override
  bool operator ==(Object other) =>
      other is _WindowMeta &&
      other.title == title &&
      other.subtitle == subtitle &&
      other.dirty == dirty;

  @override
  int get hashCode => Object.hash(title, subtitle, dirty);
}

/// Platform-agnostic compositor control-plane orchestrator.
///
/// Enforces strict layering:
/// - Never imports `rust/` or `host/` UI widgets
/// - Owns `CompositorStateMachine` (`controlEpoch`, `Seat`, `FocusGrant`,
///   `overlaySession`, two-level Back arbitration, 30s crash-loop breaker)
/// - Handles `compositor.*`, `wm.*`, `spaces.*`, `lifecycle.*`, `nav.*`,
///   `host.openSecurityAction`, and relays runtime RPCs to `TrustedHostGateway`.
class CompositorController {
  final TrustedHostGateway gateway;
  final CompositorStageBackend backend;
  final CompositorStateMachine state = CompositorStateMachine();
  late final WorkerPoolRuntime workerPool = WorkerPoolRuntime(
    backend: backend,
    onWorkerTerminated: (pid, _) {
      _processesByPid.remove(pid);
      unawaited(gateway.killProcess(pid: pid).catchError((_) => const <int>[]));
    },
  );
  final void Function(bool safeMode)? onSafeModeChanged;

  static const Set<String> _foregroundHostOpMethods = <String>{
    'host.openSecurityAction',
    'pkg.installFromSource',
    'portal.pick',
    'permissions.request',
    'permissions.setByHost',
    'sys.saveAs',
    'sys.beginSaveAs',
    'sys.open',
    'sys.setHostAsset',
    'members.createInvite',
    'members.revokeGrant',
    'members.setRole',
    'members.removeMember',
    'members.transferOwnership',
  };

  static const Set<String> _modalHostOpMethods = <String>{
    'host.openSecurityAction',
    'pkg.installFromSource',
    'portal.pick',
    'permissions.request',
    'permissions.setByHost',
    'sys.saveAs',
    'sys.beginSaveAs',
    'sys.setHostAsset',
    'members.createInvite',
    'members.revokeGrant',
    'members.setRole',
    'members.removeMember',
    'members.transferOwnership',
  };

  HostLaunchedProcess? _workbenchProc;
  bool _safeMode = false;
  bool _disposed = false;
  int? _activeHostOpPid;
  String? _activeHostOpMethod;

  final Map<int, HostLaunchedProcess> _processesByPid = <int, HostLaunchedProcess>{};
  final Map<int, String> _surfaceIdByPid = <int, String>{};
  final Map<String, int> _pidBySurfaceId = <String, int>{};
  final Map<String, String> _instanceIdBySurfaceId = <String, String>{};
  final Map<String, String> _surfaceIdByInstanceId = <String, String>{};
  final Map<String, String> _domainIdBySurfaceId = <String, String>{};
  final Map<String, HostSpaceSummary> _spacesByHex =
      <String, HostSpaceSummary>{};
  final Map<String, Map<String, Object?>> _initialTargetBySurfaceId =
      <String, Map<String, Object?>>{};
  final Map<String, _WindowMeta> _windowMetaBySurfaceId = <String, _WindowMeta>{};

  double _viewportWidth = 1280;
  double _viewportHeight = 800;
  int _wmSeq = 0;
  String? _lastSpacesWireJson;

  final List<StreamSubscription<dynamic>> _subs = <StreamSubscription<dynamic>>[];

  CompositorController({
    required this.gateway,
    required this.backend,
    bool initialSafeMode = false,
    this.onSafeModeChanged,
  }) : _safeMode = initialSafeMode;

  bool get safeMode => _safeMode;
  int? get workbenchPid => _workbenchProc?.pid;

  void _updateSpacesCache(List<HostSpaceSummary> spaces) {
    _spacesByHex
      ..clear()
      ..addEntries(
        spaces.map((s) => MapEntry(s.spaceHex.toLowerCase(), s)),
      );
  }

  void _broadcastEnvUpdate() {
    if (_disposed) return;
    final rawEnv = gateway.currentEnv;
    final tokens = gateway.currentTokens;
    for (final entry in _processesByPid.entries) {
      final pid = entry.key;
      final proc = entry.value;
      final surfaceId = _surfaceIdByPid[pid];
      backend.pushProcessEvent(pid, 'host-update', <String, Object?>{
        'meta': <String, Object?>{
          'tokens': tokens,
          'env': _envForSurface(surfaceId, rawEnv, proc: proc),
        },
      });
    }
  }

  static Set<String> _mountedSpaceHexes(HostLaunchedProcess? proc) {
    if (proc == null) return const <String>{};
    final out = <String>{};
    for (final m in proc.mounts) {
      final src = m['source']?.toString() ?? '';
      if (src.startsWith('space:')) {
        final rest = src.substring('space:'.length);
        final sep = rest.indexOf(':');
        final hex = (sep == -1 ? rest : rest.substring(0, sep)).toLowerCase();
        if (hex.isNotEmpty) out.add(hex);
      }
    }
    return out;
  }

  Map<String, Object?> _envForSurface(
    String? surfaceId,
    Map<String, Object?> baseEnv, {
    HostLaunchedProcess? proc,
  }) {
    final hasSpacesRead = proc != null && proc.capabilities.contains(_capSpacesRead);
    final hasAssetRead = proc != null &&
        (proc.capabilities.contains(_capHostAssetRead) ||
            proc.capabilities.contains(_capHostAssetWrite));
    final mountedSpaces = _mountedSpaceHexes(proc);
    final domainId = surfaceId != null ? _domainIdBySurfaceId[surfaceId] : null;
    final lowerDomain = domainId?.toLowerCase();
    final next = Map<String, Object?>.of(baseEnv);

    if (!hasAssetRead) {
      next.remove('hostAssets');
    }

    // Enforce `sys:spaces:read` capability boundary on `env.availableSpaces`:
    // processes lacking the capability may only see summaries for spaces already mounted
    // in their VFS namespace (or their own bound context domain), never unrelated Spaces.
    if (!hasSpacesRead) {
      final rawSpaces = baseEnv['availableSpaces'];
      if (rawSpaces is List) {
        next['availableSpaces'] = <Object?>[
          for (final item in rawSpaces)
            if (item is Map &&
                (mountedSpaces.contains(
                      item['spaceHex']?.toString().toLowerCase() ?? '',
                    ) ||
                    (lowerDomain != null &&
                        lowerDomain.isNotEmpty &&
                        item['spaceHex']?.toString().toLowerCase() ==
                            lowerDomain)))
              item,
        ];
      } else {
        next['availableSpaces'] = const <Object?>[];
      }
    }

    if (domainId == null || domainId.isEmpty) {
      if (!hasSpacesRead) {
        final active = next['activeSpace'];
        final activeHex = active is Map
            ? (active['spaceHex']?.toString().toLowerCase() ?? '')
            : '';
        if (activeHex.isNotEmpty && !mountedSpaces.contains(activeHex)) {
          next['activeSpace'] = null;
          next['spaceHex'] = '';
          next['spaceName'] = '';
          next['spaceRole'] = 'Viewer';
          next['canWriteSpace'] = false;
          next['isPersonalSpace'] = false;
        }
      }
      return next;
    }
    next['spaceHex'] = domainId;
    final knownSpace = _spacesByHex[lowerDomain!];
    if (knownSpace != null) {
      final encoded = <String, Object?>{
        'spaceHex': knownSpace.spaceHex,
        'name': knownSpace.name,
        'role': knownSpace.role,
        'canWrite': knownSpace.canWrite,
        'isPersonal': knownSpace.isPersonal,
      };
      next['spaceName'] = knownSpace.name;
      next['spaceRole'] = knownSpace.role;
      next['canWriteSpace'] = knownSpace.canWrite;
      next['isPersonalSpace'] = knownSpace.isPersonal;
      next['activeSpace'] = encoded;
      return next;
    }
    final activeSpace = baseEnv['activeSpace'];
    if (activeSpace is Map &&
        activeSpace['spaceHex']?.toString().toLowerCase() == lowerDomain) {
      next['spaceName'] = activeSpace['name'];
      next['spaceRole'] = activeSpace['role'];
      next['canWriteSpace'] = activeSpace['canWrite'];
      next['isPersonalSpace'] = activeSpace['isPersonal'];
      next['activeSpace'] = activeSpace;
      return next;
    }
    final rawSpaces = baseEnv['availableSpaces'];
    if (rawSpaces is List) {
      for (final item in rawSpaces) {
        if (item is Map &&
            item['spaceHex']?.toString().toLowerCase() == lowerDomain) {
          next['spaceName'] = item['name'];
          next['spaceRole'] = item['role'];
          next['canWriteSpace'] = item['canWrite'];
          next['isPersonalSpace'] = item['isPersonal'];
          next['activeSpace'] = item;
          return next;
        }
      }
    }
    next['spaceName'] = '';
    next['spaceRole'] = 'Viewer';
    next['canWriteSpace'] = false;
    next['isPersonalSpace'] = false;
    next['activeSpace'] = null;
    return next;
  }

  Map<String, Object?> buildSessionMeta(
    HostLaunchedProcess proc, {
    Map<String, Object?>? launchTarget,
  }) {
    final surfaceId = _surfaceIdByPid[proc.pid];
    final target =
        launchTarget ?? (surfaceId != null ? _initialTargetBySurfaceId[surfaceId] : null);
    return <String, Object?>{
      'abiVersion': 1,
      'pid': proc.pid,
      'ppid': proc.ppid,
      'appId': proc.appId,
      'sourceSpaceHex': proc.sourceSpaceHex,
      'name': proc.name,
      'iconDataUrl': proc.iconDataUrl,
      'kind': 'Gui',
      'mounts': proc.mounts,
      'capabilities': proc.capabilities,
      'launchTarget': ?target,
      'env': _envForSurface(surfaceId, gateway.currentEnv, proc: proc),
      'tokens': gateway.currentTokens,
    };
  }

  Map<String, Object?> currentViewportWire() {
    final formFactor = _viewportWidth < 680
        ? 'mobile'
        : (_viewportWidth < 1024 ? 'tablet' : 'desktop');
    return <String, Object?>{
      'width': _viewportWidth.round(),
      'height': _viewportHeight.round(),
      'safeArea': const <String, int>{
        'top': 0,
        'right': 0,
        'bottom': 0,
        'left': 0,
      },
      'formFactor': formFactor,
      'viewportRevision': state.viewportRevision,
      'controlEpoch': state.controlEpoch,
    };
  }

  Future<void> start({bool? safeMode}) async {
    if (_disposed) return;
    if (safeMode != null) {
      _safeMode = safeMode;
    }
    _bindGatewayStreams();
    await _spawnAndMountWorkbench();
  }

  void _bindGatewayStreams() {
    if (_subs.isNotEmpty) return;
    _subs.add(
      gateway.hostUpdates.listen((meta) {
        if (_disposed) return;
        backend.updateDesignTokens(gateway.currentTokens, isDark: gateway.isDark);
        final rawEnv = meta['env'];
        for (final entry in _processesByPid.entries) {
          final pid = entry.key;
          final proc = entry.value;
          final surfaceId = _surfaceIdByPid[pid];
          final perSurfaceMeta = rawEnv is Map<String, Object?>
              ? <String, Object?>{
                  ...meta,
                  'env': _envForSurface(surfaceId, rawEnv, proc: proc),
                }
              : meta;
          backend.pushProcessEvent(pid, 'host-update', <String, Object?>{
            'meta': perSurfaceMeta,
          });
        }
      }),
    );
    _subs.add(
      gateway.spacesUpdates.listen((spaces) {
        if (_disposed) return;
        _updateSpacesCache(spaces);
        final wireSpaces = [for (final s in spaces) s.toWireMap()];
        final sig = wireSpaces.toString();
        if (sig == _lastSpacesWireJson) return;
        _lastSpacesWireJson = sig;
        for (final entry in _processesByPid.entries) {
          final proc = entry.value;
          if (proc.capabilities.contains(_capSpacesRead)) {
            backend.pushProcessEvent(entry.key, 'spaces-changed', <String, Object?>{
              'spaces': wireSpaces,
            });
          }
        }
        _broadcastEnvUpdate();
      }),
    );
    _subs.add(
      gateway.packagesChanged.listen((seq) {
        if (_disposed) return;
        for (final pid in _processesByPid.keys) {
          backend.pushProcessEvent(pid, 'packages-changed', <String, Object?>{
            'seq': seq,
          });
        }
      }),
    );
    _subs.add(
      gateway.hostModalActiveStream.listen((active) {
        if (_disposed) return;
        if (active) {
          final ended = state.overlaySession != null
              ? state.terminateOverlayExternally(OverlayEndReason.hostModal)
              : null;
          if (ended == null) {
            state.enterHostModal();
          } else {
            _pushOverlayEnded(ended);
          }
          backend.focusSurface(CompositorStateMachine.seatHost);
          _pushSeatFocusChanged();
        } else {
          final restored = state.exitHostModal();
          backend.focusSurface(restored);
          _pushSeatFocusChanged();
        }
      }),
    );
    _subs.add(
      gateway.sessionLockedStream.listen((_) {
        if (_disposed) return;
        final ended = state.onLockOrAccountSwitch();
        if (ended != null) {
          _pushOverlayEnded(ended);
        }
        backend.focusSurface(CompositorStateMachine.seatHost);
        _pushSeatFocusChanged();
      }),
    );
    _subs.add(
      gateway.kernelWmEvents.listen((ev) {
        if (_disposed) return;
        final wb = _workbenchProc;
        if (wb == null) return;
        backend.pushProcessEvent(wb.pid, 'wm-instance-event', <String, Object?>{
          'payload': ev,
        });
      }),
    );
    _subs.add(
      gateway.derivedChildSpawns.listen((ev) {
        if (_disposed) return;
        unawaited(_handleDerivedChildSpawn(ev));
      }),
    );
    _subs.add(
      gateway.processEvents.listen((ev) {
        if (_disposed) return;
        if (workerPool.slotForPid(ev.pid) != null) {
          if (ev.eventName == 'srv-event') {
            final data = ev.payload['data'];
            if (data is Map) {
              final kind = data['kind']?.toString();
              if (kind == 'srv.call') {
                workerPool.beginCall(ev.pid);
              } else if (kind == 'srv.cancel') {
                workerPool.endCall(ev.pid);
              }
            }
          }
          backend.pushWorkerEvent(ev.pid, ev.eventName, ev.payload);
          return;
        }
        backend.pushProcessEvent(ev.pid, ev.eventName, ev.payload);
      }),
    );
    _subs.add(
      gateway.serviceDirectives.listen((dir) {
        if (_disposed) return;
        unawaited(_handleServiceDirective(dir));
      }),
    );
  }

  Future<void> _handleServiceDirective(HostServiceDirectiveEvent dir) async {
    if (_disposed) return;
    if (dir.kind == 'terminate_idle_worker') {
      final pid = dir.workerPid;
      if (pid != null) {
        await workerPool.terminateWorker(
          pid,
          reason: dir.reason ?? 'kernel_terminate_directive',
        );
      }
      return;
    }
    if (dir.kind != 'ensure_provider_unit') return;
    final requestId = dir.requestId ?? '';
    final appId = dir.appId ?? '';
    final unitId = dir.unitId ?? '';
    final unitKind = dir.unitKind ?? 'service';
    if (requestId.isEmpty || appId.isEmpty || unitId.isEmpty) return;

    if (unitKind == 'surface') {
      final callerPid = dir.callerPid;
      final wb = _workbenchProc;
      final callerTarget = callerPid == null
          ? null
          : (callerPid == wb?.pid
              ? CompositorStateMachine.seatWm
              : _surfaceIdByPid[callerPid]);
      if (!dir.callerIsGui ||
          wb == null ||
          callerTarget == null ||
          !state.canInitiateHostOperation(callerTarget)) {
        await gateway.reportProviderLaunchError(
          requestId: requestId,
          errorCode: 'PermissionDenied',
          message: 'foreground focus is required to activate surface provider',
        );
        return;
      }
      try {
        final res = await gateway.spawnInstanceInDomain(
          workbenchPid: wb.pid,
          appId: appId,
          domainHex: dir.targetSpaceHex,
          sourceSpaceHex: dir.sourceSpaceHex,
        );
        final proc = res.process;
        if (proc != null) {
          _processesByPid[proc.pid] = proc;
          _surfaceIdByPid[proc.pid] = res.surfaceId;
          _pidBySurfaceId[res.surfaceId] = proc.pid;
          _instanceIdBySurfaceId[res.surfaceId] = res.instanceId;
          _surfaceIdByInstanceId[res.instanceId] = res.surfaceId;
          _domainIdBySurfaceId[res.surfaceId] = res.domainId;
          state.registerSurface(
            res.surfaceId,
            state: SurfaceLifecycleState.running,
          );
          await backend.mountSurface(
            surfaceId: res.surfaceId,
            process: proc,
            isWorkbench: false,
          );
        }
      } catch (err) {
        final encoded = gateway.encodeError(err);
        await gateway.reportProviderLaunchError(
          requestId: requestId,
          errorCode: encoded.errorCode,
          message: encoded.errorMessage,
        );
      }
      return;
    }

    // Headless `service` or `oneshot` worker unit -> isolated WorkerPoolRuntime.
    HostLaunchedProcess? spawned;
    try {
      spawned = await gateway.spawnServiceUnit(
        appId: appId,
        sourceSpaceHex: dir.sourceSpaceHex,
        unitId: unitId,
        targetSpaceHex: dir.targetSpaceHex,
      );
      _processesByPid[spawned.pid] = spawned;
      await workerPool.spawnWorker(
        process: spawned,
        domainKey: (dir.targetSpaceHex != null && dir.targetSpaceHex!.isNotEmpty)
            ? dir.targetSpaceHex!.toLowerCase()
            : 'home',
        kind: unitKind == 'oneshot'
            ? HeadlessWorkerKind.oneshot
            : HeadlessWorkerKind.service,
        unitId: unitId,
      );
    } on WorkerPoolExhaustedException catch (err) {
      if (spawned != null) {
        _processesByPid.remove(spawned.pid);
        unawaited(
          gateway.killProcess(pid: spawned.pid).catchError((_) => const <int>[]),
        );
      }
      await gateway.reportProviderLaunchError(
        requestId: requestId,
        errorCode: 'ResourceExhausted',
        message: err.message,
      );
    } catch (err) {
      if (spawned != null) {
        _processesByPid.remove(spawned.pid);
        unawaited(
          gateway.killProcess(pid: spawned.pid).catchError((_) => const <int>[]),
        );
      }
      final encoded = gateway.encodeError(err);
      await gateway.reportProviderLaunchError(
        requestId: requestId,
        errorCode: encoded.errorCode,
        message: encoded.errorMessage,
      );
    }
  }

  Future<void> _handleDerivedChildSpawn(HostDerivedSpawnEvent ev) async {
    if (_disposed) return;
    final proc = ev.process ?? _processesByPid[ev.pid];
    if (proc == null) return;
    final existingSid = _surfaceIdByPid[proc.pid];
    final surfaceId = existingSid ?? 'surf-pid-${proc.pid}';
    final instanceId = _instanceIdBySurfaceId[surfaceId] ?? 'inst-pid-${proc.pid}';
    final isNew = existingSid == null && !ev.reusedExisting;

    _processesByPid[proc.pid] = proc;
    _surfaceIdByPid[proc.pid] = surfaceId;
    _pidBySurfaceId[surfaceId] = proc.pid;
    _instanceIdBySurfaceId[surfaceId] = instanceId;
    _surfaceIdByInstanceId[instanceId] = surfaceId;
    if (ev.domainId.isNotEmpty) {
      _domainIdBySurfaceId[surfaceId] = ev.domainId;
    }
    if (ev.launchTarget != null) {
      _initialTargetBySurfaceId[surfaceId] = ev.launchTarget!;
      _windowMetaBySurfaceId.remove(surfaceId);
    }
    state.registerSurface(surfaceId, state: SurfaceLifecycleState.running);

    if (isNew) {
      await backend.mountSurface(
        surfaceId: surfaceId,
        process: proc,
        isWorkbench: false,
        launchTarget: ev.launchTarget,
      );
    }

    final wb = _workbenchProc;
    if (wb == null || _disposed) return;
    final grant = state.issueTargetedGrant(
      surfaceId,
      nowMs: DateTime.now().millisecondsSinceEpoch,
    );
    _wmSeq += 1;
    final domainId = ev.domainId;
    final sourceSurfaceId =
        ev.callerPid != null ? _surfaceIdByPid[ev.callerPid!] : null;
    backend.pushProcessEvent(wb.pid, 'wm-instance-event', <String, Object?>{
      'payload': <String, Object?>{
        'kind': isNew ? 'instance_created' : 'instance_updated',
        'seq': _wmSeq,
        'grantId': grant.id,
        'controlEpoch': state.controlEpoch,
        'instance': <String, Object?>{
          'instanceId': instanceId,
          'surfaceId': surfaceId,
          'domainId': domainId,
          'domainKind': proc.scope == 'home' ? 'home' : 'space',
          'appId': proc.appId,
          'sourceSpaceHex': proc.sourceSpaceHex,
          'unitId': 'main',
          'name': proc.name,
          'iconDataUrl': proc.iconDataUrl,
          'launchType': proc.launchType,
          'role': 'window',
          'lifecycle': <String, Object?>{'state': 'Running', 'pid': proc.pid},
          'activeTarget': ev.launchTarget,
          'windowTitle': _windowMetaBySurfaceId[surfaceId]?.title,
          'windowSubtitle': _windowMetaBySurfaceId[surfaceId]?.subtitle,
          'windowDirty': _windowMetaBySurfaceId[surfaceId]?.dirty ?? false,
          'launchOrigin': <String, Object?>{
            'kind': 'derived_open',
            'sourceSurfaceId': ?sourceSurfaceId,
          },
        },
      },
    });
  }

  Future<void> _spawnAndMountWorkbench() async {
    final prevWb = _workbenchProc;
    if (prevWb != null) {
      await backend.unmountSurface(
        surfaceId: CompositorStateMachine.seatWm,
        pid: prevWb.pid,
      );
      _processesByPid.remove(prevWb.pid);
      _surfaceIdByPid.remove(prevWb.pid);
      _pidBySurfaceId.remove(CompositorStateMachine.seatWm);
    }

    final proc = await gateway.spawnWorkbench(safeMode: _safeMode);
    if (_disposed) return;
    try {
      _updateSpacesCache(await gateway.listSpacesForPid(pid: proc.pid));
    } catch (_) {}
    if (_disposed) return;
    _workbenchProc = proc;
    _processesByPid[proc.pid] = proc;
    _surfaceIdByPid[proc.pid] = CompositorStateMachine.seatWm;
    _pidBySurfaceId[CompositorStateMachine.seatWm] = proc.pid;
    state.activateNewWm();

    await backend.mountSurface(
      surfaceId: CompositorStateMachine.seatWm,
      process: proc,
      isWorkbench: true,
    );
    _pushViewportChanged();
    _pushSeatFocusChanged();
  }

  Future<void> setSafeMode(bool enabled) async {
    if (_safeMode == enabled) return;
    _safeMode = enabled;
    onSafeModeChanged?.call(enabled);
    await _spawnAndMountWorkbench();
  }

  void handleViewportResized(double width, double height) {
    if (_disposed) return;
    if ((width - _viewportWidth).abs() < 1 &&
        (height - _viewportHeight).abs() < 1) {
      return;
    }
    _viewportWidth = width > 0 ? width : 1;
    _viewportHeight = height > 0 ? height : 1;
    state.bumpViewportRevision();
    _pushViewportChanged();
  }

  void handleSurfaceInteracted(String surfaceId) {
    if (_disposed) return;
    if (!state.observeExternalFocus(surfaceId)) return;
    final wb = _workbenchProc;
    if (wb == null) return;
    if (surfaceId != CompositorStateMachine.seatWm) {
      final grant = state.issueTargetedGrant(
        surfaceId,
        nowMs: DateTime.now().millisecondsSinceEpoch,
      );
      backend.pushProcessEvent(wb.pid, 'compositor-event', <String, Object?>{
        'payload': <String, Object?>{
          'kind': 'surface_interacted',
          'surfaceId': surfaceId,
          'grantId': grant.id,
          'controlEpoch': state.controlEpoch,
          'seatInteractionEpoch': state.seatInteractionEpoch,
        },
      });
    }
    _pushSeatFocusChanged();
  }

  Future<void> handleContainerViolation({
    required String surfaceId,
    required int pid,
    required String reason,
  }) async {
    if (_disposed) return;
    await backend.unmountSurface(surfaceId: surfaceId, pid: pid);
    _processesByPid.remove(pid);
    _surfaceIdByPid.remove(pid);
    if (_pidBySurfaceId[surfaceId] == pid) {
      _pidBySurfaceId.remove(surfaceId);
    }
    _domainIdBySurfaceId.remove(surfaceId);

    if (surfaceId == CompositorStateMachine.seatWm) {
      final tripped = state.recordWmCrash(
        DateTime.now().millisecondsSinceEpoch,
      );
      try {
        await gateway.reportSurfaceCrashed(pid: pid, reason: reason);
      } catch (_) {}
      if (tripped && !_safeMode) {
        _safeMode = true;
        onSafeModeChanged?.call(true);
      }
      await _spawnAndMountWorkbench();
      return;
    }

    final instanceId = _instanceIdBySurfaceId.remove(surfaceId);
    if (instanceId != null) {
      _surfaceIdByInstanceId.remove(instanceId);
    }
    try {
      await gateway.reportSurfaceCrashed(pid: pid, reason: reason);
    } catch (_) {
      try {
        await gateway.killProcess(pid: pid);
      } catch (_) {}
    }

    final closedRes = state.onInstanceClosed(surfaceId);
    if (closedRes.clearedDomFocus && closedRes.newSeatTarget != null) {
      backend.focusSurface(closedRes.newSeatTarget!);
    }

    final wb = _workbenchProc;
    if (wb != null) {
      backend.pushProcessEvent(wb.pid, 'compositor-event', <String, Object?>{
        'payload': <String, Object?>{
          'kind': 'surface_crashed',
          'surfaceId': surfaceId,
          'instanceId': instanceId,
          'pid': pid,
          'reason': reason,
          'crashLoopTripped': false,
        },
      });
    }
    _pushSeatFocusChanged();
  }

  void handleNativeKeyIntercepted(Map<String, dynamic> event) {
    if (_disposed || state.hostModalActive) return;
    final key = (event['key']?.toString() ?? '').toLowerCase();
    final shortcutId = event['shortcutId']?.toString();
    final isEscape = key == 'escape' || shortcutId == 'escape';

    if (isEscape && state.overlaySession != null) {
      final ended = state.terminateOverlayExternally(OverlayEndReason.escape);
      if (ended != null) {
        _pushOverlayEnded(ended);
        if (ended.applyDomFocus) {
          backend.focusSurface(ended.seatTarget);
        }
        _pushSeatFocusChanged();
      }
      return;
    }

    final wb = _workbenchProc;
    if (wb == null) return;
    if (shortcutId != null && shortcutId.isNotEmpty) {
      final grant = state.issueWmInteractiveGrant(
        nowMs: DateTime.now().millisecondsSinceEpoch,
      );
      backend.pushProcessEvent(wb.pid, 'compositor-event', <String, Object?>{
        'payload': <String, Object?>{
          'kind': 'shortcut_triggered',
          'shortcutId': shortcutId,
          'grantId': grant.id,
          'controlEpoch': state.controlEpoch,
        },
      });
    }
  }

  /// Two-level vertical back arbitration: Focused App -> Workbench -> OS.
  bool handleSystemBack() {
    if (_disposed || state.hostModalActive) return false;
    if (state.overlaySession != null) {
      final ended = state.terminateOverlayExternally(OverlayEndReason.escape);
      if (ended != null) {
        _pushOverlayEnded(ended);
        if (ended.applyDomFocus) {
          backend.focusSurface(ended.seatTarget);
        }
        _pushSeatFocusChanged();
        return true;
      }
    }
    final target = state.arbitrateSystemBack();
    switch (target) {
      case BackDispatchTarget.focusedApp:
        final pid = _pidBySurfaceId[state.seatTarget];
        if (pid != null) {
          backend.pushProcessEvent(pid, 'nav-back', const <String, Object?>{});
          return true;
        }
        return false;
      case BackDispatchTarget.wm:
        final wb = _workbenchProc;
        if (wb == null) return false;
        final grant = state.issueWmInteractiveGrant(
          nowMs: DateTime.now().millisecondsSinceEpoch,
        );
        backend.pushProcessEvent(wb.pid, 'compositor-event', <String, Object?>{
          'payload': <String, Object?>{
            'kind': 'system_back_triggered',
            'grantId': grant.id,
            'controlEpoch': state.controlEpoch,
          },
        });
        return true;
      case BackDispatchTarget.systemOs:
        return false;
    }
  }

  Future<Object?> dispatchRpc(
    int callerPid,
    String method,
    Map<String, dynamic> params, {
    String? connectionId,
  }) async {
    if (_disposed) {
      throw const CompositorRpcError('SessionInvalidated', 'compositor disposed');
    }
    final proc = _processesByPid[callerPid];
    if (proc == null) {
      throw const CompositorRpcError('SessionInvalidated', 'unknown process');
    }

    switch (method) {
      case 'compositor.getViewport':
        _ensureWorkbenchCapability(callerPid, _capWm);
        return currentViewportWire();

      case 'compositor.commitFrame':
        _ensureWorkbenchCapability(callerPid, _capWm);
        return _handleCommitFrame(params);

      case 'compositor.registerGlobalShortcuts':
        _ensureWorkbenchCapability(callerPid, _capWm);
        final raw = params['shortcuts'];
        final list = <Map<String, Object?>>[
          const <String, Object?>{'id': 'escape', 'key': 'Escape'},
        ];
        if (raw is List) {
          for (final item in raw) {
            if (item is Map) {
              list.add(Map<String, Object?>.from(item));
            }
          }
        }
        backend.registerInterceptedShortcuts(list);
        return null;

      case 'compositor.setCanHandleBack':
        _ensureWorkbenchCapability(callerPid, _capWm);
        state.setWmCanHandleBack(params['canHandle'] == true);
        return null;

      case 'wm.snapshot':
        _ensureWorkbenchCapability(callerPid, _capWm);
        return _handleWmSnapshot(callerPid);

      case 'wm.launch':
        _ensureWorkbenchCapability(callerPid, _capWm);
        return _handleWmLaunch(callerPid, params);

      case 'wm.close':
        _ensureWorkbenchCapability(callerPid, _capWm);
        await _handleWmClose(callerPid, params);
        return null;

      case 'wm.resume':
        _ensureWorkbenchCapability(callerPid, _capWm);
        return _handleWmResume(callerPid, params);

      case 'spaces.list':
        final spaces = await gateway.listSpacesForPid(pid: callerPid);
        return [for (final s in spaces) s.toWireMap()];

      case 'pkg.listInstalled':
        final spaceHex = params['spaceHex']?.toString();
        if (spaceHex != null &&
            spaceHex.isNotEmpty &&
            callerPid == _workbenchProc?.pid &&
            proc.capabilities.contains(_capWm)) {
          return gateway.listInstalledInDomain(
            workbenchPid: callerPid,
            domainHex: spaceHex,
          );
        }
        return gateway.dispatchKernelRpc(
          pid: callerPid,
          method: method,
          params: params,
          connectionId: connectionId,
        );

      case 'nav.setCanGoBack':
        final sid = _surfaceIdByPid[callerPid];
        if (sid != null) {
          state.setAppCanGoBack(sid, params['canGoBack'] == true);
        }
        return null;

      case 'window.setMeta':
        _handleWindowSetMeta(callerPid, params);
        return null;

      case 'media.startAudioCapture':
        _ensureProcessCapability(callerPid, _capMediaMicrophone);
        return backend.startAudioCapture(pid: callerPid);

      case 'media.stopAudioCapture':
        _ensureProcessCapability(callerPid, _capMediaMicrophone);
        return backend.stopAudioCapture(pid: callerPid);

      case 'media.cancelAudioCapture':
        _ensureProcessCapability(callerPid, _capMediaMicrophone);
        await backend.cancelAudioCapture(pid: callerPid);
        return null;

      case 'host.openSecurityAction':
        final action = params['action']?.toString() ?? '';
        if (action.isEmpty) {
          throw const CompositorRpcError('InvalidInput', 'action is required');
        }
        return _dispatchGatedHostOperation(
          callerPid: callerPid,
          method: method,
          params: params,
          connectionId: connectionId,
        );

      case 'srv.ready':
        final readyRes = await gateway.dispatchKernelRpc(
          pid: callerPid,
          method: method,
          params: params,
          connectionId: connectionId,
        );
        workerPool.markReady(callerPid);
        return readyRes;

      case 'srv.callReply':
      case 'srv.callError':
        try {
          return await gateway.dispatchKernelRpc(
            pid: callerPid,
            method: method,
            params: params,
            connectionId: connectionId,
          );
        } finally {
          workerPool.endCall(callerPid);
        }

      default:
        if (_foregroundHostOpMethods.contains(method)) {
          return _dispatchGatedHostOperation(
            callerPid: callerPid,
            method: method,
            params: params,
            connectionId: connectionId,
          );
        }
        return gateway.dispatchKernelRpc(
          pid: callerPid,
          method: method,
          params: params,
          connectionId: connectionId,
        );
    }
  }

  Future<Object?> _dispatchGatedHostOperation({
    required int callerPid,
    required String method,
    required Map<String, dynamic> params,
    required String? connectionId,
  }) async {
    final callerTarget = callerPid == _workbenchProc?.pid
        ? CompositorStateMachine.seatWm
        : _surfaceIdByPid[callerPid];
    if (callerTarget == null || !state.canInitiateHostOperation(callerTarget)) {
      throw CompositorRpcError(
        'PermissionDenied',
        'foreground focus is required for $method',
      );
    }
    final isModal = _modalHostOpMethods.contains(method);
    if (isModal && _activeHostOpPid != null) {
      throw CompositorRpcError(
        'PermissionDenied',
        'another host operation ($_activeHostOpMethod) is already in progress',
      );
    }
    if (isModal) {
      _activeHostOpPid = callerPid;
      _activeHostOpMethod = method;
    }
    try {
      return await gateway.dispatchKernelRpc(
        pid: callerPid,
        method: method,
        params: params,
        connectionId: connectionId,
      );
    } finally {
      if (isModal && _activeHostOpPid == callerPid) {
        _activeHostOpPid = null;
        _activeHostOpMethod = null;
      }
    }
  }

  void _ensureWorkbenchCapability(int callerPid, String capability) {
    final wb = _workbenchProc;
    if (wb == null || callerPid != wb.pid) {
      throw const CompositorRpcError(
        'PermissionDenied',
        'capability restricted to active session workbench',
      );
    }
    if (!wb.capabilities.contains(capability)) {
      throw CompositorRpcError(
        'PermissionDenied',
        'capability $capability is required',
      );
    }
  }

  void _ensureProcessCapability(int callerPid, String capability) {
    final proc = _processesByPid[callerPid];
    if (proc == null || !proc.capabilities.contains(capability)) {
      throw CompositorRpcError(
        'PermissionDenied',
        'capability $capability is required',
      );
    }
  }

  static String? _sanitizeWindowText(Object? raw, {int maxLen = 160}) {
    if (raw == null) return null;
    final cleaned = raw
        .toString()
        .replaceAll(RegExp(r'[\x00-\x1F\x7F]+'), ' ')
        .trim();
    if (cleaned.isEmpty) return null;
    if (cleaned.length <= maxLen) return cleaned;
    return cleaned.substring(0, maxLen);
  }

  void _handleWindowSetMeta(int callerPid, Map<String, dynamic> params) {
    final surfaceId = _surfaceIdByPid[callerPid];
    if (surfaceId == null || surfaceId == CompositorStateMachine.seatWm) {
      return;
    }
    final instanceId = _instanceIdBySurfaceId[surfaceId];
    if (instanceId == null || instanceId.isEmpty) {
      return;
    }
    final prev = _windowMetaBySurfaceId[surfaceId] ?? const _WindowMeta();
    final nextTitle = params.containsKey('title')
        ? _sanitizeWindowText(params['title'])
        : prev.title;
    final nextSubtitle = params.containsKey('subtitle')
        ? _sanitizeWindowText(params['subtitle'])
        : prev.subtitle;
    final nextDirty = params.containsKey('dirty')
        ? params['dirty'] == true
        : prev.dirty;
    final next = _WindowMeta(
      title: nextTitle,
      subtitle: nextSubtitle,
      dirty: nextDirty,
    );
    if (next == prev) {
      return;
    }
    if (next.title == null && next.subtitle == null && !next.dirty) {
      _windowMetaBySurfaceId.remove(surfaceId);
    } else {
      _windowMetaBySurfaceId[surfaceId] = next;
    }
    final wb = _workbenchProc;
    if (wb == null || _disposed) return;
    _wmSeq += 1;
    backend.pushProcessEvent(wb.pid, 'wm-instance-event', <String, Object?>{
      'payload': <String, Object?>{
        'kind': 'instance_meta_changed',
        'seq': _wmSeq,
        'instanceId': instanceId,
        'surfaceId': surfaceId,
        'windowTitle': next.title,
        'windowSubtitle': next.subtitle,
        'windowDirty': next.dirty,
      },
    });
  }

  Map<String, Object?> _handleCommitFrame(Map<String, dynamic> params) {
    final controlEpoch = (params['controlEpoch'] as num?)?.toInt() ?? -1;
    final revision = (params['revision'] as num?)?.toInt() ?? 0;
    final viewportRevision = (params['viewportRevision'] as num?)?.toInt() ?? -1;
    final shellLayerWire = params['shellLayer']?.toString() ?? 'bottom';
    final shellLayer =
        shellLayerWire == 'overlay' ? ShellLayer.overlay : ShellLayer.bottom;
    final focusPolicyWire = params['focusPolicy']?.toString() ?? 'on_demand';
    final shellKeyboard = switch (focusPolicyWire) {
      'exclusive' => KeyboardInteractivity.exclusive,
      'none' => KeyboardInteractivity.none,
      _ => KeyboardInteractivity.onDemand,
    };

    OverlaySessionSpec? overlaySpec;
    final rawOverlay = params['overlaySession'];
    if (rawOverlay is Map) {
      final sessionId = rawOverlay['sessionId']?.toString() ?? '';
      final kindWire = rawOverlay['kind']?.toString() ?? 'menu';
      final kind =
          kindWire == 'drag' ? OverlaySessionKind.drag : OverlaySessionKind.menu;
      if (sessionId.isNotEmpty) {
        overlaySpec = OverlaySessionSpec(
          sessionId: sessionId,
          kind: kind,
          grantId: rawOverlay['grantId']?.toString(),
        );
      }
    }

    final placements = <CompositorSurfacePlacement>[];
    final wireSurfaces = <Map<String, Object?>>[];
    final rawSurfaces = params['surfaces'];
    if (rawSurfaces is List) {
      for (final item in rawSurfaces) {
        final parsed = SurfaceFrameSpecParser.parse(item);
        if (parsed == null) continue;
        placements.add(parsed.toPlacement());
        wireSurfaces.add(parsed.toWireMap());
      }
    }

    FocusProposal proposal = const PreserveFocusProposal();
    final rawIntent = params['focusIntent'];
    if (rawIntent is Map && rawIntent['kind'] == 'activate') {
      final target = rawIntent['target']?.toString() ?? '';
      final rawGrant = rawIntent['grantId']?.toString();
      final grantId = (rawGrant != null && rawGrant.isNotEmpty) ? rawGrant : null;
      if (target == CompositorStateMachine.seatWm) {
        proposal = shellLayer == ShellLayer.overlay
            ? const WmOverlayFocusProposal()
            : WmChromeFocusProposal(grantId: grantId);
      } else if (target.isNotEmpty) {
        proposal = ActivateSurfaceProposal(
          targetSurfaceId: target,
          grantId: grantId,
          concludingSessionId: rawIntent['concludingSessionId']?.toString(),
        );
      }
    }

    final frame = CompositorFrame(
      revision: revision,
      viewportRevision: viewportRevision,
      surfaces: placements,
      activeToplevel: placements.where((p) => p.visible).firstOrNull?.surfaceId,
      keyboardTarget: proposal,
      shellLayer: shellLayer,
      shellKeyboard: shellKeyboard,
      overlaySession: overlaySpec,
    );

    final CommitFrameOutcome outcome;
    try {
      outcome = state.commitFrame(
        controlEpoch: controlEpoch,
        frame: frame,
        nowMs: DateTime.now().millisecondsSinceEpoch,
      );
    } on CommitFrameException catch (err) {
      if (err.code == CommitFrameErrorCode.staleFocusGrant) {
        throw CompositorRpcError('StaleFocusGrant', err.message);
      }
      throw CompositorRpcError('InvalidInput', err.message);
    }

    backend.applyFrame(
      shellLayer: shellLayer == ShellLayer.overlay ? 'overlay' : 'bottom',
      surfaces: wireSurfaces,
      focusTarget: outcome.seatFocusChanged ? outcome.seatTarget : null,
      seatTarget: outcome.seatTarget,
    );

    if (outcome.dormantResumesRequested.isNotEmpty) {
      for (final req in outcome.dormantResumesRequested) {
        final instId = _instanceIdBySurfaceId[req.surfaceId];
        if (instId != null) {
          unawaited(_triggerDormantResume(instId, req.surfaceId));
        }
      }
    }

    if (outcome.seatFocusChanged) {
      _pushSeatFocusChanged();
    }

    return <String, Object?>{
      'accepted': true,
      'controlEpoch': state.controlEpoch,
      'revision': revision,
      'activeTarget': outcome.seatTarget,
      'seatInteractionEpoch': state.seatInteractionEpoch,
    };
  }

  Future<Map<String, Object?>> _handleWmLaunch(
    int workbenchPid,
    Map<String, dynamic> params,
  ) async {
    final appId = params['appId']?.toString() ?? '';
    if (appId.isEmpty) {
      throw const CompositorRpcError('InvalidInput', 'appId is required');
    }
    final domainHex = params['domainHex']?.toString();
    final sourceSpaceHex = params['sourceSpaceHex']?.toString();
    final res = await gateway.spawnInstanceInDomain(
      workbenchPid: workbenchPid,
      appId: appId,
      domainHex: domainHex,
      sourceSpaceHex: sourceSpaceHex,
    );

    final existingPid = _pidBySurfaceId[res.surfaceId];
    final proc =
        res.process ??
        (existingPid != null ? _processesByPid[existingPid] : null);
    if (proc == null) {
      throw const CompositorRpcError(
        'Internal',
        'reused instance has no mounted process',
      );
    }

    _processesByPid[proc.pid] = proc;
    _surfaceIdByPid[proc.pid] = res.surfaceId;
    _pidBySurfaceId[res.surfaceId] = proc.pid;
    _instanceIdBySurfaceId[res.surfaceId] = res.instanceId;
    _surfaceIdByInstanceId[res.instanceId] = res.surfaceId;
    if (res.domainId.isNotEmpty) {
      _domainIdBySurfaceId[res.surfaceId] = res.domainId;
    }
    state.registerSurface(
      res.surfaceId,
      state: SurfaceLifecycleState.running,
    );

    if (!res.reusedExisting) {
      await backend.mountSurface(
        surfaceId: res.surfaceId,
        process: proc,
        isWorkbench: false,
      );
    }

    final grant = state.issueTargetedGrant(
      res.surfaceId,
      nowMs: DateTime.now().millisecondsSinceEpoch,
    );

    final instanceWire = <String, Object?>{
      'instanceId': res.instanceId,
      'surfaceId': res.surfaceId,
      'domainId': res.domainId,
      'domainKind': res.domainKind,
      'appId': proc.appId,
      'sourceSpaceHex': proc.sourceSpaceHex,
      'unitId': 'main',
      'name': proc.name,
      'iconDataUrl': proc.iconDataUrl,
      'launchType': proc.launchType,
      'role': 'window',
      'lifecycle': <String, Object?>{'state': 'Running', 'pid': proc.pid},
      'activeTarget': _initialTargetBySurfaceId[res.surfaceId],
      'windowTitle': _windowMetaBySurfaceId[res.surfaceId]?.title,
      'windowSubtitle': _windowMetaBySurfaceId[res.surfaceId]?.subtitle,
      'windowDirty': _windowMetaBySurfaceId[res.surfaceId]?.dirty ?? false,
    };

    _wmSeq += 1;
    return <String, Object?>{
      'instance': instanceWire,
      'reusedExisting': res.reusedExisting,
      'grantId': grant.id,
      'controlEpoch': state.controlEpoch,
      'wmSeq': _wmSeq,
    };
  }

  Future<Map<String, Object?>> _handleWmSnapshot(int workbenchPid) async {
    final snap = await gateway.sessionSnapshot(workbenchPid: workbenchPid);
    final snapSeq = (snap['wmSeq'] as num?)?.toInt() ?? 0;
    if (snapSeq > _wmSeq) {
      _wmSeq = snapSeq;
    }
    final rawInstances = snap['instances'];
    final normalized = <Map<String, Object?>>[];
    if (rawInstances is List) {
      for (final item in rawInstances) {
        if (item is! Map) continue;
        final m = Map<String, dynamic>.from(item);
        final instanceId = m['instanceId']?.toString() ?? '';
        final surfaceId = m['surfaceId']?.toString() ?? '';
        if (instanceId.isEmpty || surfaceId.isEmpty) continue;

        final rawState = m['state'] is Map
            ? Map<String, dynamic>.from(m['state'] as Map)
            : const <String, dynamic>{};
        final kind = rawState['kind']?.toString().toLowerCase() ?? 'dormant';
        final parsedPid = int.tryParse(rawState['pid']?.toString() ?? '');
        final lifecycle = switch (kind) {
          'running' => <String, Object?>{
            'state': 'Running',
            'pid': ?parsedPid,
          },
          _ => const <String, Object?>{'state': 'Dormant'},
        };

        final lifecycleState = switch (kind) {
          'running' => SurfaceLifecycleState.running,
          _ => SurfaceLifecycleState.dormant,
        };
        _instanceIdBySurfaceId[surfaceId] = instanceId;
        _surfaceIdByInstanceId[instanceId] = surfaceId;
        if (parsedPid != null) {
          _surfaceIdByPid[parsedPid] = surfaceId;
          _pidBySurfaceId[surfaceId] = parsedPid;
        }
        state.registerSurface(surfaceId, state: lifecycleState);

        final domainKind = m['domainKind']?.toString() ?? 'space';
        final domainId =
            m['contextDomainHex']?.toString() ??
            m['domainId']?.toString() ??
            '';
        if (domainId.isNotEmpty) {
          _domainIdBySurfaceId[surfaceId] = domainId;
        }
        final mountedProc = parsedPid != null ? _processesByPid[parsedPid] : null;
        normalized.add(<String, Object?>{
          'instanceId': instanceId,
          'surfaceId': surfaceId,
          'domainId': domainId,
          'domainKind': domainKind,
          'appId': m['appId']?.toString() ?? '',
          'sourceSpaceHex': m['sourceSpaceHex']?.toString(),
          'unitId': m['unitId']?.toString() ?? 'main',
          'name': mountedProc?.name ?? m['title'] ?? m['name'] ?? '',
          'iconDataUrl': mountedProc?.iconDataUrl ?? m['iconDataUrl']?.toString(),
          'launchType': m['launchType']?.toString() ?? 'singleton',
          'role': 'window',
          'lifecycle': lifecycle,
          'activeTarget': _initialTargetBySurfaceId[surfaceId],
          'windowTitle': _windowMetaBySurfaceId[surfaceId]?.title,
          'windowSubtitle': _windowMetaBySurfaceId[surfaceId]?.subtitle,
          'windowDirty': _windowMetaBySurfaceId[surfaceId]?.dirty ?? false,
        });
      }
    }
    return <String, Object?>{
      'wmSeq': _wmSeq,
      'instances': normalized,
    };
  }

  Future<void> _triggerDormantResume(String instanceId, String surfaceId) async {
    final wb = _workbenchProc;
    if (_disposed || wb == null) return;
    try {
      await _handleWmResume(wb.pid, <String, dynamic>{'instanceId': instanceId});
    } catch (_) {}
  }

  Future<void> _handleWmClose(
    int workbenchPid,
    Map<String, dynamic> params,
  ) async {
    final instanceId = params['instanceId']?.toString() ?? '';
    if (instanceId.isEmpty) {
      throw const CompositorRpcError('InvalidInput', 'instanceId is required');
    }
    final killed = await gateway.closeInstance(
      workbenchPid: workbenchPid,
      instanceId: instanceId,
    );
    final killedSet = <int>{...killed};
    final surfaceId = _surfaceIdByInstanceId.remove(instanceId);
    if (surfaceId != null) {
      _instanceIdBySurfaceId.remove(surfaceId);
      _domainIdBySurfaceId.remove(surfaceId);
      _initialTargetBySurfaceId.remove(surfaceId);
      _windowMetaBySurfaceId.remove(surfaceId);
      final pid = _pidBySurfaceId.remove(surfaceId);
      if (pid != null) {
        _processesByPid.remove(pid);
        _surfaceIdByPid.remove(pid);
        await backend.unmountSurface(surfaceId: surfaceId, pid: pid);
        if (!killedSet.contains(pid)) {
          try {
            final extra = await gateway.killProcess(pid: pid);
            killedSet.addAll(extra);
          } catch (_) {}
        }
      }
      final closedRes = state.onInstanceClosed(surfaceId);
      if (closedRes.clearedDomFocus && closedRes.newSeatTarget != null) {
        backend.focusSurface(closedRes.newSeatTarget!);
      }
    }
    for (final pid in killedSet) {
      final sid = _surfaceIdByPid.remove(pid);
      _processesByPid.remove(pid);
      if (sid != null) {
        _domainIdBySurfaceId.remove(sid);
        await backend.unmountSurface(surfaceId: sid, pid: pid);
      }
    }
    _pushSeatFocusChanged();
  }

  Future<Map<String, Object?>> _handleWmResume(
    int workbenchPid,
    Map<String, dynamic> params,
  ) async {
    final instanceId = params['instanceId']?.toString() ?? '';
    final surfaceId = _surfaceIdByInstanceId[instanceId];
    final pid = surfaceId != null ? _pidBySurfaceId[surfaceId] : null;
    final proc = pid != null ? _processesByPid[pid] : null;
    if (surfaceId != null && proc != null) {
      state.updateSurfaceState(surfaceId, SurfaceLifecycleState.running);
      return <String, Object?>{
        'instanceId': instanceId,
        'surfaceId': surfaceId,
        'domainId': _domainIdBySurfaceId[surfaceId] ?? '',
        'domainKind': proc.scope,
        'appId': proc.appId,
        'unitId': 'main',
        'name': proc.name,
        'iconDataUrl': proc.iconDataUrl,
        'launchType': proc.launchType,
        'role': 'window',
        'lifecycle': <String, Object?>{'state': 'Running', 'pid': proc.pid},
        'activeTarget': _initialTargetBySurfaceId[surfaceId],
        'windowTitle': _windowMetaBySurfaceId[surfaceId]?.title,
        'windowSubtitle': _windowMetaBySurfaceId[surfaceId]?.subtitle,
        'windowDirty': _windowMetaBySurfaceId[surfaceId]?.dirty ?? false,
      };
    }
    // Dormant instance: consult authoritative snapshot and re-materialize via spawnInstanceInDomain.
    final snap = await gateway.sessionSnapshot(workbenchPid: workbenchPid);
    final rawInstances = snap['instances'];
    if (rawInstances is List) {
      for (final item in rawInstances) {
        if (item is! Map) continue;
        if (item['instanceId']?.toString() != instanceId) continue;
        final appId = item['appId']?.toString() ?? '';
        final domainHex = item['contextDomainHex']?.toString();
        final domainKind = item['domainKind']?.toString() ?? 'space';
        if (appId.isEmpty) break;
        final launched = await _handleWmLaunch(workbenchPid, <String, dynamic>{
          'appId': appId,
          if (domainKind == 'space' && domainHex != null && domainHex.isNotEmpty)
            'domainHex': domainHex,
        });
        final instMap = launched['instance'];
        if (instMap is Map<String, Object?>) {
          return instMap;
        }
      }
    }
    throw const CompositorRpcError('NotFound', 'instance not found');
  }

  void _pushViewportChanged() {
    final wb = _workbenchProc;
    if (wb == null) return;
    backend.pushProcessEvent(wb.pid, 'compositor-event', <String, Object?>{
      'payload': <String, Object?>{
        'kind': 'viewport_changed',
        'viewport': currentViewportWire(),
      },
    });
  }

  void _pushSeatFocusChanged() {
    final target = state.seatTarget;
    final focusedPid = target == CompositorStateMachine.seatHost
        ? null
        : _pidBySurfaceId[target];
    gateway.notifyFocusedPid(focusedPid);
    final wb = _workbenchProc;
    if (wb == null) return;
    backend.pushProcessEvent(wb.pid, 'compositor-event', <String, Object?>{
      'payload': <String, Object?>{
        'kind': 'seat_focus_changed',
        'activeTarget': target,
        'controlEpoch': state.controlEpoch,
        'seatInteractionEpoch': state.seatInteractionEpoch,
      },
    });
  }

  void _pushOverlayEnded(OverlayEndedOutcome ended) {
    final wb = _workbenchProc;
    if (wb == null) return;
    final wireReason = switch (ended.reason) {
      OverlayEndReason.hostModal => 'host_modal',
      OverlayEndReason.lock => 'lock',
      OverlayEndReason.blur => 'backdrop',
      OverlayEndReason.escape => 'escape',
      OverlayEndReason.cancelled => 'back',
    };
    backend.pushProcessEvent(wb.pid, 'compositor-event', <String, Object?>{
      'payload': <String, Object?>{
        'kind': 'overlay_session_ended',
        'sessionId': ended.sessionId,
        'reason': wireReason,
      },
    });
  }

  ({String errorCode, String errorMessage}) encodeError(Object err) {
    if (err is CompositorRpcError) {
      return (errorCode: err.code, errorMessage: err.message);
    }
    return gateway.encodeError(err);
  }

  Future<void> dispose() async {
    if (_disposed) return;
    _disposed = true;
    for (final sub in _subs) {
      await sub.cancel();
    }
    _subs.clear();
    await workerPool.dispose();
    for (final entry in List<MapEntry<int, String>>.of(_surfaceIdByPid.entries)) {
      await backend.unmountSurface(surfaceId: entry.value, pid: entry.key);
      try {
        await gateway.killProcess(pid: entry.key);
      } catch (_) {}
    }
    _processesByPid.clear();
    _surfaceIdByPid.clear();
    _pidBySurfaceId.clear();
    _instanceIdBySurfaceId.clear();
    _surfaceIdByInstanceId.clear();
    _domainIdBySurfaceId.clear();
    _initialTargetBySurfaceId.clear();
    _windowMetaBySurfaceId.clear();
    _spacesByHex.clear();
    _lastSpacesWireJson = null;
    _workbenchProc = null;
  }
}
