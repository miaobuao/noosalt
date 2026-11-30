import 'dart:async';
import 'dart:typed_data';

import 'package:flutter/material.dart';

import '../host/trusted_host_gateway.dart';
import '../runtime/app_web_surface_driver.dart';
import '../runtime/local_origin_server_io.dart';
import 'compositor_controller.dart';
import 'stage_server_io.dart';

const bool kCompositorUsesWebShell = false;

/// Native Flat Compositor Stage:
/// - Strictly 1 native WebView (`spacekernel-stage`) loading `StageOriginServer`
/// - Per-PID loopback `LocalOriginServer` (`1 pid = 1 origin = 1 iframe`)
/// - Enforces native `setAllowedLoopbackPorts`, `setInterceptedKeys`, and `clearOriginData`
/// - Zero `rust/` or `host/` UI widget imports
class CompositorStage extends StatefulWidget {
  final TrustedHostGateway gateway;
  final bool safeMode;
  final ValueChanged<bool>? onSafeModeChanged;
  final ValueChanged<CompositorController?>? onControllerReady;
  final AppWebSurfaceDriver? driver;

  const CompositorStage({
    super.key,
    required this.gateway,
    this.safeMode = false,
    this.onSafeModeChanged,
    this.onControllerReady,
    this.driver,
  });

  @override
  State<CompositorStage> createState() => _CompositorStageIoState();
}

class _CompositorStageIoState extends State<CompositorStage>
    implements CompositorStageBackend {
  static int _stageViewCounter = 1;

  late final String _viewId = 'spacekernel-stage-${_stageViewCounter++}';
  late final AppWebSurfaceDriver _driver =
      widget.driver ?? AppWebSurfaceDriver.createDefault();
  final GlobalKey _stageKey = GlobalKey();

  late CompositorController _controller;
  StageOriginServer? _stageServer;
  final Map<int, LocalOriginServer> _processServers = <int, LocalOriginServer>{};
  final Map<String, Completer<Map<String, Object?>?>> _pendingAudioReplies =
      <String, Completer<Map<String, Object?>?>>{};
  int _audioReqSeq = 0;
  int? _activeAudioPid;
  Uint8List? _sdkJsBytes;
  Uint8List? _uiKitCssBytes;

  bool _driverActive = false;
  bool _hostModalCovered = false;
  Uint8List? _coveredSnapshot;
  Rect? _lastBounds;
  bool _disposed = false;
  StreamSubscription<bool>? _modalSub;

  @override
  void initState() {
    super.initState();
    _controller = CompositorController(
      gateway: widget.gateway,
      backend: this,
      initialSafeMode: widget.safeMode,
      onSafeModeChanged: widget.onSafeModeChanged,
    );
    widget.onControllerReady?.call(_controller);
    _driver.setNativeKeyHandler((viewId, event) {
      if (_disposed || viewId != _viewId) return;
      _controller.handleNativeKeyIntercepted(event);
    });
    _modalSub = widget.gateway.hostModalActiveStream.listen((active) {
      if (_disposed) return;
      unawaited(_handleCoverageChanged(active));
    });
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (!_disposed && mounted) {
        unawaited(_bootStage());
      }
    });
  }

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    if (_driverActive) {
      _scheduleBoundsSync();
    }
  }

  @override
  void didUpdateWidget(covariant CompositorStage oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.safeMode != widget.safeMode) {
      unawaited(_controller.setSafeMode(widget.safeMode));
    }
    _scheduleBoundsSync();
  }

  @override
  void dispose() {
    _disposed = true;
    widget.onControllerReady?.call(null);
    _driver.setNativeKeyHandler(null);
    unawaited(_modalSub?.cancel());
    unawaited(_teardown());
    super.dispose();
  }

  Future<void> _teardown() async {
    final stageServer = _stageServer;
    _stageServer = null;
    final servers = List<LocalOriginServer>.of(_processServers.values);
    _processServers.clear();
    await Future.wait(<Future<void>>[
      _controller.dispose(),
      for (final s in servers) s.close(),
      if (stageServer != null) stageServer.close(),
    ]);
    if (_driverActive) {
      if (stageServer != null) {
        await _driver.clearOriginData(
          viewId: _viewId,
          origin: stageServer.origin,
          allowHostWideWipe: true,
        );
      }
      await _driver.dispose(viewId: _viewId);
    }
  }

  Rect _measureBounds() {
    final renderBox =
        _stageKey.currentContext?.findRenderObject() as RenderBox?;
    if (renderBox == null || !renderBox.hasSize) {
      return const Rect.fromLTWH(0, 0, 1, 1);
    }
    final topLeft = renderBox.localToGlobal(Offset.zero);
    final size = renderBox.size;
    return Rect.fromLTWH(
      topLeft.dx,
      topLeft.dy,
      size.width > 0 ? size.width : 1,
      size.height > 0 ? size.height : 1,
    );
  }

  void _scheduleBoundsSync() {
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (_disposed || !mounted || !_driverActive) return;
      final bounds = _measureBounds();
      if (_lastBounds != bounds) {
        _lastBounds = bounds;
        unawaited(_driver.setBounds(viewId: _viewId, bounds: bounds));
        _controller.handleViewportResized(bounds.width, bounds.height);
      }
    });
  }

  Future<void> _bootStage() async {
    _sdkJsBytes = await widget.gateway.readSysAsset('/sys/sdk/spacekernel.js');
    try {
      _uiKitCssBytes = await widget.gateway.readSysAsset('/sys/sdk/ui.css');
    } catch (_) {
      _uiKitCssBytes = null;
    }
    if (_disposed) return;

    final stage = await StageOriginServer.start(
      onStageMessage: _onStageMessage,
    );
    if (_disposed) {
      await stage.close();
      return;
    }
    _stageServer = stage;

    final bounds = _measureBounds();
    final created = await _driver.create(
      viewId: _viewId,
      bounds: bounds,
      visible: !_hostModalCovered,
    );
    if (_disposed) {
      if (created) await _driver.dispose(viewId: _viewId);
      return;
    }
    if (created) {
      _driverActive = true;
      _lastBounds = bounds;
      await _syncAllowedPorts();
      await _driver.loadUrl(viewId: _viewId, url: stage.launchUrl);
    }
    _controller.handleViewportResized(bounds.width, bounds.height);
    await _controller.start(safeMode: widget.safeMode);
  }

  void _onStageMessage(Map<String, dynamic> msg) {
    if (_disposed) return;
    switch (msg['type']) {
      case 'viewport_changed':
        final w = (msg['width'] as num?)?.toDouble() ?? 0;
        final h = (msg['height'] as num?)?.toDouble() ?? 0;
        if (w > 0 && h > 0) {
          _controller.handleViewportResized(w, h);
        }
      case 'surface_interacted':
        final sid = msg['surfaceId']?.toString() ?? '';
        if (sid.isNotEmpty) {
          _controller.handleSurfaceInteracted(sid);
        }
      case 'container_violation':
        final sid = msg['surfaceId']?.toString() ?? '';
        final pid = (msg['pid'] as num?)?.toInt() ?? 0;
        final reason = msg['reason']?.toString() ?? 'container_violation';
        if (sid.isNotEmpty && pid > 0) {
          unawaited(
            _controller.handleContainerViolation(
              surfaceId: sid,
              pid: pid,
              reason: reason,
            ),
          );
        }
      case 'media_capture_level':
        final pid = (msg['pid'] as num?)?.toInt() ?? 0;
        if (pid > 0) {
          pushProcessEvent(pid, 'media-capture-level', <String, Object?>{
            'elapsedMs': (msg['elapsedMs'] as num?)?.toInt() ?? 0,
            'level': (msg['level'] as num?)?.toDouble() ?? 0.18,
          });
        }
      case 'media_capture_reply':
        final reqId = msg['reqId']?.toString() ?? '';
        final completer = _pendingAudioReplies.remove(reqId);
        if (completer != null && !completer.isCompleted) {
          if (msg['ok'] == true) {
            final rawResult = msg['result'];
            if (rawResult is Map) {
              final map = Map<String, Object?>.from(rawResult);
              if (map.containsKey('bytesBase64') && !map.containsKey('bytes')) {
                map['bytes'] = map.remove('bytesBase64');
              }
              completer.complete(map);
            } else {
              completer.complete(null);
            }
          } else {
            completer.completeError(
              CompositorRpcError(
                'PermissionDenied',
                msg['error']?.toString() ?? 'audio capture failed',
              ),
            );
          }
        }
    }
  }

  Future<void> _syncAllowedPorts() async {
    final stage = _stageServer;
    if (!_driverActive || stage == null) return;
    final childPorts = [for (final s in _processServers.values) s.port];
    await _driver.setAllowedLoopbackPorts(
      viewId: _viewId,
      stagePort: stage.port,
      childPorts: childPorts,
    );
  }

  Future<void> _handleCoverageChanged(bool covered) async {
    if (_hostModalCovered == covered) return;
    _hostModalCovered = covered;
    if (!_driverActive || _disposed) return;
    if (covered) {
      final snap = await _driver.snapshot(viewId: _viewId);
      if (_disposed || !_hostModalCovered) return;
      if (mounted && snap != null && snap.isNotEmpty) {
        setState(() => _coveredSnapshot = snap);
      }
      await _driver.setVisible(viewId: _viewId, visible: false);
    } else {
      if (mounted && _coveredSnapshot != null) {
        setState(() => _coveredSnapshot = null);
      }
      final bounds = _measureBounds();
      _lastBounds = bounds;
      await _driver.setBounds(viewId: _viewId, bounds: bounds);
      if (!_disposed && !_hostModalCovered) {
        await _driver.setVisible(viewId: _viewId, visible: true);
      }
    }
  }

  @override
  Future<void> mountSurface({
    required String surfaceId,
    required HostLaunchedProcess process,
    required bool isWorkbench,
    Map<String, Object?>? launchTarget,
  }) async {
    final stage = _stageServer;
    final sdkBytes = _sdkJsBytes;
    if (_disposed || stage == null || sdkBytes == null) return;

    final prev = _processServers.remove(process.pid);
    if (prev != null) {
      await prev.close();
    }

    final server = await LocalOriginServer.startForHostProcess(
      process: process,
      stagePort: stage.port,
      sdkJsBytes: sdkBytes,
      uiKitCssBytes: _uiKitCssBytes,
      tokens: widget.gateway.currentTokens,
      isDark: widget.gateway.isDark,
      sessionMetaBuilder: () =>
          _controller.buildSessionMeta(process, launchTarget: launchTarget),
      onRpc: (pid, method, params, {connectionId}) => _controller.dispatchRpc(
        pid.toInt(),
        method,
        params,
        connectionId: connectionId,
      ),
      encodeError: _controller.encodeError,
      httpTargetPolicy: widget.gateway.httpTargetPolicyForPid(process.pid),
    );
    if (_disposed) {
      await server.close();
      return;
    }

    _processServers[process.pid] = server;
    await _syncAllowedPorts();
    if (_driverActive) {
      await _driver.clearOriginData(
        viewId: _viewId,
        origin: server.origin,
        allowHostWideWipe: false,
      );
    }

    stage.sendControl(<String, Object?>{
      'type': 'mount_surface',
      'surfaceId': surfaceId,
      'pid': process.pid,
      'role': isWorkbench ? 'wm' : 'window',
      'launchUrl': server.launchUrl,
      'colorScheme': widget.gateway.isDark ? 'dark' : 'light',
    });
  }

  @override
  Future<void> unmountSurface({
    required String surfaceId,
    required int pid,
  }) async {
    if (_activeAudioPid == pid) {
      await cancelAudioCapture(pid: pid);
    }
    _stageServer?.sendControl(<String, Object?>{
      'type': 'unmount_surface',
      'surfaceId': surfaceId,
      'pid': pid,
    });
    final server = _processServers.remove(pid);
    if (server != null) {
      final origin = server.origin;
      await server.close();
      if (_driverActive) {
        await _driver.clearOriginData(
          viewId: _viewId,
          origin: origin,
          allowHostWideWipe: _processServers.isEmpty,
        );
      }
      await _syncAllowedPorts();
    }
  }

  @override
  Future<void> mountWorker({
    required String workerId,
    required HostLaunchedProcess process,
  }) async {
    final stage = _stageServer;
    if (_disposed || stage == null) return;

    final prev = _processServers.remove(process.pid);
    if (prev != null) {
      await prev.close();
    }

    final server = await LocalOriginServer.startForWorkerHostProcess(
      process: process,
      stagePort: stage.port,
      workerId: workerId,
      sessionMetaBuilder: () => _controller.buildSessionMeta(process),
      onRpc: (pid, method, params, {connectionId}) => _controller.dispatchRpc(
        pid.toInt(),
        method,
        params,
        connectionId: connectionId,
      ),
      encodeError: _controller.encodeError,
      httpTargetPolicy: widget.gateway.httpTargetPolicyForPid(process.pid),
    );
    if (_disposed) {
      await server.close();
      return;
    }

    _processServers[process.pid] = server;
    await _syncAllowedPorts();
    if (_driverActive) {
      await _driver.clearOriginData(
        viewId: _viewId,
        origin: server.origin,
        allowHostWideWipe: false,
      );
    }

    stage.sendControl(<String, Object?>{
      'type': 'mount_worker',
      'workerId': workerId,
      'pid': process.pid,
      'launchUrl': server.launchUrl,
      'origin': server.origin,
      'terminateToken': server.workerTerminateToken ?? '',
    });
  }

  @override
  Future<void> terminateWorker({
    required String workerId,
    required int pid,
  }) async {
    _stageServer?.sendControl(<String, Object?>{
      'type': 'unmount_worker',
      'workerId': workerId,
      'pid': pid,
    });
    final server = _processServers.remove(pid);
    if (server != null) {
      final origin = server.origin;
      await server.close();
      if (_driverActive) {
        await _driver.clearOriginData(
          viewId: _viewId,
          origin: origin,
          allowHostWideWipe: _processServers.isEmpty,
        );
      }
      await _syncAllowedPorts();
    }
  }

  @override
  void pushWorkerEvent(
    int pid,
    String eventName,
    Map<String, Object?> payload,
  ) => pushProcessEvent(pid, eventName, payload);

  @override
  void applyFrame({
    required String shellLayer,
    required List<Map<String, Object?>> surfaces,
    required String? focusTarget,
    String? seatTarget,
  }) {
    _stageServer?.sendControl(<String, Object?>{
      'type': 'apply_frame',
      'shellLayer': shellLayer,
      'surfaces': surfaces,
      'focusTarget': ?focusTarget,
      'seatTarget': ?seatTarget,
    });
  }

  @override
  void focusSurface(String target) {
    _stageServer?.sendControl(<String, Object?>{
      'type': 'focus_surface',
      'target': target,
    });
  }

  @override
  void pushProcessEvent(
    int pid,
    String eventName,
    Map<String, Object?> payload,
  ) {
    if (_disposed) return;
    _processServers[pid]?.pushEvent(eventName, payload);
  }

  @override
  void updateDesignTokens(
    Map<String, String> tokens, {
    required bool isDark,
  }) {
    _stageServer?.sendControl(<String, Object?>{
      'type': 'update_color_scheme',
      'isDark': isDark,
    });
    for (final s in _processServers.values) {
      s.updateTokens(tokens, isDark: isDark);
    }
  }

  @override
  void registerInterceptedShortcuts(List<Map<String, Object?>> shortcuts) {
    if (!_driverActive) return;
    unawaited(_driver.setInterceptedKeys(viewId: _viewId, keys: shortcuts));
  }

  Future<Map<String, Object?>?> _sendAudioStageRequest(
    String type,
    int pid,
  ) async {
    final stage = _stageServer;
    if (_disposed || stage == null) {
      throw const CompositorRpcError('Unavailable', 'stage unavailable');
    }
    final reqId = 'aud_${++_audioReqSeq}';
    final completer = Completer<Map<String, Object?>?>();
    _pendingAudioReplies[reqId] = completer;
    stage.sendControl(<String, Object?>{
      'type': type,
      'reqId': reqId,
      'pid': pid,
    });
    return completer.future.timeout(
      const Duration(seconds: 15),
      onTimeout: () {
        _pendingAudioReplies.remove(reqId);
        throw const CompositorRpcError('Timeout', 'audio capture timed out');
      },
    );
  }

  @override
  Future<Map<String, Object?>> startAudioCapture({required int pid}) async {
    _activeAudioPid = pid;
    final res = await _sendAudioStageRequest('start_audio_capture', pid);
    return res ?? const <String, Object?>{'sampleRate': 16000};
  }

  @override
  Future<Map<String, Object?>?> stopAudioCapture({required int pid}) async {
    if (_activeAudioPid == pid) {
      _activeAudioPid = null;
    }
    return _sendAudioStageRequest('stop_audio_capture', pid);
  }

  @override
  Future<void> cancelAudioCapture({required int pid}) async {
    if (_activeAudioPid == pid) {
      _activeAudioPid = null;
    }
    _stageServer?.sendControl(<String, Object?>{
      'type': 'cancel_audio_capture',
      'pid': pid,
    });
  }

  @override
  Widget build(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    return LayoutBuilder(
      builder: (context, constraints) {
        if (_driverActive) {
          _scheduleBoundsSync();
        }
        return SizedBox.expand(
          key: _stageKey,
          child: ColoredBox(
            color: cs.surface,
            child: _coveredSnapshot != null
                ? Image.memory(
                    _coveredSnapshot!,
                    fit: BoxFit.cover,
                    gaplessPlayback: true,
                  )
                : const SizedBox.expand(),
          ),
        );
      },
    );
  }
}
