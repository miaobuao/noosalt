import 'dart:async';
import 'dart:typed_data';

import 'package:flutter/material.dart';

import '../../runtime/app_web_surface_driver.dart';
import '../../runtime/host_rpc_dispatcher.dart';
import '../../runtime/local_origin_server_io.dart';
import '../../rust/api/dto.dart';

const bool kAppWebSurfaceUsesWebShell = false;

class AppWebSurfaceTransport implements HostProcessTransportDelegate {
  final Uint8List sdkJsBytes;
  final Uint8List? uiKitCssBytes;
  final Uint8List? loaderJsBytes;

  HostRpcDispatcher? _dispatcher;
  final Map<BigInt, LocalOriginServer> _servers = {};
  int? _desktopPort;
  bool _disposed = false;

  AppWebSurfaceTransport({
    required this.sdkJsBytes,
    this.uiKitCssBytes,
    this.loaderJsBytes,
  });

  int? get desktopPort => _desktopPort;

  LocalOriginServer? serverForPid(BigInt pid) => _servers[pid];

  Map<BigInt, LocalOriginServer> get activeServers =>
      Map<BigInt, LocalOriginServer>.unmodifiable(_servers);

  void bindDispatcher(HostRpcDispatcher dispatcher) {
    _dispatcher = dispatcher;
  }

  Future<LocalOriginServer> startDesktopOrigin(
    LaunchedProcessDto desktopProc,
  ) async {
    final existing = _servers[desktopProc.pid];
    if (existing != null && !existing.isClosed) {
      return existing;
    }
    final dispatcher = _dispatcher!;
    final server = await LocalOriginServer.start(
      process: desktopProc,
      role: desktopProc.capabilities.contains(capWm)
          ? const DesktopOriginRole()
          : const ChildOriginRole(),
      sdkJsBytes: sdkJsBytes,
      uiKitCssBytes: uiKitCssBytes,
      tokens: dispatcher.tokens,
      isDark: dispatcher.isDark,
      sessionMetaBuilder: () => dispatcher.buildSessionMeta(desktopProc),
      onRpc: (pid, method, params, {connectionId}) =>
          dispatcher.dispatch(pid, method, params, connectionId: connectionId),
      encodeError: dispatcher.encodeRpcError,
      httpTargetPolicy: (uri, {bool isRedirect = false}) =>
          dispatcher.authorizeHttpTarget(
            desktopProc.pid,
            uri,
            isRedirect: isRedirect,
          ),
    );
    if (_disposed) {
      await server.close();
      return server;
    }
    _desktopPort = server.port;
    _servers[desktopProc.pid] = server;
    return server;
  }

  void updateDesignState({
    required Map<String, String> tokens,
    required Map<String, Object?> env,
    required bool isDark,
  }) {
    for (final server in _servers.values) {
      server.updateTokens(tokens, isDark: isDark);
    }
  }

  @override
  Future<LaunchDescriptor> onChildSpawned(
    LaunchedProcessDto launched, {
    OpenTargetDto? initialTarget,
  }) async {
    if (_disposed || _dispatcher == null) {
      return const LaunchNone();
    }
    final dispatcher = _dispatcher!;
    final previous = _servers.remove(launched.pid);
    if (previous != null) {
      await previous.close();
    }
    final server = await LocalOriginServer.start(
      process: launched,
      role: ChildOriginRole(desktopPort: _desktopPort),
      sdkJsBytes: sdkJsBytes,
      uiKitCssBytes: uiKitCssBytes,
      tokens: dispatcher.tokens,
      isDark: dispatcher.isDark,
      sessionMetaBuilder: () => dispatcher.buildSessionMeta(
        launched,
        launchTarget: initialTarget,
      ),
      onRpc: (pid, method, params, {connectionId}) =>
          dispatcher.dispatch(pid, method, params, connectionId: connectionId),
      encodeError: dispatcher.encodeRpcError,
      httpTargetPolicy: (uri, {bool isRedirect = false}) =>
          dispatcher.authorizeHttpTarget(
            launched.pid,
            uri,
            isRedirect: isRedirect,
          ),
    );
    if (_disposed) {
      await server.close();
      return const LaunchNone();
    }
    _servers[launched.pid] = server;
    return LaunchNativeUrl(server.launchUrl);
  }

  @override
  Future<void> onProcessKilled(BigInt pid) async {
    final server = _servers.remove(pid);
    if (server != null) {
      await server.close();
    }
  }

  @override
  void pushEvent(BigInt pid, String eventName, Map<String, Object?> payload) {
    if (_disposed) return;
    _servers[pid]?.pushEvent(eventName, payload);
  }

  Future<void> dispose() async {
    if (_disposed) return;
    _disposed = true;
    final toClose = List<LocalOriginServer>.of(_servers.values);
    _servers.clear();
    _desktopPort = null;
    for (final server in toClose) {
      await server.close();
    }
  }
}

class AppWebSurface extends StatefulWidget {
  final AppWebSurfaceTransport transport;
  final HostRpcDispatcher dispatcher;
  final LaunchedProcessDto desktopProcess;
  final String spaceHex;
  final bool isCovered;
  final AppWebSurfaceDriver? driver;

  const AppWebSurface({
    super.key,
    required this.transport,
    required this.dispatcher,
    required this.desktopProcess,
    required this.spaceHex,
    required this.isCovered,
    this.driver,
  });

  @override
  State<AppWebSurface> createState() => _AppWebSurfaceIoState();
}

class _AppWebSurfaceIoState extends State<AppWebSurface> {
  static int _viewCounter = 1;

  late final String _viewId = 'noosalt-webview-${_viewCounter++}';
  late final AppWebSurfaceDriver _driver =
      widget.driver ?? AppWebSurfaceDriver.createDefault();
  final GlobalKey _surfaceKey = GlobalKey();

  bool _driverActive = false;
  bool _creating = false;
  bool _disposed = false;
  Rect? _lastBounds;
  Uint8List? _coveredSnapshot;
  String? _loadedUrl;

  @override
  void initState() {
    super.initState();
    _scheduleEnsureCreated();
  }

  @override
  void didUpdateWidget(covariant AppWebSurface oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.isCovered != widget.isCovered) {
      unawaited(_handleCoverageChanged(widget.isCovered));
    }
    if (oldWidget.desktopProcess.pid != widget.desktopProcess.pid) {
      _loadedUrl = null;
      _scheduleEnsureCreated();
    } else {
      _scheduleBoundsSync();
    }
  }

  @override
  void dispose() {
    _disposed = true;
    if (_driverActive) {
      unawaited(_driver.dispose(viewId: _viewId));
    }
    super.dispose();
  }

  Rect _measureBounds() {
    final renderBox =
        _surfaceKey.currentContext?.findRenderObject() as RenderBox?;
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

  void _scheduleEnsureCreated() {
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (_disposed || !mounted) return;
      unawaited(_ensureCreatedAndLoaded());
    });
  }

  void _scheduleBoundsSync() {
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (_disposed || !mounted || !_driverActive) return;
      final bounds = _measureBounds();
      if (_lastBounds != bounds) {
        _lastBounds = bounds;
        unawaited(_driver.setBounds(viewId: _viewId, bounds: bounds));
      }
    });
  }

  Future<void> _ensureCreatedAndLoaded() async {
    if (_disposed || _creating) return;
    _creating = true;
    try {
      final bounds = _measureBounds();
      if (!_driverActive) {
        final created = await _driver.create(
          viewId: _viewId,
          bounds: bounds,
          visible: !widget.isCovered,
        );
        if (_disposed) {
          if (created) {
            await _driver.dispose(viewId: _viewId);
          }
          return;
        }
        if (!created) {
          return;
        }
        _driverActive = true;
        _lastBounds = bounds;
      }

      final server = await widget.transport.startDesktopOrigin(
        widget.desktopProcess,
      );
      if (_disposed) return;
      final targetUrl = server.launchUrl;
      if (_loadedUrl != targetUrl) {
        _loadedUrl = targetUrl;
        await _driver.loadUrl(viewId: _viewId, url: targetUrl);
      }
      if (!_disposed && mounted) {
        final nextBounds = _measureBounds();
        if (_lastBounds != nextBounds) {
          _lastBounds = nextBounds;
          await _driver.setBounds(viewId: _viewId, bounds: nextBounds);
        }
        await _driver.setVisible(viewId: _viewId, visible: !widget.isCovered);
      }
    } finally {
      _creating = false;
    }
  }

  Future<void> _handleCoverageChanged(bool covered) async {
    if (_disposed || !_driverActive) return;
    if (covered) {
      final snap = await _driver.snapshot(viewId: _viewId);
      if (_disposed || !widget.isCovered) return;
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
      if (!_disposed && !widget.isCovered) {
        await _driver.setVisible(viewId: _viewId, visible: true);
      }
    }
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
          key: _surfaceKey,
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
