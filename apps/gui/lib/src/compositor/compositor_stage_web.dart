import 'dart:async';
import 'dart:convert';
import 'dart:js_interop';
import 'dart:js_interop_unsafe';
import 'dart:math';
import 'dart:typed_data';
import 'dart:ui_web' as ui_web;

import 'package:flutter/material.dart';

import '../host/trusted_host_gateway.dart';
import '../runtime/app_web_surface_driver.dart';
import '../runtime/worker_sandbox.dart';
import '../ui/theme/design_tokens.dart';
import 'compositor_controller.dart';
import 'compositor_state.dart';
import 'stage_page.dart';
import 'stage_scene_web.dart';

const bool kCompositorUsesWebShell = true;

/// Strict JS `Object.is` comparison that NEVER invokes Dart's interceptor
/// dispatch on cross-origin `WindowProxy` objects (which throws `SecurityError`
/// under dart2js `==` / `!=`).
bool _jsStrictEquals(JSAny? a, JSAny? b) {
  final objCtor = globalContext['Object'] as JSObject;
  return objCtor.callMethod<JSBoolean>('is'.toJS, a, b).toDart;
}

String _mintNonceHex() {
  final rng = Random.secure();
  final buf = StringBuffer();
  for (var i = 0; i < 32; i++) {
    buf.write(rng.nextInt(256).toRadixString(16).padLeft(2, '0'));
  }
  return buf.toString();
}

/// Detects pre-boot Web Safe Mode / Rescue URL markers (`?safe_mode=1` or `#session-rescue`)
/// BEFORE any user-bound DE is mounted.
bool detectWebSafeModeQuery() {
  final loc = globalContext['location'] as JSObject?;
  if (loc == null) return false;
  final search = (loc['search'] as JSString?)?.toDart ?? '';
  final hash = (loc['hash'] as JSString?)?.toDart ?? '';
  if (hash == '#session-rescue' || hash.contains('safe_mode=1')) return true;
  if (search.contains('safe_mode=1') || search.contains('session_rescue=1')) {
    return true;
  }
  return false;
}

class _WebMountedSurface {
  final String surfaceId;
  final int pid;
  final HostLaunchedProcess process;
  final JSObject iframe;
  final String attachNonce;
  final Map<String, Object?>? launchTarget;
  int loadCount = 0;
  JSObject? port;

  _WebMountedSurface({
    required this.surfaceId,
    required this.pid,
    required this.process,
    required this.iframe,
    required this.attachNonce,
    this.launchTarget,
  });
}

class _WebMountedWorker {
  final String workerId;
  final int pid;
  final HostLaunchedProcess process;
  final JSObject iframe;
  final String attachNonce;
  int loadCount = 0;
  JSObject? controlPort;
  JSObject? rpcPort;

  _WebMountedWorker({
    required this.workerId,
    required this.pid,
    required this.process,
    required this.iframe,
    required this.attachNonce,
  });
}

/// Web Flat Compositor Stage:
/// - Single `HtmlElementView` holding flat sibling `<iframe sandbox="allow-scripts" srcdoc="...">`
/// - NEVER enables `allow-same-origin` and NEVER calls `document.write()`
/// - Verifies `ev.source === expectedIframe.contentWindow` AND one-time `attachNonce`
///   before binding the single upward `MessageChannel`
/// - Unconditionally destroys and reports `container_violation` on `loadCount >= 2` or
///   `iframe.contentWindow.length > 0`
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
  State<CompositorStage> createState() => _CompositorStageWebState();
}

class _CompositorStageWebState extends State<CompositorStage>
    implements CompositorStageBackend {
  static int _viewCounter = 1;

  late final String _viewType = 'spacekernel-flat-stage-${_viewCounter++}';
  late final CompositorController _controller;

  JSObject? _stageRoot;
  JSFunction? _windowMessageListener;
  JSFunction? _windowBlurListener;
  JSFunction? _windowKeydownListener;
  Timer? _nestedFrameSweep;
  StreamSubscription<bool>? _modalSub;

  final Map<String, _WebMountedSurface> _surfacesById =
      <String, _WebMountedSurface>{};
  final Map<int, _WebMountedSurface> _surfacesByPid =
      <int, _WebMountedSurface>{};
  final Map<String, _WebMountedSurface> _pendingByNonce =
      <String, _WebMountedSurface>{};
  final Map<String, _WebMountedWorker> _workersById =
      <String, _WebMountedWorker>{};
  final Map<int, _WebMountedWorker> _workersByPid = <int, _WebMountedWorker>{};
  final Map<String, _WebMountedWorker> _pendingWorkersByNonce =
      <String, _WebMountedWorker>{};
  final WebStageSceneRuntime _scene = WebStageSceneRuntime();
  List<Map<String, Object?>> _registeredShortcuts = const [];

  Uint8List? _sdkJsBytes;
  Uint8List? _uiKitCssBytes;
  Uint8List? _loaderJsBytes;
  bool _disposed = false;

  int? _audioCapturePid;
  JSObject? _audioStream;
  JSObject? _audioCtx;
  JSObject? _audioSource;
  JSObject? _audioProcessor;
  JSObject? _audioMuteGain;
  Timer? _audioLevelTimer;
  int _audioStartedAtMs = 0;
  int _audioInputSampleRate = 48000;
  double _audioLastLevel = 0.18;
  final List<Float32List> _audioChunks = <Float32List>[];
  int _audioTotalSamples = 0;

  @override
  void initState() {
    super.initState();
    final effectiveSafeMode = widget.safeMode || detectWebSafeModeQuery();
    _controller = CompositorController(
      gateway: widget.gateway,
      backend: this,
      initialSafeMode: effectiveSafeMode,
      onSafeModeChanged: widget.onSafeModeChanged,
    );
    widget.onControllerReady?.call(_controller);
    _registerPlatformView();
    _attachWindowListeners();
    _modalSub = widget.gateway.hostModalActiveStream.listen((active) {
      if (_disposed) return;
      final root = _stageRoot;
      if (root != null) {
        (root['style'] as JSObject)['pointerEvents'] =
            (active ? 'none' : 'auto').toJS;
        root['inert'] = active.toJS;
      }
    });
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (!_disposed && mounted) {
        unawaited(_bootStage(effectiveSafeMode));
      }
    });
  }

  @override
  void didUpdateWidget(covariant CompositorStage oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.safeMode != widget.safeMode) {
      unawaited(_controller.setSafeMode(widget.safeMode));
    }
  }

  @override
  void dispose() {
    _disposed = true;
    _teardownWebAudioCapture();
    _scene.dispose();
    widget.onControllerReady?.call(null);
    _nestedFrameSweep?.cancel();
    unawaited(_modalSub?.cancel());
    _detachWindowListeners();
    unawaited(_controller.dispose());
    super.dispose();
  }

  void _registerPlatformView() {
    final doc = globalContext['document'] as JSObject;
    final div = doc.callMethod<JSObject>('createElement'.toJS, 'div'.toJS);
    div['className'] = 'spacekernel-stage-root'.toJS;
    div.callMethod<JSAny?>(
      'setAttribute'.toJS,
      'data-testid'.toJS,
      'spacekernel-flat-stage'.toJS,
    );
    final style = div['style'] as JSObject;
    style['position'] = 'relative'.toJS;
    style['width'] = '100%'.toJS;
    style['height'] = '100%'.toJS;
    style['overflow'] = 'hidden'.toJS;
    style['background'] = 'transparent'.toJS;
    style['colorScheme'] = (widget.gateway.isDark ? 'dark' : 'light').toJS;
    _stageRoot = div;
    _scene.attach(
      stageRoot: div,
      onInactiveSurfacePointer: (surfaceId) {
        if (_disposed) return;
        _controller.handleSurfaceInteracted(surfaceId);
      },
    );
    ui_web.platformViewRegistry.registerViewFactory(_viewType, (int viewId) {
      return div;
    });
  }

  void _attachWindowListeners() {
    final win = globalContext['window'] as JSObject?;
    if (win == null) return;

    _windowMessageListener = ((JSObject ev) {
      _onWindowMessage(ev);
    }).toJS;
    win.callMethod<JSAny?>(
      'addEventListener'.toJS,
      'message'.toJS,
      _windowMessageListener!,
    );

    _windowBlurListener = ((JSObject _) {
      Timer(Duration.zero, () {
        if (_disposed) return;
        final doc = globalContext['document'] as JSObject?;
        final active = doc?['activeElement'] as JSObject?;
        if (active == null) return;
        for (final entry in _surfacesById.values) {
          if (_jsStrictEquals(entry.iframe, active)) {
            if (!_scene.isVisible(entry.surfaceId)) {
              try {
                active.callMethod<JSAny?>('blur'.toJS);
              } catch (_) {}
              return;
            }
            _controller.handleSurfaceInteracted(entry.surfaceId);
            return;
          }
        }
      });
    }).toJS;
    win.callMethod<JSAny?>(
      'addEventListener'.toJS,
      'blur'.toJS,
      _windowBlurListener!,
    );

    _windowKeydownListener = ((JSObject ev) {
      final key = (ev['key'] as JSString?)?.toDart ?? '';
      final meta = (ev['metaKey'] as JSBoolean?)?.toDart ?? false;
      final ctrl = (ev['ctrlKey'] as JSBoolean?)?.toDart ?? false;
      final alt = (ev['altKey'] as JSBoolean?)?.toDart ?? false;
      final shift = (ev['shiftKey'] as JSBoolean?)?.toDart ?? false;

      if (key == 'Escape' && _controller.state.overlaySession != null) {
        ev.callMethod<JSAny?>('preventDefault'.toJS);
        _controller.handleNativeKeyIntercepted(<String, dynamic>{
          'key': 'Escape',
          'shortcutId': 'escape',
        });
        return;
      }

      for (final sc in _registeredShortcuts) {
        final scKey = (sc['key']?.toString() ?? '').toLowerCase();
        if (scKey != key.toLowerCase()) continue;
        if ((sc['meta'] == true) != meta) continue;
        if ((sc['ctrl'] == true) != ctrl) continue;
        if ((sc['alt'] == true) != alt) continue;
        if ((sc['shift'] == true) != shift) continue;
        ev.callMethod<JSAny?>('preventDefault'.toJS);
        _controller.handleNativeKeyIntercepted(<String, dynamic>{
          'key': key,
          'shortcutId': sc['id']?.toString() ?? '',
        });
        return;
      }
    }).toJS;
    win.callMethod<JSAny?>(
      'addEventListener'.toJS,
      'keydown'.toJS,
      _windowKeydownListener!,
    );

    _nestedFrameSweep = Timer.periodic(const Duration(milliseconds: 500), (_) {
      if (_disposed) return;
      for (final entry in List<_WebMountedSurface>.of(_surfacesById.values)) {
        try {
          final cw = entry.iframe['contentWindow'] as JSObject?;
          final len = (cw?['length'] as JSNumber?)?.toDartInt ?? 0;
          if (len > 0) {
            unawaited(
              _controller.handleContainerViolation(
                surfaceId: entry.surfaceId,
                pid: entry.pid,
                reason: 'nested_subframe_detected',
              ),
            );
          }
        } catch (_) {}
      }
    });
  }

  void _detachWindowListeners() {
    final win = globalContext['window'] as JSObject?;
    if (win == null) return;
    if (_windowMessageListener != null) {
      win.callMethod<JSAny?>(
        'removeEventListener'.toJS,
        'message'.toJS,
        _windowMessageListener!,
      );
      _windowMessageListener = null;
    }
    if (_windowBlurListener != null) {
      win.callMethod<JSAny?>(
        'removeEventListener'.toJS,
        'blur'.toJS,
        _windowBlurListener!,
      );
      _windowBlurListener = null;
    }
    if (_windowKeydownListener != null) {
      win.callMethod<JSAny?>(
        'removeEventListener'.toJS,
        'keydown'.toJS,
        _windowKeydownListener!,
      );
      _windowKeydownListener = null;
    }
  }

  Future<void> _bootStage(bool safeMode) async {
    _sdkJsBytes = await widget.gateway.readSysAsset('/sys/sdk/spacekernel.js');
    try {
      _uiKitCssBytes = await widget.gateway.readSysAsset('/sys/sdk/ui.css');
    } catch (_) {
      _uiKitCssBytes = null;
    }
    try {
      _loaderJsBytes = await widget.gateway.readSysAsset('/sys/sdk/loader.js');
    } catch (_) {
      _loaderJsBytes = null;
    }
    if (_disposed) return;
    await _controller.start(safeMode: safeMode);
  }

  void _onWindowMessage(JSObject ev) {
    if (_disposed) return;
    final dataJs = ev['data'] as JSObject?;
    if (dataJs == null || !dataJs.typeofEquals('object')) return;
    final typeJs = dataJs['type'];
    final type = typeJs.isA<JSString>() ? (typeJs as JSString).toDart : null;
    if (type == 'spacekernel:worker-attach') {
      _handleWorkerAttachMessage(ev, dataJs);
      return;
    }
    if (type != 'spacekernel:stage-attach') return;

    final nonceJs = dataJs['attachNonce'];
    final nonce =
        nonceJs.isA<JSString>() ? (nonceJs as JSString).toDart : null;
    if (nonce == null || nonce.isEmpty) return;

    final pending = _pendingByNonce[nonce];
    if (pending == null) return;

    // Strict external channel binding: ev.source MUST equal the exact expected iframe.contentWindow!
    final evSource = ev['source'];
    final expectedWindow = pending.iframe['contentWindow'];
    if (evSource == null ||
        expectedWindow == null ||
        !_jsStrictEquals(evSource, expectedWindow)) {
      return;
    }

    final portsJs = ev['ports'];
    if (portsJs == null || portsJs.isUndefined || portsJs.isNull) return;
    final portsObj = portsJs as JSObject;
    final portsLen = (portsObj['length'] as JSNumber?)?.toDartInt ?? 0;
    if (portsLen <= 0) return;
    final port = portsObj['0'] as JSObject?;
    if (port == null) return;

    // One-time nonce consumption!
    _pendingByNonce.remove(nonce);
    pending.port = port;
    port['onmessage'] = ((JSObject portEv) {
      unawaited(_onPortRpcMessage(port, pending.pid, portEv));
    }).toJS;
    port.callMethod<JSAny?>('start'.toJS);
    port.callMethod<JSAny?>(
      'postMessage'.toJS,
      <String, Object?>{
        'type': 'spacekernel:init',
        'meta': _controller.buildSessionMeta(
          pending.process,
          launchTarget: pending.launchTarget,
        ),
      }.jsify(),
    );
    if (pending.surfaceId == CompositorStateMachine.seatWm) {
      pushProcessEvent(pending.pid, 'compositor-event', <String, Object?>{
        'payload': <String, Object?>{
          'kind': 'viewport_changed',
          'viewport': _controller.currentViewportWire(),
        },
      });
    }
  }

  Uint8List? _coerceJsBytes(JSAny? jsVal) {
    if (jsVal == null || jsVal.isUndefined || jsVal.isNull) return null;
    if (jsVal.isA<JSUint8Array>()) {
      return (jsVal as JSUint8Array).toDart;
    }
    if (jsVal.isA<JSArrayBuffer>()) {
      final ctor = globalContext['Uint8Array'] as JSFunction;
      return ctor.callAsConstructor<JSUint8Array>(jsVal).toDart;
    }
    final ab = globalContext['ArrayBuffer'] as JSObject;
    if (ab.callMethod<JSBoolean>('isView'.toJS, jsVal).toDart) {
      final viewObj = jsVal as JSObject;
      final byteOffset = (viewObj['byteOffset'] as JSNumber?)?.toDartInt ?? 0;
      final byteLength = (viewObj['byteLength'] as JSNumber?)?.toDartInt ?? 0;
      final ctor = globalContext['Uint8Array'] as JSFunction;
      return ctor
          .callAsConstructor<JSUint8Array>(
            viewObj['buffer'],
            byteOffset.toJS,
            byteLength.toJS,
          )
          .toDart;
    }
    return null;
  }

  bool _isSurfaceDomFocused(_WebMountedSurface entry) {
    final doc = globalContext['document'] as JSObject?;
    final active = doc?['activeElement'] as JSObject?;
    if (active == null) return false;
    return _jsStrictEquals(entry.iframe, active);
  }

  bool _isHostVerifiedSurfaceInteraction(
    _WebMountedSurface entry, {
    required String eventType,
  }) {
    if (!_scene.isVisible(entry.surfaceId)) return false;
    final inert = (entry.iframe['inert'] as JSBoolean?)?.toDart ?? false;
    if (inert) return false;
    // Require exact DOM focus on `entry.iframe` for guest surfaces; do NOT trust shared
    // parent `navigator.userActivation.isActive`, which turns true on ANY sibling iframe click.
    if (_isSurfaceDomFocused(entry)) return true;
    // Secondary-button clicks (right-click contextmenu) inside the active WM
    // iframe do not always move activeElement in Firefox/Chrome; promote DOM focus to
    // the WM ONLY for contextmenu events (never for stale focus/pointer events that
    // could race and steal focus back from a newly activated app surface).
    if (entry.surfaceId == CompositorStateMachine.seatWm &&
        eventType == 'contextmenu' &&
        !_controller.state.hostModalActive) {
      try {
        final cw = entry.iframe['contentWindow'] as JSObject?;
        if (cw != null) {
          cw.callMethod<JSAny?>('focus'.toJS);
        } else {
          entry.iframe.callMethod<JSAny?>('focus'.toJS);
        }
      } catch (_) {}
      return true;
    }
    return false;
  }

  void _observePortSurfaceInteraction(int callerPid, String eventType) {
    final entry = _surfacesByPid[callerPid];
    if (entry == null || !_scene.isVisible(entry.surfaceId)) return;
    if (_isHostVerifiedSurfaceInteraction(entry, eventType: eventType)) {
      _controller.handleSurfaceInteracted(entry.surfaceId);
      return;
    }
    Timer(Duration.zero, () {
      if (_disposed) return;
      final latest = _surfacesByPid[callerPid];
      if (latest == null) return;
      if (_isHostVerifiedSurfaceInteraction(latest, eventType: eventType)) {
        _controller.handleSurfaceInteracted(latest.surfaceId);
      }
    });
  }

  Future<void> _onPortRpcMessage(
    JSObject port,
    int callerPid,
    JSObject ev,
  ) async {
    if (_disposed) return;
    final dataJs = ev['data'] as JSObject?;
    if (dataJs == null || !dataJs.typeofEquals('object')) return;
    final typeJs = dataJs['type'];
    if (typeJs.isA<JSString>() &&
        (typeJs as JSString).toDart == 'spacekernel:surface-interacted') {
      final evTypeJs = dataJs['eventType'];
      final eventType = evTypeJs.isA<JSString>()
          ? (evTypeJs as JSString).toDart
          : '';
      _observePortSurfaceInteraction(callerPid, eventType);
      return;
    }
    final id = dataJs['id']?.dartify();
    if (id == null) return;
    final methodJs = dataJs['method'];
    final method = methodJs.isA<JSString>()
        ? (methodJs as JSString).toDart
        : (methodJs?.dartify()?.toString() ?? '');
    final rawParamsJs = dataJs['params'];
    final params = <String, dynamic>{};
    if (rawParamsJs != null &&
        !rawParamsJs.isUndefined &&
        !rawParamsJs.isNull &&
        rawParamsJs.typeofEquals('object')) {
      final paramsObj = rawParamsJs as JSObject;
      final objectApi = globalContext['Object'] as JSObject;
      final keys = objectApi
          .callMethod<JSArray<JSString>>('keys'.toJS, paramsObj)
          .toDart;
      for (final jsKey in keys) {
        final key = jsKey.toDart;
        final jsVal = paramsObj[key];
        if (key == 'bytes' ||
            key == 'input' ||
            key == 'data' ||
            key == 'payload') {
          final coerced = _coerceJsBytes(jsVal);
          if (coerced != null) {
            params[key] = coerced;
            continue;
          }
        }
        params[key] = jsVal?.dartify();
      }
    }
    final connectionId = dataJs['connectionId']?.dartify()?.toString();

    if (!method.startsWith('compositor.')) {
      var callerEntry = _surfacesByPid[callerPid];
      if (callerEntry != null) {
        if (!_isHostVerifiedSurfaceInteraction(callerEntry, eventType: 'rpc') &&
            callerEntry.surfaceId == CompositorStateMachine.seatWm &&
            method == 'host.openSecurityAction') {
          for (var attempt = 0; attempt < 5; attempt++) {
            await Future<void>.delayed(
              attempt == 0 ? Duration.zero : const Duration(milliseconds: 16),
            );
            if (_disposed) return;
            callerEntry = _surfacesByPid[callerPid];
            if (callerEntry == null ||
                _isHostVerifiedSurfaceInteraction(callerEntry, eventType: 'rpc')) {
              break;
            }
          }
        }
        if (callerEntry != null &&
            _isHostVerifiedSurfaceInteraction(callerEntry, eventType: 'rpc')) {
          _controller.handleSurfaceInteracted(callerEntry.surfaceId);
        }
      }
    }

    try {
      final result = await _controller.dispatchRpc(
        callerPid,
        method,
        params,
        connectionId: connectionId,
      );
      if (_disposed) return;
      port.callMethod<JSAny?>(
        'postMessage'.toJS,
        <String, Object?>{'id': id, 'ok': true, 'result': result}.jsify(),
      );
    } catch (err) {
      if (_disposed) return;
      final encoded = _controller.encodeError(err);
      port.callMethod<JSAny?>(
        'postMessage'.toJS,
        <String, Object?>{
          'id': id,
          'ok': false,
          'errorCode': encoded.errorCode,
          'errorMessage': encoded.errorMessage,
          'error': '${encoded.errorCode}: ${encoded.errorMessage}',
        }.jsify(),
      );
    }
  }

  @override
  Future<void> mountSurface({
    required String surfaceId,
    required HostLaunchedProcess process,
    required bool isWorkbench,
    Map<String, Object?>? launchTarget,
  }) async {
    final stageRoot = _stageRoot;
    final sdkBytes = _sdkJsBytes;
    if (_disposed || stageRoot == null || sdkBytes == null) return;

    final existing = _surfacesById[surfaceId];
    if (existing != null) {
      await unmountSurface(surfaceId: surfaceId, pid: existing.pid);
    }

    final attachNonce = _mintNonceHex();
    final tokensCss = renderDesignTokensCss(
      widget.gateway.currentTokens,
      isDark: widget.gateway.isDark,
    );
    final html = assembleFlatWebSrcdocHtml(
      rawHtml: process.entryHtml,
      tokensCss: tokensCss,
      sdkJs: utf8.decode(sdkBytes),
      stageAttachNonce: attachNonce,
      uiKitCss: process.uiKit && _uiKitCssBytes != null
          ? utf8.decode(_uiKitCssBytes!)
          : null,
      entryPath: process.entryPath,
      appFiles: process.appFiles,
      loaderJs: _loaderJsBytes != null ? utf8.decode(_loaderJsBytes!) : null,
    );

    final doc = globalContext['document'] as JSObject;
    final iframe = doc.callMethod<JSObject>('createElement'.toJS, 'iframe'.toJS);
    // Strict Web opaque origin: allow-scripts ONLY, NEVER allow-same-origin!
    iframe.callMethod<JSAny?>(
      'setAttribute'.toJS,
      'sandbox'.toJS,
      'allow-scripts'.toJS,
    );
    iframe.callMethod<JSAny?>(
      'setAttribute'.toJS,
      'referrerpolicy'.toJS,
      'no-referrer'.toJS,
    );
    // Guest iframes NEVER access raw hardware directly; microphone capture is
    // strictly mediated by the trusted Host RPC gated on `sys.media@1:microphone`.
    iframe.callMethod<JSAny?>(
      'setAttribute'.toJS,
      'allow'.toJS,
      "microphone 'none'".toJS,
    );
    iframe.callMethod<JSAny?>(
      'setAttribute'.toJS,
      'data-surface-id'.toJS,
      surfaceId.toJS,
    );
    iframe.callMethod<JSAny?>(
      'setAttribute'.toJS,
      'data-app-id'.toJS,
      process.appId.toJS,
    );
    iframe.callMethod<JSAny?>(
      'setAttribute'.toJS,
      'data-role'.toJS,
      (isWorkbench ? 'wm' : 'window').toJS,
    );
    iframe.callMethod<JSAny?>(
      'setAttribute'.toJS,
      'data-pid'.toJS,
      process.pid.toString().toJS,
    );

    final style = iframe['style'] as JSObject;
    style['position'] = 'absolute'.toJS;
    style['border'] = '0'.toJS;
    style['margin'] = '0'.toJS;
    style['padding'] = '0'.toJS;
    style['background'] = 'transparent'.toJS;
    // Match inner document `:root { color-scheme }` so Chromium/WebKit keep the
    // iframe backdrop transparent instead of painting an opaque canvas on overlay.
    style['colorScheme'] = (widget.gateway.isDark ? 'dark' : 'light').toJS;
    if (isWorkbench) {
      style['left'] = '0px'.toJS;
      style['top'] = '0px'.toJS;
      style['width'] = '100%'.toJS;
      style['height'] = '100%'.toJS;
      style['zIndex'] = '1'.toJS;
      style['display'] = 'block'.toJS;
      iframe['inert'] = false.toJS;
    } else {
      style['left'] = '0px'.toJS;
      style['top'] = '0px'.toJS;
      style['width'] = '0px'.toJS;
      style['height'] = '0px'.toJS;
      style['zIndex'] = '10'.toJS;
      style['display'] = 'none'.toJS;
      iframe['inert'] = true.toJS;
    }

    final entry = _WebMountedSurface(
      surfaceId: surfaceId,
      pid: process.pid,
      process: process,
      iframe: iframe,
      attachNonce: attachNonce,
      launchTarget: launchTarget,
    );
    _surfacesById[surfaceId] = entry;
    _surfacesByPid[process.pid] = entry;
    _pendingByNonce[attachNonce] = entry;
    _scene.registerSurface(
      surfaceId: surfaceId,
      iframe: iframe,
      isWm: isWorkbench,
    );

    // Attach load listener in the SAME turn BEFORE DOM insertion!
    iframe.callMethod<JSAny?>(
      'addEventListener'.toJS,
      'load'.toJS,
      ((JSObject _) {
        if (_disposed) return;
        final cur = _surfacesById[surfaceId];
        if (cur == null || !_jsStrictEquals(cur.iframe, iframe)) return;
        cur.loadCount += 1;
        var nestedLen = 0;
        try {
          final cw = iframe['contentWindow'] as JSObject?;
          nestedLen = (cw?['length'] as JSNumber?)?.toDartInt ?? 0;
        } catch (_) {}
        if (cur.loadCount >= 2) {
          unawaited(
            _controller.handleContainerViolation(
              surfaceId: surfaceId,
              pid: process.pid,
              reason: 'unexpected_reload_or_navigation',
            ),
          );
          return;
        }
        if (nestedLen > 0) {
          unawaited(
            _controller.handleContainerViolation(
              surfaceId: surfaceId,
              pid: process.pid,
              reason: 'nested_subframe_detected',
            ),
          );
        }
      }).toJS,
    );

    iframe['srcdoc'] = html.toJS;
    stageRoot.callMethod<JSAny?>('appendChild'.toJS, iframe);
  }

  @override
  Future<void> unmountSurface({
    required String surfaceId,
    required int pid,
  }) async {
    if (_audioCapturePid == pid) {
      _teardownWebAudioCapture();
    }
    final entry = _surfacesById.remove(surfaceId);
    _surfacesByPid.remove(pid);
    _scene.unregisterSurface(surfaceId);
    if (entry != null) {
      _pendingByNonce.remove(entry.attachNonce);
      try {
        entry.port?.callMethod<JSAny?>('close'.toJS);
      } catch (_) {}
      try {
        entry.iframe['inert'] = true.toJS;
        entry.iframe.callMethod<JSAny?>('remove'.toJS);
      } catch (_) {}
    }
  }

  void _handleWorkerAttachMessage(JSObject ev, JSObject dataJs) {
    final nonceJs = dataJs['attachNonce'];
    final nonce =
        nonceJs.isA<JSString>() ? (nonceJs as JSString).toDart : null;
    if (nonce == null || nonce.isEmpty) return;

    final pending = _pendingWorkersByNonce[nonce];
    if (pending == null) return;

    // Strict external channel binding: ev.source MUST equal exact bootstrap iframe.contentWindow!
    final evSource = ev['source'];
    final expectedWindow = pending.iframe['contentWindow'];
    if (evSource == null ||
        expectedWindow == null ||
        !_jsStrictEquals(evSource, expectedWindow)) {
      return;
    }

    final portsJs = ev['ports'];
    if (portsJs == null || portsJs.isUndefined || portsJs.isNull) return;
    final portsObj = portsJs as JSObject;
    final portsLen = (portsObj['length'] as JSNumber?)?.toDartInt ?? 0;
    if (portsLen <= 0) return;
    final ctrlPort = portsObj['0'] as JSObject?;
    if (ctrlPort == null) return;

    // One-time nonce consumption!
    _pendingWorkersByNonce.remove(nonce);
    pending.controlPort = ctrlPort;

    final chCtor = globalContext['MessageChannel'] as JSFunction;
    final rpcCh = chCtor.callAsConstructor<JSObject>();
    final hostRpcPort = rpcCh['port1'] as JSObject;
    final workerRpcPort = rpcCh['port2'] as JSObject;
    pending.rpcPort = hostRpcPort;

    hostRpcPort['onmessage'] = ((JSObject portEv) {
      unawaited(_onPortRpcMessage(hostRpcPort, pending.pid, portEv));
    }).toJS;
    hostRpcPort.callMethod<JSAny?>('start'.toJS);

    ctrlPort['onmessage'] = ((JSObject ctrlEv) {
      if (_disposed) return;
      final msg = ctrlEv['data'] as JSObject?;
      if (msg == null || !msg.typeofEquals('object')) return;
      final msgType = (msg['type'] as JSString?)?.toDart ?? '';
      if (msgType == 'spacekernel:worker-error') {
        unawaited(
          _controller.workerPool.terminateWorker(
            pending.pid,
            reason: 'worker_runtime_error',
          ),
        );
      }
    }).toJS;
    ctrlPort.callMethod<JSAny?>('start'.toJS);

    final entryRel = pending.process.entryPath
        .replaceFirst(RegExp(r'^/+'), '')
        .replaceFirst(RegExp(r'^app/'), '');
    final filesPayload = <Map<String, Object?>>[
      for (final f in pending.process.appFiles)
        <String, Object?>{
          'path': f.path,
          'mime': f.mime,
          'base64': base64Encode(f.bytes),
        },
    ];
    final startMsg = <String, Object?>{
      'type': 'spacekernel:worker-start',
      'meta': _controller.buildSessionMeta(pending.process),
      'entryPath': entryRel,
      'entryCode': pending.process.entryHtml,
      'files': filesPayload,
    }.jsify() as JSObject;
    startMsg['rpcPort'] = workerRpcPort;
    final transfers = <JSAny>[workerRpcPort].toJS;
    ctrlPort.callMethod<JSAny?>('postMessage'.toJS, startMsg, transfers);
  }

  @override
  Future<void> mountWorker({
    required String workerId,
    required HostLaunchedProcess process,
  }) async {
    final stageRoot = _stageRoot;
    if (_disposed || stageRoot == null) return;

    final existing = _workersById[workerId];
    if (existing != null) {
      await terminateWorker(workerId: workerId, pid: existing.pid);
    }

    final bootNonce = _mintNonceHex();
    final attachNonce = _mintNonceHex();
    final bootstrapHtml = buildWebWorkerBootstrapHtml(
      bootNonce: bootNonce,
      attachNonce: attachNonce,
      workerId: workerId,
    );

    final doc = globalContext['document'] as JSObject;
    final iframe = doc.callMethod<JSObject>(
      'createElement'.toJS,
      'iframe'.toJS,
    );
    iframe['className'] = 'ns-worker-frame'.toJS;
    iframe.callMethod<JSAny?>(
      'setAttribute'.toJS,
      'data-worker-id'.toJS,
      workerId.toJS,
    );
    iframe.callMethod<JSAny?>(
      'setAttribute'.toJS,
      'data-pid'.toJS,
      process.pid.toString().toJS,
    );
    iframe.callMethod<JSAny?>(
      'setAttribute'.toJS,
      'data-role'.toJS,
      'worker'.toJS,
    );
    // Strictly opaque sandbox: NEVER enable allow-same-origin!
    iframe.callMethod<JSAny?>(
      'setAttribute'.toJS,
      'sandbox'.toJS,
      'allow-scripts'.toJS,
    );
    iframe.callMethod<JSAny?>(
      'setAttribute'.toJS,
      'referrerpolicy'.toJS,
      'no-referrer'.toJS,
    );
    final style = iframe['style'] as JSObject;
    style['position'] = 'absolute'.toJS;
    style['left'] = '0px'.toJS;
    style['top'] = '0px'.toJS;
    style['width'] = '0px'.toJS;
    style['height'] = '0px'.toJS;
    style['border'] = '0'.toJS;
    style['display'] = 'none'.toJS;
    iframe['inert'] = true.toJS;

    final entry = _WebMountedWorker(
      workerId: workerId,
      pid: process.pid,
      process: process,
      iframe: iframe,
      attachNonce: attachNonce,
    );
    _workersById[workerId] = entry;
    _workersByPid[process.pid] = entry;
    _pendingWorkersByNonce[attachNonce] = entry;

    iframe.callMethod<JSAny?>(
      'addEventListener'.toJS,
      'load'.toJS,
      ((JSObject _) {
        if (_disposed) return;
        final cur = _workersById[workerId];
        if (cur == null || !_jsStrictEquals(cur.iframe, iframe)) return;
        cur.loadCount += 1;
        var nestedLen = 0;
        try {
          final cw = iframe['contentWindow'] as JSObject?;
          nestedLen = (cw?['length'] as JSNumber?)?.toDartInt ?? 0;
        } catch (_) {}
        if (cur.loadCount >= 2 || nestedLen > 0) {
          unawaited(
            _controller.workerPool.terminateWorker(
              process.pid,
              reason: cur.loadCount >= 2
                  ? 'unexpected_reload_or_navigation'
                  : 'nested_subframe_detected',
            ),
          );
        }
      }).toJS,
    );

    iframe['srcdoc'] = bootstrapHtml.toJS;
    stageRoot.callMethod<JSAny?>('appendChild'.toJS, iframe);
  }

  @override
  Future<void> terminateWorker({
    required String workerId,
    required int pid,
  }) async {
    final entry = _workersById.remove(workerId) ?? _workersByPid.remove(pid);
    _workersByPid.remove(pid);
    if (entry != null) {
      _pendingWorkersByNonce.remove(entry.attachNonce);
      try {
        entry.controlPort?.callMethod<JSAny?>(
          'postMessage'.toJS,
          <String, Object?>{'type': 'spacekernel:worker-terminate'}.jsify(),
        );
      } catch (_) {}
      try {
        entry.controlPort?.callMethod<JSAny?>('close'.toJS);
      } catch (_) {}
      try {
        entry.rpcPort?.callMethod<JSAny?>('close'.toJS);
      } catch (_) {}
      try {
        entry.iframe['inert'] = true.toJS;
        entry.iframe['srcdoc'] = ''.toJS;
        entry.iframe.callMethod<JSAny?>('remove'.toJS);
      } catch (_) {}
    }
  }

  @override
  void pushWorkerEvent(
    int pid,
    String eventName,
    Map<String, Object?> payload,
  ) {
    if (_disposed) return;
    final port = _workersByPid[pid]?.rpcPort;
    if (port == null) return;
    try {
      port.callMethod<JSAny?>(
        'postMessage'.toJS,
        <String, Object?>{'event': eventName, ...payload}.jsify(),
      );
    } catch (_) {}
  }

  @override
  void applyFrame({
    required String shellLayer,
    required List<Map<String, Object?>> surfaces,
    required String? focusTarget,
    String? seatTarget,
  }) {
    _scene.applyFrame(
      shellLayer: shellLayer,
      surfaces: surfaces,
      seatTarget: seatTarget,
    );

    if (focusTarget != null) {
      focusSurface(focusTarget);
    }
  }

  @override
  void focusSurface(String target) {
    if (target == 'host') {
      final doc = globalContext['document'] as JSObject?;
      final active = doc?['activeElement'] as JSObject?;
      try {
        active?.callMethod<JSAny?>('blur'.toJS);
      } catch (_) {}
      return;
    }
    final entry = _surfacesById[target];
    if (entry == null || !_scene.isVisible(target)) return;
    try {
      // Focus the child WindowProxy directly (NOT `iframe.focus()`), because in
      // Chromium calling `HTMLIFrameElement.focus()` locks `parent.document.activeElement`
      // to that iframe element and prevents subsequent clicks in sibling opaque
      // `sandbox="allow-scripts"` iframes from updating `document.activeElement`.
      final cw = entry.iframe['contentWindow'] as JSObject?;
      if (cw != null) {
        cw.callMethod<JSAny?>('focus'.toJS);
      } else {
        entry.iframe.callMethod<JSAny?>('focus'.toJS);
      }
    } catch (_) {}
  }

  @override
  void pushProcessEvent(
    int pid,
    String eventName,
    Map<String, Object?> payload,
  ) {
    if (_disposed) return;
    final port = _surfacesByPid[pid]?.port ?? _workersByPid[pid]?.rpcPort;
    if (port == null) return;
    try {
      port.callMethod<JSAny?>(
        'postMessage'.toJS,
        <String, Object?>{'event': eventName, ...payload}.jsify(),
      );
    } catch (_) {}
  }

  @override
  void updateDesignTokens(
    Map<String, String> tokens, {
    required bool isDark,
  }) {
    final scheme = (isDark ? 'dark' : 'light').toJS;
    final root = _stageRoot;
    if (root != null) {
      (root['style'] as JSObject)['colorScheme'] = scheme;
    }
    for (final entry in _surfacesById.values) {
      (entry.iframe['style'] as JSObject)['colorScheme'] = scheme;
    }
  }

  @override
  void registerInterceptedShortcuts(List<Map<String, Object?>> shortcuts) {
    _registeredShortcuts = shortcuts;
  }

  void _teardownWebAudioCapture() {
    _audioLevelTimer?.cancel();
    _audioLevelTimer = null;
    final proc = _audioProcessor;
    _audioProcessor = null;
    if (proc != null) {
      try {
        proc['onaudioprocess'] = null;
        proc.callMethod<JSAny?>('disconnect'.toJS);
      } catch (_) {}
    }
    final src = _audioSource;
    _audioSource = null;
    if (src != null) {
      try {
        src.callMethod<JSAny?>('disconnect'.toJS);
      } catch (_) {}
    }
    final gain = _audioMuteGain;
    _audioMuteGain = null;
    if (gain != null) {
      try {
        gain.callMethod<JSAny?>('disconnect'.toJS);
      } catch (_) {}
    }
    final ctx = _audioCtx;
    _audioCtx = null;
    if (ctx != null) {
      try {
        ctx.callMethod<JSAny?>('close'.toJS);
      } catch (_) {}
    }
    final stream = _audioStream;
    _audioStream = null;
    if (stream != null) {
      try {
        final tracks = stream
            .callMethod<JSArray<JSObject>>('getTracks'.toJS)
            .toDart;
        for (final t in tracks) {
          try {
            t.callMethod<JSAny?>('stop'.toJS);
          } catch (_) {}
        }
      } catch (_) {}
    }
    _audioCapturePid = null;
    _audioChunks.clear();
    _audioTotalSamples = 0;
  }

  Uint8List _encodePcm16Wav(
    List<Float32List> chunks,
    int totalSamples,
    int inputRate,
  ) {
    const targetRate = 16000;
    final merged = Float32List(totalSamples);
    var offset = 0;
    for (final c in chunks) {
      merged.setRange(offset, offset + c.length, c);
      offset += c.length;
    }
    final ratio = inputRate > 0 ? inputRate / targetRate : 1.0;
    final outLen = max(1, (merged.length / ratio).round());
    final down = Float32List(outLen);
    if (ratio > 1.0) {
      for (var i = 0; i < outLen; i++) {
        final start = (i * ratio).floor();
        final end = min(merged.length, max(start + 1, ((i + 1) * ratio).floor()));
        var sum = 0.0;
        for (var j = start; j < end; j++) {
          sum += merged[j];
        }
        down[i] = sum / (end - start);
      }
    } else {
      for (var i = 0; i < outLen; i++) {
        final pos = i * ratio;
        final lo = pos.floor();
        final hi = min(merged.length - 1, lo + 1);
        final frac = pos - lo;
        down[i] = merged[lo] * (1.0 - frac) + merged[hi] * frac;
      }
    }

    final dataBytes = down.length * 2;
    final buf = ByteData(44 + dataBytes);
    void writeAscii(int off, String s) {
      for (var i = 0; i < s.length; i++) {
        buf.setUint8(off + i, s.codeUnitAt(i));
      }
    }

    writeAscii(0, 'RIFF');
    buf.setUint32(4, 36 + dataBytes, Endian.little);
    writeAscii(8, 'WAVE');
    writeAscii(12, 'fmt ');
    buf.setUint32(16, 16, Endian.little);
    buf.setUint16(20, 1, Endian.little); // PCM
    buf.setUint16(22, 1, Endian.little); // Mono
    buf.setUint32(24, targetRate, Endian.little);
    buf.setUint32(28, targetRate * 2, Endian.little);
    buf.setUint16(32, 2, Endian.little);
    buf.setUint16(34, 16, Endian.little);
    writeAscii(36, 'data');
    buf.setUint32(40, dataBytes, Endian.little);

    var pos = 44;
    for (var i = 0; i < down.length; i++) {
      final s = down[i].clamp(-1.0, 1.0);
      final i16 = s < 0 ? (s * 0x8000).round() : (s * 0x7fff).round();
      buf.setInt16(pos, i16, Endian.little);
      pos += 2;
    }
    return buf.buffer.asUint8List();
  }

  String _formatVoiceFileName() {
    final now = DateTime.now();
    String p2(int n) => n.toString().padLeft(2, '0');
    return 'voice-${now.year}${p2(now.month)}${p2(now.day)}-'
        '${p2(now.hour)}${p2(now.minute)}${p2(now.second)}.wav';
  }

  @override
  Future<Map<String, Object?>> startAudioCapture({required int pid}) async {
    _teardownWebAudioCapture();
    final nav = globalContext['navigator'] as JSObject?;
    final mediaDevices = nav?['mediaDevices'] as JSObject?;
    if (mediaDevices == null) {
      throw const CompositorRpcError(
        'Unavailable',
        'Microphone capture is unavailable in this browser context',
      );
    }
    final audioCtxCtor =
        (globalContext['AudioContext'] ?? globalContext['webkitAudioContext'])
            as JSFunction?;
    if (audioCtxCtor == null) {
      throw const CompositorRpcError(
        'Unavailable',
        'Web Audio API is unavailable in this browser',
      );
    }

    final constraints = <String, Object?>{
      'audio': <String, Object?>{
        'channelCount': 1,
        'echoCancellation': true,
        'noiseSuppression': true,
        'autoGainControl': true,
      },
    }.jsify();

    final streamPromise = mediaDevices.callMethod<JSPromise<JSObject>>(
      'getUserMedia'.toJS,
      constraints,
    );
    final JSObject stream;
    try {
      stream = await streamPromise.toDart;
    } catch (err) {
      throw CompositorRpcError(
        'PermissionDenied',
        'Microphone permission denied or unavailable: $err',
      );
    }

    if (_disposed || !_surfacesByPid.containsKey(pid)) {
      _audioStream = stream;
      _teardownWebAudioCapture();
      throw const CompositorRpcError('Cancelled', 'surface closed');
    }

    final audioCtx = audioCtxCtor.callAsConstructor<JSObject>();
    final stateStr = (audioCtx['state'] as JSString?)?.toDart ?? '';
    if (stateStr == 'suspended') {
      try {
        await (audioCtx.callMethod<JSPromise<JSAny?>>('resume'.toJS)).toDart;
      } catch (_) {}
    }

    final source = audioCtx.callMethod<JSObject>(
      'createMediaStreamSource'.toJS,
      stream,
    );
    final processor = audioCtx.callMethod<JSObject>(
      'createScriptProcessor'.toJS,
      4096.toJS,
      1.toJS,
      1.toJS,
    );
    final muteGain = audioCtx.callMethod<JSObject>('createGain'.toJS);
    final gainParam = muteGain['gain'] as JSObject;
    gainParam['value'] = 0.toJS;

    _audioCapturePid = pid;
    _audioStream = stream;
    _audioCtx = audioCtx;
    _audioSource = source;
    _audioProcessor = processor;
    _audioMuteGain = muteGain;
    _audioChunks.clear();
    _audioTotalSamples = 0;
    _audioInputSampleRate =
        ((audioCtx['sampleRate'] as JSNumber?)?.toDartDouble ?? 48000).round();
    _audioStartedAtMs = DateTime.now().millisecondsSinceEpoch;
    _audioLastLevel = 0.18;

    processor['onaudioprocess'] = ((JSObject ev) {
      if (_audioCapturePid != pid) return;
      final inputBuf = ev['inputBuffer'] as JSObject?;
      if (inputBuf == null) return;
      final channelJs = inputBuf.callMethod<JSFloat32Array>(
        'getChannelData'.toJS,
        0.toJS,
      );
      final channel = channelJs.toDart;
      if (channel.isEmpty) return;
      final copy = Float32List.fromList(channel);
      _audioChunks.add(copy);
      _audioTotalSamples += copy.length;
      var sumSq = 0.0;
      for (var i = 0; i < copy.length; i++) {
        final v = copy[i];
        sumSq += v * v;
      }
      final rms = sqrt(sumSq / copy.length);
      final norm = min(1.0, rms * 5.2);
      _audioLastLevel = (0.16 + pow(norm, 0.72).toDouble() * 0.84).clamp(
        0.16,
        1.0,
      );
    }).toJS;

    source.callMethod<JSAny?>('connect'.toJS, processor);
    processor.callMethod<JSAny?>('connect'.toJS, muteGain);
    muteGain.callMethod<JSAny?>('connect'.toJS, audioCtx['destination']);

    _audioLevelTimer = Timer.periodic(const Duration(milliseconds: 100), (_) {
      if (_disposed || _audioCapturePid != pid) return;
      final elapsedMs =
          DateTime.now().millisecondsSinceEpoch - _audioStartedAtMs;
      pushProcessEvent(pid, 'media-capture-level', <String, Object?>{
        'elapsedMs': elapsedMs,
        'level': _audioLastLevel,
      });
    });

    return const <String, Object?>{'sampleRate': 16000};
  }

  @override
  Future<Map<String, Object?>?> stopAudioCapture({required int pid}) async {
    if (_audioCapturePid != pid) {
      return null;
    }
    final chunks = List<Float32List>.from(_audioChunks);
    final totalSamples = _audioTotalSamples;
    final inputRate = _audioInputSampleRate;
    final elapsedMs = DateTime.now().millisecondsSinceEpoch - _audioStartedAtMs;
    _teardownWebAudioCapture();

    if (totalSamples == 0) {
      // Fallback: produce a minimal silent WAV matching elapsed duration if
      // the audio processor has not yet flushed a buffer.
      final fallbackSamples = max(1600, ((elapsedMs / 1000.0) * 16000).round());
      final wavBytes = _encodePcm16Wav(
        <Float32List>[Float32List(fallbackSamples)],
        fallbackSamples,
        16000,
      );
      return <String, Object?>{
        'name': _formatVoiceFileName(),
        'mime': 'audio/wav',
        'sampleRate': 16000,
        'durationMs': max(100, elapsedMs),
        'bytes': base64Encode(wavBytes),
      };
    }

    final wavBytes = _encodePcm16Wav(chunks, totalSamples, inputRate);
    final downsampledFrames = max(0, (wavBytes.length - 44) ~/ 2);
    final durationMs = max(100, ((downsampledFrames / 16000.0) * 1000).round());
    return <String, Object?>{
      'name': _formatVoiceFileName(),
      'mime': 'audio/wav',
      'sampleRate': 16000,
      'durationMs': durationMs,
      'bytes': base64Encode(wavBytes),
    };
  }

  @override
  Future<void> cancelAudioCapture({required int pid}) async {
    if (_audioCapturePid == pid) {
      _teardownWebAudioCapture();
    }
  }

  @override
  Widget build(BuildContext context) {
    return LayoutBuilder(
      builder: (context, constraints) {
        _controller.handleViewportResized(
          constraints.maxWidth,
          constraints.maxHeight,
        );
        return HtmlElementView(viewType: _viewType);
      },
    );
  }
}
