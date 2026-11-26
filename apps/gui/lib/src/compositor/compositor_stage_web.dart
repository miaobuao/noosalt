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
import '../ui/theme/design_tokens.dart';
import 'compositor_controller.dart';
import 'stage_page.dart';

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
  bool visible;
  JSObject? port;

  _WebMountedSurface({
    required this.surfaceId,
    required this.pid,
    required this.process,
    required this.iframe,
    required this.attachNonce,
    required this.visible,
    this.launchTarget,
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

  late final String _viewType = 'noosalt-flat-stage-${_viewCounter++}';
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
  List<Map<String, Object?>> _registeredShortcuts = const [];

  Uint8List? _sdkJsBytes;
  Uint8List? _uiKitCssBytes;
  Uint8List? _loaderJsBytes;
  bool _disposed = false;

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
    div['className'] = 'noosalt-stage-root'.toJS;
    div.callMethod<JSAny?>(
      'setAttribute'.toJS,
      'data-testid'.toJS,
      'noosalt-flat-stage'.toJS,
    );
    final style = div['style'] as JSObject;
    style['position'] = 'relative'.toJS;
    style['width'] = '100%'.toJS;
    style['height'] = '100%'.toJS;
    style['overflow'] = 'hidden'.toJS;
    style['background'] = 'transparent'.toJS;
    _stageRoot = div;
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
            if (!entry.visible) {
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
    _sdkJsBytes = await widget.gateway.readSysAsset('/sys/sdk/noosalt.js');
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
    if (type != 'noosalt:stage-attach') return;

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
        'type': 'noosalt:init',
        'meta': _controller.buildSessionMeta(
          pending.process,
          launchTarget: pending.launchTarget,
        ),
      }.jsify(),
    );
    if (pending.surfaceId == 'workbench') {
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

  bool _isHostVerifiedSurfaceInteraction(_WebMountedSurface entry) {
    if (!entry.visible) return false;
    final inert = (entry.iframe['inert'] as JSBoolean?)?.toDart ?? false;
    if (inert) return false;
    if (_isSurfaceDomFocused(entry)) return true;
    final nav = globalContext['navigator'] as JSObject?;
    final ua = nav?['userActivation'] as JSObject?;
    return (ua?['isActive'] as JSBoolean?)?.toDart ?? false;
  }

  void _observePortSurfaceInteraction(int callerPid) {
    final entry = _surfacesByPid[callerPid];
    if (entry == null || !entry.visible) return;
    if (_isHostVerifiedSurfaceInteraction(entry)) {
      _controller.handleSurfaceInteracted(entry.surfaceId);
      return;
    }
    Timer(Duration.zero, () {
      if (_disposed) return;
      final latest = _surfacesByPid[callerPid];
      if (latest == null) return;
      if (_isHostVerifiedSurfaceInteraction(latest)) {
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
        (typeJs as JSString).toDart == 'noosalt:surface-interacted') {
      _observePortSurfaceInteraction(callerPid);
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
      (isWorkbench ? 'workbench' : 'window').toJS,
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
      visible: isWorkbench,
      launchTarget: launchTarget,
    );
    _surfacesById[surfaceId] = entry;
    _surfacesByPid[process.pid] = entry;
    _pendingByNonce[attachNonce] = entry;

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
    final entry = _surfacesById.remove(surfaceId);
    _surfacesByPid.remove(pid);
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

  @override
  void applyFrame({
    required String shellLayer,
    required List<Map<String, Object?>> surfaces,
    required String? focusTarget,
  }) {
    final wb = _surfacesById['workbench'];
    if (wb != null) {
      final style = wb.iframe['style'] as JSObject;
      style['zIndex'] = (shellLayer == 'overlay' ? '1000' : '1').toJS;
      style['display'] = 'block'.toJS;
      wb.iframe['inert'] = false.toJS;
    }

    final seen = <String>{'workbench'};
    for (final spec in surfaces) {
      final sid = spec['surfaceId']?.toString() ?? '';
      if (sid.isEmpty || sid == 'workbench') continue;
      seen.add(sid);
      final entry = _surfacesById[sid];
      if (entry == null) continue;
      final visible = spec['visible'] == true;
      final rawRect = spec['rect'] is Map
          ? spec['rect'] as Map<Object?, Object?>
          : const <Object?, Object?>{};
      final zOrder = (spec['zOrder'] as num?)?.toInt() ?? 0;
      final style = entry.iframe['style'] as JSObject;
      entry.visible = visible;
      if (!visible) {
        entry.iframe['inert'] = true.toJS;
        style['display'] = 'none'.toJS;
        try {
          entry.iframe.callMethod<JSAny?>('blur'.toJS);
        } catch (_) {}
      } else {
        entry.iframe['inert'] = false.toJS;
        style['display'] = 'block'.toJS;
        style['left'] = '${(rawRect['x'] as num? ?? 0).round()}px'.toJS;
        style['top'] = '${(rawRect['y'] as num? ?? 0).round()}px'.toJS;
        style['width'] =
            '${max(0, (rawRect['width'] as num? ?? 0).round())}px'.toJS;
        style['height'] =
            '${max(0, (rawRect['height'] as num? ?? 0).round())}px'.toJS;
        style['zIndex'] = '${10 + max(0, zOrder)}'.toJS;
      }
    }

    for (final entry in _surfacesById.values) {
      if (seen.contains(entry.surfaceId)) continue;
      entry.visible = false;
      entry.iframe['inert'] = true.toJS;
      (entry.iframe['style'] as JSObject)['display'] = 'none'.toJS;
      try {
        entry.iframe.callMethod<JSAny?>('blur'.toJS);
      } catch (_) {}
    }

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
    if (entry == null || !entry.visible) return;
    try {
      entry.iframe.callMethod<JSAny?>('focus'.toJS);
      final cw = entry.iframe['contentWindow'] as JSObject?;
      cw?.callMethod<JSAny?>('focus'.toJS);
    } catch (_) {}
  }

  @override
  void pushProcessEvent(
    int pid,
    String eventName,
    Map<String, Object?> payload,
  ) {
    if (_disposed) return;
    final entry = _surfacesByPid[pid];
    final port = entry?.port;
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
  }) {}

  @override
  void registerInterceptedShortcuts(List<Map<String, Object?>> shortcuts) {
    _registeredShortcuts = shortcuts;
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
