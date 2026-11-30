import 'package:flutter/services.dart';

/// Thin zero-dependency native WebView platform-channel driver on `spacekernel_webview`:
/// `create`, `setBounds`, `setVisible`, `loadUrl`, `snapshot`,
/// `setAllowedLoopbackPorts`, `setInterceptedKeys`, `clearOriginData`, `dispose`.
abstract interface class AppWebSurfaceDriver {
  static AppWebSurfaceDriver Function()? testFactoryOverride;

  static AppWebSurfaceDriver createDefault() {
    final override = testFactoryOverride;
    if (override != null) {
      return override();
    }
    return const MethodChannelAppWebSurfaceDriver();
  }

  /// Creates the native WebView host overlay for [viewId].
  /// Returns `true` if a native WebView backend is active, or `false` if running
  /// in a headless/unsupported environment (e.g. unit tests without platform shim).
  Future<bool> create({
    required String viewId,
    required Rect bounds,
    required bool visible,
    String? initialUrl,
  });

  Future<void> setBounds({
    required String viewId,
    required Rect bounds,
  });

  Future<void> setVisible({
    required String viewId,
    required bool visible,
  });

  Future<void> loadUrl({
    required String viewId,
    required String url,
  });

  Future<Uint8List?> snapshot({required String viewId});

  Future<void> setAllowedLoopbackPorts({
    required String viewId,
    required int stagePort,
    required List<int> childPorts,
  });

  Future<void> setInterceptedKeys({
    required String viewId,
    required List<Map<String, Object?>> keys,
  });

  /// Clears browser storage for [origin].
  ///
  /// Engines that support exact `scheme://host:port` origin scoping (WebView2,
  /// Android WebStorage) always wipe [origin]. Host-scoped engines (WebKit) only
  /// perform a host-wide wipe when [allowHostWideWipe] is `true` (for example
  /// after all sibling loopback processes have exited or on stage teardown),
  /// preventing live sibling surfaces on `localhost` from losing storage.
  Future<void> clearOriginData({
    required String viewId,
    required String origin,
    bool allowHostWideWipe = false,
  });

  void setNativeKeyHandler(
    void Function(String viewId, Map<String, dynamic> event)? handler,
  );

  Future<void> dispose({required String viewId});
}

class MethodChannelAppWebSurfaceDriver implements AppWebSurfaceDriver {
  static const MethodChannel channel = MethodChannel('spacekernel_webview');
  static void Function(String viewId, Map<String, dynamic> event)? _keyHandler;
  static bool _handlerRegistered = false;

  const MethodChannelAppWebSurfaceDriver();

  @override
  void setNativeKeyHandler(
    void Function(String viewId, Map<String, dynamic> event)? handler,
  ) {
    _keyHandler = handler;
    if (!_handlerRegistered) {
      _handlerRegistered = true;
      channel.setMethodCallHandler((call) async {
        if (call.method == 'onNativeKeyIntercepted') {
          final args = call.arguments;
          if (args is Map) {
            final map = Map<String, dynamic>.from(args);
            final viewId = map['viewId']?.toString() ?? '';
            _keyHandler?.call(viewId, map);
          }
        }
        return null;
      });
    }
  }

  Map<String, Object?> _rectArgs(Rect bounds) => <String, Object?>{
    'x': bounds.left,
    'y': bounds.top,
    'width': bounds.width,
    'height': bounds.height,
  };

  @override
  Future<bool> create({
    required String viewId,
    required Rect bounds,
    required bool visible,
    String? initialUrl,
  }) async {
    try {
      final res = await channel.invokeMethod<Object?>('create', <String, Object?>{
        'viewId': viewId,
        ..._rectArgs(bounds),
        'visible': visible,
        'initialUrl': ?initialUrl,
      });
      if (res is bool) return res;
      return true;
    } on MissingPluginException {
      return false;
    } on PlatformException {
      return false;
    }
  }

  @override
  Future<void> setBounds({
    required String viewId,
    required Rect bounds,
  }) async {
    try {
      await channel.invokeMethod<void>('setBounds', <String, Object?>{
        'viewId': viewId,
        ..._rectArgs(bounds),
      });
    } on MissingPluginException {
      // Headless environment.
    } on PlatformException {
      // Best-effort bounds update.
    }
  }

  @override
  Future<void> setVisible({
    required String viewId,
    required bool visible,
  }) async {
    try {
      await channel.invokeMethod<void>('setVisible', <String, Object?>{
        'viewId': viewId,
        'visible': visible,
      });
    } on MissingPluginException {
      // Headless environment.
    } on PlatformException {
      // Best-effort visibility toggle.
    }
  }

  @override
  Future<void> loadUrl({
    required String viewId,
    required String url,
  }) async {
    try {
      await channel.invokeMethod<void>('loadUrl', <String, Object?>{
        'viewId': viewId,
        'url': url,
      });
    } on MissingPluginException {
      // Headless environment.
    } on PlatformException {
      // Best-effort navigation.
    }
  }

  @override
  Future<Uint8List?> snapshot({required String viewId}) async {
    try {
      return await channel.invokeMethod<Uint8List>('snapshot', <String, Object?>{
        'viewId': viewId,
      });
    } on MissingPluginException {
      return null;
    } on PlatformException {
      return null;
    }
  }

  @override
  Future<void> setAllowedLoopbackPorts({
    required String viewId,
    required int stagePort,
    required List<int> childPorts,
  }) async {
    try {
      await channel.invokeMethod<void>(
        'setAllowedLoopbackPorts',
        <String, Object?>{
          'viewId': viewId,
          'stagePort': stagePort,
          'childPorts': childPorts,
        },
      );
    } on MissingPluginException {
      // Headless environment.
    } on PlatformException {
      // Best-effort port allowlist sync.
    }
  }

  @override
  Future<void> setInterceptedKeys({
    required String viewId,
    required List<Map<String, Object?>> keys,
  }) async {
    try {
      await channel.invokeMethod<void>('setInterceptedKeys', <String, Object?>{
        'viewId': viewId,
        'keys': keys,
      });
    } on MissingPluginException {
      // Headless environment.
    } on PlatformException {
      // Best-effort key interception sync.
    }
  }

  @override
  Future<void> clearOriginData({
    required String viewId,
    required String origin,
    bool allowHostWideWipe = false,
  }) async {
    try {
      await channel.invokeMethod<void>('clearOriginData', <String, Object?>{
        'viewId': viewId,
        'origin': origin,
        'allowHostWideWipe': allowHostWideWipe,
      });
    } on MissingPluginException {
      // Headless environment.
    } on PlatformException {
      // Best-effort origin data cleanup.
    }
  }

  @override
  Future<void> dispose({required String viewId}) async {
    try {
      await channel.invokeMethod<void>('dispose', <String, Object?>{
        'viewId': viewId,
      });
    } on MissingPluginException {
      // Headless environment.
    } on PlatformException {
      // Best-effort disposal.
    }
  }
}
