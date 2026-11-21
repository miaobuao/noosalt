import 'package:flutter/services.dart';

/// Thin Option E zero-dependency native WebView platform-channel driver.
/// Exposes exactly 6 methods on `noosalt_webview`:
/// `create`, `setBounds`, `setVisible`, `loadUrl`, `snapshot`, `dispose`.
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

  Future<void> dispose({required String viewId});
}

class MethodChannelAppWebSurfaceDriver implements AppWebSurfaceDriver {
  static const MethodChannel channel = MethodChannel('noosalt_webview');

  const MethodChannelAppWebSurfaceDriver();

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
