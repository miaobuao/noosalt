import 'dart:js_interop';
import 'dart:js_interop_unsafe';

import 'stage_scene_runtime.dart';

const String _globalFactoryKey = '__spacekernelCreateStageSceneRuntime';

/// Thin Web JS-interop bridge delegating to the single shared
/// `kStageSceneRuntimeJs` engine used verbatim by both Web and Native stages.
class WebStageSceneRuntime {
  JSObject? _runtime;

  static JSFunction? _ensureGlobalFactory() {
    final existing = globalContext[_globalFactoryKey];
    if (existing != null && !existing.isUndefined && !existing.isNull) {
      return existing as JSFunction;
    }
    final doc = globalContext['document'] as JSObject?;
    final head = doc?['head'] as JSObject?;
    if (doc == null || head == null) return null;
    final script = doc.callMethod<JSObject>('createElement'.toJS, 'script'.toJS);
    script['textContent'] =
        '(function(){$kStageSceneRuntimeJs\nwindow.$_globalFactoryKey=createStageSceneRuntime;})();'
            .toJS;
    head.callMethod<JSAny?>('appendChild'.toJS, script);
    try {
      script.callMethod<JSAny?>('remove'.toJS);
    } catch (_) {}
    final created = globalContext[_globalFactoryKey];
    if (created != null && !created.isUndefined && !created.isNull) {
      return created as JSFunction;
    }
    return null;
  }

  void attach({
    required JSObject stageRoot,
    required void Function(String surfaceId) onInactiveSurfacePointer,
  }) {
    if (_runtime != null) return;
    final factory = _ensureGlobalFactory();
    if (factory == null) return;
    final opts = JSObject();
    opts['stageRoot'] = stageRoot;
    opts['onInactiveSurfacePointer'] = ((JSString sid) {
      onInactiveSurfacePointer(sid.toDart);
    }).toJS;
    final created = factory.callAsFunction(null, opts);
    if (created != null && !created.isUndefined && !created.isNull) {
      _runtime = created as JSObject;
    }
  }

  void registerSurface({
    required String surfaceId,
    required JSObject iframe,
    required bool isWm,
  }) {
    _runtime?.callMethod<JSAny?>(
      'registerSurface'.toJS,
      surfaceId.toJS,
      iframe,
      (isWm ? 'wm' : 'window').toJS,
    );
  }

  void unregisterSurface(String surfaceId) {
    _runtime?.callMethod<JSAny?>('unregisterSurface'.toJS, surfaceId.toJS);
  }

  bool isVisible(String surfaceId) {
    final res = _runtime?.callMethod<JSBoolean?>(
      'isVisible'.toJS,
      surfaceId.toJS,
    );
    return res?.toDart ?? false;
  }

  void applyFrame({
    required String shellLayer,
    required List<Map<String, Object?>> surfaces,
    required String? seatTarget,
  }) {
    final msg = <String, Object?>{
      'shellLayer': shellLayer,
      'surfaces': surfaces,
      'seatTarget': ?seatTarget,
    };
    _runtime?.callMethod<JSAny?>('applyFrame'.toJS, msg.jsify());
  }

  void dispose() {
    _runtime?.callMethod<JSAny?>('dispose'.toJS);
    _runtime = null;
  }
}
