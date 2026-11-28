import 'dart:js_interop';
import 'dart:js_interop_unsafe';

import 'stage_projection_script.dart';

const String _globalFactoryKey = '__spacekernelCreateStageProjectionEngine';

class StageRect {
  final double x;
  final double y;
  final double width;
  final double height;

  const StageRect({
    required this.x,
    required this.y,
    required this.width,
    required this.height,
  });

  bool approxEquals(StageRect other) =>
      (x - other.x).abs() < 1.5 &&
      (y - other.y).abs() < 1.5 &&
      (width - other.width).abs() < 1.5 &&
      (height - other.height).abs() < 1.5;

  Map<String, double> toJsMap() => <String, double>{
    'x': x,
    'y': y,
    'width': width,
    'height': height,
  };

  static StageRect? fromWire(Object? raw) {
    if (raw is! Map) return null;
    final x = (raw['x'] as num?)?.toDouble();
    final y = (raw['y'] as num?)?.toDouble();
    final w = (raw['width'] as num?)?.toDouble();
    final h = (raw['height'] as num?)?.toDouble();
    if (x == null || y == null || w == null || h == null) return null;
    if (!x.isFinite || !y.isFinite || !w.isFinite || !h.isFinite) return null;
    if (w <= 0 || h <= 0) return null;
    return StageRect(x: x, y: y, width: w, height: h);
  }
}

/// Thin Web JS-interop bridge delegating to the single shared
/// `kStageProjectionEngineJs` implementation used by both Web and Native stages.
class WebStageProjectionEngine {
  JSObject? _engine;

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
        '(function(){$kStageProjectionEngineJs\nwindow.$_globalFactoryKey=createStageProjectionEngine;})();'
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

  JSObject? _ensureEngine() {
    if (_engine != null) return _engine;
    final factory = _ensureGlobalFactory();
    if (factory == null) return null;
    final created = factory.callAsFunction(null);
    if (created != null && !created.isUndefined && !created.isNull) {
      _engine = created as JSObject;
    }
    return _engine;
  }

  void cancelPendingClose(String surfaceId) {
    _engine?.callMethod<JSAny?>('cancelPendingClose'.toJS, surfaceId.toJS);
  }

  void playOpen({
    required String surfaceId,
    required JSObject iframe,
    required StageRect targetRect,
    StageRect? originRect,
  }) {
    final engine = _ensureEngine();
    engine?.callMethod<JSAny?>(
      'playOpen'.toJS,
      surfaceId.toJS,
      iframe,
      targetRect.toJsMap().jsify(),
      originRect?.toJsMap().jsify(),
    );
  }

  void playClose({
    required String surfaceId,
    required JSObject iframe,
    required StageRect fromRect,
    StageRect? originRect,
    required void Function() onHideComplete,
  }) {
    final engine = _ensureEngine();
    if (engine == null) {
      onHideComplete();
      return;
    }
    engine.callMethodVarArgs<JSAny?>(
      'playClose'.toJS,
      <JSAny?>[
        surfaceId.toJS,
        iframe,
        fromRect.toJsMap().jsify(),
        originRect?.toJsMap().jsify(),
        (() {
          onHideComplete();
        }).toJS,
      ],
    );
  }

  void playRelayoutFlip({
    required JSObject iframe,
    required StageRect prevRect,
    required StageRect nextRect,
  }) {
    _engine?.callMethod<JSAny?>(
      'playRelayoutFlip'.toJS,
      iframe,
      prevRect.toJsMap().jsify(),
      nextRect.toJsMap().jsify(),
    );
  }

  void dispose() {
    _engine?.callMethod<JSAny?>('dispose'.toJS);
    _engine = null;
  }
}
