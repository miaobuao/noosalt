import 'compositor_state.dart';

/// Closed elevation tier for a composited surface container.
enum SurfaceElevation {
  none('none'),
  floating('floating'),
  raised('raised');

  final String wire;
  const SurfaceElevation(this.wire);

  static SurfaceElevation fromWire(Object? raw) {
    return switch (raw?.toString()) {
      'floating' => SurfaceElevation.floating,
      'raised' => SurfaceElevation.raised,
      _ => SurfaceElevation.none,
    };
  }
}

/// Declarative visual presentation properties for a surface container.
/// Pure GPU box styling with zero product/UI widget concepts.
class SurfaceVisualStyle {
  final double borderRadius;
  final SurfaceElevation elevation;
  final double opacity;
  final CompositorRect? clipRect;

  const SurfaceVisualStyle({
    this.borderRadius = 0,
    this.elevation = SurfaceElevation.none,
    this.opacity = 1,
    this.clipRect,
  });

  Map<String, Object?> toWireMap() => <String, Object?>{
    'borderRadius': borderRadius,
    'elevation': elevation.wire,
    'opacity': opacity,
    if (clipRect != null)
      'clipRect': <String, num>{
        'x': clipRect!.x,
        'y': clipRect!.y,
        'width': clipRect!.width,
        'height': clipRect!.height,
      },
  };
}

/// Closed declarative transition specification submitted by the active WM
/// and executed without hardcoded policy by the Stage GPU compositor.
sealed class SurfaceTransition {
  const SurfaceTransition();

  Map<String, Object?> toWireMap();
}

final class NoneTransition extends SurfaceTransition {
  const NoneTransition();

  @override
  Map<String, Object?> toWireMap() => const <String, Object?>{'kind': 'none'};
}

final class FlipTransition extends SurfaceTransition {
  final int durationMs;
  final String easing;

  const FlipTransition({required this.durationMs, required this.easing});

  @override
  Map<String, Object?> toWireMap() => <String, Object?>{
    'kind': 'flip',
    'durationMs': durationMs,
    'easing': easing,
  };
}

final class FadeScaleTransition extends SurfaceTransition {
  final double fromScale;
  final int durationMs;
  final String easing;
  final double borderRadiusPx;

  const FadeScaleTransition({
    required this.fromScale,
    required this.durationMs,
    required this.easing,
    required this.borderRadiusPx,
  });

  @override
  Map<String, Object?> toWireMap() => <String, Object?>{
    'kind': 'fade_scale',
    'fromScale': fromScale,
    'durationMs': durationMs,
    'easing': easing,
    'borderRadiusPx': borderRadiusPx,
  };
}

final class ArcTransition extends SurfaceTransition {
  final CompositorRect originRect;
  final double arcLiftPx;
  final int durationMs;
  final String easing;
  final double borderRadiusPx;
  final bool elevation;

  const ArcTransition({
    required this.originRect,
    required this.arcLiftPx,
    required this.durationMs,
    required this.easing,
    required this.borderRadiusPx,
    required this.elevation,
  });

  @override
  Map<String, Object?> toWireMap() => <String, Object?>{
    'kind': 'arc',
    'originRect': <String, num>{
      'x': originRect.x,
      'y': originRect.y,
      'width': originRect.width,
      'height': originRect.height,
    },
    'arcLiftPx': arcLiftPx,
    'durationMs': durationMs,
    'easing': easing,
    'borderRadiusPx': borderRadiusPx,
    'elevation': elevation,
  };
}

/// Validated, normalized per-surface frame specification ready for both
/// `CompositorStateMachine` and the Stage scene runtime.
class ParsedSurfaceFrameSpec {
  final String surfaceId;
  final CompositorRect rect;
  final bool visible;
  final int zOrder;
  final SurfaceVisualStyle? style;
  final SurfaceTransition? enterTransition;
  final SurfaceTransition? exitTransition;
  final SurfaceTransition? relayoutTransition;
  final bool interceptInactivePointer;

  const ParsedSurfaceFrameSpec({
    required this.surfaceId,
    required this.rect,
    required this.visible,
    required this.zOrder,
    this.style,
    this.enterTransition,
    this.exitTransition,
    this.relayoutTransition,
    this.interceptInactivePointer = false,
  });

  CompositorSurfacePlacement toPlacement() => CompositorSurfacePlacement(
    surfaceId: surfaceId,
    rect: rect,
    visible: visible,
    clipRect: style?.clipRect,
  );

  Map<String, Object?> toWireMap() => <String, Object?>{
    'surfaceId': surfaceId,
    'visible': visible,
    'zOrder': zOrder,
    'rect': <String, num>{
      'x': rect.x,
      'y': rect.y,
      'width': rect.width,
      'height': rect.height,
    },
    if (style != null) 'style': style!.toWireMap(),
    if (enterTransition != null)
      'enterTransition': enterTransition!.toWireMap(),
    if (exitTransition != null) 'exitTransition': exitTransition!.toWireMap(),
    if (relayoutTransition != null)
      'relayoutTransition': relayoutTransition!.toWireMap(),
    if (interceptInactivePointer) 'interceptInactivePointer': true,
  };
}

/// Strictly validates and clamps incoming declarative `SurfaceFrameSpec` wire
/// payloads at the compositor boundary before they reach the Stage DOM.
abstract final class SurfaceFrameSpecParser {
  static const int maxDurationMs = 1500;
  static const double maxBorderRadiusPx = 48.0;
  static const double maxArcLiftPx = 320.0;

  static const Set<String> _namedEasings = <String>{
    'linear',
    'ease',
    'ease-in',
    'ease-out',
    'ease-in-out',
  };

  static final RegExp _cubicBezierRe = RegExp(
    r'^cubic-bezier\(\s*'
    r'(-?(?:\d+(?:\.\d+)?|\.\d+))\s*,\s*'
    r'(-?(?:\d+(?:\.\d+)?|\.\d+))\s*,\s*'
    r'(-?(?:\d+(?:\.\d+)?|\.\d+))\s*,\s*'
    r'(-?(?:\d+(?:\.\d+)?|\.\d+))\s*\)$',
  );

  static String sanitizeEasing(Object? raw, {required String fallback}) {
    final text = raw?.toString().trim() ?? '';
    if (text.isEmpty || text.length > 80) return fallback;
    if (_namedEasings.contains(text)) return text;
    final match = _cubicBezierRe.firstMatch(text);
    if (match == null) return fallback;
    final x1 = double.tryParse(match.group(1)!);
    final y1 = double.tryParse(match.group(2)!);
    final x2 = double.tryParse(match.group(3)!);
    final y2 = double.tryParse(match.group(4)!);
    if (x1 == null ||
        y1 == null ||
        x2 == null ||
        y2 == null ||
        !x1.isFinite ||
        !y1.isFinite ||
        !x2.isFinite ||
        !y2.isFinite) {
      return fallback;
    }
    // CSS spec requires cubic-bezier x1 and x2 to be in [0, 1].
    if (x1 < 0 || x1 > 1 || x2 < 0 || x2 > 1) return fallback;
    if (y1.abs() > 4 || y2.abs() > 4) return fallback;
    return 'cubic-bezier($x1, $y1, $x2, $y2)';
  }

  static double _clampFinite(
    Object? raw, {
    required double min,
    required double max,
    required double fallback,
  }) {
    final val = (raw as num?)?.toDouble();
    if (val == null || !val.isFinite) return fallback;
    return val.clamp(min, max).toDouble();
  }

  static int _clampDuration(Object? raw, {required int fallback}) {
    final val = (raw as num?)?.toDouble();
    if (val == null || !val.isFinite) return fallback;
    return val.round().clamp(0, maxDurationMs);
  }

  static CompositorRect? parsePositiveRect(Object? raw) {
    if (raw is! Map) return null;
    final x = (raw['x'] as num?)?.toDouble();
    final y = (raw['y'] as num?)?.toDouble();
    final w = (raw['width'] as num?)?.toDouble();
    final h = (raw['height'] as num?)?.toDouble();
    if (x == null || y == null || w == null || h == null) return null;
    if (!x.isFinite || !y.isFinite || !w.isFinite || !h.isFinite) return null;
    if (w <= 0 || h <= 0) return null;
    return CompositorRect(x: x, y: y, width: w, height: h);
  }

  static CompositorRect parseRectOrZero(Object? raw) {
    if (raw is! Map) {
      return const CompositorRect(x: 0, y: 0, width: 0, height: 0);
    }
    final x = _clampFinite(raw['x'], min: -32768, max: 32768, fallback: 0);
    final y = _clampFinite(raw['y'], min: -32768, max: 32768, fallback: 0);
    final w = _clampFinite(raw['width'], min: 0, max: 32768, fallback: 0);
    final h = _clampFinite(raw['height'], min: 0, max: 32768, fallback: 0);
    return CompositorRect(x: x, y: y, width: w, height: h);
  }

  static SurfaceVisualStyle? parseStyle(Object? raw) {
    if (raw is! Map) return null;
    final borderRadius = _clampFinite(
      raw['borderRadius'],
      min: 0,
      max: maxBorderRadiusPx,
      fallback: 0,
    );
    final elevation = SurfaceElevation.fromWire(raw['elevation']);
    final opacity = _clampFinite(raw['opacity'], min: 0, max: 1, fallback: 1);
    final clipRect = parsePositiveRect(raw['clipRect']);
    return SurfaceVisualStyle(
      borderRadius: borderRadius,
      elevation: elevation,
      opacity: opacity,
      clipRect: clipRect,
    );
  }

  static SurfaceTransition? parseTransition(Object? raw) {
    if (raw is! Map) return null;
    final kind = raw['kind']?.toString() ?? '';
    switch (kind) {
      case 'none':
        return const NoneTransition();
      case 'flip':
        return FlipTransition(
          durationMs: _clampDuration(raw['durationMs'], fallback: 220),
          easing: sanitizeEasing(
            raw['easing'],
            fallback: 'cubic-bezier(0.2, 0.9, 0.2, 1)',
          ),
        );
      case 'fade_scale':
        return FadeScaleTransition(
          fromScale: _clampFinite(
            raw['fromScale'],
            min: 0.05,
            max: 1.5,
            fallback: 0.975,
          ),
          durationMs: _clampDuration(raw['durationMs'], fallback: 180),
          easing: sanitizeEasing(
            raw['easing'],
            fallback: 'cubic-bezier(0.16, 1, 0.3, 1)',
          ),
          borderRadiusPx: _clampFinite(
            raw['borderRadiusPx'],
            min: 0,
            max: maxBorderRadiusPx,
            fallback: 0,
          ),
        );
      case 'arc':
        final origin = parsePositiveRect(raw['originRect']);
        if (origin == null) return const NoneTransition();
        return ArcTransition(
          originRect: origin,
          arcLiftPx: _clampFinite(
            raw['arcLiftPx'],
            min: 0,
            max: maxArcLiftPx,
            fallback: 0,
          ),
          durationMs: _clampDuration(raw['durationMs'], fallback: 360),
          easing: sanitizeEasing(
            raw['easing'],
            fallback: 'cubic-bezier(0.22, 0.85, 0.32, 1)',
          ),
          borderRadiusPx: _clampFinite(
            raw['borderRadiusPx'],
            min: 0,
            max: maxBorderRadiusPx,
            fallback: 0,
          ),
          elevation: raw['elevation'] == true,
        );
      default:
        return null;
    }
  }

  static ParsedSurfaceFrameSpec? parse(Object? raw) {
    if (raw is! Map) return null;
    final sid = raw['surfaceId']?.toString() ?? '';
    if (sid.isEmpty) return null;
    final visible = raw['visible'] == true;
    final zOrder = ((raw['zOrder'] as num?)?.toInt() ?? 0).clamp(0, 900);
    return ParsedSurfaceFrameSpec(
      surfaceId: sid,
      rect: parseRectOrZero(raw['rect']),
      visible: visible,
      zOrder: zOrder,
      style: parseStyle(raw['style']),
      enterTransition: parseTransition(raw['enterTransition']),
      exitTransition: parseTransition(raw['exitTransition']),
      relayoutTransition: parseTransition(raw['relayoutTransition']),
      interceptInactivePointer: raw['interceptInactivePointer'] == true,
    );
  }
}
