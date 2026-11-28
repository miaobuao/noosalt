import 'dart:math' as math;

import 'package:flutter/foundation.dart' show defaultTargetPlatform;
import 'package:flutter/material.dart';

import '../../rust/api/dto.dart';
import 'app_theme.dart';

const int kMinUiScalePct = 75;
const int kMaxUiScalePct = 160;
const int kDefaultUiScalePct = 100;
const int kMinDockOpacityPct = 0;
const int kMaxDockOpacityPct = 100;
const int kDefaultDockOpacityPct = 84;
const int kMaxDockBlurPx = 40;
const int kDefaultDockBlurPx = 20;
const int kMinWindowOpacityPct = 20;
const int kMaxWindowOpacityPct = 100;
const int kDefaultWindowOpacityPct = 100;
const int kMaxWindowBlurPx = 40;
const int kDefaultWindowBlurPx = 20;
const int kMaxWallpaperDimPct = 60;
const int kDefaultWallpaperDimPct = 0;
const double kAdaptiveBaseWidth = 1600.0;
const double kAdaptiveBaseHeight = 960.0;
const double kMaxAdaptiveUiScale = 1.45;

/// Computes an ergonomic UI scale factor from the host viewport size (in CSS
/// logical pixels) using the limiting axis against a 1600×960 desktop baseline.
///
/// - Phone, tablet, half-screen, and <=1600×960 laptops stay strictly at 1.00.
/// - Wide/tall 2K & 4K monitors scale smoothly via a sub-linear power curve so
///   text & controls stay physically legible without losing desktop workspace.
/// - Ultra-wide short strips or narrow tall panes stay at 1.00 because the
///   shorter axis limits scaling.
double computeAdaptiveUiScale(Size viewportSize) {
  final width = viewportSize.width;
  final height = viewportSize.height;
  if (!width.isFinite || !height.isFinite || width <= 0 || height <= 0) {
    return 1.0;
  }
  final effectiveRatio = math.min(
    width / kAdaptiveBaseWidth,
    height / kAdaptiveBaseHeight,
  );
  if (effectiveRatio <= 1.0) {
    return 1.0;
  }
  final raw = 1.0 + 0.34 * math.pow(effectiveRatio - 1.0, 0.78).toDouble();
  final clamped = raw.clamp(1.0, kMaxAdaptiveUiScale);
  return (clamped * 100).round() / 100.0;
}

double resolveEffectiveUiScale({
  required ClientUiScaleModeDto mode,
  required int manualPct,
  required Size viewportSize,
}) {
  if (mode == ClientUiScaleModeDto.auto) {
    return computeAdaptiveUiScale(viewportSize);
  }
  final clampedPct = manualPct.clamp(kMinUiScalePct, kMaxUiScalePct);
  return clampedPct / 100.0;
}

String _colorToCss(Color color) {
  final argb = color.toARGB32().toRadixString(16).padLeft(8, '0');
  return '#${argb.substring(2)}';
}

String _rgbaToCss(Color color, double alpha) {
  final r = (color.r * 255).round().clamp(0, 255);
  final g = (color.g * 255).round().clamp(0, 255);
  final b = (color.b * 255).round().clamp(0, 255);
  return 'rgba($r, $g, $b, ${alpha.toStringAsFixed(2)})';
}

bool _isCoarsePointer(TargetPlatform platform) {
  return platform == TargetPlatform.iOS || platform == TargetPlatform.android;
}

String _roleWire(MemberRoleDto? role) {
  return switch (role) {
    MemberRoleDto.owner => 'Owner',
    MemberRoleDto.manager => 'Manager',
    MemberRoleDto.editor => 'Editor',
    MemberRoleDto.viewer || null => 'Viewer',
  };
}

bool _canWriteRole(MemberRoleDto? role) =>
    role != null && role != MemberRoleDto.viewer;

String _scaleModeWire(ClientUiScaleModeDto mode) => switch (mode) {
  ClientUiScaleModeDto.auto => 'auto',
  ClientUiScaleModeDto.manual => 'manual',
};

String _wallpaperFitWire(WallpaperFitDto fit) => switch (fit) {
  WallpaperFitDto.cover => 'cover',
  WallpaperFitDto.contain => 'contain',
  WallpaperFitDto.center => 'center',
};

Map<String, Object?>? hostAssetInfoToWireMap(HostAssetInfoDto? info) {
  if (info == null) return null;
  return <String, Object?>{
    'slot': info.slot,
    'revision': info.revision.toInt(),
    'fileName': info.fileName,
    'mime': info.mime,
    'kind': info.kind == HostAssetMediaKindDto.video ? 'video' : 'image',
    'sizeBytes': info.sizeBytes.toInt(),
  };
}

Map<String, String> buildDesignTokens(
  BuildContext context, {
  double uiScale = 1.0,
  int dockOpacityPct = kDefaultDockOpacityPct,
  int dockBlurPx = kDefaultDockBlurPx,
  int windowOpacityPct = kDefaultWindowOpacityPct,
  int windowBlurPx = kDefaultWindowBlurPx,
}) {
  final theme = Theme.of(context);
  final cs = theme.colorScheme;
  final isDark = theme.brightness == Brightness.dark;
  final coarse = _isCoarsePointer(defaultTargetPlatform);
  final clampedScale = uiScale.isFinite
      ? uiScale.clamp(kMinUiScalePct / 100.0, kMaxUiScalePct / 100.0)
      : 1.0;
  final clampedDockOpacity =
      dockOpacityPct.clamp(kMinDockOpacityPct, kMaxDockOpacityPct);
  final clampedDockBlur = dockBlurPx.clamp(0, kMaxDockBlurPx);
  final clampedWinOpacity =
      windowOpacityPct.clamp(kMinWindowOpacityPct, kMaxWindowOpacityPct);
  final clampedWinBlur = windowBlurPx.clamp(0, kMaxWindowBlurPx);
  final isTranslucent = clampedWinOpacity < 100;
  final winAlpha = clampedWinOpacity / 100.0;

  String surfaceColor(Color base, {double alphaBoost = 0.0}) {
    if (!isTranslucent) return _colorToCss(base);
    return _rgbaToCss(base, (winAlpha + alphaBoost).clamp(0.0, 1.0));
  }

  final recessedColor =
      isDark ? const Color(0xFF0F1016) : const Color(0xFFF1F2F7);
  final elevatedColor =
      isDark ? const Color(0xFF1E202B) : const Color(0xFFFFFFFF);
  final floatingColor =
      isDark ? const Color(0xFF242736) : const Color(0xFFFFFFFF);

  return <String, String>{
    '--ui-bg': surfaceColor(cs.surfaceContainer),
    '--ui-bg-solid': _colorToCss(cs.surfaceContainer),
    '--ui-surface': surfaceColor(cs.surface),
    '--ui-surface-solid': _colorToCss(cs.surface),
    '--ui-surface-low': surfaceColor(cs.surfaceContainerLow),
    '--ui-surface-low-solid': _colorToCss(cs.surfaceContainerLow),
    '--ui-surface-container': surfaceColor(cs.surfaceContainer),
    '--ui-surface-high': surfaceColor(cs.surfaceContainerHigh, alphaBoost: 0.06),
    '--ui-surface-highest': surfaceColor(
      cs.surfaceContainerHighest,
      alphaBoost: 0.10,
    ),
    '--ui-surface-recessed': surfaceColor(recessedColor),
    '--ui-surface-elevated': surfaceColor(elevatedColor, alphaBoost: 0.14),
    '--ui-surface-floating': surfaceColor(floatingColor, alphaBoost: 0.16),
    '--ui-dock-opacity': (clampedDockOpacity / 100.0).toStringAsFixed(2),
    '--ui-dock-blur': '${clampedDockBlur}px',
    '--ui-window-opacity': winAlpha.toStringAsFixed(2),
    '--ui-window-blur': '${clampedWinBlur}px',
    '--ui-highlight-top': isDark
        ? 'inset 0 1px 0 rgba(255, 255, 255, 0.08)'
        : 'inset 0 1px 0 rgba(255, 255, 255, 0.92)',
    '--ui-shadow-inset': isDark
        ? 'inset 0 1px 2px rgba(0, 0, 0, 0.45)'
        : 'inset 0 1px 2px rgba(15, 23, 42, 0.07)',
    '--ui-shadow-xs': isDark
        ? '0 1px 2px rgba(0, 0, 0, 0.38)'
        : '0 1px 2px rgba(15, 23, 42, 0.06)',
    '--ui-shadow-sm': isDark
        ? '0 1px 2px rgba(0, 0, 0, 0.45), 0 4px 12px -2px rgba(0, 0, 0, 0.42)'
        : '0 1px 2px rgba(15, 23, 42, 0.05), 0 4px 12px -2px rgba(15, 23, 42, 0.07)',
    '--ui-shadow-md': isDark
        ? '0 2px 6px rgba(0, 0, 0, 0.50), 0 10px 28px -6px rgba(0, 0, 0, 0.62)'
        : '0 2px 6px -1px rgba(15, 23, 42, 0.06), 0 10px 28px -6px rgba(15, 23, 42, 0.12)',
    '--ui-shadow-lg': isDark
        ? '0 8px 22px -6px rgba(0, 0, 0, 0.65), 0 24px 60px -12px rgba(0, 0, 0, 0.78)'
        : '0 8px 20px -6px rgba(15, 23, 42, 0.10), 0 24px 60px -12px rgba(15, 23, 42, 0.22)',
    '--ui-ink': _colorToCss(cs.onSurface),
    '--ui-muted': _colorToCss(cs.onSurfaceVariant),
    '--ui-primary': _colorToCss(cs.primary),
    '--ui-on-primary': _colorToCss(cs.onPrimary),
    '--ui-primary-container': _colorToCss(cs.primaryContainer),
    '--ui-on-primary-container': _colorToCss(cs.onPrimaryContainer),
    '--ui-secondary-container': _colorToCss(cs.secondaryContainer),
    '--ui-on-secondary-container': _colorToCss(cs.onSecondaryContainer),
    '--ui-tertiary-container': _colorToCss(cs.tertiaryContainer),
    '--ui-on-tertiary-container': _colorToCss(cs.onTertiaryContainer),
    '--ui-error': _colorToCss(cs.error),
    '--ui-on-error': _colorToCss(cs.onError),
    '--ui-error-container': _colorToCss(cs.errorContainer),
    '--ui-on-error-container': _colorToCss(cs.onErrorContainer),
    '--ui-success': _colorToCss(emeraldAccent(cs)),
    '--ui-outline': _colorToCss(cs.outline),
    '--ui-outline-variant': _colorToCss(cs.outlineVariant),
    '--ui-border': _rgbaToCss(cs.outlineVariant, isDark ? 0.55 : 0.48),
    '--ui-scrim': isDark ? 'rgba(0, 0, 0, 0.56)' : 'rgba(12, 14, 24, 0.36)',
    '--ui-font-sans':
        '-apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", "Hiragino Sans GB", "Microsoft YaHei", "Noto Sans CJK SC", system-ui, sans-serif',
    '--ui-font-mono':
        '"JetBrains Mono", "SF Mono", Menlo, Consolas, monospace',
    '--ui-scale': clampedScale.toStringAsFixed(2),
    '--ui-text-xs': '0.6875rem',
    '--ui-text-sm': '0.8125rem',
    '--ui-text-md': '0.875rem',
    '--ui-text-lg': '1rem',
    '--ui-text-xl': '1.125rem',
    '--ui-radius-xs': '0.375rem',
    '--ui-radius-sm': '0.5rem',
    '--ui-radius-md': '0.75rem',
    '--ui-radius-lg': '1rem',
    '--ui-radius-xl': '1.25rem',
    '--ui-radius-pill': '999px',
    '--ui-control-radius': coarse ? '999px' : '0.5rem',
    '--ui-space-1': '0.25rem',
    '--ui-space-2': '0.5rem',
    '--ui-space-3': '0.75rem',
    '--ui-space-4': '1rem',
    '--ui-space-5': '1.25rem',
    '--ui-space-6': '1.5rem',
    '--ui-bar-height': coarse ? '3rem' : '2.75rem',
    '--ui-touch-min': coarse ? '2.75rem' : '2rem',
    '--ui-stage-narrow': '45rem',
    '--ui-stage-medium': '57.5rem',
    '--ui-stage-wide': '80rem',
    '--ui-ease-standard': 'cubic-bezier(0.2, 0.0, 0.0, 1.0)',
    '--ui-ease-emphasized': 'cubic-bezier(0.05, 0.7, 0.1, 1.0)',
    '--ui-duration-fast': '140ms',
    '--ui-duration-medium': '240ms',
  };
}

Map<String, Object?> buildAppEnv(
  BuildContext context, {
  required SpaceSummaryDto space,
  String? userHex,
  ClientUiScaleModeDto uiScaleMode = ClientUiScaleModeDto.auto,
  int uiScalePct = kDefaultUiScalePct,
  double? effectiveUiScale,
}) {
  final theme = Theme.of(context);
  final locale = Localizations.localeOf(context).languageCode;
  final isDark = theme.brightness == Brightness.dark;
  final coarse = _isCoarsePointer(defaultTargetPlatform);
  final viewportSize = MediaQuery.sizeOf(context);
  final compactHost = viewportSize.width < 640;
  final scale =
      effectiveUiScale ??
      resolveEffectiveUiScale(
        mode: uiScaleMode,
        manualPct: uiScalePct,
        viewportSize: viewportSize,
      );

  return <String, Object?>{
    'locale': locale,
    'isDark': isDark,
    'pointer': coarse ? 'coarse' : 'fine',
    'compactHost': compactHost,
    'uiScale': scale,
    'uiScaleMode': _scaleModeWire(uiScaleMode),
    'uiScalePct': uiScalePct.clamp(kMinUiScalePct, kMaxUiScalePct),
    'viewportWidth': viewportSize.width.round(),
    'viewportHeight': viewportSize.height.round(),
    'spaceHex': space.spaceHex,
    'spaceName': space.name,
    'spaceRole': _roleWire(space.role),
    'canWriteSpace': _canWriteRole(space.role),
    'isPersonalSpace': space.isPersonal,
    'memberCount': space.memberCount.toInt(),
    'userHex': userHex,
  };
}

Map<String, Object?> buildStandaloneAppEnv(
  BuildContext context, {
  SpaceSummaryDto? activeSpace,
  List<SpaceSummaryDto> availableSpaces = const [],
  String? userHex,
  ClientUiScaleModeDto uiScaleMode = ClientUiScaleModeDto.auto,
  int uiScalePct = kDefaultUiScalePct,
  double? effectiveUiScale,
  int dockOpacityPct = kDefaultDockOpacityPct,
  int dockBlurPx = kDefaultDockBlurPx,
  int windowOpacityPct = kDefaultWindowOpacityPct,
  int windowBlurPx = kDefaultWindowBlurPx,
  WallpaperFitDto wallpaperFit = WallpaperFitDto.cover,
  int wallpaperDimPct = kDefaultWallpaperDimPct,
  HostAssetInfoDto? workbenchBackdrop,
}) {
  final theme = Theme.of(context);
  final locale = Localizations.localeOf(context).languageCode;
  final isDark = theme.brightness == Brightness.dark;
  final coarse = _isCoarsePointer(defaultTargetPlatform);
  final viewportSize = MediaQuery.sizeOf(context);
  final compactHost = viewportSize.width < 640;
  final scale =
      effectiveUiScale ??
      resolveEffectiveUiScale(
        mode: uiScaleMode,
        manualPct: uiScalePct,
        viewportSize: viewportSize,
      );

  Map<String, Object?> encodeSpace(SpaceSummaryDto s) => <String, Object?>{
    'spaceHex': s.spaceHex,
    'name': s.name,
    'role': _roleWire(s.role),
    'canWrite': _canWriteRole(s.role),
    'isPersonal': s.isPersonal,
  };

  return <String, Object?>{
    'locale': locale,
    'isDark': isDark,
    'pointer': coarse ? 'coarse' : 'fine',
    'compactHost': compactHost,
    'uiScale': scale,
    'uiScaleMode': _scaleModeWire(uiScaleMode),
    'uiScalePct': uiScalePct.clamp(kMinUiScalePct, kMaxUiScalePct),
    'dockOpacityPct': dockOpacityPct.clamp(kMinDockOpacityPct, kMaxDockOpacityPct),
    'dockBlurPx': dockBlurPx.clamp(0, kMaxDockBlurPx),
    'windowOpacityPct': windowOpacityPct.clamp(
      kMinWindowOpacityPct,
      kMaxWindowOpacityPct,
    ),
    'windowBlurPx': windowBlurPx.clamp(0, kMaxWindowBlurPx),
    'wallpaperFit': _wallpaperFitWire(wallpaperFit),
    'wallpaperDimPct': wallpaperDimPct.clamp(0, kMaxWallpaperDimPct),
    'workbenchBackdrop': hostAssetInfoToWireMap(workbenchBackdrop),
    'viewportWidth': viewportSize.width.round(),
    'viewportHeight': viewportSize.height.round(),
    'spaceHex': activeSpace?.spaceHex ?? '',
    'spaceName': activeSpace?.name ?? '',
    'spaceRole': activeSpace != null ? _roleWire(activeSpace.role) : 'Viewer',
    'canWriteSpace':
        activeSpace != null && _canWriteRole(activeSpace.role),
    'isPersonalSpace': activeSpace?.isPersonal ?? false,
    'userHex': userHex,
    'activeSpace': activeSpace != null ? encodeSpace(activeSpace) : null,
    'availableSpaces': [
      for (final s in availableSpaces)
        if (!s.isPersonal) encodeSpace(s),
    ],
  };
}

final RegExp _safeTokenKeyRe = RegExp(r'^--ui-[a-z0-9-]+$');
final RegExp _unsafeCssValueRe = RegExp(r'[;{}<>]');

String renderDesignTokensCss(
  Map<String, String> tokens, {
  required bool isDark,
}) {
  final buf = StringBuffer()
    ..writeln(':root {')
    ..writeln('  color-scheme: ${isDark ? "dark" : "light"};')
    ..writeln('  font-size: calc(16px * var(--ui-scale, 1));');
  for (final entry in tokens.entries) {
    if (_safeTokenKeyRe.hasMatch(entry.key) &&
        entry.value.isNotEmpty &&
        !_unsafeCssValueRe.hasMatch(entry.value)) {
      buf.writeln('  ${entry.key}: ${entry.value};');
    }
  }
  buf.write('}');
  return buf.toString();
}
