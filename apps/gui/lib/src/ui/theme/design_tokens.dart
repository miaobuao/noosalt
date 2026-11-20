import 'package:flutter/foundation.dart' show defaultTargetPlatform;
import 'package:flutter/material.dart';

import '../../rust/api/dto.dart';
import 'app_theme.dart';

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

String _roleWire(MemberRoleDto role) {
  return switch (role) {
    MemberRoleDto.owner => 'Owner',
    MemberRoleDto.manager => 'Manager',
    MemberRoleDto.editor => 'Editor',
    MemberRoleDto.viewer => 'Viewer',
  };
}

Map<String, String> buildDesignTokens(BuildContext context) {
  final theme = Theme.of(context);
  final cs = theme.colorScheme;
  final isDark = theme.brightness == Brightness.dark;
  final coarse = _isCoarsePointer(defaultTargetPlatform);

  return <String, String>{
    '--ns-bg': _colorToCss(cs.surfaceContainer),
    '--ns-surface': _colorToCss(cs.surface),
    '--ns-surface-low': _colorToCss(cs.surfaceContainerLow),
    '--ns-surface-container': _colorToCss(cs.surfaceContainer),
    '--ns-surface-high': _colorToCss(cs.surfaceContainerHigh),
    '--ns-surface-highest': _colorToCss(cs.surfaceContainerHighest),
    '--ns-ink': _colorToCss(cs.onSurface),
    '--ns-muted': _colorToCss(cs.onSurfaceVariant),
    '--ns-primary': _colorToCss(cs.primary),
    '--ns-on-primary': _colorToCss(cs.onPrimary),
    '--ns-primary-container': _colorToCss(cs.primaryContainer),
    '--ns-on-primary-container': _colorToCss(cs.onPrimaryContainer),
    '--ns-secondary-container': _colorToCss(cs.secondaryContainer),
    '--ns-on-secondary-container': _colorToCss(cs.onSecondaryContainer),
    '--ns-tertiary-container': _colorToCss(cs.tertiaryContainer),
    '--ns-on-tertiary-container': _colorToCss(cs.onTertiaryContainer),
    '--ns-error': _colorToCss(cs.error),
    '--ns-on-error': _colorToCss(cs.onError),
    '--ns-error-container': _colorToCss(cs.errorContainer),
    '--ns-on-error-container': _colorToCss(cs.onErrorContainer),
    '--ns-success': _colorToCss(emeraldAccent(cs)),
    '--ns-outline': _colorToCss(cs.outline),
    '--ns-outline-variant': _colorToCss(cs.outlineVariant),
    '--ns-border': _rgbaToCss(cs.outlineVariant, isDark ? 0.55 : 0.45),
    '--ns-scrim': isDark ? 'rgba(0, 0, 0, 0.56)' : 'rgba(12, 14, 24, 0.36)',
    '--ns-font-sans':
        '-apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", "Hiragino Sans GB", "Microsoft YaHei", "Noto Sans CJK SC", system-ui, sans-serif',
    '--ns-font-mono':
        '"JetBrains Mono", "SF Mono", Menlo, Consolas, monospace',
    '--ns-text-xs': '11px',
    '--ns-text-sm': '12.5px',
    '--ns-text-md': '14px',
    '--ns-text-lg': '16px',
    '--ns-text-xl': '18px',
    '--ns-radius-xs': '8px',
    '--ns-radius-sm': '12px',
    '--ns-radius-md': '16px',
    '--ns-radius-lg': '22px',
    '--ns-radius-xl': '28px',
    '--ns-radius-pill': '999px',
    '--ns-space-1': '4px',
    '--ns-space-2': '8px',
    '--ns-space-3': '12px',
    '--ns-space-4': '16px',
    '--ns-space-5': '20px',
    '--ns-space-6': '24px',
    '--ns-bar-height': '52px',
    '--ns-touch-min': coarse ? '44px' : '36px',
    '--ns-ease-standard': 'cubic-bezier(0.2, 0.0, 0.0, 1.0)',
    '--ns-ease-emphasized': 'cubic-bezier(0.05, 0.7, 0.1, 1.0)',
    '--ns-duration-fast': '140ms',
    '--ns-duration-medium': '240ms',
  };
}

Map<String, Object?> buildAppEnv(
  BuildContext context, {
  required SpaceSummaryDto space,
  String? userHex,
}) {
  final theme = Theme.of(context);
  final locale = Localizations.localeOf(context).languageCode;
  final isDark = theme.brightness == Brightness.dark;
  final coarse = _isCoarsePointer(defaultTargetPlatform);

  return <String, Object?>{
    'locale': locale,
    'isDark': isDark,
    'pointer': coarse ? 'coarse' : 'fine',
    'spaceHex': space.spaceHex,
    'spaceName': space.name,
    'spaceRole': _roleWire(space.role),
    'canWriteSpace': space.role != MemberRoleDto.viewer,
    'userHex': userHex,
  };
}

final RegExp _safeTokenKeyRe = RegExp(r'^--ns-[a-z0-9-]+$');
final RegExp _unsafeCssValueRe = RegExp(r'[;{}<>]');

String renderDesignTokensCss(
  Map<String, String> tokens, {
  required bool isDark,
}) {
  final buf = StringBuffer()
    ..writeln(':root {')
    ..writeln('  color-scheme: ${isDark ? "dark" : "light"};');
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

String injectAppShell({
  required String rawHtml,
  required String tokensCss,
  required String sdkJs,
  String? uiKitCss,
}) {
  const csp =
      '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; script-src \'unsafe-inline\'; style-src \'unsafe-inline\'; img-src data: blob:; connect-src \'none\';" />';
  final tokensStyle = '<style id="noosalt-tokens">\n$tokensCss\n</style>';
  final kitStyle = (uiKitCss != null && uiKitCss.isNotEmpty)
      ? '<style id="noosalt-ui-kit">\n$uiKitCss\n</style>'
      : '';
  final sdkScript = '<script>\n$sdkJs\n</script>';
  final injected = '$csp$tokensStyle$kitStyle$sdkScript';
  final headRe = RegExp(r'<head[^>]*>', caseSensitive: false);
  final match = headRe.firstMatch(rawHtml);
  if (match != null) {
    return rawHtml.replaceRange(match.end, match.end, injected);
  }
  return '<!doctype html><html><head>$injected</head><body>$rawHtml</body></html>';
}
