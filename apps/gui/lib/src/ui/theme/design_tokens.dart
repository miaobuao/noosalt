import 'package:flutter/foundation.dart' show defaultTargetPlatform;
import 'package:flutter/material.dart';

import 'dart:convert';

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

const String _sandboxCspMeta =
    '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; base-uri \'none\'; form-action \'none\'; script-src \'unsafe-inline\' \'wasm-unsafe-eval\' blob:; style-src \'unsafe-inline\' blob:; img-src data: blob:; font-src data: blob:; media-src data: blob:; connect-src \'none\';" />';

String _escapeHtmlAttr(String value) {
  return value
      .replaceAll('&', '&amp;')
      .replaceAll('"', '&quot;')
      .replaceAll("'", '&#39;')
      .replaceAll('<', '&lt;')
      .replaceAll('>', '&gt;');
}

String _escapeInlineScript(String js) {
  return js.replaceAllMapped(
    RegExp(r'</(script)', caseSensitive: false),
    (m) => '<\\/${m.group(1)!}',
  );
}

int? _findTagCloseIndex(String html, int tagStart) {
  String? quote;
  for (var i = tagStart + 1; i < html.length; i++) {
    final ch = html[i];
    if (quote != null) {
      if (ch == quote) {
        quote = null;
      }
      continue;
    }
    if (ch == '"' || ch == "'") {
      quote = ch;
    } else if (ch == '>') {
      return i;
    }
  }
  return null;
}

bool _isAsciiWhitespace(int unit) =>
    unit == 0x20 || unit == 0x09 || unit == 0x0A || unit == 0x0D || unit == 0x0C;

/// Finds a safe insertion offset immediately after an opening `<head...>` tag
/// ONLY if nothing other than whitespace, a leading `<!doctype ...>`, HTML
/// comments (`<!-- ... -->`), and at most one `<html...>` start tag precede it.
///
/// Returns `null` whenever `<script>`, `<meta>`, `<base>`, body markup, an
/// unclosed comment, or a missing/self-closing `<head>` appears first, so the
/// caller wraps the document with a canonical `<head>$injected</head>` prefix.
int? _findSafeHeadInsertionOffset(String html) {
  final len = html.length;
  var pos = 0;
  var seenDoctype = false;
  var seenHtml = false;

  while (pos < len) {
    while (pos < len && _isAsciiWhitespace(html.codeUnitAt(pos))) {
      pos++;
    }
    if (pos >= len) {
      return null;
    }
    if (html.codeUnitAt(pos) != 0x3C /* '<' */) {
      return null;
    }
    if (html.startsWith('<!--', pos)) {
      final closeIdx = html.indexOf('-->', pos + 4);
      if (closeIdx == -1) {
        return null;
      }
      pos = closeIdx + 3;
      continue;
    }
    if (!seenDoctype && !seenHtml) {
      final doctypeMatch =
          RegExp(r'<!doctype\b', caseSensitive: false).matchAsPrefix(html, pos);
      if (doctypeMatch != null) {
        final closeIdx = _findTagCloseIndex(html, pos);
        if (closeIdx == null) {
          return null;
        }
        seenDoctype = true;
        pos = closeIdx + 1;
        continue;
      }
    }
    if (!seenHtml) {
      final htmlMatch = RegExp(r'<html(?=\s|>|/)', caseSensitive: false)
          .matchAsPrefix(html, pos);
      if (htmlMatch != null) {
        final closeIdx = _findTagCloseIndex(html, pos);
        if (closeIdx == null) {
          return null;
        }
        if (html.codeUnitAt(closeIdx - 1) == 0x2F /* '/' */) {
          return null;
        }
        seenHtml = true;
        pos = closeIdx + 1;
        continue;
      }
    }
    final headMatch = RegExp(r'<head(?=\s|>|/)', caseSensitive: false)
        .matchAsPrefix(html, pos);
    if (headMatch != null) {
      final closeIdx = _findTagCloseIndex(html, pos);
      if (closeIdx == null || html.codeUnitAt(closeIdx - 1) == 0x2F /* '/' */) {
        return null;
      }
      return closeIdx + 1;
    }
    return null;
  }
  return null;
}

String _normalizeEntryRel(String? entryPath) {
  final raw = (entryPath == null || entryPath.isEmpty ? 'index.html' : entryPath)
      .replaceFirst(RegExp(r'^/+'), '');
  return raw.startsWith('app/') ? raw.substring(4) : raw;
}

String _dirOfRel(String relPath) {
  final idx = relPath.lastIndexOf('/');
  return idx == -1 ? '' : relPath.substring(0, idx);
}

String? _resolveInBundle(
  String baseDir,
  String rawRef,
  Map<String, ({String mime, String base64})> bundleMap,
) {
  final clean = rawRef.split('#').first.split('?').first.trim();
  if (clean.isEmpty ||
      RegExp(r'^(?:data:|blob:|https?:|//|#)', caseSensitive: false)
          .hasMatch(clean)) {
    return null;
  }
  final combined = clean.startsWith('/')
      ? clean.substring(1)
      : (baseDir.isEmpty ? clean : '$baseDir/$clean');
  final stack = <String>[];
  for (final seg in combined.split('/')) {
    if (seg.isEmpty || seg == '.') continue;
    if (seg == '..') {
      if (stack.isEmpty) return null;
      stack.removeLast();
    } else {
      stack.add(seg);
    }
  }
  final normalized = stack.join('/');
  return bundleMap.containsKey(normalized) ? normalized : null;
}

String injectAppShell({
  required String rawHtml,
  required String tokensCss,
  required String sdkJs,
  String? uiKitCss,
  String? entryPath,
  List<AppBundleFileDto> appFiles = const [],
  String? loaderJs,
}) {
  final entryRel = _normalizeEntryRel(entryPath);
  final entryDir = _dirOfRel(entryRel);
  final bundleMap = <String, ({String mime, String base64})>{};
  var nonEntryCount = 0;
  for (final f in appFiles) {
    bundleMap[f.path] = (mime: f.mime, base64: base64Encode(f.bytes));
    if (f.path != entryRel) {
      nonEntryCount++;
    }
  }

  var html = rawHtml;
  if (nonEntryCount > 0 && loaderJs != null && loaderJs.isNotEmpty) {
    const tagAttrsPattern = r'''((?:[^>"']|"[^"]*"|'[^']*')*)''';
    final hrefAttrRe = RegExp(
      r'''\bhref\s*=\s*(?:"([^"]*)"|'([^']*)')''',
      caseSensitive: false,
    );
    final srcAttrRe = RegExp(
      r'''\bsrc\s*=\s*(?:"([^"]*)"|'([^']*)')''',
      caseSensitive: false,
    );
    html = html.replaceAllMapped(
      RegExp('<link\\b$tagAttrsPattern>', caseSensitive: false),
      (m) {
        final full = m.group(0)!;
        final attrs = m.group(1)!;
        if (RegExp(
          r'''\brel\s*=\s*(?:"(?:modulepreload|preload)"|'(?:modulepreload|preload)')''',
          caseSensitive: false,
        ).hasMatch(attrs)) {
          return '';
        }
        if (!RegExp(
          r'''\brel\s*=\s*(?:"stylesheet"|'stylesheet')''',
          caseSensitive: false,
        ).hasMatch(attrs)) {
          return full;
        }
        final hrefMatch = hrefAttrRe.firstMatch(attrs);
        if (hrefMatch == null) return full;
        final rawHref = hrefMatch.group(1) ?? hrefMatch.group(2) ?? '';
        final resolved = _resolveInBundle(entryDir, rawHref, bundleMap);
        if (resolved == null) return full;
        final nextAttrs = attrs
            .replaceAll(
              RegExp(
                r'''\s*\bcrossorigin(?:\s*=\s*(?:"[^"]*"|'[^']*'))?''',
                caseSensitive: false,
              ),
              '',
            )
            .replaceFirst(
              hrefAttrRe,
              'data-ns-href="${_escapeHtmlAttr(resolved)}"',
            );
        return '<link$nextAttrs>';
      },
    );
    html = html.replaceAllMapped(
      RegExp('<script\\b$tagAttrsPattern>([\\s\\S]*?)</script>', caseSensitive: false),
      (m) {
        final full = m.group(0)!;
        final attrs = m.group(1)!;
        final body = m.group(2)!;
        if (!RegExp(
          r'''\btype\s*=\s*(?:"module"|'module')''',
          caseSensitive: false,
        ).hasMatch(attrs)) {
          return full;
        }
        final srcMatch = srcAttrRe.firstMatch(attrs);
        if (srcMatch != null) {
          final rawSrc = srcMatch.group(1) ?? srcMatch.group(2) ?? '';
          final resolved = _resolveInBundle(entryDir, rawSrc, bundleMap);
          if (resolved == null) return full;
          final nextAttrs = attrs
              .replaceAll(
                RegExp(
                  r'''\s*\bcrossorigin(?:\s*=\s*(?:"[^"]*"|'[^']*'))?''',
                  caseSensitive: false,
                ),
                '',
              )
              .replaceFirst(
                RegExp(
                  r'''\btype\s*=\s*(?:"module"|'module')''',
                  caseSensitive: false,
                ),
                'type="application/x-noosalt-module"',
              )
              .replaceFirst(
                srcAttrRe,
                'data-ns-src="${_escapeHtmlAttr(resolved)}"',
              );
          return '<script$nextAttrs></script>';
        }
        final nextAttrs = attrs.replaceFirst(
          RegExp(r'''\btype\s*=\s*(?:"module"|'module')''', caseSensitive: false),
          'type="application/x-noosalt-module"',
        );
        return '<script$nextAttrs>$body</script>';
      },
    );
    html = html.replaceAllMapped(
      RegExp('<img\\b$tagAttrsPattern>', caseSensitive: false),
      (m) {
        final full = m.group(0)!;
        final attrs = m.group(1)!;
        final srcMatch = srcAttrRe.firstMatch(attrs);
        if (srcMatch == null) return full;
        final rawSrc = srcMatch.group(1) ?? srcMatch.group(2) ?? '';
        final resolved = _resolveInBundle(entryDir, rawSrc, bundleMap);
        if (resolved == null) return full;
        final nextAttrs = attrs.replaceFirst(
          srcAttrRe,
          'data-ns-src="${_escapeHtmlAttr(resolved)}"',
        );
        return '<img$nextAttrs>';
      },
    );
  }

  final tokensStyle = '<style id="noosalt-tokens">\n$tokensCss\n</style>';
  final kitStyle = (uiKitCss != null && uiKitCss.isNotEmpty)
      ? '<style id="noosalt-ui-kit">\n$uiKitCss\n</style>'
      : '';
  final sdkScript = '<script>\n${_escapeInlineScript(sdkJs)}\n</script>';
  final injected = '$_sandboxCspMeta$tokensStyle$kitStyle$sdkScript';
  final headInsertOffset = _findSafeHeadInsertionOffset(html);
  if (headInsertOffset != null) {
    html = html.replaceRange(headInsertOffset, headInsertOffset, injected);
  } else {
    html = '<!doctype html><html><head>$injected</head><body>$html</body></html>';
  }

  if (nonEntryCount > 0 && loaderJs != null && loaderJs.isNotEmpty) {
    final safeBundleJson = jsonEncode(<String, Object?>{
      'entryDir': entryDir,
      'files': <String, Object?>{
        for (final entry in bundleMap.entries)
          entry.key: <String, String>{
            'mime': entry.value.mime,
            'base64': entry.value.base64,
          },
      },
    }).replaceAll('<', r'\u003c');
    final loaderBlock =
        '<script id="noosalt-app-bundle" type="application/json">$safeBundleJson</script>'
        '<script>\n${_escapeInlineScript(loaderJs)}\n</script>';
    final bodyClose = RegExp(r'</body>', caseSensitive: false).firstMatch(html);
    if (bodyClose != null) {
      html = html.replaceRange(bodyClose.start, bodyClose.start, loaderBlock);
    } else {
      html = '$html$loaderBlock';
    }
  }
  return html;
}
