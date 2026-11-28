import 'dart:convert';

import 'package:flutter/material.dart';

const double kPaneHeaderHeight = 44.0;
const Color kSeedColor = Color(0xFF2563EB);

const List<String> kMonoFontFallback = [
  'JetBrains Mono',
  'SF Mono',
  'Menlo',
  'Consolas',
  'monospace',
];

ThemeData buildExpressiveTheme(Brightness brightness) {
  final isDark = brightness == Brightness.dark;
  final base = ColorScheme.fromSeed(
    seedColor: kSeedColor,
    brightness: brightness,
  );
  // Calibrate neutral surfaces to crisp, un-tinted slate so cards, sheets, and
  // webviews share the clean neutral craft of the Agent workspace.
  final cs = isDark
      ? base.copyWith(
          primary: const Color(0xFF6C8CFF),
          onPrimary: const Color(0xFF0B193D),
          primaryContainer: const Color(0xFF1C294A),
          onPrimaryContainer: const Color(0xFFDCE6FF),
          secondaryContainer: const Color(0xFF222633),
          onSecondaryContainer: const Color(0xFFE6E9F2),
          surface: const Color(0xFF14161D),
          surfaceContainerLowest: const Color(0xFF0F1117),
          surfaceContainerLow: const Color(0xFF181B24),
          surfaceContainer: const Color(0xFF1D212D),
          surfaceContainerHigh: const Color(0xFF242938),
          surfaceContainerHighest: const Color(0xFF2D3345),
          onSurface: const Color(0xFFECEEF4),
          onSurfaceVariant: const Color(0xFF959CB0),
          outline: const Color(0xFF6E768A),
          outlineVariant: const Color(0xFF2A2F3D),
        )
      : base.copyWith(
          primary: const Color(0xFF2563EB),
          onPrimary: const Color(0xFFFFFFFF),
          primaryContainer: const Color(0xFFEFF4FF),
          onPrimaryContainer: const Color(0xFF1D4ED8),
          secondaryContainer: const Color(0xFFEEF1F6),
          onSecondaryContainer: const Color(0xFF181C26),
          surface: const Color(0xFFFFFFFF),
          surfaceContainerLowest: const Color(0xFFFFFFFF),
          surfaceContainerLow: const Color(0xFFF7F8FA),
          surfaceContainer: const Color(0xFFF2F4F7),
          surfaceContainerHigh: const Color(0xFFEAEDF2),
          surfaceContainerHighest: const Color(0xFFE2E5EC),
          onSurface: const Color(0xFF111318),
          onSurfaceVariant: const Color(0xFF606775),
          outline: const Color(0xFF8A91A0),
          outlineVariant: const Color(0xFFE4E7EE),
        );
  final controlShape = RoundedRectangleBorder(
    borderRadius: BorderRadius.circular(10),
  );

  return ThemeData(
    useMaterial3: true,
    colorScheme: cs,
    scaffoldBackgroundColor: cs.surfaceContainer,
    pageTransitionsTheme: const PageTransitionsTheme(
      builders: {
        TargetPlatform.android: PredictiveBackPageTransitionsBuilder(),
        TargetPlatform.iOS: FadeForwardsPageTransitionsBuilder(),
        TargetPlatform.macOS: FadeForwardsPageTransitionsBuilder(),
        TargetPlatform.linux: FadeForwardsPageTransitionsBuilder(),
        TargetPlatform.windows: FadeForwardsPageTransitionsBuilder(),
      },
    ),
    dividerTheme: DividerThemeData(
      color: cs.outlineVariant.withValues(alpha: 0.45),
      thickness: 1,
      space: 1,
    ),
    cardTheme: CardThemeData(
      color: cs.surfaceContainerLow,
      elevation: 0,
      margin: EdgeInsets.zero,
      shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(16)),
    ),
    filledButtonTheme: FilledButtonThemeData(
      style: FilledButton.styleFrom(
        minimumSize: const Size(72, 36),
        padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 8),
        shape: controlShape,
        textStyle: const TextStyle(fontSize: 13.5, fontWeight: FontWeight.w600),
      ),
    ),
    outlinedButtonTheme: OutlinedButtonThemeData(
      style: OutlinedButton.styleFrom(
        minimumSize: const Size(72, 36),
        padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 8),
        shape: controlShape,
        side: BorderSide(color: cs.outlineVariant),
        textStyle: const TextStyle(fontSize: 13.5, fontWeight: FontWeight.w600),
      ),
    ),
    textButtonTheme: TextButtonThemeData(
      style: TextButton.styleFrom(
        minimumSize: const Size(52, 34),
        padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 6),
        shape: controlShape,
        textStyle: const TextStyle(fontSize: 13.5, fontWeight: FontWeight.w600),
      ),
    ),
    iconButtonTheme: IconButtonThemeData(
      style: IconButton.styleFrom(
        minimumSize: const Size(34, 34),
        padding: EdgeInsets.zero,
        iconSize: 18,
        shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(8)),
        tapTargetSize: MaterialTapTargetSize.shrinkWrap,
      ),
    ),
    segmentedButtonTheme: SegmentedButtonThemeData(
      style: ButtonStyle(
        visualDensity: VisualDensity.compact,
        tapTargetSize: MaterialTapTargetSize.shrinkWrap,
        minimumSize: const WidgetStatePropertyAll(Size(0, 34)),
        padding: const WidgetStatePropertyAll(
          EdgeInsets.symmetric(horizontal: 12),
        ),
        shape: WidgetStatePropertyAll(controlShape),
        side: WidgetStatePropertyAll(
          BorderSide(color: cs.outlineVariant.withValues(alpha: 0.7)),
        ),
        textStyle: const WidgetStatePropertyAll(
          TextStyle(fontSize: 13, fontWeight: FontWeight.w600),
        ),
      ),
    ),
    dialogTheme: DialogThemeData(
      backgroundColor: cs.surfaceContainerHigh,
      shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(20)),
      elevation: 4,
    ),
    inputDecorationTheme: InputDecorationTheme(
      filled: true,
      fillColor: cs.surfaceContainerHighest.withValues(alpha: 0.55),
      isDense: true,
      contentPadding: const EdgeInsets.symmetric(horizontal: 14, vertical: 11),
      border: OutlineInputBorder(
        borderRadius: BorderRadius.circular(10),
        borderSide: BorderSide.none,
      ),
      enabledBorder: OutlineInputBorder(
        borderRadius: BorderRadius.circular(10),
        borderSide: BorderSide.none,
      ),
      focusedBorder: OutlineInputBorder(
        borderRadius: BorderRadius.circular(10),
        borderSide: BorderSide(color: cs.primary, width: 1.5),
      ),
    ),
  );
}

Color emeraldAccent(ColorScheme cs) => cs.brightness == Brightness.dark
    ? const Color(0xFF4ADE80)
    : const Color(0xFF16A34A);

String? tryDecodeUtf8(List<int> bytes) {
  if (bytes.contains(0)) {
    return null;
  }
  try {
    return utf8.decode(bytes);
  } on FormatException {
    return null;
  }
}
