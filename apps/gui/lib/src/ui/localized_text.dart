import 'package:flutter/widgets.dart';

String? _canonicalizeBcp47Tag(String raw) {
  final trimmed = raw.trim().replaceAll('_', '-');
  if (trimmed.isEmpty || trimmed.length > 35) return null;
  final parts = trimmed.split('-');
  if (parts.isEmpty || parts.length > 4) return null;
  final primary = parts.first;
  if (!RegExp(r'^[a-zA-Z]{2,3}$').hasMatch(primary)) return null;
  final out = <String>[primary.toLowerCase()];
  for (var i = 1; i < parts.length; i++) {
    final sub = parts[i];
    if (!RegExp(r'^[a-zA-Z0-9]{1,8}$').hasMatch(sub)) return null;
    if (i == 1 && sub.length == 4 && RegExp(r'^[a-zA-Z]+$').hasMatch(sub)) {
      out.add('${sub[0].toUpperCase()}${sub.substring(1).toLowerCase()}');
    } else if (sub.length == 2 && RegExp(r'^[a-zA-Z]+$').hasMatch(sub)) {
      out.add(sub.toUpperCase());
    } else {
      out.add(sub.toLowerCase());
    }
  }
  return out.join('-');
}

/// Deterministically resolves a manifest `LocalizedText` map for a BCP-47 locale tag:
/// exact match -> progressively drop trailing subtags -> `en` -> first `en-*` -> first sorted key.
String resolveLocalizedTextTag(
  Map<String, String>? map,
  String localeTag, {
  String fallback = '',
}) {
  if (map == null || map.isEmpty) return fallback;
  final keys = map.keys.toList()..sort();

  String? lookup(String tag) {
    final exact = map[tag]?.trim();
    if (exact != null && exact.isNotEmpty) return exact;
    final lower = tag.toLowerCase();
    for (final k in keys) {
      if (k.toLowerCase() == lower) {
        final v = map[k]?.trim();
        if (v != null && v.isNotEmpty) return v;
      }
    }
    return null;
  }

  final cleaned = localeTag.trim().replaceAll('_', '-');
  if (cleaned.isNotEmpty) {
    var candidate = _canonicalizeBcp47Tag(cleaned) ?? cleaned;
    while (candidate.isNotEmpty) {
      final found = lookup(candidate);
      if (found != null) return found;
      final dash = candidate.lastIndexOf('-');
      if (dash <= 0) break;
      candidate = candidate.substring(0, dash);
    }
  }

  final enExact = lookup('en');
  if (enExact != null) return enExact;

  for (final k in keys) {
    if (k.toLowerCase().startsWith('en-')) {
      final v = map[k]?.trim();
      if (v != null && v.isNotEmpty) return v;
    }
  }

  for (final k in keys) {
    final v = map[k]?.trim();
    if (v != null && v.isNotEmpty) return v;
  }
  return fallback;
}

String resolveLocalizedText(
  Map<String, String>? map,
  Locale locale, {
  String fallback = '',
}) {
  return resolveLocalizedTextTag(
    map,
    locale.toLanguageTag(),
    fallback: fallback,
  );
}
