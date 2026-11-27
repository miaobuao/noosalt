import 'dart:async';
import 'dart:typed_data';

import 'host_http_proxy_stub.dart'
    if (dart.library.js_interop) 'host_http_proxy_web.dart' as impl;

/// Generic validated outbound HTTP request used by sandboxed apps that hold
/// the `com.noosalt.net@1:http` capability.
class HostHttpRequest {
  final Uri uri;
  final String method;
  final Map<String, String> headers;

  const HostHttpRequest({
    required this.uri,
    required this.method,
    required this.headers,
  });
}

const Set<String> _kAllowedMethods = {
  'GET',
  'POST',
  'PUT',
  'PATCH',
  'DELETE',
  'HEAD',
};

const Set<String> _kStrippedRequestHeaders = {
  'host',
  'content-length',
  'connection',
  'transfer-encoding',
  'origin',
  'cookie',
  'referer',
  'proxy-authorization',
};

/// Thrown when an outbound HTTP proxy request violates SSRF / origin guards.
class HostHttpProxyBlockedException implements Exception {
  final String message;

  const HostHttpProxyBlockedException(this.message);

  @override
  String toString() => 'HostHttpProxyBlockedException: $message';
}

/// Returns the effective TCP port for an HTTP(S) URI.
int effectiveHttpPort(Uri uri) {
  if (uri.hasPort) return uri.port;
  return uri.scheme.toLowerCase() == 'https' ? 443 : 80;
}

int? _parseSingleIpv4IntLiteral(String normalized) {
  if (!RegExp(r'^(0x[0-9a-f]+|[0-9]+)$').hasMatch(normalized)) {
    return null;
  }
  final parsed = int.tryParse(normalized);
  if (parsed == null || parsed < 0 || parsed > 0xFFFFFFFF) {
    return null;
  }
  return parsed;
}

/// Returns true if [host] is syntactically a loopback, unspecified, or
/// localhost literal (including bracketed IPv6 and IPv4-mapped IPv6 forms).
bool isLoopbackOrUnspecifiedHostLiteral(String host) {
  var normalized = host.trim().toLowerCase();
  if (normalized.startsWith('[') && normalized.endsWith(']')) {
    normalized = normalized.substring(1, normalized.length - 1);
  }
  final zoneIdx = normalized.indexOf('%');
  if (zoneIdx >= 0) {
    normalized = normalized.substring(0, zoneIdx);
  }
  while (normalized.endsWith('.')) {
    normalized = normalized.substring(0, normalized.length - 1);
  }
  if (normalized.isEmpty) return true;
  if (normalized == 'localhost' || normalized.endsWith('.localhost')) {
    return true;
  }
  if (normalized == '::1' ||
      normalized == '::' ||
      normalized == '0:0:0:0:0:0:0:1' ||
      normalized == '0:0:0:0:0:0:0:0') {
    return true;
  }
  if (normalized.startsWith('::ffff:')) {
    final tail = normalized.substring('::ffff:'.length);
    if (tail.contains('.')) {
      return isLoopbackOrUnspecifiedHostLiteral(tail);
    }
    final parts = tail.split(':');
    if (parts.length == 2) {
      final hi = int.tryParse(parts[0], radix: 16);
      final lo = int.tryParse(parts[1], radix: 16);
      if (hi != null && lo != null && hi <= 0xFFFF && lo <= 0xFFFF) {
        final firstOctet = (hi >> 8) & 0xFF;
        return firstOctet == 127 || firstOctet == 0;
      }
    }
  }
  final octets = normalized.split('.');
  if (octets.length == 4) {
    final parsed = octets.map(int.tryParse).toList();
    if (parsed.every((v) => v != null && v >= 0 && v <= 255)) {
      final first = parsed[0]!;
      return first == 127 || first == 0;
    }
  }
  if (octets.length >= 2 && octets.length <= 3) {
    final first = int.tryParse(octets[0]);
    if (first != null && (first == 127 || first == 0)) {
      return octets.skip(1).every((part) => int.tryParse(part) != null);
    }
  }
  final singleInt = _parseSingleIpv4IntLiteral(normalized);
  if (singleInt != null) {
    final first = (singleInt >> 24) & 0xFF;
    return first == 127 || first == 0;
  }
  return false;
}

/// Parses and validates a capability-gated outbound HTTP(S) request.
HostHttpRequest parseSafeHttpRequest({
  required String url,
  String method = 'GET',
  Map<String, String> headers = const {},
}) {
  final trimmed = url.trim();
  final uri = Uri.tryParse(trimmed);
  if (uri == null ||
      !uri.hasScheme ||
      (uri.scheme != 'https' && uri.scheme != 'http') ||
      uri.host.isEmpty) {
    throw FormatException('Invalid HTTP(S) URL: "$url"');
  }
  final upperMethod = method.trim().toUpperCase();
  if (!_kAllowedMethods.contains(upperMethod)) {
    throw FormatException('Unsupported HTTP method: "$method"');
  }
  final safeMethod = upperMethod;
  final cleanHeaders = <String, String>{};
  for (final entry in headers.entries) {
    final k = entry.key.trim();
    if (k.isEmpty) continue;
    if (k.contains('\r') ||
        k.contains('\n') ||
        entry.value.contains('\r') ||
        entry.value.contains('\n')) {
      throw const FormatException('Header contains forbidden newline character');
    }
    final low = k.toLowerCase();
    if (_kStrippedRequestHeaders.contains(low) ||
        low.startsWith('x-noosalt-') ||
        low.startsWith('sec-fetch-')) {
      continue;
    }
    cleanHeaders[k] = entry.value;
  }
  return HostHttpRequest(uri: uri, method: safeMethod, headers: cleanHeaders);
}

/// Policy decision returned by L4/L5 before an outbound HTTP(S) hop executes.
class HostHttpTargetDecision {
  final bool allowed;
  final bool allowExplicitLoopback;
  final String? denyReason;

  const HostHttpTargetDecision.allow({this.allowExplicitLoopback = false})
    : allowed = true,
      denyReason = null;

  const HostHttpTargetDecision.deny(String reason)
    : allowed = false,
      allowExplicitLoopback = false,
      denyReason = reason;
}

typedef HostHttpTargetPolicy =
    Future<HostHttpTargetDecision> Function(Uri uri, {bool isRedirect});

int? _parseWhatwgIpv4Part(String raw) {
  if (raw.isEmpty) return null;
  if (raw.startsWith('0x') || raw.startsWith('0X')) {
    final rest = raw.substring(2);
    if (rest.isEmpty) return 0;
    return int.tryParse(rest, radix: 16);
  }
  if (raw.length > 1 && raw.startsWith('0')) {
    return int.tryParse(raw.substring(1), radix: 8);
  }
  return int.tryParse(raw, radix: 10);
}

List<int>? _parseWhatwgIpv4Bytes(String normalized) {
  final parts = normalized.split('.');
  if (parts.isEmpty || parts.length > 4) return null;
  final nums = <int>[];
  for (final p in parts) {
    final v = _parseWhatwgIpv4Part(p);
    if (v == null || v < 0) return null;
    nums.add(v);
  }
  final lastIdx = nums.length - 1;
  for (var i = 0; i < lastIdx; i++) {
    if (nums[i] > 255) return null;
  }
  final shiftBits = 8 * (5 - nums.length);
  final maxLast = 1 << shiftBits;
  if (nums[lastIdx] >= maxLast) return null;
  var value = nums[lastIdx];
  for (var i = 0; i < lastIdx; i++) {
    value |= nums[i] << (8 * (3 - i));
  }
  return <int>[
    (value >> 24) & 0xFF,
    (value >> 16) & 0xFF,
    (value >> 8) & 0xFF,
    value & 0xFF,
  ];
}

/// Returns true if [host] is syntactically a loopback, unspecified, private,
/// link-local, CGNAT, benchmark, ULA, or multicast literal (including WHATWG
/// octal, hex, and shortened IPv4 forms).
bool isPrivateOrReservedHostLiteral(String host) {
  if (isLoopbackOrUnspecifiedHostLiteral(host)) return true;
  var normalized = host.trim().toLowerCase();
  if (normalized.startsWith('[') && normalized.endsWith(']')) {
    normalized = normalized.substring(1, normalized.length - 1);
  }
  final zoneIdx = normalized.indexOf('%');
  if (zoneIdx >= 0) {
    normalized = normalized.substring(0, zoneIdx);
  }
  while (normalized.endsWith('.')) {
    normalized = normalized.substring(0, normalized.length - 1);
  }
  if (normalized.startsWith('::ffff:')) {
    final tail = normalized.substring('::ffff:'.length);
    if (tail.contains('.')) {
      return isPrivateOrReservedHostLiteral(tail);
    }
    final parts = tail.split(':');
    if (parts.length == 2) {
      final hi = int.tryParse(parts[0], radix: 16);
      final lo = int.tryParse(parts[1], radix: 16);
      if (hi != null && lo != null && hi <= 0xFFFF && lo <= 0xFFFF) {
        final a = (hi >> 8) & 0xFF;
        final b = hi & 0xFF;
        final c = (lo >> 8) & 0xFF;
        final d = lo & 0xFF;
        return !isPublicGlobalUnicastIpv4Bytes(a, b, c, d);
      }
    }
  }
  final ipv4Bytes = _parseWhatwgIpv4Bytes(normalized);
  if (ipv4Bytes != null) {
    return !isPublicGlobalUnicastIpv4Bytes(
      ipv4Bytes[0],
      ipv4Bytes[1],
      ipv4Bytes[2],
      ipv4Bytes[3],
    );
  }
  final singleInt = _parseSingleIpv4IntLiteral(normalized);
  if (singleInt != null) {
    return !isPublicGlobalUnicastIpv4Bytes(
      (singleInt >> 24) & 0xFF,
      (singleInt >> 16) & 0xFF,
      (singleInt >> 8) & 0xFF,
      singleInt & 0xFF,
    );
  }
  if (normalized.contains(':')) {
    // Allowlist public global unicast IPv6 (2000::/3 excluding 2001:db8::/32
    // and 2001:0::/32 Teredo), inspecting 6to4 (2002::/16) embedded IPv4 and
    // rejecting all other IPv6 literals including IPv4-compatible (::127.0.0.1),
    // IPv4-translated, site-local (fec0::/10), discard (100::/64), ULA,
    // link-local, and multicast.
    final groups = normalized.split(':');
    final g0 = int.tryParse(groups.first, radix: 16);
    if (g0 == null || (g0 & 0xe000) != 0x2000) return true;
    final g1 = groups.length > 1 ? (int.tryParse(groups[1], radix: 16) ?? 0) : 0;
    if (g0 == 0x2001 && (g1 == 0x0db8 || g1 == 0x0000)) return true;
    if (g0 == 0x2002) {
      final g2 = groups.length > 2 ? (int.tryParse(groups[2], radix: 16) ?? 0) : 0;
      return !isPublicGlobalUnicastIpv4Bytes(
        (g1 >> 8) & 0xFF,
        g1 & 0xFF,
        (g2 >> 8) & 0xFF,
        g2 & 0xFF,
      );
    }
  }
  return false;
}

/// Global unicast public IPv4 allowlist check.
bool isPublicGlobalUnicastIpv4Bytes(int a, int b, int c, int d) {
  if (a == 0) return false; // 0.0.0.0/8 unspecified
  if (a == 10) return false; // 10.0.0.0/8 RFC 1918
  if (a == 100 && (b & 0xC0) == 64) return false; // 100.64.0.0/10 CGNAT
  if (a == 127) return false; // 127.0.0.0/8 loopback
  if (a == 169 && b == 254) return false; // 169.254.0.0/16 link-local / IMDS
  if (a == 172 && b >= 16 && b <= 31) return false; // 172.16.0.0/12 RFC 1918
  if (a == 192 && b == 0 && c == 0) return false; // 192.0.0.0/24 IETF protocol
  if (a == 192 && b == 0 && c == 2) return false; // 192.0.2.0/24 TEST-NET-1
  if (a == 192 && b == 168) return false; // 192.168.0.0/16 RFC 1918
  if (a == 198 && (b == 18 || b == 19)) return false; // 198.18.0.0/15 benchmark
  if (a == 198 && b == 51 && c == 100) return false; // 198.51.100.0/24 TEST-NET-2
  if (a == 203 && b == 0 && c == 113) return false; // 203.0.113.0/24 TEST-NET-3
  if (a >= 224) return false; // 224.0.0.0/4 multicast + 240.0.0.0/4 reserved/broadcast
  return true;
}

abstract interface class HostHttpStreamClient {
  factory HostHttpStreamClient() => impl.createHostHttpStreamClient();

  Future<void> startStream({
    required BigInt pid,
    required String streamId,
    required HostHttpRequest request,
    required Object? body,
    HostHttpTargetPolicy? targetPolicy,
    required void Function(int status, String contentType) onMeta,
    required void Function(Uint8List chunk) onChunk,
    required void Function() onDone,
    required void Function(String errorCode, String errorMessage) onError,
  });

  void abortStream(BigInt pid, String streamId);

  void abortAllForPid(BigInt pid);

  void disposeAll();
}
