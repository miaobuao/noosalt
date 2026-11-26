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

abstract interface class HostHttpStreamClient {
  factory HostHttpStreamClient() => impl.createHostHttpStreamClient();

  Future<void> startStream({
    required BigInt pid,
    required String streamId,
    required HostHttpRequest request,
    required Object? body,
    required void Function(int status, String contentType) onMeta,
    required void Function(Uint8List chunk) onChunk,
    required void Function() onDone,
    required void Function(String errorCode, String errorMessage) onError,
  });

  void abortStream(BigInt pid, String streamId);

  void abortAllForPid(BigInt pid);

  void disposeAll();
}
