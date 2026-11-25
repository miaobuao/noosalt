import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'host_http_proxy.dart';
import 'local_origin_server_io.dart';

HostHttpStreamClient createHostHttpStreamClient() => _IoHostHttpStreamClient();

const Set<int> _kRedirectStatusCodes = {
  HttpStatus.movedPermanently,
  HttpStatus.found,
  HttpStatus.seeOther,
  HttpStatus.temporaryRedirect,
  HttpStatus.permanentRedirect,
};

String _bareHost(Uri uri) {
  var host = uri.host.trim().toLowerCase();
  if (host.startsWith('[') && host.endsWith(']')) {
    host = host.substring(1, host.length - 1);
  }
  final zoneIdx = host.indexOf('%');
  if (zoneIdx >= 0) {
    host = host.substring(0, zoneIdx);
  }
  while (host.endsWith('.')) {
    host = host.substring(0, host.length - 1);
  }
  return host;
}

String _originKey(Uri uri) =>
    '${uri.scheme.toLowerCase()}://${_bareHost(uri)}:${effectiveHttpPort(uri)}';

bool _isUnspecifiedOrMetadataIpv4Bytes(Uint8List b, int offset) {
  final first = b[offset];
  final second = b[offset + 1];
  return first == 0 || (first == 169 && second == 254);
}

bool _isUnspecifiedOrMetadataIp(InternetAddress addr) {
  final raw = addr.rawAddress;
  if (addr.type == InternetAddressType.IPv4 && raw.length == 4) {
    return _isUnspecifiedOrMetadataIpv4Bytes(raw, 0);
  }
  if (addr.type == InternetAddressType.IPv6 && raw.length == 16) {
    if (addr.isLinkLocal) return true;
    var allZero = true;
    for (var i = 0; i < 16; i++) {
      if (raw[i] != 0) {
        allZero = false;
        break;
      }
    }
    if (allZero) return true;
    // IPv4-mapped IPv6 ::ffff:0:0/96
    var ipv4Mapped = true;
    for (var i = 0; i < 10; i++) {
      if (raw[i] != 0) {
        ipv4Mapped = false;
        break;
      }
    }
    if (ipv4Mapped && raw[10] == 0xff && raw[11] == 0xff) {
      return _isUnspecifiedOrMetadataIpv4Bytes(raw, 12);
    }
    // AWS IPv6 IMDS fd00:ec2::254
    if (raw[0] == 0xfd &&
        raw[1] == 0x00 &&
        raw[2] == 0x0e &&
        raw[3] == 0xc2 &&
        raw[14] == 0x02 &&
        raw[15] == 0x54) {
      var middleZero = true;
      for (var i = 4; i < 14; i++) {
        if (raw[i] != 0) {
          middleZero = false;
          break;
        }
      }
      if (middleZero) return true;
    }
  }
  return false;
}

bool _isLoopbackIp(InternetAddress addr) {
  if (addr.isLoopback) return true;
  final raw = addr.rawAddress;
  if (addr.type == InternetAddressType.IPv4 && raw.length == 4) {
    return raw[0] == 127;
  }
  if (addr.type == InternetAddressType.IPv6 && raw.length == 16) {
    var ipv4Mapped = true;
    for (var i = 0; i < 10; i++) {
      if (raw[i] != 0) {
        ipv4Mapped = false;
        break;
      }
    }
    if (ipv4Mapped && raw[10] == 0xff && raw[11] == 0xff) {
      return raw[12] == 127;
    }
  }
  return false;
}

Future<void> _validateSafeHttpTarget(Uri uri) async {
  final scheme = uri.scheme.toLowerCase();
  if ((scheme != 'http' && scheme != 'https') || uri.host.isEmpty) {
    throw HostHttpProxyBlockedException(
      'Disallowed HTTP(S) target scheme: "${uri.scheme}"',
    );
  }
  final targetPort = effectiveHttpPort(uri);
  final activeLocalPort = LocalOriginServer.isActiveServerPort(targetPort);
  if (activeLocalPort && isLoopbackOrUnspecifiedHostLiteral(uri.host)) {
    throw HostHttpProxyBlockedException(
      'Refused SSRF request to active local-origin server port $targetPort',
    );
  }
  final bare = _bareHost(uri);
  final parsedIp = InternetAddress.tryParse(bare);
  if (parsedIp != null) {
    if (_isUnspecifiedOrMetadataIp(parsedIp)) {
      throw const HostHttpProxyBlockedException(
        'Refused request to unspecified or link-local IP address',
      );
    }
    if (activeLocalPort && _isLoopbackIp(parsedIp)) {
      throw HostHttpProxyBlockedException(
        'Refused SSRF request to active local-origin server port $targetPort',
      );
    }
    return;
  }

  try {
    final resolved = await InternetAddress.lookup(bare);
    for (final addr in resolved) {
      if (_isUnspecifiedOrMetadataIp(addr)) {
        throw const HostHttpProxyBlockedException(
          'Refused request resolving to unspecified or link-local IP address',
        );
      }
      if (activeLocalPort && _isLoopbackIp(addr)) {
        throw HostHttpProxyBlockedException(
          'Refused SSRF request resolving to local-origin server port $targetPort',
        );
      }
    }
  } on SocketException {
    if (activeLocalPort) {
      throw HostHttpProxyBlockedException(
        'Refused unresolvable host targeting active local-origin server port $targetPort',
      );
    }
  }
}

/// Executes an outbound HTTP(S) request with SSRF guards, disabled automatic
/// redirects, bounded manual redirect re-validation, and cross-origin header stripping.
Future<HttpClientResponse> sendSafeIoHttpRequest({
  required HttpClient client,
  required HostHttpRequest request,
  Object? body,
  int maxRedirects = 5,
  bool Function()? isCancelled,
}) async {
  var currentUri = request.uri;
  var currentMethod = request.method;
  final currentHeaders = Map<String, String>.from(request.headers);
  var redirects = 0;

  while (true) {
    if (isCancelled != null && isCancelled()) {
      throw const HostHttpProxyBlockedException('Request cancelled');
    }
    await _validateSafeHttpTarget(currentUri);

    final req = await client.openUrl(currentMethod, currentUri);
    req.followRedirects = false;
    currentHeaders.forEach(req.headers.set);
    if (currentMethod != 'GET' && currentMethod != 'HEAD' && body != null) {
      final encoded = body is String ? body : jsonEncode(body);
      req.add(utf8.encode(encoded));
    }

    final res = await req.close();
    if (!_kRedirectStatusCodes.contains(res.statusCode)) {
      return res;
    }

    final location = res.headers.value(HttpHeaders.locationHeader);
    if (location == null || location.trim().isEmpty) {
      return res;
    }
    await res.drain<void>();

    if (redirects >= maxRedirects) {
      throw HostHttpProxyBlockedException(
        'Exceeded maximum HTTP redirect limit ($maxRedirects)',
      );
    }
    redirects++;

    final nextUri = currentUri.resolve(location.trim());
    final nextScheme = nextUri.scheme.toLowerCase();
    if ((nextScheme != 'http' && nextScheme != 'https') ||
        nextUri.host.isEmpty) {
      throw HostHttpProxyBlockedException(
        'Blocked redirect to disallowed URI: "$nextUri"',
      );
    }
    if (_originKey(nextUri) != _originKey(currentUri)) {
      currentHeaders.removeWhere((k, _) {
        final low = k.toLowerCase();
        return low == 'authorization' ||
            low == 'proxy-authorization' ||
            low == 'cookie';
      });
    }
    if (res.statusCode == HttpStatus.seeOther ||
        ((res.statusCode == HttpStatus.movedPermanently ||
                res.statusCode == HttpStatus.found) &&
            currentMethod == 'POST')) {
      currentMethod = 'GET';
    }
    currentUri = nextUri;
  }
}

class _ActiveIoStream {
  final BigInt pid;
  final HttpClient client;
  bool aborted = false;

  _ActiveIoStream(this.pid, this.client);
}

class _IoHostHttpStreamClient implements HostHttpStreamClient {
  final Map<String, _ActiveIoStream> _streams = {};

  @override
  Future<void> startStream({
    required BigInt pid,
    required String streamId,
    required HostHttpRequest request,
    required Object? body,
    required void Function(int status, String contentType) onMeta,
    required void Function(Uint8List chunk) onChunk,
    required void Function() onDone,
    required void Function(String errorCode, String errorMessage) onError,
  }) async {
    final key = '$pid:$streamId';
    final client = HttpClient()..connectionTimeout = const Duration(seconds: 30);
    final active = _ActiveIoStream(pid, client);
    _streams[key] = active;

    unawaited(() async {
      try {
        final res = await sendSafeIoHttpRequest(
          client: client,
          request: request,
          body: body,
          isCancelled: () => active.aborted,
        );
        if (active.aborted) return;
        final contentType = res.headers.contentType?.toString() ?? '';
        onMeta(res.statusCode, contentType);
        await for (final chunk in res) {
          if (active.aborted) return;
          if (chunk.isNotEmpty) {
            onChunk(Uint8List.fromList(chunk));
          }
        }
        if (!active.aborted) {
          onDone();
        }
      } on HostHttpProxyBlockedException catch (err) {
        if (!active.aborted) {
          onError('PermissionDenied', err.message);
        }
      } catch (err) {
        if (!active.aborted) {
          onError('NetworkError', err.toString());
        }
      } finally {
        _streams.remove(key);
        client.close(force: true);
      }
    }());
  }

  @override
  void abortStream(BigInt pid, String streamId) {
    final entry = _streams.remove('$pid:$streamId');
    if (entry != null) {
      entry.aborted = true;
      entry.client.close(force: true);
    }
  }

  @override
  void abortAllForPid(BigInt pid) {
    final keys = _streams.entries
        .where((e) => e.value.pid == pid)
        .map((e) => e.key)
        .toList();
    for (final k in keys) {
      final entry = _streams.remove(k);
      if (entry != null) {
        entry.aborted = true;
        entry.client.close(force: true);
      }
    }
  }

  @override
  void disposeAll() {
    for (final entry in _streams.values) {
      entry.aborted = true;
      entry.client.close(force: true);
    }
    _streams.clear();
  }
}
