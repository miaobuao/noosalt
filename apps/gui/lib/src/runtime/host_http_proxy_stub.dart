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

bool _isGlobalUnicastPublicIp(InternetAddress addr) {
  final raw = addr.rawAddress;
  if (addr.type == InternetAddressType.IPv4 && raw.length == 4) {
    return isPublicGlobalUnicastIpv4Bytes(raw[0], raw[1], raw[2], raw[3]);
  }
  if (addr.type == InternetAddressType.IPv6 && raw.length == 16) {
    if (addr.isLoopback || addr.isLinkLocal || addr.isMulticast) return false;
    var allZero = true;
    for (var i = 0; i < 16; i++) {
      if (raw[i] != 0) {
        allZero = false;
        break;
      }
    }
    if (allZero) return false; // ::
    // IPv4-mapped IPv6 ::ffff:0:0/96
    var ipv4Mapped = true;
    for (var i = 0; i < 10; i++) {
      if (raw[i] != 0) {
        ipv4Mapped = false;
        break;
      }
    }
    if (ipv4Mapped && raw[10] == 0xff && raw[11] == 0xff) {
      return isPublicGlobalUnicastIpv4Bytes(raw[12], raw[13], raw[14], raw[15]);
    }
    // ULA fc00::/7
    if ((raw[0] & 0xfe) == 0xfc) return false;
    // Link-local fe80::/10
    if (raw[0] == 0xfe && (raw[1] & 0xc0) == 0x80) return false;
    // Multicast ff00::/8
    if (raw[0] == 0xff) return false;
    // NAT64 well-known prefix 64:ff9b::/96
    if (raw[0] == 0x00 && raw[1] == 0x64 && raw[2] == 0xff && raw[3] == 0x9b) {
      return false;
    }
    // Documentation 2001:db8::/32
    if (raw[0] == 0x20 && raw[1] == 0x01 && raw[2] == 0x0d && raw[3] == 0xb8) {
      return false;
    }
    // Only allow global unicast range 2000::/3
    return (raw[0] & 0xe0) == 0x20;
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

bool _isInternalBlockedLoopbackPort(int port) =>
    LocalOriginServer.isActiveServerPort(port);

/// Validates [uri] against internal port hard-ban, global unicast IP allowlist,
/// and optional explicit loopback approval, returning the exact pinned
/// [InternetAddress] to connect to (preventing DNS rebinding TOCTOU).
Future<InternetAddress> _validateAndResolveSafeHttpTarget(
  Uri uri, {
  required bool allowExplicitLoopback,
}) async {
  final scheme = uri.scheme.toLowerCase();
  if ((scheme != 'http' && scheme != 'https') || uri.host.isEmpty) {
    throw HostHttpProxyBlockedException(
      'Disallowed HTTP(S) target scheme: "${uri.scheme}"',
    );
  }
  final targetPort = effectiveHttpPort(uri);
  final activeLocalPort = _isInternalBlockedLoopbackPort(targetPort);
  if (activeLocalPort && isLoopbackOrUnspecifiedHostLiteral(uri.host)) {
    throw HostHttpProxyBlockedException(
      'Refused SSRF request to active internal host loopback port $targetPort',
    );
  }
  final bare = _bareHost(uri);
  final parsedIp = InternetAddress.tryParse(bare);
  if (parsedIp != null) {
    if (activeLocalPort && _isLoopbackIp(parsedIp)) {
      throw HostHttpProxyBlockedException(
        'Refused SSRF request to active internal host loopback port $targetPort',
      );
    }
    if (!_isGlobalUnicastPublicIp(parsedIp)) {
      if (allowExplicitLoopback && _isLoopbackIp(parsedIp) && !activeLocalPort) {
        return parsedIp;
      }
      throw HostHttpProxyBlockedException(
        'Refused request to non-public IP address ${parsedIp.address}',
      );
    }
    return parsedIp;
  }

  final List<InternetAddress> resolved;
  try {
    resolved = await InternetAddress.lookup(bare);
  } on SocketException {
    if (activeLocalPort) {
      throw HostHttpProxyBlockedException(
        'Refused unresolvable host targeting active internal port $targetPort',
      );
    }
    rethrow;
  }
  if (resolved.isEmpty) {
    throw HostHttpProxyBlockedException('DNS lookup returned no addresses for $bare');
  }
  InternetAddress? selected;
  for (final addr in resolved) {
    if (activeLocalPort && _isLoopbackIp(addr)) {
      throw HostHttpProxyBlockedException(
        'Refused SSRF request resolving to active internal host loopback port $targetPort',
      );
    }
    if (!_isGlobalUnicastPublicIp(addr)) {
      if (allowExplicitLoopback && _isLoopbackIp(addr) && !activeLocalPort) {
        selected ??= addr;
        continue;
      }
      throw HostHttpProxyBlockedException(
        'Refused request resolving to non-public IP address ${addr.address}',
      );
    }
    selected ??= addr;
  }
  if (selected == null) {
    throw HostHttpProxyBlockedException(
      'No permitted IP address resolved for $bare',
    );
  }
  return selected;
}

/// Pins the TCP socket to the already-validated [pinnedIp] (returned by
/// `InternetAddress.lookup`, which preserves `pinnedIp.host == originalHost`
/// for TLS SNI and X.509 certificate verification while skipping a second DNS
/// lookup in `RawSocket.startConnect`).
void _installPinnedConnectionFactory(
  HttpClient client, {
  required InternetAddress pinnedIp,
  required String originalHost,
  required int expectedPort,
}) {
  client.connectionFactory = (Uri uri, String? proxyHost, int? proxyPort) {
    final port = effectiveHttpPort(uri);
    if (port != expectedPort || _bareHost(uri) != originalHost.toLowerCase()) {
      throw const HostHttpProxyBlockedException(
        'Connection target drifted from validated hop destination',
      );
    }
    final isHttps = uri.scheme.toLowerCase() == 'https';
    if (isHttps) {
      return SecureSocket.startConnect(pinnedIp, port);
    }
    return Socket.startConnect(pinnedIp, port);
  };
}

/// Executes an outbound HTTP(S) request with SSRF guards, global unicast IP
/// allowlist, DNS-rebinding IP pinning (with TLS SNI preserved), disabled
/// automatic redirects, bounded hop-by-hop redirect re-validation, and
/// cross-origin header stripping.
Future<HttpClientResponse> sendSafeIoHttpRequest({
  required HttpClient client,
  required HostHttpRequest request,
  Object? body,
  int maxRedirects = 5,
  HostHttpTargetPolicy? targetPolicy,
  bool allowLoopbackForTest = false,
  bool Function()? isCancelled,
}) async {
  // Always bypass environment HTTP_PROXY/HTTPS_PROXY so pinned direct sockets
  // never speak proxy CONNECT/absolute-URI framing to origin servers.
  client.findProxy = (_) => 'DIRECT';

  var currentUri = request.uri;
  var currentMethod = request.method;
  final currentHeaders = Map<String, String>.from(request.headers);
  var redirects = 0;

  while (true) {
    if (isCancelled != null && isCancelled()) {
      throw const HostHttpProxyBlockedException('Request cancelled');
    }
    final port = effectiveHttpPort(currentUri);
    // Reject permanently banned internal LocalOriginServer/Stage ports BEFORE
    // invoking targetPolicy so we never prompt or persist dead approvals.
    if (isPrivateOrReservedHostLiteral(currentUri.host) &&
        _isInternalBlockedLoopbackPort(port)) {
      throw HostHttpProxyBlockedException(
        'Refused HTTP request to active internal loopback port $port',
      );
    }
    var allowExplicitLoopback = allowLoopbackForTest;
    if (targetPolicy != null) {
      final decision = await targetPolicy(
        currentUri,
        isRedirect: redirects > 0,
      );
      if (!decision.allowed) {
        throw HostHttpProxyBlockedException(
          decision.denyReason ??
              'HTTP target "${currentUri.host}:$port" denied by policy',
        );
      }
      allowExplicitLoopback = decision.allowExplicitLoopback;
    }
    final pinnedIp = await _validateAndResolveSafeHttpTarget(
      currentUri,
      allowExplicitLoopback: allowExplicitLoopback,
    );
    _installPinnedConnectionFactory(
      client,
      pinnedIp: pinnedIp,
      originalHost: _bareHost(currentUri),
      expectedPort: effectiveHttpPort(currentUri),
    );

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
    // Bound redirect response draining so a hostile upstream cannot stall or OOM the proxy
    // with an infinite 302 body; abort the socket if the body exceeds 64 KiB or 3 seconds.
    const maxRedirectDrainBytes = 64 * 1024;
    var drainedBytes = 0;
    try {
      await for (final chunk in res.timeout(const Duration(seconds: 3))) {
        drainedBytes += chunk.length;
        if (drainedBytes > maxRedirectDrainBytes) {
          break;
        }
      }
    } catch (_) {
      // Timed out or aborted drain — proceed to follow redirect on a fresh socket if valid.
    }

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
    HostHttpTargetPolicy? targetPolicy,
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
          targetPolicy: targetPolicy,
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
