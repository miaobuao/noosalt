import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';

import '../runtime/local_origin_server_io.dart';
import 'stage_page.dart';

String _mintStageSecret() {
  final rng = Random.secure();
  final buf = StringBuffer();
  for (var i = 0; i < 32; i++) {
    buf.write(rng.nextInt(256).toRadixString(16).padLeft(2, '0'));
  }
  return buf.toString();
}

bool _ctEq(String a, String b) {
  if (a.length != b.length) return false;
  var diff = 0;
  for (var i = 0; i < a.length; i++) {
    diff |= a.codeUnitAt(i) ^ b.codeUnitAt(i);
  }
  return diff == 0;
}

/// Dedicated Native Stage loopback server (`http://localhost:<stagePort>`).
///
/// Strictly separated from all guest process origins, never reused across sessions,
/// and enforces `frame-ancestors 'none'; frame-src http://localhost:*;`.
class StageOriginServer {
  final int port;
  final String bootSecret;
  final String scriptNonce;
  final String controlToken;
  final HttpServer _v4Server;
  final HttpServer? _v6Server;
  final void Function(Map<String, dynamic> msg) _onStageMessage;

  final Set<WebSocket> _authedSockets = <WebSocket>{};
  final Set<WebSocket> _allSockets = <WebSocket>{};
  final List<String> _queuedOutbound = <String>[];
  bool _entryConsumed = false;
  bool _closed = false;

  late final Set<String> _allowedHosts;
  late final Set<String> _allowedOrigins;
  late final String _cspHeader;

  StageOriginServer._(
    this._v4Server,
    this._v6Server,
    this._onStageMessage, {
    required this.port,
    required this.bootSecret,
    required this.scriptNonce,
    required this.controlToken,
  }) {
    LocalOriginServer.registerStagePort(port);
    _allowedHosts = <String>{
      'localhost:$port',
      '127.0.0.1:$port',
      '[::1]:$port',
    };
    _allowedOrigins = <String>{
      'http://localhost:$port',
      'http://127.0.0.1:$port',
      'http://[::1]:$port',
    };
    _cspHeader =
        "default-src 'none'; base-uri 'none'; form-action 'none'; "
        "script-src 'nonce-$scriptNonce'; "
        "style-src 'unsafe-inline'; "
        "connect-src ws://localhost:$port; "
        "frame-ancestors 'none'; "
        "frame-src http://localhost:*; "
        "object-src 'none';";

    _v4Server.listen(_handleRequest, onError: (_) {});
    _v6Server?.listen(_handleRequest, onError: (_) {});
  }

  static bool _isIpv6UnsupportedBindError(Object err) {
    if (err is! SocketException) return false;
    final code = err.osError?.errorCode;
    if (code == 97 ||
        code == 99 ||
        code == 47 ||
        code == 49 ||
        code == 10047 ||
        code == 10049) {
      return true;
    }
    final msg = (err.osError?.message ?? err.message).toLowerCase();
    return msg.contains('address family not supported') ||
        msg.contains('cannot assign requested address') ||
        msg.contains('protocol not supported');
  }

  static Future<StageOriginServer> start({
    required void Function(Map<String, dynamic> msg) onStageMessage,
  }) async {
    HttpServer? boundV4;
    HttpServer? v6;
    for (var attempt = 0; attempt < 24; attempt++) {
      final candidate = await HttpServer.bind(
        InternetAddress.loopbackIPv4,
        0,
        shared: false,
      );
      if (LocalOriginServer.isPortPreviouslyUsed(candidate.port) ||
          LocalOriginServer.isActiveServerPort(candidate.port)) {
        await candidate.close(force: true);
        continue;
      }
      try {
        final candidateV6 = await HttpServer.bind(
          InternetAddress.loopbackIPv6,
          candidate.port,
          shared: false,
        );
        candidateV6.idleTimeout = null;
        boundV4 = candidate;
        v6 = candidateV6;
        break;
      } catch (err) {
        if (_isIpv6UnsupportedBindError(err)) {
          boundV4 = candidate;
          v6 = null;
          break;
        }
        await candidate.close(force: true);
      }
    }
    if (boundV4 == null) {
      throw const SocketException(
        'Failed to allocate an exclusive dual-stack localhost port for StageOriginServer',
      );
    }
    boundV4.idleTimeout = null;
    final port = boundV4.port;

    return StageOriginServer._(
      boundV4,
      v6,
      onStageMessage,
      port: port,
      bootSecret: _mintStageSecret(),
      scriptNonce: _mintStageSecret(),
      controlToken: _mintStageSecret(),
    );
  }

  String get launchUrl => 'http://localhost:$port/stage/$bootSecret/index.html';
  String get origin => 'http://localhost:$port';
  bool get isClosed => _closed;

  void sendControl(Map<String, Object?> payload) {
    if (_closed) return;
    final encoded = jsonEncode(payload);
    if (_authedSockets.isEmpty) {
      _queuedOutbound.add(encoded);
      return;
    }
    for (final ws in List<WebSocket>.of(_authedSockets)) {
      try {
        ws.add(encoded);
      } catch (_) {
        _authedSockets.remove(ws);
      }
    }
  }

  void _applyHeaders(HttpResponse res) {
    res.headers.set('Content-Security-Policy', _cspHeader);
    res.headers.set('Origin-Agent-Cluster', '?1');
    res.headers.set('Cross-Origin-Resource-Policy', 'same-origin');
    res.headers.set('Referrer-Policy', 'no-referrer');
    res.headers.set('Cache-Control', 'no-store');
    res.headers.set('X-Content-Type-Options', 'nosniff');
    res.headers.removeAll(HttpHeaders.setCookieHeader);
  }

  Future<void> _sendStatus(HttpResponse res, int status, String body) async {
    _applyHeaders(res);
    res.statusCode = status;
    res.headers.contentType = ContentType.text;
    res.write(body);
    await res.close();
  }

  Future<void> _handleRequest(HttpRequest req) async {
    if (_closed) {
      try {
        req.response.statusCode = HttpStatus.serviceUnavailable;
        await req.response.close();
      } catch (_) {}
      return;
    }
    final host = req.headers.value(HttpHeaders.hostHeader)?.trim().toLowerCase();
    if (host == null || !_allowedHosts.contains(host)) {
      await _sendStatus(req.response, HttpStatus.forbidden, 'forbidden host');
      return;
    }
    final path = req.uri.path;
    if (path == '/_stage/control') {
      await _handleControlWs(req);
      return;
    }
    if (req.method != 'GET') {
      await _sendStatus(
        req.response,
        HttpStatus.methodNotAllowed,
        'method not allowed',
      );
      return;
    }
    if (path == '/stage/$bootSecret/index.html') {
      if (_entryConsumed) {
        await _sendStatus(req.response, HttpStatus.forbidden, 'stage already booted');
        return;
      }
      _entryConsumed = true;
      final html = buildNativeStageHtml(
        scriptNonce: scriptNonce,
        controlToken: controlToken,
        stagePort: port,
      );
      _applyHeaders(req.response);
      req.response.statusCode = HttpStatus.ok;
      req.response.headers.set(
        HttpHeaders.contentTypeHeader,
        'text/html; charset=utf-8',
      );
      req.response.add(utf8.encode(html));
      await req.response.close();
      return;
    }
    await _sendStatus(req.response, HttpStatus.notFound, 'not found');
  }

  Future<void> _handleControlWs(HttpRequest req) async {
    final originHeader = req.headers.value('origin')?.trim().toLowerCase();
    if (originHeader == null || !_allowedOrigins.contains(originHeader)) {
      await _sendStatus(req.response, HttpStatus.forbidden, 'forbidden origin');
      return;
    }
    if (!WebSocketTransformer.isUpgradeRequest(req)) {
      await _sendStatus(req.response, HttpStatus.badRequest, 'ws required');
      return;
    }
    _applyHeaders(req.response);
    final ws = await WebSocketTransformer.upgrade(req);
    if (_closed) {
      await ws.close(WebSocketStatus.goingAway, 'closed');
      return;
    }
    _allSockets.add(ws);
    var authed = false;
    final authTimer = Timer(const Duration(seconds: 5), () {
      if (!authed) {
        _allSockets.remove(ws);
        unawaited(ws.close(4403, 'auth timeout'));
      }
    });

    ws.listen(
      (dynamic data) {
        if (data is! String) return;
        Map<String, dynamic> parsed;
        try {
          final decoded = jsonDecode(data);
          if (decoded is! Map<String, dynamic>) return;
          parsed = decoded;
        } catch (_) {
          return;
        }
        if (!authed) {
          if (parsed['type'] == 'auth' &&
              parsed['token'] is String &&
              _ctEq(parsed['token'] as String, controlToken)) {
            authed = true;
            authTimer.cancel();
            if (!_closed) {
              _authedSockets.add(ws);
              if (_queuedOutbound.isNotEmpty) {
                final pending = List<String>.of(_queuedOutbound);
                _queuedOutbound.clear();
                for (final msg in pending) {
                  try {
                    ws.add(msg);
                  } catch (_) {}
                }
              }
            }
            return;
          }
          authTimer.cancel();
          _allSockets.remove(ws);
          unawaited(ws.close(4403, 'forbidden'));
          return;
        }
        _onStageMessage(parsed);
      },
      onDone: () {
        authTimer.cancel();
        _authedSockets.remove(ws);
        _allSockets.remove(ws);
      },
      onError: (_) {
        authTimer.cancel();
        _authedSockets.remove(ws);
        _allSockets.remove(ws);
      },
      cancelOnError: true,
    );
  }

  Future<void> close() async {
    if (_closed) return;
    _closed = true;
    try {
      for (final ws in List<WebSocket>.of(_allSockets)) {
        try {
          await ws.close(WebSocketStatus.goingAway, 'stage closed');
        } catch (_) {}
      }
      _authedSockets.clear();
      _allSockets.clear();
      _queuedOutbound.clear();
      try {
        await _v4Server.close(force: true);
      } catch (_) {}
      try {
        await _v6Server?.close(force: true);
      } catch (_) {}
    } finally {
      LocalOriginServer.unregisterStagePort(port);
    }
  }
}
