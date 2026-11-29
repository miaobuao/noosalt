import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import '../host/trusted_host_gateway.dart';
import '../rust/api/dto.dart';
import '../ui/theme/design_tokens.dart';
import 'host_http_proxy.dart';
import 'host_http_proxy_stub.dart';
import 'worker_sandbox.dart';

const String spaceKernelFrameMime = 'application/x-spacekernel-frame';
const String _capNetHttpPrefix = 'io:http:';
const String _capHostAssetRead = 'srv:connect:kernel.host.assets.read@1';
const String _capHostAssetWrite = 'srv:connect:kernel.host.assets.write@1';
const int _hostAssetHttpChunkBytes = 1024 * 1024;
const String _hostAssetRoutePrefix = '/_spacekernel/host-asset/';
const String _bootEntryPrefix = '/_spacekernel_boot_';
const String _workerBootRoutePrefix = '/_spacekernel/worker-boot/';
const String _workerEntryRoutePrefix = '/_spacekernel/worker-entry/';

typedef LocalOriginRpcHandler = Future<Object?> Function(
  BigInt pid,
  String method,
  Map<String, dynamic> params, {
  String? connectionId,
});

sealed class LocalOriginRole {
  const LocalOriginRole();
}

final class ChildOriginRole extends LocalOriginRole {
  final int? desktopPort;

  const ChildOriginRole({this.desktopPort});
}

final class WorkerOriginRole extends LocalOriginRole {
  final int stagePort;
  final String workerId;
  final String terminateToken;

  const WorkerOriginRole({
    required this.stagePort,
    required this.workerId,
    required this.terminateToken,
  });
}

enum _BootPhase { awaitingEntry, awaitingSdk, ready }

typedef LocalOriginErrorEncoder =
    ({String errorCode, String errorMessage}) Function(Object error);

/// Encodes a binary RPC frame:
/// [4B big-endian uint32 JSON metadata length][UTF-8 JSON header][raw payload bytes].
Uint8List encodeSpaceKernelFrame(
  Map<String, Object?> header,
  Uint8List payload,
) {
  final headerBytes = utf8.encode(jsonEncode(header));
  final out = Uint8List(4 + headerBytes.length + payload.length);
  final bd = ByteData.sublistView(out);
  bd.setUint32(0, headerBytes.length, Endian.big);
  out.setRange(4, 4 + headerBytes.length, headerBytes);
  out.setRange(4 + headerBytes.length, out.length, payload);
  return out;
}

/// Decodes a binary RPC frame produced by [encodeSpaceKernelFrame] or `runtime.ts`.
({Map<String, dynamic> header, Uint8List payload}) decodeSpaceKernelFrame(
  Uint8List bytes,
) {
  if (bytes.length < 4) {
    throw const FormatException('truncated spacekernel binary frame');
  }
  final bd = ByteData.sublistView(bytes);
  final metaLen = bd.getUint32(0, Endian.big);
  if (4 + metaLen > bytes.length) {
    throw const FormatException('invalid spacekernel binary frame length');
  }
  final headerJson = utf8.decode(Uint8List.sublistView(bytes, 4, 4 + metaLen));
  final decoded = jsonDecode(headerJson);
  if (decoded is! Map<String, dynamic>) {
    throw const FormatException('invalid spacekernel binary frame header');
  }
  final payload = Uint8List.fromList(
    Uint8List.sublistView(bytes, 4 + metaLen),
  );
  return (header: decoded, payload: payload);
}

String _mintRandom256BitHex() {
  final rng = Random.secure();
  final buf = StringBuffer();
  for (var i = 0; i < 32; i++) {
    buf.write(rng.nextInt(256).toRadixString(16).padLeft(2, '0'));
  }
  return buf.toString();
}

bool _constantTimeEquals(String a, String b) {
  if (a.length != b.length) return false;
  var diff = 0;
  for (var i = 0; i < a.length; i++) {
    diff |= a.codeUnitAt(i) ^ b.codeUnitAt(i);
  }
  return diff == 0;
}

int? _findHeadCloseAfterOpen(String html, int openStart) {
  String? quote;
  for (var i = openStart + 1; i < html.length; i++) {
    final ch = html[i];
    if (quote != null) {
      if (ch == '>' || ch == '<') return null;
      if (ch == quote) quote = null;
      continue;
    }
    if (ch == '"' || ch == "'") {
      quote = ch;
    } else if (ch == '<') {
      return null;
    } else if (ch == '>') {
      return i;
    }
  }
  return null;
}

bool _isAsciiWs(int u) =>
    u == 0x20 || u == 0x09 || u == 0x0A || u == 0x0D || u == 0x0C;

bool _isIpv6UnsupportedBindError(Object err) {
  if (err is! SocketException) return false;
  final code = err.osError?.errorCode;
  // EAFNOSUPPORT / EADDRNOTAVAIL / EPROTONOSUPPORT across Linux, macOS, Windows.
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

/// Inserts minimal `<head>` bootstrap tags (`/s/<sdkBootSecret>/spacekernel.js`,
/// `/_spacekernel/tokens.css`, optional `/_spacekernel/ui.css`) without rewriting
/// application scripts/styles/images. CSP is enforced authoritatively via HTTP.
String _injectMinimalOriginHead(
  String rawHtml, {
  required String sdkBootSecret,
  required bool includeUiKit,
}) {
  final bootstrap = StringBuffer();
  if (includeUiKit) {
    bootstrap.write('<link rel="stylesheet" href="/_spacekernel/ui.css">');
  }
  bootstrap
    ..write(
      '<link id="spacekernel-tokens-link" rel="stylesheet" href="/_spacekernel/tokens.css">',
    )
    ..write('<script src="/s/$sdkBootSecret/spacekernel.js"></script>');
  final tags = bootstrap.toString();

  final len = rawHtml.length;
  var pos = 0;
  var seenDoctype = false;
  var seenHtml = false;
  int? insertOffset;

  while (pos < len) {
    while (pos < len && _isAsciiWs(rawHtml.codeUnitAt(pos))) {
      pos++;
    }
    if (pos >= len || rawHtml.codeUnitAt(pos) != 0x3C) break;
    // Never skip HTML comments before <head> (prevents HTML5 <!--> / <!---> parser differentials).
    if (rawHtml.startsWith('<!--', pos)) {
      break;
    }
    if (!seenDoctype && !seenHtml) {
      final doctypeMatch =
          RegExp(r'<!doctype\s+html\s*>', caseSensitive: false)
              .matchAsPrefix(rawHtml, pos);
      if (doctypeMatch != null) {
        seenDoctype = true;
        pos = doctypeMatch.end;
        continue;
      }
      if (RegExp(r'<!doctype\b', caseSensitive: false)
              .matchAsPrefix(rawHtml, pos) !=
          null) {
        break;
      }
    }
    if (!seenHtml) {
      if (RegExp(r'<html(?=\s|>|/)', caseSensitive: false)
              .matchAsPrefix(rawHtml, pos) !=
          null) {
        final end = _findHeadCloseAfterOpen(rawHtml, pos);
        if (end == null || rawHtml.codeUnitAt(end - 1) == 0x2F) break;
        seenHtml = true;
        pos = end + 1;
        continue;
      }
    }
    if (RegExp(r'<head(?=\s|>|/)', caseSensitive: false)
            .matchAsPrefix(rawHtml, pos) !=
        null) {
      final end = _findHeadCloseAfterOpen(rawHtml, pos);
      if (end != null && rawHtml.codeUnitAt(end - 1) != 0x2F) {
        insertOffset = end + 1;
      }
    }
    break;
  }

  if (insertOffset != null) {
    return rawHtml.replaceRange(insertOffset, insertOffset, tags);
  }
  return '<!doctype html><html><head>$tags</head><body>$rawHtml</body></html>';
}

/// Per-process loopback origin server enforcing RFC 6454 origin isolation,
/// authoritative HTTP CSP, single-use boot route, closure-scoped RPC token,
/// raw binary framing, and authenticated WebSocket push events.
class LocalOriginServer {
  static final Set<int> _activePorts = <int>{};
  static final Set<int> _stagePorts = <int>{};
  static final Set<int> _retiredPorts = <int>{};

  static bool isActiveServerPort(int port) =>
      _activePorts.contains(port) || _stagePorts.contains(port);

  static bool isPortPreviouslyUsed(int port) => _retiredPorts.contains(port);

  static void registerStagePort(int port) {
    _stagePorts.add(port);
    _retiredPorts.add(port);
  }

  static void unregisterStagePort(int port) {
    _stagePorts.remove(port);
  }

  final BigInt pid;
  final LaunchedProcessDto process;
  final LocalOriginRole role;
  final int port;
  final String bootSecret;
  final String sdkBootSecret;
  final String rpcToken;
  final HttpServer _v4Server;
  final HttpServer? _v6Server;
  final Uint8List _sdkJsBytes;
  final Uint8List? _uiKitCssBytes;
  final Map<String, Object?> Function() _sessionMetaBuilder;
  final LocalOriginRpcHandler _onRpc;
  final LocalOriginErrorEncoder _encodeError;
  final HostHttpTargetPolicy? _httpTargetPolicy;

  final Map<String, AppBundleFileDto> _filesByRelPath = {};
  final Set<WebSocket> _authenticatedSockets = {};
  final Set<WebSocket> _allSockets = {};
  Map<String, String> _tokens;
  bool _isDark;
  _BootPhase _bootPhase = _BootPhase.awaitingEntry;
  bool _closed = false;

  late final Set<String> _allowedHosts;
  late final Set<String> _allowedOrigins;
  late final String _cspHeaderValue;
  final String _workerScriptNonce = _mintRandom256BitHex();

  LocalOriginServer._({
    required this.pid,
    required this.process,
    required this.role,
    required this.port,
    required this.bootSecret,
    required this.sdkBootSecret,
    required this.rpcToken,
    required this._v4Server,
    required this._v6Server,
    required this._sdkJsBytes,
    required this._uiKitCssBytes,
    required this._tokens,
    required this._isDark,
    required this._sessionMetaBuilder,
    required this._onRpc,
    required this._encodeError,
    this._httpTargetPolicy,
  }) {
    _activePorts.add(port);
    _retiredPorts.add(port);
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
    switch (role) {
      case ChildOriginRole(:final desktopPort):
        final ancestor = desktopPort != null
            ? 'http://localhost:$desktopPort'
            : "'none'";
        _cspHeaderValue =
            "default-src 'self'; base-uri 'none'; form-action 'none'; "
            "script-src 'self' 'wasm-unsafe-eval' blob:; "
            "style-src 'self' 'unsafe-inline' blob:; "
            "img-src 'self' data: blob:; "
            "font-src 'self' data: blob:; "
            "media-src 'self' data: blob:; "
            "connect-src 'self' ws://localhost:$port; "
            "frame-ancestors $ancestor; "
            "frame-src 'none'; "
            "object-src 'none';";
      case WorkerOriginRole(:final stagePort):
        _cspHeaderValue =
            "default-src 'none'; base-uri 'none'; form-action 'none'; "
            "script-src 'nonce-$_workerScriptNonce'; "
            "worker-src 'self'; child-src 'self'; "
            "connect-src 'self' ws://localhost:$port; "
            "frame-ancestors http://localhost:$stagePort; "
            "frame-src 'none'; "
            "object-src 'none';";
    }

    final entryDir = _dirOf(_normalizeRel(process.entryPath));
    for (final f in process.appFiles) {
      final clean = _normalizeRel(f.path);
      if (clean.isEmpty) continue;
      _filesByRelPath[clean] = f;
      if (entryDir.isNotEmpty && clean.startsWith('$entryDir/')) {
        _filesByRelPath[clean.substring(entryDir.length + 1)] = f;
      }
    }

    _v4Server.listen(_handleRequest, onError: (_) {});
    _v6Server?.listen(_handleRequest, onError: (_) {});
  }

  /// Starts a per-worker loopback origin server serving an isolated zero-app-code
  /// bootstrap document (`/_spacekernel/worker-boot/<secret>`) and strict CSP
  /// worker script endpoint (`/_spacekernel/worker-entry/<secret>`).
  static Future<LocalOriginServer> startForWorkerHostProcess({
    required HostLaunchedProcess process,
    required int stagePort,
    required String workerId,
    required Map<String, Object?> Function() sessionMetaBuilder,
    required LocalOriginRpcHandler onRpc,
    required LocalOriginErrorEncoder encodeError,
    HostHttpTargetPolicy? httpTargetPolicy,
  }) {
    final dto = LaunchedProcessDto(
      pid: BigInt.from(process.pid),
      ppid: process.ppid != null ? BigInt.from(process.ppid!) : null,
      kind: ProcessKindDto.service,
      appId: process.appId,
      sourceSpaceHex: process.sourceSpaceHex,
      name: process.name,
      iconDataUrl: process.iconDataUrl,
      scope: process.scope == 'home' ? DomainKindDto.home : DomainKindDto.space,
      uiKit: false,
      launchType: LaunchTypeDto.singleton,
      treeHashHex: process.treeHashHex,
      entryPath: process.entryPath,
      entryHtml: process.entryHtml,
      appFiles: [
        for (final f in process.appFiles)
          AppBundleFileDto(path: f.path, mime: f.mime, bytes: f.bytes),
      ],
      mounts: const [],
      capabilities: process.capabilities,
      httpHosts: process.httpHosts,
    );
    return start(
      process: dto,
      role: WorkerOriginRole(
        stagePort: stagePort,
        workerId: workerId,
        terminateToken: _mintRandom256BitHex(),
      ),
      sdkJsBytes: Uint8List(0),
      tokens: const <String, String>{},
      isDark: false,
      sessionMetaBuilder: sessionMetaBuilder,
      onRpc: onRpc,
      encodeError: encodeError,
      httpTargetPolicy: httpTargetPolicy,
    );
  }

  /// Starts a per-process loopback server from the pure host boundary
  /// [HostLaunchedProcess] contract so `compositor/` never imports FRB `rust/` DTOs directly.
  static Future<LocalOriginServer> startForHostProcess({
    required HostLaunchedProcess process,
    required int stagePort,
    required Uint8List sdkJsBytes,
    Uint8List? uiKitCssBytes,
    required Map<String, String> tokens,
    required bool isDark,
    required Map<String, Object?> Function() sessionMetaBuilder,
    required LocalOriginRpcHandler onRpc,
    required LocalOriginErrorEncoder encodeError,
    HostHttpTargetPolicy? httpTargetPolicy,
  }) {
    final dto = LaunchedProcessDto(
      pid: BigInt.from(process.pid),
      ppid: process.ppid != null ? BigInt.from(process.ppid!) : null,
      kind: ProcessKindDto.gui,
      appId: process.appId,
      sourceSpaceHex: process.sourceSpaceHex,
      name: process.name,
      iconDataUrl: process.iconDataUrl,
      scope: process.scope == 'home' ? DomainKindDto.home : DomainKindDto.space,
      uiKit: process.uiKit,
      launchType: switch (process.launchType) {
        'specified' => LaunchTypeDto.specified,
        'multiton' => LaunchTypeDto.multiton,
        _ => LaunchTypeDto.singleton,
      },
      treeHashHex: process.treeHashHex,
      entryPath: process.entryPath,
      entryHtml: process.entryHtml,
      appFiles: [
        for (final f in process.appFiles)
          AppBundleFileDto(path: f.path, mime: f.mime, bytes: f.bytes),
      ],
      mounts: const [],
      capabilities: process.capabilities,
      httpHosts: process.httpHosts,
    );
    return start(
      process: dto,
      role: ChildOriginRole(desktopPort: stagePort),
      sdkJsBytes: sdkJsBytes,
      uiKitCssBytes: uiKitCssBytes,
      tokens: tokens,
      isDark: isDark,
      sessionMetaBuilder: sessionMetaBuilder,
      onRpc: onRpc,
      encodeError: encodeError,
      httpTargetPolicy: httpTargetPolicy,
    );
  }

  static Future<LocalOriginServer> start({
    required LaunchedProcessDto process,
    required LocalOriginRole role,
    required Uint8List sdkJsBytes,
    Uint8List? uiKitCssBytes,
    required Map<String, String> tokens,
    required bool isDark,
    required Map<String, Object?> Function() sessionMetaBuilder,
    required LocalOriginRpcHandler onRpc,
    required LocalOriginErrorEncoder encodeError,
    HostHttpTargetPolicy? httpTargetPolicy,
  }) async {
    HttpServer? v4;
    HttpServer? v6;
    for (var attempt = 0; attempt < 24; attempt++) {
      final candidate = await HttpServer.bind(
        InternetAddress.loopbackIPv4,
        0,
        shared: false,
      );
      if (_retiredPorts.contains(candidate.port) ||
          _stagePorts.contains(candidate.port) ||
          _activePorts.contains(candidate.port)) {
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
        v4 = candidate;
        v6 = candidateV6;
        break;
      } catch (err) {
        if (_isIpv6UnsupportedBindError(err)) {
          v4 = candidate;
          v6 = null;
          break;
        }
        // Another local process already holds [::1]:port — retry on a fresh ephemeral port.
        await candidate.close(force: true);
      }
    }
    if (v4 == null) {
      throw const SocketException(
        'Failed to allocate an exclusive dual-stack localhost port for LocalOriginServer',
      );
    }
    v4.idleTimeout = null;
    final port = v4.port;

    return LocalOriginServer._(
      pid: process.pid,
      process: process,
      role: role,
      port: port,
      bootSecret: _mintRandom256BitHex(),
      sdkBootSecret: _mintRandom256BitHex(),
      rpcToken: _mintRandom256BitHex(),
      v4Server: v4,
      v6Server: v6,
      sdkJsBytes: sdkJsBytes,
      uiKitCssBytes: uiKitCssBytes,
      tokens: tokens,
      isDark: isDark,
      sessionMetaBuilder: sessionMetaBuilder,
      onRpc: onRpc,
      encodeError: encodeError,
      httpTargetPolicy: httpTargetPolicy,
    );
  }

  String get origin => 'http://localhost:$port';

  // Root-level single-use boot route so relative asset links in entry HTML
  // (e.g. `./assets/style.css`) resolve to `/assets/...` during HTML preload
  // scanning before `spacekernel.js` runs `history.replaceState(..., "/")`.
  // Worker servers instead expose `/_spacekernel/worker-boot/<bootSecret>`.
  String get launchUrl => switch (role) {
    ChildOriginRole() => 'http://localhost:$port$_bootEntryPrefix$bootSecret',
    WorkerOriginRole() =>
      'http://localhost:$port$_workerBootRoutePrefix$bootSecret',
  };

  String? get workerTerminateToken => switch (role) {
    WorkerOriginRole(:final terminateToken) => terminateToken,
    ChildOriginRole() => null,
  };

  String get cspHeaderValue => _cspHeaderValue;

  bool get isClosed => _closed;

  void updateTokens(Map<String, String> tokens, {required bool isDark}) {
    _tokens = tokens;
    _isDark = isDark;
  }

  void pushEvent(String eventName, Map<String, Object?> extra) {
    if (_closed || _authenticatedSockets.isEmpty) return;
    final payload = jsonEncode(<String, Object?>{
      'event': eventName,
      ...extra,
    });
    for (final ws in List<WebSocket>.of(_authenticatedSockets)) {
      try {
        ws.add(payload);
      } catch (_) {
        _authenticatedSockets.remove(ws);
      }
    }
  }

  Future<void> close() async {
    if (_closed) return;
    _closed = true;
    try {
      final sockets = List<WebSocket>.of(_allSockets);
      _authenticatedSockets.clear();
      _allSockets.clear();
      for (final ws in sockets) {
        try {
          await ws.close(WebSocketStatus.goingAway, 'process terminated');
        } catch (_) {}
      }
      try {
        await _v4Server.close(force: true);
      } catch (_) {}
      try {
        await _v6Server?.close(force: true);
      } catch (_) {}
    } finally {
      _activePorts.remove(port);
    }
  }

  static String _normalizeRel(String raw) {
    var trimmed = raw.replaceFirst(RegExp(r'^/+'), '');
    if (trimmed.startsWith('app/')) {
      trimmed = trimmed.substring(4);
    }
    return trimmed;
  }

  static String _dirOf(String rel) {
    final idx = rel.lastIndexOf('/');
    return idx == -1 ? '' : rel.substring(0, idx);
  }

  void _applySecurityHeaders(HttpResponse res) {
    res.headers.set('Content-Security-Policy', _cspHeaderValue);
    res.headers.set('Origin-Agent-Cluster', '?1');
    res.headers.set('Cross-Origin-Resource-Policy', 'same-origin');
    res.headers.set('Referrer-Policy', 'no-referrer');
    res.headers.set('Cache-Control', 'no-store');
    res.headers.set('X-Content-Type-Options', 'nosniff');
    res.headers.removeAll(HttpHeaders.setCookieHeader);
  }

  bool _isAllowedHost(HttpRequest req) {
    final host = req.headers.value(HttpHeaders.hostHeader)?.trim().toLowerCase();
    return host != null && _allowedHosts.contains(host);
  }

  bool _isAllowedOrigin(HttpRequest req) {
    final originHeader = req.headers.value('origin')?.trim().toLowerCase();
    return originHeader != null && _allowedOrigins.contains(originHeader);
  }

  Future<void> _sendStatus(
    HttpResponse res,
    int statusCode, [
    String? body,
  ]) async {
    _applySecurityHeaders(res);
    res.statusCode = statusCode;
    if (body != null) {
      res.headers.contentType = ContentType.text;
      res.write(body);
    }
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

    try {
      if (!_isAllowedHost(req)) {
        await _sendStatus(req.response, HttpStatus.forbidden, 'forbidden host');
        return;
      }

      final path = req.uri.path;

      // Reject CORS preflight requests outright.
      if (req.method == 'OPTIONS') {
        await _sendStatus(req.response, HttpStatus.forbidden, 'forbidden');
        return;
      }

      if (path == '/_spacekernel/rpc') {
        await _handleRpc(req);
        return;
      }

      if (path == '/_spacekernel/http/proxy') {
        await _handleHttpProxy(req);
        return;
      }

      if (path == '/_spacekernel/events') {
        await _handleEventsWs(req);
        return;
      }

      if (req.method != 'GET' && req.method != 'HEAD') {
        await _sendStatus(
          req.response,
          HttpStatus.methodNotAllowed,
          'method not allowed',
        );
        return;
      }

      if (path == '/_spacekernel/tokens.css') {
        _applySecurityHeaders(req.response);
        req.response.statusCode = HttpStatus.ok;
        req.response.headers.set(
          HttpHeaders.contentTypeHeader,
          'text/css; charset=utf-8',
        );
        req.response.write(renderDesignTokensCss(_tokens, isDark: _isDark));
        await req.response.close();
        return;
      }

      if (path == '/_spacekernel/ui.css') {
        _applySecurityHeaders(req.response);
        req.response.statusCode = HttpStatus.ok;
        req.response.headers.set(
          HttpHeaders.contentTypeHeader,
          'text/css; charset=utf-8',
        );
        if (_uiKitCssBytes != null) {
          req.response.add(_uiKitCssBytes);
        }
        await req.response.close();
        return;
      }

      if (path.startsWith(_workerBootRoutePrefix)) {
        await _handleWorkerBootDocument(req, path);
        return;
      }

      if (path.startsWith(_workerEntryRoutePrefix)) {
        await _handleWorkerEntryScript(req, path);
        return;
      }

      if (path.startsWith(_bootEntryPrefix)) {
        await _handleBootDocument(req, path);
        return;
      }

      if (path.startsWith(_hostAssetRoutePrefix)) {
        await _handleHostAssetMedia(req, path);
        return;
      }

      if (path.startsWith('/s/')) {
        await _handleBootSdk(req, path);
        return;
      }

      await _handleStaticAsset(req, path);
    } catch (_) {
      try {
        await _sendStatus(
          req.response,
          HttpStatus.internalServerError,
          'internal error',
        );
      } catch (_) {}
    }
  }

  Future<void> _handleWorkerBootDocument(HttpRequest req, String path) async {
    final workerRole = role;
    if (workerRole is! WorkerOriginRole) {
      await _sendStatus(req.response, HttpStatus.notFound, 'not found');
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
    final providedSecret = path.substring(_workerBootRoutePrefix.length);
    if (providedSecret.isEmpty ||
        providedSecret.contains('/') ||
        _bootPhase != _BootPhase.awaitingEntry ||
        !_constantTimeEquals(providedSecret, bootSecret)) {
      await _sendStatus(req.response, HttpStatus.forbidden, 'forbidden');
      return;
    }
    _bootPhase = _BootPhase.awaitingSdk;
    final entryRel = _normalizeRel(process.entryPath);
    final html = buildNativeWorkerBootstrapHtml(
      scriptNonce: _workerScriptNonce,
      workerEntryUrl: '$_workerEntryRoutePrefix$sdkBootSecret',
      appEntryUrl: '/$entryRel',
      workerId: workerRole.workerId,
      stagePort: workerRole.stagePort,
      ownPort: port,
      rpcToken: rpcToken,
      terminateToken: workerRole.terminateToken,
      meta: _sessionMetaBuilder(),
    );
    _applySecurityHeaders(req.response);
    req.response.statusCode = HttpStatus.ok;
    req.response.headers.set(
      HttpHeaders.contentTypeHeader,
      'text/html; charset=utf-8',
    );
    req.response.add(utf8.encode(html));
    await req.response.close();
  }

  Future<void> _handleWorkerEntryScript(HttpRequest req, String path) async {
    if (role is! WorkerOriginRole) {
      await _sendStatus(req.response, HttpStatus.notFound, 'not found');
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
    final providedSecret = path.substring(_workerEntryRoutePrefix.length);
    if (providedSecret.isEmpty ||
        providedSecret.contains('/') ||
        _bootPhase != _BootPhase.awaitingSdk ||
        !_constantTimeEquals(providedSecret, sdkBootSecret)) {
      await _sendStatus(req.response, HttpStatus.forbidden, 'forbidden');
      return;
    }
    _bootPhase = _BootPhase.ready;
    _applySecurityHeaders(req.response);
    req.response.headers.set('Content-Security-Policy', kNativeWorkerScriptCsp);
    req.response.statusCode = HttpStatus.ok;
    req.response.headers.set(
      HttpHeaders.contentTypeHeader,
      'text/javascript; charset=utf-8',
    );
    req.response.add(utf8.encode(buildIsolatedWorkerPreludeJs()));
    await req.response.close();
  }

  Future<void> _handleBootDocument(HttpRequest req, String path) async {
    if (role is WorkerOriginRole) {
      await _sendStatus(req.response, HttpStatus.notFound, 'not found');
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
    final providedSecret = path.substring(_bootEntryPrefix.length);
    if (providedSecret.isEmpty ||
        providedSecret.contains('/') ||
        _bootPhase != _BootPhase.awaitingEntry ||
        !_constantTimeEquals(providedSecret, bootSecret)) {
      await _sendStatus(req.response, HttpStatus.forbidden, 'forbidden');
      return;
    }
    _bootPhase = _BootPhase.awaitingSdk;
    final html = _injectMinimalOriginHead(
      process.entryHtml,
      sdkBootSecret: sdkBootSecret,
      includeUiKit: process.uiKit && _uiKitCssBytes != null,
    );
    _applySecurityHeaders(req.response);
    req.response.statusCode = HttpStatus.ok;
    req.response.headers.set(
      HttpHeaders.contentTypeHeader,
      'text/html; charset=utf-8',
    );
    req.response.add(utf8.encode(html));
    await req.response.close();
  }

  Future<void> _handleBootSdk(HttpRequest req, String path) async {
    if (req.method != 'GET') {
      await _sendStatus(
        req.response,
        HttpStatus.methodNotAllowed,
        'method not allowed',
      );
      return;
    }
    final segments = path.split('/').where((s) => s.isNotEmpty).toList();
    if (segments.length != 3 ||
        segments[0] != 's' ||
        segments[2] != 'spacekernel.js' ||
        _bootPhase != _BootPhase.awaitingSdk ||
        !_constantTimeEquals(segments[1], sdkBootSecret)) {
      await _sendStatus(req.response, HttpStatus.forbidden, 'forbidden');
      return;
    }
    _bootPhase = _BootPhase.ready;
    await _handleSdkBootstrap(req);
  }

  Future<void> _handleSdkBootstrap(HttpRequest req) async {
    final bootConfig = <String, Object?>{
      'rpcUrl': '/_spacekernel/rpc',
      if (process.capabilities.any((c) => c.startsWith(_capNetHttpPrefix)))
        'httpProxyUrl': '/_spacekernel/http/proxy',
      'eventsUrl': 'ws://localhost:$port/_spacekernel/events',
      'rpcToken': rpcToken,
      'meta': _sessionMetaBuilder(),
    };
    final sdkSource = utf8.decode(_sdkJsBytes, allowMalformed: true);
    final wrapped =
        '(function(__SPACEKERNEL_BOOT__){\n$sdkSource\n})(${jsonEncode(bootConfig)});\n';
    _applySecurityHeaders(req.response);
    req.response.statusCode = HttpStatus.ok;
    req.response.headers.set(
      HttpHeaders.contentTypeHeader,
      'text/javascript; charset=utf-8',
    );
    req.response.add(utf8.encode(wrapped));
    await req.response.close();
  }

  Future<void> _handleStaticAsset(HttpRequest req, String path) async {
    if (path.contains('..') ||
        path.contains('\x00') ||
        path.startsWith('/_spacekernel/') ||
        path.startsWith(_bootEntryPrefix)) {
      await _sendStatus(req.response, HttpStatus.notFound, 'not found');
      return;
    }
    final secFetchDest =
        (req.headers.value('sec-fetch-dest') ?? '').trim().toLowerCase();
    if (secFetchDest == 'document' ||
        secFetchDest == 'iframe' ||
        secFetchDest == 'frame' ||
        secFetchDest == 'object' ||
        secFetchDest == 'embed') {
      await _sendStatus(
        req.response,
        HttpStatus.forbidden,
        'navigation to static asset is forbidden',
      );
      return;
    }
    final rel = path.replaceFirst(RegExp(r'^/+'), '');
    final file = _filesByRelPath[rel];
    if (file == null) {
      await _sendStatus(req.response, HttpStatus.notFound, 'not found');
      return;
    }
    final mime = file.mime.isNotEmpty ? file.mime : 'application/octet-stream';
    final lowerMime = mime.toLowerCase();
    if (lowerMime.startsWith('text/html') ||
        lowerMime.startsWith('application/xhtml+xml')) {
      await _sendStatus(
        req.response,
        HttpStatus.forbidden,
        'html static assets are forbidden',
      );
      return;
    }
    _applySecurityHeaders(req.response);
    if (role is WorkerOriginRole) {
      req.response.headers.set('Content-Security-Policy', kNativeWorkerScriptCsp);
    } else if (lowerMime.startsWith('image/svg+xml') ||
        rel.toLowerCase().endsWith('.svg')) {
      req.response.headers.set(
        'Content-Security-Policy',
        "default-src 'none'; style-src 'unsafe-inline'; sandbox",
      );
    }
    req.response.statusCode = HttpStatus.ok;
    req.response.headers.set(HttpHeaders.contentTypeHeader, mime);
    req.response.add(file.bytes);
    await req.response.close();
  }

  Future<void> _handleHostAssetMedia(HttpRequest req, String path) async {
    final secFetchDest =
        (req.headers.value('sec-fetch-dest') ?? '').trim().toLowerCase();
    if (secFetchDest == 'document' ||
        secFetchDest == 'iframe' ||
        secFetchDest == 'frame' ||
        secFetchDest == 'object' ||
        secFetchDest == 'embed') {
      await _sendStatus(
        req.response,
        HttpStatus.forbidden,
        'navigation to host asset is forbidden',
      );
      return;
    }
    if (!process.capabilities.contains(_capHostAssetRead) &&
        !process.capabilities.contains(_capHostAssetWrite)) {
      await _sendStatus(req.response, HttpStatus.forbidden, 'permission denied');
      return;
    }
    final rest = path.substring(_hostAssetRoutePrefix.length);
    final segments = rest.split('/').where((s) => s.isNotEmpty).toList();
    if (segments.length != 2) {
      await _sendStatus(req.response, HttpStatus.notFound, 'invalid asset route');
      return;
    }
    final slot = Uri.decodeComponent(segments[0]);
    final rawMeta = await _onRpc(pid, 'host.getAssetMeta', <String, dynamic>{
      'slot': slot,
    });
    if (rawMeta is! Map || rawMeta['asset'] is! Map) {
      await _sendStatus(req.response, HttpStatus.notFound, 'no host asset');
      return;
    }
    final asset = rawMeta['asset'] as Map;
    final totalSize = (asset['sizeBytes'] as num?)?.toInt() ?? 0;
    final mime = asset['mime']?.toString() ?? 'application/octet-stream';
    if (totalSize <= 0) {
      await _sendStatus(req.response, HttpStatus.notFound, 'empty host asset');
      return;
    }

    var start = 0;
    var end = totalSize - 1;
    var isPartial = false;
    final rangeHeader = req.headers.value(HttpHeaders.rangeHeader)?.trim();
    if (rangeHeader != null && rangeHeader.startsWith('bytes=')) {
      final spec = rangeHeader.substring(6).split(',').first.trim();
      final parts = spec.split('-');
      if (parts.length == 2) {
        final rawStart = parts[0].trim();
        final rawEnd = parts[1].trim();
        if (rawStart.isEmpty && rawEnd.isNotEmpty) {
          final suffix = int.tryParse(rawEnd);
          if (suffix != null && suffix > 0) {
            start = (totalSize - suffix).clamp(0, totalSize - 1);
            end = totalSize - 1;
            isPartial = true;
          }
        } else if (rawStart.isNotEmpty) {
          final parsedStart = int.tryParse(rawStart);
          final parsedEnd = rawEnd.isEmpty ? totalSize - 1 : int.tryParse(rawEnd);
          if (parsedStart == null ||
              parsedEnd == null ||
              parsedStart < 0 ||
              parsedStart >= totalSize ||
              parsedEnd < parsedStart) {
            _applySecurityHeaders(req.response);
            req.response.statusCode = HttpStatus.requestedRangeNotSatisfiable;
            req.response.headers.set(
              HttpHeaders.contentRangeHeader,
              'bytes */$totalSize',
            );
            await req.response.close();
            return;
          }
          start = parsedStart;
          end = parsedEnd.clamp(parsedStart, totalSize - 1);
          isPartial = true;
        }
      }
    }

    final contentLen = end - start + 1;
    _applySecurityHeaders(req.response);
    if (mime.toLowerCase().startsWith('image/svg+xml')) {
      req.response.headers.set(
        'Content-Security-Policy',
        "default-src 'none'; style-src 'unsafe-inline'; sandbox",
      );
    }
    req.response.statusCode = isPartial ? HttpStatus.partialContent : HttpStatus.ok;
    req.response.headers.set(HttpHeaders.contentTypeHeader, mime);
    req.response.headers.set(HttpHeaders.acceptRangesHeader, 'bytes');
    req.response.headers.set(HttpHeaders.contentLengthHeader, contentLen.toString());
    if (isPartial) {
      req.response.headers.set(
        HttpHeaders.contentRangeHeader,
        'bytes $start-$end/$totalSize',
      );
    }
    if (req.method == 'HEAD') {
      await req.response.close();
      return;
    }

    var cursor = start;
    while (cursor <= end && !_closed) {
      final remaining = end - cursor + 1;
      final want = remaining < _hostAssetHttpChunkBytes
          ? remaining
          : _hostAssetHttpChunkBytes;
      final chunkRes = await _onRpc(
        pid,
        'host.readAssetRange',
        <String, dynamic>{'slot': slot, 'offset': cursor, 'len': want},
      );
      if (chunkRes is! Map) break;
      final rawBytes = chunkRes['data'];
      final bytes = rawBytes is Uint8List
          ? rawBytes
          : (rawBytes is List<int> ? Uint8List.fromList(rawBytes) : Uint8List(0));
      if (bytes.isEmpty) break;
      req.response.add(bytes);
      cursor += bytes.length;
      if (chunkRes['eof'] == true) break;
    }
    await req.response.close();
  }

  Future<void> _handleHttpProxy(HttpRequest req) async {
    if (req.method != 'POST') {
      await _sendStatus(
        req.response,
        HttpStatus.methodNotAllowed,
        'method not allowed',
      );
      return;
    }
    if (!_isAllowedOrigin(req)) {
      await _sendStatus(req.response, HttpStatus.forbidden, 'forbidden origin');
      return;
    }
    final providedToken = req.headers.value('x-spacekernel-token');
    if (providedToken == null || !_constantTimeEquals(providedToken, rpcToken)) {
      await _sendStatus(req.response, HttpStatus.forbidden, 'forbidden token');
      return;
    }
    if (!process.capabilities.any((c) => c.startsWith(_capNetHttpPrefix))) {
      await _sendStatus(
        req.response,
        HttpStatus.forbidden,
        'permission denied: io:http required',
      );
      return;
    }

    const maxHttpProxyBodyBytes = 16 * 1024 * 1024;
    final bodyBuilder = BytesBuilder(copy: false);
    var totalBytes = 0;
    await for (final chunk in req) {
      totalBytes += chunk.length;
      if (totalBytes > maxHttpProxyBodyBytes) {
        await _sendStatus(
          req.response,
          HttpStatus.requestEntityTooLarge,
          'http proxy request body exceeds 16 MiB limit',
        );
        return;
      }
      bodyBuilder.add(chunk);
    }
    final Map<String, dynamic> envelope;
    try {
      final decoded = jsonDecode(utf8.decode(bodyBuilder.takeBytes()));
      if (decoded is! Map<String, dynamic>) {
        throw const FormatException('HTTP proxy payload must be a JSON object');
      }
      envelope = decoded;
    } catch (err) {
      await _sendStatus(req.response, HttpStatus.badRequest, err.toString());
      return;
    }

    final rawUrl = envelope['url']?.toString() ?? '';
    final method = envelope['method']?.toString() ?? 'GET';
    final rawHeaders = envelope['headers'];
    final extraHeaders = <String, String>{};
    if (rawHeaders is Map) {
      for (final e in rawHeaders.entries) {
        if (e.key != null && e.value != null) {
          extraHeaders[e.key.toString()] = e.value.toString();
        }
      }
    }

    final HostHttpRequest prepared;
    try {
      prepared = parseSafeHttpRequest(
        url: rawUrl,
        method: method,
        headers: extraHeaders,
      );
    } catch (err) {
      await _sendStatus(req.response, HttpStatus.badRequest, err.toString());
      return;
    }

    final client = HttpClient()..connectionTimeout = const Duration(seconds: 30);
    try {
      final upstreamRes = await sendSafeIoHttpRequest(
        client: client,
        request: prepared,
        body: envelope.containsKey('body') ? envelope['body'] : null,
        targetPolicy: _httpTargetPolicy,
        isCancelled: () => _closed,
      );
      if (_closed) return;

      _applySecurityHeaders(req.response);
      req.response.statusCode = upstreamRes.statusCode;
      req.response.bufferOutput = false;
      final upstreamCt = upstreamRes.headers.value(HttpHeaders.contentTypeHeader);
      if (upstreamCt != null && upstreamCt.isNotEmpty) {
        req.response.headers.set(HttpHeaders.contentTypeHeader, upstreamCt);
      }
      await for (final chunk in upstreamRes) {
        if (_closed) break;
        if (chunk.isNotEmpty) {
          req.response.add(chunk);
          await req.response.flush();
        }
      }
      await req.response.close();
    } on HostHttpProxyBlockedException catch (err) {
      if (!_closed) {
        try {
          await _sendStatus(
            req.response,
            HttpStatus.forbidden,
            err.message,
          );
        } catch (_) {}
      }
    } on FormatException catch (err) {
      if (!_closed) {
        try {
          await _sendStatus(
            req.response,
            HttpStatus.badRequest,
            err.toString(),
          );
        } catch (_) {}
      }
    } catch (err) {
      if (!_closed) {
        try {
          await _sendStatus(
            req.response,
            HttpStatus.badGateway,
            err.toString(),
          );
        } catch (_) {}
      }
    } finally {
      client.close(force: true);
    }
  }

  Future<void> _handleRpc(HttpRequest req) async {
    if (req.method != 'POST') {
      await _sendStatus(
        req.response,
        HttpStatus.methodNotAllowed,
        'method not allowed',
      );
      return;
    }
    if (!_isAllowedOrigin(req)) {
      await _sendStatus(req.response, HttpStatus.forbidden, 'forbidden origin');
      return;
    }
    final providedToken = req.headers.value('x-spacekernel-token');
    if (providedToken == null || !_constantTimeEquals(providedToken, rpcToken)) {
      await _sendStatus(req.response, HttpStatus.forbidden, 'forbidden token');
      return;
    }

    const maxRpcBodyBytes = 64 * 1024 * 1024;
    final bodyBuilder = BytesBuilder(copy: false);
    var totalBytes = 0;
    await for (final chunk in req) {
      totalBytes += chunk.length;
      if (totalBytes > maxRpcBodyBytes) {
        await _sendStatus(
          req.response,
          HttpStatus.requestEntityTooLarge,
          'rpc request body exceeds 64 MiB limit',
        );
        return;
      }
      bodyBuilder.add(chunk);
    }
    final rawBody = bodyBuilder.takeBytes();

    final contentType =
        (req.headers.value(HttpHeaders.contentTypeHeader) ?? '').toLowerCase();
    final String method;
    final Map<String, dynamic> params;
    final String? connectionId;

    try {
      if (contentType.startsWith(spaceKernelFrameMime)) {
        final decoded = decodeSpaceKernelFrame(rawBody);
        method = decoded.header['method']?.toString() ?? '';
        final rawParams = decoded.header['params'];
        params = rawParams is Map
            ? Map<String, dynamic>.from(rawParams)
            : <String, dynamic>{};
        final rawConnId = decoded.header['connectionId'];
        connectionId = rawConnId?.toString();
        final binaryKey =
            decoded.header['binaryKey']?.toString() ?? 'bytes';
        if (!const {'bytes', 'data', 'input', 'payload'}.contains(binaryKey)) {
          throw FormatException('invalid binaryKey: $binaryKey');
        }
        params[binaryKey] = decoded.payload;
      } else if (contentType.startsWith('application/json') ||
          contentType.isEmpty) {
        final decoded = jsonDecode(utf8.decode(rawBody));
        if (decoded is! Map<String, dynamic>) {
          throw const FormatException('RPC body must be a JSON object');
        }
        method = decoded['method']?.toString() ?? '';
        final rawParams = decoded['params'];
        params = rawParams is Map
            ? Map<String, dynamic>.from(rawParams)
            : <String, dynamic>{};
        final rawConnId = decoded['connectionId'];
        connectionId = rawConnId?.toString();
      } else {
        await _sendStatus(
          req.response,
          HttpStatus.unsupportedMediaType,
          'unsupported content type',
        );
        return;
      }
    } catch (err) {
      await _sendJsonRpcResponse(req.response, <String, Object?>{
        'ok': false,
        'errorCode': 'InvalidInput',
        'errorMessage': err.toString(),
      });
      return;
    }

    try {
      final result = await _onRpc(
        pid,
        method,
        params,
        connectionId: connectionId,
      );
      if (_closed) return;
      await _sendRpcSuccess(req.response, method, result);
    } catch (err) {
      if (_closed) return;
      final encoded = _encodeError(err);
      await _sendJsonRpcResponse(req.response, <String, Object?>{
        'ok': false,
        'errorCode': encoded.errorCode,
        'errorMessage': encoded.errorMessage,
        'error': '${encoded.errorCode}: ${encoded.errorMessage}',
      });
    }
  }

  Future<void> _sendRpcSuccess(
    HttpResponse res,
    String method,
    Object? result,
  ) async {
    // 1. Single-buffer binary field responses
    // (vfs.read bytes, vfs.readRange data, shell.ptyOpen/ptyWrite output)
    if (result is Map<String, Object?>) {
      String? binaryKey;
      Uint8List? binaryPayload;
      for (final key in const ['bytes', 'data', 'output']) {
        final v = result[key];
        if (v is Uint8List) {
          binaryKey = key;
          binaryPayload = v;
          break;
        }
      }
      if (binaryKey != null && binaryPayload != null) {
        final scalarResult = <String, Object?>{
          for (final e in result.entries)
            if (e.key != binaryKey) e.key: e.value,
        };
        final frame = encodeSpaceKernelFrame(<String, Object?>{
          'ok': true,
          'binaryMode': 'field',
          'binaryKey': binaryKey,
          'result': scalarResult,
        }, binaryPayload);
        _applySecurityHeaders(res);
        res.statusCode = HttpStatus.ok;
        res.headers.set(HttpHeaders.contentTypeHeader, spaceKernelFrameMime);
        res.add(frame);
        await res.close();
        return;
      }
    }

    // 3. Scalar JSON response
    await _sendJsonRpcResponse(res, <String, Object?>{
      'ok': true,
      'result': result,
    });
  }

  Future<void> _sendJsonRpcResponse(
    HttpResponse res,
    Map<String, Object?> payload,
  ) async {
    _applySecurityHeaders(res);
    res.statusCode = HttpStatus.ok;
    res.headers.set(
      HttpHeaders.contentTypeHeader,
      'application/json; charset=utf-8',
    );
    res.add(utf8.encode(jsonEncode(payload)));
    await res.close();
  }

  Future<void> _handleEventsWs(HttpRequest req) async {
    if (!_isAllowedOrigin(req)) {
      await _sendStatus(req.response, HttpStatus.forbidden, 'forbidden origin');
      return;
    }
    final headerToken = req.headers.value('x-spacekernel-token');
    final preAuthenticated =
        headerToken != null && _constantTimeEquals(headerToken, rpcToken);
    if (headerToken != null && !preAuthenticated) {
      await _sendStatus(req.response, HttpStatus.forbidden, 'forbidden token');
      return;
    }
    if (!WebSocketTransformer.isUpgradeRequest(req)) {
      await _sendStatus(
        req.response,
        HttpStatus.badRequest,
        'websocket upgrade required',
      );
      return;
    }

    _applySecurityHeaders(req.response);
    final ws = await WebSocketTransformer.upgrade(req);
    if (_closed) {
      await ws.close(WebSocketStatus.goingAway, 'server closed');
      return;
    }
    _allSockets.add(ws);
    var authed = preAuthenticated;
    if (authed) {
      _authenticatedSockets.add(ws);
    }

    Timer? authTimer;
    if (!authed) {
      authTimer = Timer(const Duration(seconds: 5), () {
        if (!authed) {
          _allSockets.remove(ws);
          unawaited(ws.close(4403, 'auth timeout'));
        }
      });
    }

    ws.listen(
      (dynamic data) {
        if (authed) return;
        if (data is! String) {
          authTimer?.cancel();
          _allSockets.remove(ws);
          unawaited(ws.close(4403, 'forbidden'));
          return;
        }
        try {
          final parsed = jsonDecode(data);
          if (parsed is Map &&
              parsed['type'] == 'auth' &&
              parsed['token'] is String &&
              _constantTimeEquals(parsed['token'] as String, rpcToken)) {
            authed = true;
            authTimer?.cancel();
            if (!_closed) {
              _authenticatedSockets.add(ws);
            }
            return;
          }
        } catch (_) {}
        authTimer?.cancel();
        _allSockets.remove(ws);
        unawaited(ws.close(4403, 'forbidden'));
      },
      onDone: () {
        authTimer?.cancel();
        _authenticatedSockets.remove(ws);
        _allSockets.remove(ws);
      },
      onError: (_) {
        authTimer?.cancel();
        _authenticatedSockets.remove(ws);
        _allSockets.remove(ws);
      },
      cancelOnError: true,
    );
  }
}
