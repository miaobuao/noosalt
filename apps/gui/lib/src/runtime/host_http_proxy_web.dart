import 'dart:async';
import 'dart:convert';
import 'dart:js_interop';
import 'dart:js_interop_unsafe';
import 'dart:typed_data';

import 'host_http_proxy.dart';

HostHttpStreamClient createHostHttpStreamClient() =>
    _BrowserHostHttpStreamClient();

class _ActiveWebStream {
  final BigInt pid;
  final JSObject abortController;
  bool aborted = false;

  _ActiveWebStream(this.pid, this.abortController);
}

class _BrowserHostHttpStreamClient implements HostHttpStreamClient {
  final Map<String, _ActiveWebStream> _streams = {};

  Uint8List _jsUint8ToDart(JSAny? val) {
    if (val == null || val.isUndefined || val.isNull) {
      return Uint8List(0);
    }
    if (val.isA<JSUint8Array>()) {
      return (val as JSUint8Array).toDart;
    }
    return Uint8List(0);
  }

  String? _currentWindowOrigin() {
    try {
      final loc = globalContext['location'] as JSObject?;
      final origin = (loc?['origin'] as JSString?)?.toDart;
      return origin?.trim().toLowerCase();
    } catch (_) {
      return null;
    }
  }

  String _uriOrigin(Uri uri) {
    final scheme = uri.scheme.toLowerCase();
    final port = effectiveHttpPort(uri);
    final isDefault =
        (scheme == 'https' && port == 443) || (scheme == 'http' && port == 80);
    final host = uri.host.toLowerCase();
    return isDefault ? '$scheme://$host' : '$scheme://$host:$port';
  }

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
    final abortCtor = globalContext['AbortController'] as JSFunction;
    final ac = abortCtor.callAsConstructor<JSObject>();
    final active = _ActiveWebStream(pid, ac);
    _streams[key] = active;

    unawaited(() async {
      try {
        // Canonicalize via the browser's WHATWG URL parser FIRST so octal/hex/shortened
        // IPv4 forms (e.g. 0177.0.0.1, 10.1, 012.0.0.1) are normalized identically to
        // what fetch() will actually connect to.
        final urlCtor = globalContext['URL'] as JSFunction;
        final jsUrl = urlCtor.callAsConstructor<JSObject>(
          request.uri.toString().toJS,
        );
        final canonicalHref = (jsUrl['href'] as JSString).toDart;
        final canonicalOrigin =
            (jsUrl['origin'] as JSString).toDart.trim().toLowerCase();
        final canonicalHostname = (jsUrl['hostname'] as JSString).toDart;
        final canonicalUri = Uri.parse(canonicalHref);

        final pageOrigin = _currentWindowOrigin();
        if (pageOrigin != null &&
            pageOrigin.isNotEmpty &&
            (canonicalOrigin == pageOrigin ||
                _uriOrigin(canonicalUri) == pageOrigin)) {
          throw const HostHttpProxyBlockedException(
            'Refused same-origin request targeting host web origin',
          );
        }

        var allowExplicitLoopback = false;
        if (targetPolicy != null) {
          final decision = await targetPolicy(canonicalUri, isRedirect: false);
          if (!decision.allowed) {
            throw HostHttpProxyBlockedException(
              decision.denyReason ??
                  'HTTP target "$canonicalHostname:${effectiveHttpPort(canonicalUri)}" denied by policy',
            );
          }
          allowExplicitLoopback = decision.allowExplicitLoopback;
        }
        if (isPrivateOrReservedHostLiteral(canonicalHostname)) {
          if (!allowExplicitLoopback ||
              !isLoopbackOrUnspecifiedHostLiteral(canonicalHostname)) {
            throw HostHttpProxyBlockedException(
              'Refused request to non-public host literal "$canonicalHostname"',
            );
          }
        }

        final fetchFn = globalContext['fetch'] as JSFunction;
        final init = JSObject();
        init['method'] = request.method.toJS;
        init['headers'] = request.headers.jsify();
        init['signal'] = ac['signal'];
        init['redirect'] = 'error'.toJS;
        init['credentials'] = 'omit'.toJS;
        if (request.method != 'GET' && request.method != 'HEAD' && body != null) {
          final encoded = body is String ? body : jsonEncode(body);
          init['body'] = encoded.toJS;
        }
        final respPromise = fetchFn.callAsFunction(
          null,
          canonicalHref.toJS,
          init,
        ) as JSPromise<JSObject>;
        final resp = await respPromise.toDart;
        if (active.aborted) return;

        final status = (resp['status'] as JSNumber?)?.toDartInt ?? 500;
        final headersObj = resp['headers'] as JSObject?;
        final contentType =
            headersObj
                ?.callMethod<JSAny?>('get'.toJS, 'content-type'.toJS)
                ?.dartify()
                ?.toString() ??
            '';

        onMeta(status, contentType);
        final bodyStream = resp['body'] as JSObject?;
        if (bodyStream == null || bodyStream.isUndefined || bodyStream.isNull) {
          final abPromise = resp.callMethod<JSPromise<JSArrayBuffer>>(
            'arrayBuffer'.toJS,
          );
          final ab = await abPromise.toDart;
          if (!active.aborted) {
            final bytes = ab.toDart.asUint8List();
            if (bytes.isNotEmpty) onChunk(bytes);
            onDone();
          }
          return;
        }

        final reader = bodyStream.callMethod<JSObject>('getReader'.toJS);
        try {
          while (!active.aborted) {
            final step = await reader
                .callMethod<JSPromise<JSObject>>('read'.toJS)
                .toDart;
            if (active.aborted) break;
            final done = (step['done'] as JSBoolean?)?.toDart ?? true;
            if (done) break;
            final chunk = _jsUint8ToDart(step['value']);
            if (chunk.isNotEmpty) {
              onChunk(chunk);
            }
          }
        } finally {
          try {
            reader.callMethod<JSAny?>('releaseLock'.toJS);
          } catch (_) {}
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
      }
    }());
  }

  @override
  void abortStream(BigInt pid, String streamId) {
    final entry = _streams.remove('$pid:$streamId');
    if (entry != null) {
      entry.aborted = true;
      try {
        entry.abortController.callMethod<JSAny?>('abort'.toJS);
      } catch (_) {}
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
        try {
          entry.abortController.callMethod<JSAny?>('abort'.toJS);
        } catch (_) {}
      }
    }
  }

  @override
  void disposeAll() {
    for (final entry in _streams.values) {
      entry.aborted = true;
      try {
        entry.abortController.callMethod<JSAny?>('abort'.toJS);
      } catch (_) {}
    }
    _streams.clear();
  }
}
