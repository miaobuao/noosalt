import 'dart:async';
import 'dart:convert';
import 'dart:js_interop';
import 'dart:js_interop_unsafe';
import 'dart:math';
import 'dart:typed_data';
import 'dart:ui_web' as ui_web;

import 'package:flutter/material.dart';

import '../../runtime/app_web_surface_driver.dart';
import '../../runtime/host_rpc_dispatcher.dart';
import '../../rust/api/dto.dart';
import '../theme/design_tokens.dart';

const bool kAppWebSurfaceUsesWebShell = true;

const String _webSandboxCspMeta =
    '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; base-uri \'none\'; form-action \'none\'; script-src \'unsafe-inline\' \'wasm-unsafe-eval\' blob:; style-src \'unsafe-inline\' blob:; img-src data: blob:; font-src data: blob:; media-src data: blob:; connect-src \'none\';" />';

String _mintRandom256BitHex() {
  final rng = Random.secure();
  final buf = StringBuffer();
  for (var i = 0; i < 32; i++) {
    buf.write(rng.nextInt(256).toRadixString(16).padLeft(2, '0'));
  }
  return buf.toString();
}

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
      if (ch == quote) quote = null;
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

int? _findSafeHeadInsertionOffset(String html) {
  final len = html.length;
  var pos = 0;
  var seenDoctype = false;
  var seenHtml = false;

  while (pos < len) {
    while (pos < len && _isAsciiWhitespace(html.codeUnitAt(pos))) {
      pos++;
    }
    if (pos >= len) return null;
    if (html.codeUnitAt(pos) != 0x3C) return null;
    if (html.startsWith('<!--', pos)) {
      final closeIdx = html.indexOf('-->', pos + 4);
      if (closeIdx == -1) return null;
      pos = closeIdx + 3;
      continue;
    }
    if (!seenDoctype && !seenHtml) {
      final doctypeMatch =
          RegExp(r'<!doctype\b', caseSensitive: false).matchAsPrefix(html, pos);
      if (doctypeMatch != null) {
        final closeIdx = _findTagCloseIndex(html, pos);
        if (closeIdx == null) return null;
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
        if (closeIdx == null || html.codeUnitAt(closeIdx - 1) == 0x2F) {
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
      if (closeIdx == null || html.codeUnitAt(closeIdx - 1) == 0x2F) {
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

/// Single Web-only opaque-iframe HTML assembler.
/// Native platforms never rewrite HTML and instead serve clean HTTP origins.
String assembleWebSandboxedHtml({
  required String rawHtml,
  required String tokensCss,
  required String sdkJs,
  String? uiKitCss,
  String? entryPath,
  List<AppBundleFileDto> appFiles = const [],
  String? loaderJs,
  String? webAttachNonce,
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
      RegExp(
        '<script\\b$tagAttrsPattern>([\\s\\S]*?)</script>',
        caseSensitive: false,
      ),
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
  final wrappedSdkJs = webAttachNonce != null
      ? '(function(__NOOSALT_WEB_ATTACH_NONCE__){\n$sdkJs\n})(${jsonEncode(webAttachNonce)});'
      : sdkJs;
  final sdkScript = '<script>\n${_escapeInlineScript(wrappedSdkJs)}\n</script>';
  final injected = '$_webSandboxCspMeta$kitStyle$tokensStyle$sdkScript';
  final headInsertOffset = _findSafeHeadInsertionOffset(html);
  if (headInsertOffset != null) {
    html = html.replaceRange(headInsertOffset, headInsertOffset, injected);
  } else {
    html =
        '<!doctype html><html><head>$injected</head><body>$html</body></html>';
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

class _PendingWebDocAttach {
  final LaunchedProcessDto process;
  final OpenTargetDto? initialTarget;

  const _PendingWebDocAttach({
    required this.process,
    this.initialTarget,
  });
}

class _PendingWebPortAttach {
  final LaunchedProcessDto process;
  final OpenTargetDto? initialTarget;

  const _PendingWebPortAttach({
    required this.process,
    this.initialTarget,
  });
}

class AppWebSurfaceTransport implements HostProcessTransportDelegate {
  final Uint8List sdkJsBytes;
  final Uint8List? uiKitCssBytes;
  final Uint8List? loaderJsBytes;

  HostRpcDispatcher? _dispatcher;
  final Map<BigInt, JSObject> _ports = {};
  final Map<String, _PendingWebDocAttach> _pendingDocAttaches = {};
  final Map<String, _PendingWebPortAttach> _pendingPortAttaches = {};
  JSFunction? _windowMessageListener;
  bool _disposed = false;

  AppWebSurfaceTransport({
    required this.sdkJsBytes,
    this.uiKitCssBytes,
    this.loaderJsBytes,
  });

  void bindDispatcher(HostRpcDispatcher dispatcher) {
    _dispatcher = dispatcher;
    _ensureWindowMessageListener();
  }

  void updateDesignState({
    required Map<String, String> tokens,
    required Map<String, Object?> env,
    required bool isDark,
  }) {}

  void _ensureWindowMessageListener() {
    if (_windowMessageListener != null || _disposed) return;
    final win = globalContext['window'] as JSObject?;
    if (win == null) return;
    _windowMessageListener = ((JSObject ev) {
      _onWindowMessage(ev);
    }).toJS;
    win.callMethod<JSAny?>(
      'addEventListener'.toJS,
      'message'.toJS,
      _windowMessageListener!,
    );
  }

  void _onWindowMessage(JSObject ev) {
    if (_disposed) return;
    final dispatcher = _dispatcher;
    if (dispatcher == null) return;
    final dataJs = ev['data'] as JSObject?;
    if (dataJs == null || !dataJs.typeofEquals('object')) return;
    final typeJs = dataJs['type'];
    final type = typeJs.isA<JSString>() ? (typeJs as JSString).toDart : null;
    if (type != 'noosalt:web-attach' && type != 'noosalt:attach') return;

    final nonceJs = dataJs['attachNonce'];
    final nonce = nonceJs.isA<JSString>() ? (nonceJs as JSString).toDart : null;
    if (nonce == null || nonce.isEmpty) return;

    final portsJs = ev['ports'];
    if (portsJs == null || !portsJs.isA<JSArray<JSAny?>>()) return;
    final portsList = (portsJs as JSArray<JSAny?>).toDart;
    if (portsList.isEmpty || portsList.first == null) return;
    final port = portsList.first! as JSObject;

    if (type == 'noosalt:web-attach') {
      final pendingDoc = _pendingDocAttaches.remove(nonce);
      if (pendingDoc == null) return;
      final portNonce = _mintRandom256BitHex();
      _pendingPortAttaches[portNonce] = _PendingWebPortAttach(
        process: pendingDoc.process,
        initialTarget: pendingDoc.initialTarget,
      );
      final tokensCss = renderDesignTokensCss(
        dispatcher.tokens,
        isDark: dispatcher.isDark,
      );
      final html = assembleWebSandboxedHtml(
        rawHtml: pendingDoc.process.entryHtml,
        tokensCss: tokensCss,
        sdkJs: utf8.decode(sdkJsBytes),
        uiKitCss: pendingDoc.process.uiKit && uiKitCssBytes != null
            ? utf8.decode(uiKitCssBytes!)
            : null,
        entryPath: pendingDoc.process.entryPath,
        appFiles: pendingDoc.process.appFiles,
        loaderJs: loaderJsBytes != null ? utf8.decode(loaderJsBytes!) : null,
        webAttachNonce: portNonce,
      );
      port.callMethod<JSAny?>(
        'postMessage'.toJS,
        <String, Object?>{'type': 'noosalt:web-doc', 'html': html}.jsify(),
      );
      try {
        port.callMethod<JSAny?>('close'.toJS);
      } catch (_) {}
      return;
    }

    // type == 'noosalt:attach'
    final pendingPort = _pendingPortAttaches.remove(nonce);
    if (pendingPort == null) return;
    _bindDirectPort(
      pendingPort.process,
      port,
      initialTarget: pendingPort.initialTarget,
      sendInitMessage: true,
    );
  }

  void attachDesktopIframe(JSObject iframe, LaunchedProcessDto desktopProc) {
    if (_disposed) return;
    final contentWindow = iframe['contentWindow'] as JSObject?;
    final channelCtor = globalContext['MessageChannel'] as JSFunction?;
    if (contentWindow == null || channelCtor == null) return;
    final dispatcher = _dispatcher;
    if (dispatcher == null) return;

    final ch = channelCtor.callAsConstructor<JSObject>();
    final port1 = ch['port1'] as JSObject;
    final port2 = ch['port2'] as JSObject;

    _bindDirectPort(desktopProc, port1, sendInitMessage: false);

    final initPayload = <String, Object?>{
      'type': 'noosalt:init',
      'meta': dispatcher.buildSessionMeta(desktopProc),
    }.jsify();

    contentWindow.callMethodVarArgs<JSAny?>(
      'postMessage'.toJS,
      <JSAny?>[initPayload, '*'.toJS, <JSAny>[port2].toJS],
    );
  }

  void _bindDirectPort(
    LaunchedProcessDto proc,
    JSObject port, {
    OpenTargetDto? initialTarget,
    required bool sendInitMessage,
  }) {
    final prev = _ports.remove(proc.pid);
    if (prev != null) {
      try {
        prev.callMethod<JSAny?>('close'.toJS);
      } catch (_) {}
    }
    _ports[proc.pid] = port;
    port['onmessage'] = ((JSObject ev) {
      unawaited(_onPortRpcMessage(port, proc.pid, ev));
    }).toJS;
    port.callMethod<JSAny?>('start'.toJS);

    if (sendInitMessage && _dispatcher != null) {
      port.callMethod<JSAny?>(
        'postMessage'.toJS,
        <String, Object?>{
          'type': 'noosalt:init',
          'meta': _dispatcher!.buildSessionMeta(
            proc,
            launchTarget: initialTarget,
          ),
        }.jsify(),
      );
    }
  }

  Uint8List? _coerceJsBytes(JSAny? jsVal) {
    if (jsVal == null || jsVal.isUndefined || jsVal.isNull) return null;
    if (jsVal.isA<JSUint8Array>()) {
      return (jsVal as JSUint8Array).toDart;
    }
    if (jsVal.isA<JSArrayBuffer>()) {
      final uint8Ctor = globalContext['Uint8Array'] as JSFunction;
      return uint8Ctor.callAsConstructor<JSUint8Array>(jsVal).toDart;
    }
    final ab = globalContext['ArrayBuffer'] as JSObject;
    if (ab.callMethod<JSBoolean>('isView'.toJS, jsVal).toDart) {
      final viewObj = jsVal as JSObject;
      final byteOffset = (viewObj['byteOffset'] as JSNumber?)?.toDartInt ?? 0;
      final byteLength = (viewObj['byteLength'] as JSNumber?)?.toDartInt ?? 0;
      final uint8Ctor = globalContext['Uint8Array'] as JSFunction;
      final copied = uint8Ctor.callAsConstructor<JSUint8Array>(
        viewObj['buffer'],
        byteOffset.toJS,
        byteLength.toJS,
      );
      return copied.toDart;
    }
    return null;
  }

  void _collectTransferableBuffer(
    JSAny? jsVal,
    List<JSAny> out,
    Set<JSAny> seen,
  ) {
    if (jsVal == null || jsVal.isUndefined || jsVal.isNull) return;
    if (!jsVal.isA<JSUint8Array>()) return;
    final view = jsVal as JSObject;
    final byteOffset = (view['byteOffset'] as JSNumber?)?.toDartInt ?? -1;
    final byteLength = (view['byteLength'] as JSNumber?)?.toDartInt ?? 0;
    if (byteOffset != 0 || byteLength <= 0) return;
    final buffer = view['buffer'] as JSObject?;
    if (buffer == null) return;
    final bufByteLength = (buffer['byteLength'] as JSNumber?)?.toDartInt ?? -1;
    if (bufByteLength != byteLength) return;
    if (seen.add(buffer)) {
      out.add(buffer);
    }
  }

  void _collectResultTransferables(
    JSAny? resultJs,
    List<JSAny> out,
    Set<JSAny> seen,
  ) {
    if (resultJs == null || resultJs.isUndefined || resultJs.isNull) return;
    if (resultJs.isA<JSUint8Array>()) {
      _collectTransferableBuffer(resultJs, out, seen);
      return;
    }
    if (resultJs.isA<JSArray<JSAny?>>()) {
      final arr = (resultJs as JSArray<JSAny?>).toDart;
      for (final item in arr) {
        _collectResultTransferables(item, out, seen);
      }
      return;
    }
    if (resultJs.typeofEquals('object')) {
      final obj = resultJs as JSObject;
      for (final key in const ['bytes', 'data', 'output']) {
        _collectTransferableBuffer(obj[key], out, seen);
      }
    }
  }

  void _postRpcSuccess(JSObject port, Object id, Object? result) {
    final payloadJs =
        <String, Object?>{'id': id, 'ok': true, 'result': result}.jsify()
            as JSObject;
    final transferables = <JSAny>[];
    final seen = <JSAny>{};
    _collectResultTransferables(payloadJs['result'], transferables, seen);
    if (transferables.isNotEmpty) {
      port.callMethodVarArgs<JSAny?>(
        'postMessage'.toJS,
        <JSAny?>[payloadJs, transferables.toJS],
      );
    } else {
      port.callMethod<JSAny?>('postMessage'.toJS, payloadJs);
    }
  }

  Future<void> _onPortRpcMessage(
    JSObject port,
    BigInt callerPid,
    JSObject ev,
  ) async {
    final dispatcher = _dispatcher;
    if (dispatcher == null || _disposed) return;
    final dataJs = ev['data'] as JSObject?;
    if (dataJs == null || !dataJs.typeofEquals('object')) return;
    final id = dataJs['id']?.dartify();
    if (id == null) return;
    final methodJs = dataJs['method'];
    final method = methodJs.isA<JSString>()
        ? (methodJs as JSString).toDart
        : (methodJs?.dartify()?.toString() ?? '');
    final rawParamsJs = dataJs['params'];
    final params = <String, dynamic>{};
    if (rawParamsJs != null &&
        !rawParamsJs.isUndefined &&
        !rawParamsJs.isNull &&
        rawParamsJs.typeofEquals('object')) {
      final paramsObj = rawParamsJs as JSObject;
      final objectApi = globalContext['Object'] as JSObject;
      final keys = objectApi
          .callMethod<JSArray<JSString>>('keys'.toJS, paramsObj)
          .toDart;
      for (final jsKey in keys) {
        final key = jsKey.toDart;
        if (key == '__connectionId') continue;
        final jsVal = paramsObj[key];
        if (key == 'bytes' ||
            key == 'input' ||
            key == 'data' ||
            key == 'payload') {
          final coerced = _coerceJsBytes(jsVal);
          if (coerced != null) {
            params[key] = coerced;
            continue;
          }
        }
        if (key == 'payload' &&
            jsVal != null &&
            !jsVal.isUndefined &&
            !jsVal.isNull &&
            jsVal.typeofEquals('object') &&
            !jsVal.isA<JSArray<JSAny?>>()) {
          final payloadObj = jsVal as JSObject;
          final payloadKeys = objectApi
              .callMethod<JSArray<JSString>>('keys'.toJS, payloadObj)
              .toDart;
          final nested = <String, dynamic>{};
          for (final pJsKey in payloadKeys) {
            final pKey = pJsKey.toDart;
            final pVal = payloadObj[pKey];
            if (pKey == 'bytes' || pKey == 'data' || pKey == 'input') {
              final coercedNested = _coerceJsBytes(pVal);
              if (coercedNested != null) {
                nested[pKey] = coercedNested;
                continue;
              }
            }
            nested[pKey] = pVal?.dartify();
          }
          params[key] = nested;
          continue;
        }
        params[key] = jsVal?.dartify();
      }
    }
    final rawConnId = dataJs['connectionId']?.dartify();
    if (rawConnId != null) {
      params['__connectionId'] = rawConnId.toString();
    }

    try {
      final result = await dispatcher.dispatch(callerPid, method, params);
      if (_disposed) return;
      _postRpcSuccess(port, id, result);
    } catch (err) {
      if (_disposed) return;
      final encoded = dispatcher.encodeRpcError(err);
      port.callMethod<JSAny?>(
        'postMessage'.toJS,
        <String, Object?>{
          'id': id,
          'ok': false,
          'errorCode': encoded.errorCode,
          'errorMessage': encoded.errorMessage,
          'error': '${encoded.errorCode}: ${encoded.errorMessage}',
        }.jsify(),
      );
    }
  }

  @override
  Future<LaunchDescriptor> onChildSpawned(
    LaunchedProcessDto launched, {
    OpenTargetDto? initialTarget,
  }) async {
    final attachNonce = _mintRandom256BitHex();
    _pendingDocAttaches[attachNonce] = _PendingWebDocAttach(
      process: launched,
      initialTarget: initialTarget,
    );
    return LaunchDescriptor(attachNonce: attachNonce);
  }

  @override
  Future<void> onProcessKilled(BigInt pid) async {
    final port = _ports.remove(pid);
    if (port != null) {
      try {
        port.callMethod<JSAny?>('close'.toJS);
      } catch (_) {}
    }
    _pendingDocAttaches.removeWhere((_, v) => v.process.pid == pid);
    _pendingPortAttaches.removeWhere((_, v) => v.process.pid == pid);
  }

  @override
  void pushEvent(BigInt pid, String eventName, Map<String, Object?> payload) {
    if (_disposed) return;
    final port = _ports[pid];
    if (port == null) return;
    try {
      port.callMethod<JSAny?>(
        'postMessage'.toJS,
        <String, Object?>{'event': eventName, ...payload}.jsify(),
      );
    } catch (_) {}
  }

  Future<void> dispose() async {
    if (_disposed) return;
    _disposed = true;
    if (_windowMessageListener != null) {
      final win = globalContext['window'] as JSObject?;
      try {
        win?.callMethod<JSAny?>(
          'removeEventListener'.toJS,
          'message'.toJS,
          _windowMessageListener!,
        );
      } catch (_) {}
      _windowMessageListener = null;
    }
    for (final port in _ports.values) {
      try {
        port.callMethod<JSAny?>('close'.toJS);
      } catch (_) {}
    }
    _ports.clear();
    _pendingDocAttaches.clear();
    _pendingPortAttaches.clear();
  }
}

class AppWebSurface extends StatefulWidget {
  final AppWebSurfaceTransport transport;
  final HostRpcDispatcher dispatcher;
  final LaunchedProcessDto desktopProcess;
  final String spaceHex;
  final bool isCovered;
  final AppWebSurfaceDriver? driver;

  const AppWebSurface({
    super.key,
    required this.transport,
    required this.dispatcher,
    required this.desktopProcess,
    required this.spaceHex,
    required this.isCovered,
    this.driver,
  });

  @override
  State<AppWebSurface> createState() => _AppWebSurfaceWebState();
}

class _AppWebSurfaceWebState extends State<AppWebSurface> {
  static int _viewCounter = 1;

  late final String _viewType;
  JSObject? _iframeElement;

  @override
  void initState() {
    super.initState();
    _registerView();
  }

  void _registerView() {
    final launched = widget.desktopProcess;
    final tokensCss = renderDesignTokensCss(
      widget.dispatcher.tokens,
      isDark: widget.dispatcher.isDark,
    );
    final html = assembleWebSandboxedHtml(
      rawHtml: launched.entryHtml,
      tokensCss: tokensCss,
      sdkJs: utf8.decode(widget.transport.sdkJsBytes),
      uiKitCss: launched.uiKit && widget.transport.uiKitCssBytes != null
          ? utf8.decode(widget.transport.uiKitCssBytes!)
          : null,
      entryPath: launched.entryPath,
      appFiles: launched.appFiles,
      loaderJs: widget.transport.loaderJsBytes != null
          ? utf8.decode(widget.transport.loaderJsBytes!)
          : null,
    );

    final seq = _viewCounter++;
    _viewType = 'noosalt-desktop-$seq';
    ui_web.platformViewRegistry.registerViewFactory(_viewType, (int _) {
      final doc = globalContext['document'] as JSObject;
      final iframe = doc.callMethod<JSObject>(
        'createElement'.toJS,
        'iframe'.toJS,
      );
      iframe.callMethod<JSAny?>(
        'setAttribute'.toJS,
        'sandbox'.toJS,
        'allow-scripts'.toJS,
      );
      if (widget.spaceHex.isNotEmpty) {
        iframe.callMethod<JSAny?>(
          'setAttribute'.toJS,
          'data-space-hex'.toJS,
          widget.spaceHex.toJS,
        );
      } else {
        iframe.callMethod<JSAny?>(
          'setAttribute'.toJS,
          'data-standalone'.toJS,
          'true'.toJS,
        );
      }
      iframe.callMethod<JSAny?>(
        'setAttribute'.toJS,
        'data-app-id'.toJS,
        launched.appId.toJS,
      );
      iframe.callMethod<JSAny?>(
        'setAttribute'.toJS,
        'data-pid'.toJS,
        launched.pid.toString().toJS,
      );
      iframe.callMethod<JSAny?>(
        'setAttribute'.toJS,
        'data-session-id'.toJS,
        launched.pid.toString().toJS,
      );
      final style = iframe['style'] as JSObject?;
      if (style != null) {
        style['width'] = '100%'.toJS;
        style['height'] = '100%'.toJS;
        style['border'] = '0'.toJS;
        style['backgroundColor'] = 'transparent'.toJS;
        style['pointerEvents'] = widget.isCovered ? 'none'.toJS : 'auto'.toJS;
      }
      iframe['srcdoc'] = html.toJS;
      var attached = false;
      late final JSFunction onLoad;
      onLoad = ((JSObject _) {
        iframe.callMethod<JSAny?>(
          'removeEventListener'.toJS,
          'load'.toJS,
          onLoad,
        );
        if (attached) return;
        attached = true;
        widget.transport.attachDesktopIframe(iframe, launched);
      }).toJS;
      iframe.callMethod<JSAny?>(
        'addEventListener'.toJS,
        'load'.toJS,
        onLoad,
      );
      _iframeElement = iframe;
      return iframe;
    });
  }

  void _updatePointerEvents() {
    final style = _iframeElement?['style'] as JSObject?;
    if (style != null) {
      style['pointerEvents'] = widget.isCovered ? 'none'.toJS : 'auto'.toJS;
    }
  }

  @override
  void didUpdateWidget(covariant AppWebSurface oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.isCovered != widget.isCovered) {
      _updatePointerEvents();
    }
  }

  @override
  Widget build(BuildContext context) {
    _updatePointerEvents();
    return IgnorePointer(
      ignoring: widget.isCovered,
      child: HtmlElementView(
        key: ValueKey(_viewType),
        viewType: _viewType,
      ),
    );
  }
}
