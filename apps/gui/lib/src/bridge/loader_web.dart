// Static analysis on IO hosts resolves `GuiBridgeLib.init`'s `ExternalLibrary`
// parameter to the IO variant, while this file is only compiled on Web.
// ignore_for_file: argument_type_not_assignable

import 'dart:async';
import 'dart:js_interop';
import 'dart:js_interop_unsafe';

import 'package:flutter_rust_bridge/flutter_rust_bridge_for_generated_web.dart'
    show ExternalLibrary;

import '../rust/frb_generated.dart';

const String _workerScriptRelativePath = 'gui_bridge_worker.js';
const String _workerProxyGlobalName = '__spacekernel_gui_bridge_worker';

Future<void>? _initFuture;
JSObject? _activeWorker;

Future<void> ensureBridgeInitialized() async {
  final pending = _initFuture;
  if (pending != null) {
    return pending;
  }
  final future = _doInit();
  _initFuture = future;
  try {
    await future;
  } catch (_) {
    if (identical(_initFuture, future)) {
      _initFuture = null;
    }
    rethrow;
  }
}

Future<void> _doInit() async {
  if (!globalContext.has('Worker')) {
    await GuiBridgeLib.init();
    return;
  }

  final workerUrl = _resolveWorkerUrl();
  final workerCtor = globalContext['Worker'] as JSFunction;
  final worker = workerCtor.callAsConstructor<JSObject>(workerUrl.toJS);

  try {
    final contentHash = await _awaitWorkerReady(worker);
    _installWorkerProxy(worker, contentHash);
    _activeWorker = worker;
    await GuiBridgeLib.init(
      externalLibrary: const ExternalLibrary(
        debugInfo: 'gui_bridge_worker',
        wasmBindgenName: _workerProxyGlobalName,
      ),
    );
  } catch (_) {
    _teardownWorker(worker);
    rethrow;
  }
}

String _resolveWorkerUrl() {
  String? baseUri;
  final doc = globalContext['document'];
  if (doc != null && doc.typeofEquals('object')) {
    baseUri = ((doc as JSObject)['baseURI'] as JSString?)?.toDart;
  }
  if (baseUri == null || baseUri.isEmpty) {
    final loc = globalContext['location'];
    if (loc != null && loc.typeofEquals('object')) {
      baseUri = ((loc as JSObject)['href'] as JSString?)?.toDart;
    }
  }
  if (baseUri != null && baseUri.isNotEmpty && globalContext.has('URL')) {
    final urlCtor = globalContext['URL'] as JSFunction;
    final resolved = urlCtor.callAsConstructor<JSObject>(
      _workerScriptRelativePath.toJS,
      baseUri.toJS,
    );
    final href = (resolved['href'] as JSString?)?.toDart;
    if (href != null && href.isNotEmpty) {
      return href;
    }
  }
  return './$_workerScriptRelativePath';
}

Future<int> _awaitWorkerReady(JSObject worker) {
  final completer = Completer<int>();
  late final JSFunction onMessage;
  late final JSFunction onError;

  void cleanup() {
    worker.callMethod<JSAny?>(
      'removeEventListener'.toJS,
      'message'.toJS,
      onMessage,
    );
    worker.callMethod<JSAny?>(
      'removeEventListener'.toJS,
      'error'.toJS,
      onError,
    );
  }

  onMessage = ((JSAny? event) {
    if (completer.isCompleted) {
      return;
    }
    if (event == null || !event.typeofEquals('object')) {
      return;
    }
    final data = (event as JSObject)['data'];
    if (data == null || !data.typeofEquals('object')) {
      return;
    }
    final msg = data as JSObject;
    final type = (msg['type'] as JSString?)?.toDart;
    if (type == 'ready') {
      final hash = (msg['contentHash'] as JSNumber?)?.toDartInt;
      cleanup();
      if (hash == null) {
        completer.completeError(
          StateError('gui_bridge_worker ready message missing contentHash'),
        );
      } else {
        completer.complete(hash);
      }
    } else if (type == 'init-error') {
      final detail =
          (msg['message'] as JSString?)?.toDart ?? 'unknown worker init error';
      cleanup();
      completer.completeError(
        StateError('gui_bridge_worker failed to initialize: $detail'),
      );
    }
  }).toJS;

  onError = ((JSAny? event) {
    if (completer.isCompleted) {
      return;
    }
    cleanup();
    String detail = 'worker load error';
    if (event != null && event.typeofEquals('object')) {
      final msg = ((event as JSObject)['message'] as JSString?)?.toDart;
      if (msg != null && msg.isNotEmpty) {
        detail = msg;
      }
    }
    completer.completeError(StateError('gui_bridge_worker error: $detail'));
  }).toJS;

  worker.callMethod<JSAny?>('addEventListener'.toJS, 'message'.toJS, onMessage);
  worker.callMethod<JSAny?>('addEventListener'.toJS, 'error'.toJS, onError);
  return completer.future;
}

void _installWorkerProxy(JSObject worker, int contentHash) {
  final proxy = JSObject();
  proxy['frb_get_rust_content_hash'] = (() => contentHash).toJS;
  proxy['frb_pde_ffi_dispatcher_primary'] =
      ((
        int funcId,
        JSAny? port,
        JSUint8Array ptr,
        int rustVecLen,
        int dataLen,
      ) {
        final payload = _detachableUint8Array(ptr);
        final transferList = _buildTransferList(port, payload);
        final msg = JSObject();
        msg['type'] = 'call'.toJS;
        msg['funcId'] = funcId.toJS;
        msg['port'] = port;
        msg['ptr'] = payload;
        msg['rustVecLen'] = rustVecLen.toJS;
        msg['dataLen'] = dataLen.toJS;
        worker.callMethod<JSAny?>('postMessage'.toJS, msg, transferList);
      }).toJS;
  proxy['frb_pde_ffi_dispatcher_sync'] = _rejectSyncCall.toJS;

  globalContext[_workerProxyGlobalName] = proxy;
}

JSAny? _rejectSyncCall(
  int funcId,
  JSUint8Array ptr,
  int rustVecLen,
  int dataLen,
) {
  throw UnsupportedError(
    'Synchronous FRB call (funcId=$funcId) is unsupported when running '
    'gui_bridge_bg.wasm inside a Dedicated Web Worker',
  );
}

JSUint8Array _detachableUint8Array(JSUint8Array ptr) {
  final byteOffset = (ptr['byteOffset'] as JSNumber?)?.toDartInt ?? 0;
  final byteLength = (ptr['byteLength'] as JSNumber?)?.toDartInt ?? 0;
  final buffer = ptr['buffer'];
  if (buffer != null &&
      buffer.typeofEquals('object') &&
      buffer.instanceOfString('ArrayBuffer')) {
    final bufferByteLength =
        ((buffer as JSObject)['byteLength'] as JSNumber?)?.toDartInt ?? 0;
    if (byteOffset == 0 && byteLength == bufferByteLength) {
      return ptr;
    }
  }
  return ptr.callMethod<JSUint8Array>('slice'.toJS);
}

JSArray<JSAny> _buildTransferList(JSAny? port, JSUint8Array payload) {
  final transfer = <JSAny>[];
  if (port != null &&
      globalContext.has('MessagePort') &&
      port.instanceOfString('MessagePort')) {
    transfer.add(port);
  }
  final buffer = payload['buffer'];
  if (buffer != null &&
      buffer.typeofEquals('object') &&
      buffer.instanceOfString('ArrayBuffer')) {
    transfer.add(buffer);
  }
  return transfer.toJS;
}

void _teardownWorker(JSObject worker) {
  if (identical(_activeWorker, worker)) {
    _activeWorker = null;
  }
  globalContext.delete(_workerProxyGlobalName.toJS);
  try {
    worker.callMethod<JSAny?>('terminate'.toJS);
  } catch (_) {}
}
