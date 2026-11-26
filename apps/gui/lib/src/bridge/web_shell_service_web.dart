import 'dart:async';
import 'dart:js_interop';
import 'dart:js_interop_unsafe';
import 'dart:typed_data';

import '../rust/api/dto.dart';
import 'web_shell_service.dart';

WebShellService createWebShellService() => _BrowserWebShellService();

class _PtyEntry {
  final BigInt pid;
  final JSObject term;

  _PtyEntry({required this.pid, required this.term});
}

class _BrowserWebShellService implements WebShellService {
  static Future<JSObject>? _moduleFuture;

  final Map<BigInt, JSObject> _shellSessions = {};
  final Map<int, _PtyEntry> _ptySessions = {};
  int _nextPtyId = 1;

  Future<JSObject> _loadModule() {
    final existing = _moduleFuture;
    if (existing != null) {
      return existing;
    }
    final future = () async {
      final mod = await importModule('./pkg/space_shell_wasm.js'.toJS).toDart;
      final initFn = mod['default'];
      if (initFn != null && initFn.typeofEquals('function')) {
        final ret = (initFn as JSFunction).callAsFunction(null);
        if (ret != null && ret.typeofEquals('object')) {
          await (ret as JSPromise<JSAny?>).toDart;
        }
      }
      return mod;
    }();
    _moduleFuture = future;
    return future.catchError((Object err, StackTrace st) {
      if (identical(_moduleFuture, future)) {
        _moduleFuture = null;
      }
      Error.throwWithStackTrace(err, st);
    });
  }

  String _vfsKindWire(VfsNodeKindDto kind) => switch (kind) {
    VfsNodeKindDto.file => 'File',
    VfsNodeKindDto.directory => 'Directory',
    VfsNodeKindDto.appendLog => 'AppendLog',
  };

  JSObject _asyncJsPromise(Future<JSAny?> Function() fn) {
    final promiseCtor = globalContext['Promise'] as JSFunction;
    return promiseCtor.callAsConstructor<JSObject>(
      ((JSFunction resolve, JSFunction reject) {
        unawaited(
          fn().then(
            (val) {
              resolve.callAsFunction(null, val);
            },
            onError: (Object err) {
              final payload = err is ClientErrorDto
                  ? <String, Object?>{
                      'code': clientErrorCodeWire(err.code),
                      'message': err.message,
                    }
                  : <String, Object?>{
                      'code': 'Backend',
                      'message': err.toString(),
                    };
              reject.callAsFunction(null, payload.jsify());
            },
          ),
        );
      }).toJS,
    );
  }

  Uint8List _toUint8List(JSAny? raw) {
    if (raw == null) return Uint8List(0);
    final ab = globalContext['ArrayBuffer'] as JSObject;
    final isView = ab.callMethod<JSBoolean>('isView'.toJS, raw).toDart;
    if (isView) {
      final uint8Ctor = globalContext['Uint8Array'] as JSFunction;
      final viewObj = raw as JSObject;
      final byteOffset = (viewObj['byteOffset'] as JSNumber?)?.toDartInt ?? 0;
      final byteLength = (viewObj['byteLength'] as JSNumber?)?.toDartInt ?? 0;
      final buffer = viewObj['buffer'];
      final copied = uint8Ctor.callAsConstructor<JSUint8Array>(
        buffer,
        byteOffset.toJS,
        byteLength.toJS,
      );
      return copied.toDart;
    }
    final dartVal = raw.dartify();
    if (dartVal is Uint8List) return dartVal;
    if (dartVal is List) {
      return Uint8List.fromList(dartVal.map((e) => (e as num).toInt()).toList());
    }
    return Uint8List(0);
  }

  JSObject _buildJsVfsBridge(WebShellVfsBridge bridge) {
    final obj = JSObject();
    obj['stat'] = ((String path) => _asyncJsPromise(() async {
      final st = await bridge.stat(path);
      return <String, Object?>{
        'kind': _vfsKindWire(st.kind),
        'size': st.size.toInt(),
        'readonly': st.readonly,
        'versionHex': st.versionHex,
        'resourceHex': st.resourceHex,
        'entryHex': st.entryHex,
        'writePolicy': vfsWritePolicyWire(st.writePolicy),
        'creatorUserHex': st.creatorUserHex,
      }.jsify();
    })).toJS;

    obj['readdir'] = ((String path) => _asyncJsPromise(() async {
      final list = await bridge.readdir(path);
      return list
          .map(
            (e) => <String, Object?>{
              'name': e.name,
              'kind': _vfsKindWire(e.kind),
              'size': e.size.toInt(),
              'readonly': e.readonly,
              'resourceHex': e.resourceHex,
              'entryHex': e.entryHex,
              'writePolicy': vfsWritePolicyWire(e.writePolicy),
              'creatorUserHex': e.creatorUserHex,
            },
          )
          .toList()
          .jsify();
    })).toJS;

    obj['read'] = ((String path) => _asyncJsPromise(() async {
      final bytes = await bridge.read(path);
      return Uint8List.fromList(bytes).toJS;
    })).toJS;

    obj['write'] = ((String path, JSAny? data) => _asyncJsPromise(() async {
      final bytes = _toUint8List(data);
      await bridge.write(path, bytes);
      return null;
    })).toJS;

    obj['mkdir'] = ((String path) => _asyncJsPromise(() async {
      await bridge.mkdir(path);
      return null;
    })).toJS;

    obj['mkdirWithPolicy'] = ((String path, String policyRaw) => _asyncJsPromise(
      () async {
        await bridge.mkdirWithPolicy(path, parseVfsWritePolicy(policyRaw));
        return null;
      },
    )).toJS;

    obj['writeWithPolicy'] =
        ((String path, JSAny? data, String policyRaw) => _asyncJsPromise(
          () async {
            final bytes = _toUint8List(data);
            await bridge.writeWithPolicy(
              path,
              bytes,
              parseVfsWritePolicy(policyRaw),
            );
            return null;
          },
        )).toJS;

    obj['remove'] = ((String path) => _asyncJsPromise(() async {
      await bridge.remove(path);
      return null;
    })).toJS;

    obj['rename'] = ((String from, String to) => _asyncJsPromise(() async {
      await bridge.rename(from, to);
      return null;
    })).toJS;

    return obj;
  }

  WebShellPtyStatus _parsePtyStatus(String? raw, int? exitCode) {
    if (raw == 'exited' || raw == 'Exited') {
      return WebShellPtyExited(exitCode ?? 0);
    }
    return const WebShellPtyIdle();
  }

  Future<WebShellPtyPollResult> _runTerminalIdle(JSObject term) async {
    final resObj = await term
        .callMethod<JSPromise<JSObject>>('runUntilIdle'.toJS)
        .toDart;
    final statusRaw = (resObj['status'] as JSString?)?.toDart;
    final exitRaw = resObj['exitCode'];
    final int? exitCode =
        exitRaw != null && !exitRaw.isUndefined && !exitRaw.isNull
        ? (exitRaw as JSNumber).toDartInt
        : null;
    final output = _toUint8List(resObj['output']);
    return WebShellPtyPollResult(
      status: _parsePtyStatus(statusRaw, exitCode),
      output: output,
    );
  }

  @override
  Future<WebShellExecResult> exec(
    BigInt pid,
    WebShellVfsBridge bridge, {
    String? cwd,
    required String command,
    bool readOnly = false,
  }) async {
    final mod = await _loadModule();
    var session = _shellSessions[pid];
    if (session == null) {
      final ctor = mod['WebShellSession'] as JSFunction;
      session = ctor.callAsConstructor<JSObject>(_buildJsVfsBridge(bridge));
      _shellSessions[pid] = session;
    }
    final resObj = await session
        .callMethod<JSPromise<JSObject>>(
          'exec'.toJS,
          cwd?.toJS,
          command.toJS,
          readOnly.toJS,
        )
        .toDart;
    return WebShellExecResult(
      stdout: (resObj['stdout'] as JSString?)?.toDart ?? '',
      stderr: (resObj['stderr'] as JSString?)?.toDart ?? '',
      exitCode: (resObj['exitCode'] as JSNumber?)?.toDartInt ?? 0,
      cwd: (resObj['cwd'] as JSString?)?.toDart ?? '/',
    );
  }

  @override
  Future<WebShellPtyOpenResult> ptyOpen(
    BigInt pid,
    WebShellVfsBridge bridge, {
    String? initialCwd,
    int rows = 24,
    int cols = 80,
  }) async {
    final mod = await _loadModule();
    final ctor = mod['WebTerminalSession'] as JSFunction;
    final term = ctor.callAsConstructor<JSObject>(
      _buildJsVfsBridge(bridge),
      initialCwd?.toJS,
      rows.toJS,
      cols.toJS,
    );
    final ptyId = _nextPtyId++;
    _ptySessions[ptyId] = _PtyEntry(pid: pid, term: term);
    try {
      final poll = await _runTerminalIdle(term);
      return WebShellPtyOpenResult(
        ptyId: ptyId,
        status: poll.status,
        output: poll.output,
      );
    } catch (_) {
      _ptySessions.remove(ptyId);
      try {
        term.callMethod<JSAny?>('invalidate'.toJS);
        term.callMethod<JSAny?>('free'.toJS);
      } catch (_) {}
      rethrow;
    }
  }

  _PtyEntry _requireOwnedPty(BigInt pid, int ptyId) {
    final entry = _ptySessions[ptyId];
    if (entry == null) {
      throw WebShellRpcException(
        ClientErrorCodeDto.notFound,
        'pty session $ptyId not found',
      );
    }
    if (entry.pid != pid) {
      throw const WebShellRpcException(
        ClientErrorCodeDto.permissionDenied,
        'pty session belongs to another process',
      );
    }
    return entry;
  }

  @override
  Future<WebShellPtyPollResult> ptyWrite(
    BigInt pid,
    int ptyId,
    Uint8List input,
  ) async {
    final entry = _requireOwnedPty(pid, ptyId);
    if (input.isNotEmpty) {
      entry.term.callMethod<JSAny?>('send'.toJS, Uint8List.fromList(input).toJS);
    }
    return _runTerminalIdle(entry.term);
  }

  @override
  Future<void> ptyResize(BigInt pid, int ptyId, int rows, int cols) async {
    final entry = _requireOwnedPty(pid, ptyId);
    entry.term.callMethod<JSAny?>('resize'.toJS, rows.toJS, cols.toJS);
  }

  @override
  Future<List<WebShellTranscriptRecord>> ptyTranscript(
    BigInt pid,
    int ptyId,
  ) async {
    final entry = _requireOwnedPty(pid, ptyId);
    final rawList = entry.term
        .callMethod<JSAny?>('takeTranscript'.toJS)
        ?.dartify();
    if (rawList is! List) return const [];
    final out = <WebShellTranscriptRecord>[];
    for (final item in rawList) {
      if (item is Map) {
        out.add(
          WebShellTranscriptRecord(
            command: item['command']?.toString() ?? '',
            output: item['output']?.toString() ?? '',
            outputTruncated: item['outputTruncated'] == true,
            exitCode: (item['exitCode'] as num?)?.toInt() ?? 0,
          ),
        );
      }
    }
    return out;
  }

  @override
  Future<void> ptyClose(BigInt pid, int ptyId) async {
    final entry = _ptySessions[ptyId];
    if (entry == null) return;
    if (entry.pid != pid) {
      throw const WebShellRpcException(
        ClientErrorCodeDto.permissionDenied,
        'pty session belongs to another process',
      );
    }
    _ptySessions.remove(ptyId);
    try {
      entry.term.callMethod<JSAny?>('invalidate'.toJS);
      entry.term.callMethod<JSAny?>('free'.toJS);
    } catch (_) {}
  }

  @override
  void invalidatePid(BigInt pid) {
    final sh = _shellSessions.remove(pid);
    if (sh != null) {
      try {
        sh.callMethod<JSAny?>('invalidate'.toJS);
        sh.callMethod<JSAny?>('free'.toJS);
      } catch (_) {}
    }
    final doomedPtyIds = <int>[];
    for (final e in _ptySessions.entries) {
      if (e.value.pid == pid) {
        doomedPtyIds.add(e.key);
      }
    }
    for (final id in doomedPtyIds) {
      final entry = _ptySessions.remove(id);
      if (entry != null) {
        try {
          entry.term.callMethod<JSAny?>('invalidate'.toJS);
          entry.term.callMethod<JSAny?>('free'.toJS);
        } catch (_) {}
      }
    }
  }

  @override
  void disposeAll() {
    for (final sh in _shellSessions.values) {
      try {
        sh.callMethod<JSAny?>('invalidate'.toJS);
        sh.callMethod<JSAny?>('free'.toJS);
      } catch (_) {}
    }
    _shellSessions.clear();
    for (final entry in _ptySessions.values) {
      try {
        entry.term.callMethod<JSAny?>('invalidate'.toJS);
        entry.term.callMethod<JSAny?>('free'.toJS);
      } catch (_) {}
    }
    _ptySessions.clear();
  }
}
