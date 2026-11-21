import 'dart:async';
import 'dart:convert';
import 'dart:js_interop';
import 'dart:js_interop_unsafe';
import 'dart:typed_data';
import 'dart:ui_web' as ui_web;

import 'package:file_selector/file_selector.dart';
import 'package:flutter/material.dart';

import '../../../l10n/app_localizations.dart';
import '../../bridge/web_shell_service.dart';
import '../../rust/api/dto.dart';
import '../../state/workspace_controller.dart';
import '../theme/design_tokens.dart';
import 'app_modals.dart';
import 'file_import.dart';

const String _capWm = 'com.noosalt.wm@1';
const String _capPkgRead = 'com.noosalt.pkg@1:read';
const String _capPkgManage = 'com.noosalt.pkg@1:manage';
const String _capBindingsManage = 'com.noosalt.bindings@1';
const String _capIntentOpen = 'com.noosalt.intent@1:open';
const String _capIntentSaveAs = 'com.noosalt.intent@1:save_as';
const String _capIntentPickFiles = 'com.noosalt.intent@1:pick_files';
const String _capShellExec = 'com.noosalt.shell@1';
const String _capMembersRead = 'com.noosalt.members@1:read';
const String _capMembersManage = 'com.noosalt.members@1:manage';

class _HostRpcException implements Exception {
  final ClientErrorCodeDto code;
  final String message;

  const _HostRpcException(this.code, this.message);

  @override
  String toString() => '${clientErrorCodeWire(code)}: $message';
}

class DesktopSurface extends StatefulWidget {
  final WorkspaceController controller;
  final BigInt nodeId;
  final SpaceSummaryDto space;
  final bool forceBuiltin;
  final FileImportHandler? onImportFiles;

  const DesktopSurface({
    super.key,
    required this.controller,
    required this.nodeId,
    required this.space,
    this.forceBuiltin = false,
    this.onImportFiles,
  });

  @override
  State<DesktopSurface> createState() => _DesktopSurfaceWebState();
}

class _DesktopSurfaceWebState extends State<DesktopSurface> {
  static int _viewCounter = 1;

  String? _viewType;
  String? _desktopHtml;
  LaunchedProcessDto? _desktopProc;
  final Map<BigInt, LaunchedProcessDto> _childProcs = {};
  final WebShellService _webShell = WebShellService();
  JSObject? _iframeElement;
  JSObject? _port1;
  int _modalDepth = 0;
  bool _routeCovered = false;
  bool _loading = true;
  bool _startedInit = false;
  String? _error;
  bool _disposed = false;
  int _lastSpaceEventSeq = 0;
  int _lastPackagesEventSeq = 0;
  Map<String, String> _tokens = const {};
  Map<String, Object?> _env = const {};
  String? _lastHostUpdateJson;
  bool _isDark = false;

  bool get _isCovered =>
      _modalDepth > 0 ||
      _routeCovered ||
      widget.controller.rootModalDepth.value > 0;

  @override
  void initState() {
    super.initState();
    _lastSpaceEventSeq = widget.controller.spaceEventSeqForNode(widget.nodeId);
    _lastPackagesEventSeq = widget.controller.packagesEventSeqForNode(
      widget.nodeId,
    );
    widget.controller.addListener(_onControllerChanged);
    widget.controller.rootModalDepth.addListener(_onRootModalDepthChanged);
  }

  void _onRootModalDepthChanged() {
    if (_disposed || !mounted) return;
    _updateIframePointerEvents();
    setState(() {});
  }

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    _syncDesignState(context);
    if (!_startedInit) {
      _startedInit = true;
      unawaited(_initDesktop());
    } else {
      _pushHostUpdate();
    }
    _updateIframePointerEvents();
  }

  @override
  void didUpdateWidget(covariant DesktopSurface oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.controller != widget.controller ||
        oldWidget.nodeId != widget.nodeId) {
      oldWidget.controller.removeListener(_onControllerChanged);
      oldWidget.controller.rootModalDepth.removeListener(
        _onRootModalDepthChanged,
      );
      widget.controller.addListener(_onControllerChanged);
      widget.controller.rootModalDepth.addListener(_onRootModalDepthChanged);
      _lastSpaceEventSeq = widget.controller.spaceEventSeqForNode(
        widget.nodeId,
      );
      _lastPackagesEventSeq = widget.controller.packagesEventSeqForNode(
        widget.nodeId,
      );
    }
    if (oldWidget.space.spaceHex != widget.space.spaceHex ||
        oldWidget.controller != widget.controller ||
        oldWidget.nodeId != widget.nodeId ||
        oldWidget.forceBuiltin != widget.forceBuiltin) {
      unawaited(_closeAllProcesses(nodeId: oldWidget.nodeId));
      unawaited(_initDesktop());
    } else if (oldWidget.space.name != widget.space.name ||
        oldWidget.space.role != widget.space.role) {
      if (mounted) {
        _syncDesignState(context);
        _pushHostUpdate();
      }
    }
  }

  @override
  void dispose() {
    _disposed = true;
    widget.controller.removeListener(_onControllerChanged);
    widget.controller.rootModalDepth.removeListener(_onRootModalDepthChanged);
    _closePort();
    unawaited(_closeAllProcesses(nodeId: widget.nodeId));
    super.dispose();
  }

  void _syncDesignState(BuildContext context) {
    final theme = Theme.of(context);
    _isDark = theme.brightness == Brightness.dark;
    _routeCovered = !(ModalRoute.of(context)?.isCurrent ?? true);
    _tokens = buildDesignTokens(context);
    _env = buildAppEnv(
      context,
      space: widget.space,
      userHex: widget.controller.statusForNode(widget.nodeId)?.userHex,
    );
  }

  void _onControllerChanged() {
    if (_disposed || !mounted) return;
    final ctrl = widget.controller;
    final spaceSeq = ctrl.spaceEventSeqForNode(widget.nodeId);
    final pkgSeq = ctrl.packagesEventSeqForNode(widget.nodeId);
    if (spaceSeq != _lastSpaceEventSeq) {
      _lastSpaceEventSeq = spaceSeq;
      _pushEvent('space-changed', <String, Object?>{'seq': _lastSpaceEventSeq});
    }
    if (pkgSeq != _lastPackagesEventSeq) {
      _lastPackagesEventSeq = pkgSeq;
      _pushEvent('packages-changed', <String, Object?>{
        'seq': _lastPackagesEventSeq,
      });
    }
    if (ctrl.nodeId == widget.nodeId &&
        ctrl.selectedSpace?.spaceHex == widget.space.spaceHex) {
      final activeSpace = ctrl.selectedSpace ?? widget.space;
      _env = buildAppEnv(
        context,
        space: activeSpace,
        userHex: ctrl.statusForNode(widget.nodeId)?.userHex,
      );
      _pushHostUpdate();
    }
  }

  void _pushEvent(String eventName, Map<String, Object?> extra) {
    final port = _port1;
    if (port == null || _disposed) return;
    try {
      port.callMethod<JSAny?>(
        'postMessage'.toJS,
        <String, Object?>{'event': eventName, ...extra}.jsify(),
      );
    } catch (_) {}
  }

  void _pushHostUpdate({bool force = false}) {
    final port = _port1;
    if (port == null || _disposed) return;
    final meta = <String, Object?>{'env': _env, 'tokens': _tokens};
    final serialized = jsonEncode(meta);
    if (!force && serialized == _lastHostUpdateJson) {
      return;
    }
    _lastHostUpdateJson = serialized;
    _pushEvent('host-update', <String, Object?>{'meta': meta});
  }

  void _closePort() {
    try {
      _port1?.callMethod<JSAny?>('close'.toJS);
    } catch (_) {}
    _port1 = null;
    _lastHostUpdateJson = null;
  }

  Future<void> _closeAllProcesses({BigInt? nodeId}) async {
    _webShell.disposeAll();
    _childProcs.clear();
    final deskPid = _desktopProc?.pid;
    _desktopProc = null;
    if (deskPid != null) {
      try {
        await widget.controller.procKill(
          deskPid,
          nodeId: nodeId ?? widget.nodeId,
        );
      } catch (_) {}
    }
  }

  Future<LaunchedProcessDto> _spawnDesktopWithFallback(
    String spaceHex,
    BigInt nodeId,
  ) async {
    if (widget.forceBuiltin) {
      return widget.controller.procSpawnDesktop(
        spaceHex,
        forceBuiltin: true,
        nodeId: nodeId,
      );
    }
    try {
      return await widget.controller.procSpawnDesktop(
        spaceHex,
        forceBuiltin: false,
        nodeId: nodeId,
      );
    } catch (_) {
      return widget.controller.procSpawnDesktop(
        spaceHex,
        forceBuiltin: true,
        nodeId: nodeId,
      );
    }
  }

  Future<void> _initDesktop() async {
    if (_disposed) return;
    setState(() {
      _loading = true;
      _error = null;
    });
    final targetSpaceHex = widget.space.spaceHex;
    final targetNodeId = widget.nodeId;
    try {
      final launched = await _spawnDesktopWithFallback(
        targetSpaceHex,
        targetNodeId,
      );
      final sdkBytes = await widget.controller.readSysAsset('/sys/sdk/noosalt.js');
      final loaderBytes =
          await widget.controller.readSysAsset('/sys/sdk/loader.js');
      final uiKitBytes = launched.uiKit
          ? await widget.controller.readSysAsset('/sys/sdk/ui.css')
          : null;

      if (_disposed ||
          widget.space.spaceHex != targetSpaceHex ||
          widget.nodeId != targetNodeId) {
        await widget.controller.procKill(launched.pid, nodeId: targetNodeId);
        return;
      }

      final tokensCss = renderDesignTokensCss(_tokens, isDark: _isDark);
      final html = injectAppShell(
        rawHtml: launched.entryHtml,
        tokensCss: tokensCss,
        sdkJs: utf8.decode(sdkBytes),
        uiKitCss: uiKitBytes != null ? utf8.decode(uiKitBytes) : null,
        entryPath: launched.entryPath,
        appFiles: launched.appFiles,
        loaderJs: utf8.decode(loaderBytes),
      );

      final seq = _viewCounter++;
      final viewType = 'noosalt-desktop-$seq';
      ui_web.platformViewRegistry.registerViewFactory(viewType, (int _) {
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
        iframe.callMethod<JSAny?>(
          'setAttribute'.toJS,
          'data-space-hex'.toJS,
          targetSpaceHex.toJS,
        );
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
          style['pointerEvents'] = _isCovered ? 'none'.toJS : 'auto'.toJS;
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
          _attachChannel(iframe, launched);
        }).toJS;
        iframe.callMethod<JSAny?>(
          'addEventListener'.toJS,
          'load'.toJS,
          onLoad,
        );
        _iframeElement = iframe;
        return iframe;
      });

      setState(() {
        _desktopProc = launched;
        _desktopHtml = html;
        _viewType = viewType;
        _loading = false;
      });
    } catch (e) {
      if (!_disposed && mounted) {
        setState(() {
          _error = e.toString();
          _loading = false;
        });
      }
    }
  }

  void _attachChannel(JSObject iframe, LaunchedProcessDto launched) {
    if (_disposed || _desktopProc?.pid != launched.pid) return;
    final contentWindow = iframe['contentWindow'] as JSObject?;
    final channelCtor = globalContext['MessageChannel'] as JSFunction?;
    if (contentWindow == null || channelCtor == null) return;

    _closePort();
    final ch = channelCtor.callAsConstructor<JSObject>();
    final port1 = ch['port1'] as JSObject;
    final port2 = ch['port2'] as JSObject;
    _port1 = port1;

    port1['onmessage'] = ((JSObject ev) {
      unawaited(_onRpcMessage(port1, launched, ev));
    }).toJS;
    port1.callMethod<JSAny?>('start'.toJS);

    final initPayload = <String, Object?>{
      'type': 'noosalt:init',
      'meta': <String, Object?>{
        'abiVersion': 1,
        'pid': launched.pid.toInt(),
        'ppid': launched.ppid?.toInt(),
        'appId': launched.appId,
        'name': launched.name,
        'iconDataUrl': launched.iconDataUrl,
        'accent': launched.accent,
        'kind': _processKindWire(launched.kind),
        'builtIn': launched.builtIn,
        'mounts': _mountsToList(launched.mounts),
        'capabilities': launched.capabilities,
        'env': _env,
        'tokens': _tokens,
      },
    }.jsify();

    _lastHostUpdateJson = jsonEncode(<String, Object?>{
      'env': _env,
      'tokens': _tokens,
    });
    contentWindow.callMethodVarArgs<JSAny?>(
      'postMessage'.toJS,
      <JSAny?>[initPayload, '*'.toJS, <JSAny>[port2].toJS],
    );
  }

  void _updateIframePointerEvents() {
    final style = _iframeElement?['style'] as JSObject?;
    if (style != null) {
      style['pointerEvents'] = _isCovered ? 'none'.toJS : 'auto'.toJS;
    }
  }

  Future<T> _withModalOverlay<T>(Future<T> Function() action) async {
    if (mounted) {
      setState(() => _modalDepth++);
      _updateIframePointerEvents();
    }
    try {
      return await action();
    } finally {
      if (mounted) {
        setState(() => _modalDepth = _modalDepth > 0 ? _modalDepth - 1 : 0);
        _updateIframePointerEvents();
      } else {
        _modalDepth = _modalDepth > 0 ? _modalDepth - 1 : 0;
        _updateIframePointerEvents();
      }
    }
  }

  BigInt? _parseOptionalBigInt(Object? raw) {
    if (raw is int) return BigInt.from(raw);
    if (raw is num) return BigInt.from(raw.toInt());
    if (raw is String) return BigInt.tryParse(raw);
    return null;
  }

  Uint8List? _coerceJsBytes(JSAny? jsVal) {
    if (jsVal == null || jsVal.isUndefined || jsVal.isNull) return null;
    if (jsVal.isA<JSUint8Array>()) {
      return (jsVal as JSUint8Array).toDart;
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

  void _postRpcSuccess(JSObject port1, Object id, Object? result) {
    final payloadJs =
        <String, Object?>{'id': id, 'ok': true, 'result': result}.jsify()
            as JSObject;
    final transferables = <JSAny>[];
    final seen = <JSAny>{};
    _collectResultTransferables(payloadJs['result'], transferables, seen);
    if (transferables.isNotEmpty) {
      port1.callMethodVarArgs<JSAny?>(
        'postMessage'.toJS,
        <JSAny?>[payloadJs, transferables.toJS],
      );
    } else {
      port1.callMethod<JSAny?>('postMessage'.toJS, payloadJs);
    }
  }

  Uint8List _extractBytesParam(
    Map<String, dynamic> params, {
    String primaryKey = 'bytes',
  }) {
    final primary = params[primaryKey];
    if (primary is Uint8List) return primary;
    if (primary is List) {
      return Uint8List.fromList(primary.map((e) => (e as num).toInt()).toList());
    }
    if (params.containsKey('base64') && params['base64'] != null) {
      return Uint8List.fromList(base64Decode(params['base64'].toString()));
    }
    if (params.containsKey('text') && params['text'] != null) {
      return Uint8List.fromList(utf8.encode(params['text'].toString()));
    }
    return Uint8List(0);
  }

  ({String errorCode, String errorMessage}) _encodeRpcError(Object err) {
    if (err is ClientErrorDto) {
      return (
        errorCode: clientErrorCodeWire(err.code),
        errorMessage: err.message,
      );
    }
    if (err is _HostRpcException) {
      return (
        errorCode: clientErrorCodeWire(err.code),
        errorMessage: err.message,
      );
    }
    if (err is WebShellRpcException) {
      return (
        errorCode: clientErrorCodeWire(err.code),
        errorMessage: err.message,
      );
    }
    if (err is ArgumentError) {
      return (
        errorCode: 'InvalidInput',
        errorMessage: err.message?.toString() ?? err.toString(),
      );
    }
    return (errorCode: 'Internal', errorMessage: err.toString());
  }

  Future<void> _onRpcMessage(
    JSObject port1,
    LaunchedProcessDto desktopProc,
    JSObject ev,
  ) async {
    final dataJs = ev['data'] as JSObject?;
    if (dataJs == null || !dataJs.typeofEquals('object')) return;
    final id = dataJs['id']?.dartify();
    if (id == null) return;
    final methodJs = dataJs['method'];
    final method = methodJs.isA<JSString>()
        ? (methodJs as JSString).toDart
        : (methodJs?.dartify()?.toString() ?? '');
    final proxyPid = _parseOptionalBigInt(dataJs['proxyPid']?.dartify());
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
        final jsVal = paramsObj[key];
        if (key == 'bytes' || key == 'input' || key == 'data') {
          final coerced = _coerceJsBytes(jsVal);
          if (coerced != null) {
            params[key] = coerced;
            continue;
          }
        }
        params[key] = jsVal?.dartify();
      }
    }

    try {
      final result = await _dispatchRpc(desktopProc, proxyPid, method, params);
      if (_disposed) return;
      _postRpcSuccess(port1, id, result);
    } catch (err) {
      if (_disposed) return;
      final encoded = _encodeRpcError(err);
      port1.callMethod<JSAny?>(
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

  String _launchModeWire(LaunchModeDto m) => switch (m) {
        LaunchModeDto.singleInstance => 'single_instance',
        LaunchModeDto.multiInstance => 'multi_instance',
      };

  String _processKindWire(ProcessKindDto k) => switch (k) {
        ProcessKindDto.gui => 'Gui',
        ProcessKindDto.service => 'Service',
      };

  String _installStatusWire(PackageInstallStatusDto s) => switch (s) {
        PackageInstallStatusDto.builtIn => 'BuiltIn',
        PackageInstallStatusDto.notInstalled => 'NotInstalled',
        PackageInstallStatusDto.installed => 'Installed',
        PackageInstallStatusDto.updateAvailable => 'UpdateAvailable',
      };

  String _bindingScopeWire(BindingScopeDto s) => switch (s) {
        BindingScopeDto.global => 'Global',
        BindingScopeDto.space => 'Space',
      };

  String _bindingMatchKindWire(BindingMatchKindDto k) => switch (k) {
        BindingMatchKindDto.contract => 'Contract',
        BindingMatchKindDto.extension_ => 'Extension',
        BindingMatchKindDto.mimeExact => 'MimeExact',
        BindingMatchKindDto.mimeFamily => 'MimeFamily',
      };

  String _unitKindWire(UnitKindDto k) => switch (k) {
        UnitKindDto.surface => 'Surface',
        UnitKindDto.service => 'Service',
        UnitKindDto.oneshot => 'Oneshot',
      };

  String _unitActivationWire(UnitActivationDto a) => switch (a) {
        UnitActivationDto.manual => 'Manual',
        UnitActivationDto.onDemand => 'OnDemand',
        UnitActivationDto.eager => 'Eager',
      };

  BindingScopeDto _parseBindingScope(String raw) => switch (raw) {
        'Global' => BindingScopeDto.global,
        'Space' => BindingScopeDto.space,
        _ => throw ArgumentError('invalid binding scope: $raw'),
      };

  BindingMatchKindDto _parseBindingMatchKind(String raw) => switch (raw) {
        'Contract' => BindingMatchKindDto.contract,
        'Extension' => BindingMatchKindDto.extension_,
        'MimeExact' => BindingMatchKindDto.mimeExact,
        'MimeFamily' => BindingMatchKindDto.mimeFamily,
        _ => throw ArgumentError('invalid binding matchKind: $raw'),
      };

  String _vfsKindWire(VfsNodeKindDto k) => switch (k) {
        VfsNodeKindDto.file => 'File',
        VfsNodeKindDto.directory => 'Directory',
        VfsNodeKindDto.crdtDoc => 'CrdtDoc',
      };

  String _memberRoleWire(MemberRoleDto r) => switch (r) {
        MemberRoleDto.owner => 'Owner',
        MemberRoleDto.manager => 'Manager',
        MemberRoleDto.editor => 'Editor',
        MemberRoleDto.viewer => 'Viewer',
      };

  MemberRoleDto _parseInviteRole(String raw) => switch (raw) {
        'Manager' => MemberRoleDto.manager,
        'Editor' => MemberRoleDto.editor,
        'Viewer' => MemberRoleDto.viewer,
        _ => throw ArgumentError('invalid invite role: $raw'),
      };

  Map<String, Object?> _mountSpecToMap(AppMountSpecDto m) => {
        'mountPoint': m.mountPoint,
        'spaceSubpath': m.spaceSubpath,
        'writable': m.writable,
      };

  List<Map<String, Object?>> _mountsToList(List<VfsMountDto> ms) => ms
      .map(
        (m) => <String, Object?>{
          'mountPoint': m.mountPoint,
          'writable': !m.readonly,
          'source': m.source,
        },
      )
      .toList();

  Map<String, Object?> _packageSummaryToMap(PackageSummaryDto p) => {
        'appId': p.appId,
        'name': p.name,
        'version': p.version,
        'entry': p.entry,
        'description': p.description,
        'iconDataUrl': p.iconDataUrl,
        'accent': p.accent,
        'uiKit': p.uiKit,
        'launchMode': _launchModeWire(p.launchMode),
        'builtIn': p.builtIn,
        'sourcePath': p.sourcePath,
        'installStatus': _installStatusWire(p.installStatus),
        'installedHashHex': p.installedHashHex,
        'sourceHashHex': p.sourceHashHex,
        'requestedMounts': p.requestedMounts.map(_mountSpecToMap).toList(),
        'approvedMounts': p.approvedMounts.map(_mountSpecToMap).toList(),
        'requestedCapabilities': p.requestedCapabilities,
        'approvedCapabilities': p.approvedCapabilities,
        'fileHandlers': p.fileHandlers
            .map(
              (h) => <String, Object?>{
                'id': h.id,
                'actions': h.actions,
                'mimeTypes': h.mimeTypes,
                'extensions': h.extensions,
              },
            )
            .toList(),
        'services': p.services
            .map(
              (s) => <String, Object?>{
                'id': s.id,
                'entry': s.entry,
                'triggers': s.triggers,
              },
            )
            .toList(),
        'provides': p.provides,
        'units': p.units
            .map(
              (u) => <String, Object?>{
                'id': u.id,
                'kind': _unitKindWire(u.kind),
                'activation': _unitActivationWire(u.activation),
                'launchMode': _launchModeWire(u.launchMode),
                'provides': u.provides,
              },
            )
            .toList(),
      };

  Map<String, Object?> _openTargetToMap(OpenTargetDto t) => {
        'handleId': t.handleId,
        'path': t.path,
        'displayPath': t.displayPath,
        'name': t.name,
        'mime': t.mime,
        'action': t.action,
        'writable': t.writable,
      };

  Map<String, Object?> _launchedProcessToMap(LaunchedProcessDto p) => {
        'pid': p.pid.toInt(),
        'ppid': p.ppid?.toInt(),
        'kind': _processKindWire(p.kind),
        'appId': p.appId,
        'name': p.name,
        'iconDataUrl': p.iconDataUrl,
        'accent': p.accent,
        'uiKit': p.uiKit,
        'launchMode': _launchModeWire(p.launchMode),
        'builtIn': p.builtIn,
        'treeHashHex': p.treeHashHex,
        'entryPath': p.entryPath,
        'entryHtml': p.entryHtml,
        'appFiles': p.appFiles
            .map(
              (f) => <String, Object?>{
                'path': f.path,
                'mime': f.mime,
                'base64': base64Encode(f.bytes),
              },
            )
            .toList(growable: false),
        'mounts': _mountsToList(p.mounts),
        'capabilities': p.capabilities,
      };

  Map<String, Object?> _processSummaryToMap(ProcessSummaryDto p) => {
        'pid': p.pid.toInt(),
        'ppid': p.ppid?.toInt(),
        'kind': _processKindWire(p.kind),
        'appId': p.appId,
        'name': p.name,
        'spaceHex': p.spaceHex,
        'builtIn': p.builtIn,
        'activeTarget':
            p.activeTarget != null ? _openTargetToMap(p.activeTarget!) : null,
      };

  Map<String, Object?> _crdtToMap(CrdtDocStateDto s) => {
        'text': s.text,
        'map': jsonDecode(s.mapJson),
        'list': jsonDecode(s.listJson),
        'frontiers': s.frontiers,
        'tips': s.tips,
        'opCount': s.opCount.toInt(),
      };

  void _requireCapability(LaunchedProcessDto proc, String capability) {
    if (!proc.capabilities.contains(capability)) {
      throw _HostRpcException(
        ClientErrorCodeDto.permissionDenied,
        'permission denied: $capability required',
      );
    }
  }

  void _requireAnyCapability(
    LaunchedProcessDto proc,
    List<String> capabilities,
  ) {
    if (!capabilities.any(proc.capabilities.contains)) {
      throw _HostRpcException(
        ClientErrorCodeDto.permissionDenied,
        'permission denied: ${capabilities.first} required',
      );
    }
  }

  String _requirePathParam(
    Map<String, dynamic> params, [
    String key = 'path',
  ]) {
    final raw = params[key]?.toString().trim() ?? '';
    if (raw.isEmpty) {
      throw _HostRpcException(
        ClientErrorCodeDto.invalidInput,
        '$key is required',
      );
    }
    return raw;
  }

  LaunchedProcessDto _withUpdatedMounts(
    LaunchedProcessDto cur,
    List<VfsMountDto> mounts,
  ) =>
      LaunchedProcessDto(
        pid: cur.pid,
        ppid: cur.ppid,
        kind: cur.kind,
        appId: cur.appId,
        name: cur.name,
        iconDataUrl: cur.iconDataUrl,
        accent: cur.accent,
        uiKit: cur.uiKit,
        launchMode: cur.launchMode,
        builtIn: cur.builtIn,
        treeHashHex: cur.treeHashHex,
        entryPath: cur.entryPath,
        entryHtml: cur.entryHtml,
        appFiles: cur.appFiles,
        mounts: mounts,
        capabilities: cur.capabilities,
      );

  void _handleKilledPids(List<BigInt> killedPids) {
    var desktopKilled = false;
    for (final k in killedPids) {
      _childProcs.remove(k);
      _webShell.invalidatePid(k);
      if (_desktopProc?.pid == k) {
        desktopKilled = true;
      }
    }
    if (desktopKilled && !_disposed && mounted) {
      _desktopProc = null;
      scheduleMicrotask(() {
        if (!_disposed && mounted) {
          _closePort();
          unawaited(_initDesktop());
        }
      });
    }
  }

  WebShellVfsBridge _webShellVfsBridge(BigInt pid) => WebShellVfsBridge(
        stat: (path) =>
            widget.controller.vfsStat(pid, path, nodeId: widget.nodeId),
        readdir: (path) =>
            widget.controller.vfsReaddir(pid, path, nodeId: widget.nodeId),
        read: (path) =>
            widget.controller.vfsRead(pid, path, nodeId: widget.nodeId),
        write: (path, data) =>
            widget.controller.vfsWrite(pid, path, data, nodeId: widget.nodeId),
        mkdir: (path) =>
            widget.controller.vfsMkdir(pid, path, nodeId: widget.nodeId),
        remove: (path) =>
            widget.controller.vfsRemove(pid, path, nodeId: widget.nodeId),
        rename: (from, to) =>
            widget.controller.vfsRename(pid, from, to, nodeId: widget.nodeId),
      );

  Future<Object?> _dispatchRpc(
    LaunchedProcessDto desktopProc,
    BigInt? proxyPid,
    String method,
    Map<String, dynamic> params,
  ) async {
    final desktopCanManageProcs = desktopProc.capabilities.contains(_capWm);

    final LaunchedProcessDto targetApp;
    final BigInt pid;
    if (proxyPid != null) {
      if (!desktopCanManageProcs) {
        throw const _HostRpcException(
          ClientErrorCodeDto.permissionDenied,
          'permission denied: desktop lacks $_capWm',
        );
      }
      final child = _childProcs[proxyPid];
      if (child == null) {
        throw const _HostRpcException(
          ClientErrorCodeDto.permissionDenied,
          'permission denied: invalid child pid',
        );
      }
      targetApp = child;
      pid = child.pid;
    } else {
      targetApp = desktopProc;
      pid = desktopProc.pid;
    }

    switch (method) {
      case 'proc.spawn':
        if (proxyPid != null || !desktopCanManageProcs) {
          throw const _HostRpcException(
            ClientErrorCodeDto.permissionDenied,
            'permission denied: $_capWm required',
          );
        }
        final appId = params['appId']?.toString() ?? '';
        final launched = await widget.controller.procSpawnApp(
          desktopPid: desktopProc.pid,
          appId: appId,
          nodeId: widget.nodeId,
        );
        _childProcs[launched.pid] = launched;
        return _launchedProcessToMap(launched);
      case 'proc.list':
        if (proxyPid != null || !desktopCanManageProcs) {
          throw const _HostRpcException(
            ClientErrorCodeDto.permissionDenied,
            'permission denied: $_capWm required',
          );
        }
        final list = await widget.controller.procList(
          pid,
          nodeId: widget.nodeId,
        );
        return list.map(_processSummaryToMap).toList();
      case 'proc.kill':
        if (proxyPid != null || !desktopCanManageProcs) {
          throw const _HostRpcException(
            ClientErrorCodeDto.permissionDenied,
            'permission denied: $_capWm required',
          );
        }
        final killPid = _parseOptionalBigInt(params['pid']);
        if (killPid == null || killPid == desktopProc.pid) {
          return const <int>[];
        }
        final killed = await widget.controller.procKill(
          killPid,
          nodeId: widget.nodeId,
        );
        for (final k in killed) {
          _childProcs.remove(k);
          _webShell.invalidatePid(k);
        }
        return killed.map((k) => k.toInt()).toList();
      case 'pkg.listInstalled':
        _requireAnyCapability(targetApp, const [_capPkgRead, _capPkgManage]);
        final installed = await widget.controller.pkgListInstalled(
          pid,
          nodeId: widget.nodeId,
        );
        return installed.map(_packageSummaryToMap).toList();
      case 'pkg.listCatalog':
        _requireAnyCapability(targetApp, const [_capPkgRead, _capPkgManage]);
        final catalog = await widget.controller.pkgListCatalog(
          pid,
          nodeId: widget.nodeId,
        );
        return catalog.map(_packageSummaryToMap).toList();
      case 'pkg.inspect':
        _requireAnyCapability(targetApp, const [_capPkgRead, _capPkgManage]);
        final appId = params['appId']?.toString() ?? '';
        final summary = await widget.controller.pkgInspectCatalog(
          pid,
          appId,
          nodeId: widget.nodeId,
        );
        return _packageSummaryToMap(summary);
      case 'pkg.install':
      case 'pkg.update':
        _requireCapability(targetApp, _capPkgManage);
        final appId = params['appId']?.toString() ?? '';
        final summary = await widget.controller.pkgInspectCatalog(
          pid,
          appId,
          nodeId: widget.nodeId,
        );
        final approval = await _withModalOverlay(() async {
          if (!mounted) return null;
          return showPackageApprovalModal(
            context,
            summary,
            isUpdate: method == 'pkg.update' ||
                summary.installStatus == PackageInstallStatusDto.updateAvailable,
          );
        });
        if (approval == null) {
          return <String, Object?>{'cancelled': true};
        }
        final outcome = await widget.controller.pkgInstallOrUpdate(
          pid: pid,
          appId: appId,
          approvedMounts: approval.mounts,
          approvedCapabilities: approval.capabilities,
          installedAtMs: DateTime.now().millisecondsSinceEpoch,
          nodeId: widget.nodeId,
        );
        _handleKilledPids(outcome.killedPids);
        return <String, Object?>{
          'summary': _packageSummaryToMap(outcome.summary),
          'killedPids': outcome.killedPids.map((k) => k.toInt()).toList(),
        };
      case 'pkg.uninstall':
        _requireCapability(targetApp, _capPkgManage);
        final appId = params['appId']?.toString() ?? '';
        final outcome = await widget.controller.pkgUninstall(
          pid,
          appId,
          nodeId: widget.nodeId,
        );
        _handleKilledPids(outcome.killedPids);
        return <String, Object?>{
          'removed': outcome.removed,
          'killedPids': outcome.killedPids.map((k) => k.toInt()).toList(),
        };
      case 'bindings.list':
        _requireAnyCapability(targetApp, const [_capBindingsManage, _capWm]);
        final bindings = await widget.controller.bindingsList(
          pid,
          nodeId: widget.nodeId,
        );
        return bindings
            .map(
              (b) => <String, Object?>{
                'scope': _bindingScopeWire(b.scope),
                'matchKind': _bindingMatchKindWire(b.matchKind),
                'key': b.key,
                'targetPackageId': b.targetPackageId,
                'targetUnitId': b.targetUnitId,
              },
            )
            .toList();
      case 'bindings.set':
        _requireCapability(targetApp, _capBindingsManage);
        await widget.controller.bindingsSet(
          pid: pid,
          scope: _parseBindingScope(params['scope']?.toString() ?? ''),
          matchKind: _parseBindingMatchKind(params['matchKind']?.toString() ?? ''),
          key: params['key']?.toString() ?? '',
          targetPackageId: params['targetPackageId']?.toString() ?? '',
          targetUnitId: params['targetUnitId']?.toString(),
          nodeId: widget.nodeId,
        );
        return null;
      case 'bindings.clear':
        _requireCapability(targetApp, _capBindingsManage);
        await widget.controller.bindingsClear(
          pid: pid,
          scope: _parseBindingScope(params['scope']?.toString() ?? ''),
          matchKind: _parseBindingMatchKind(params['matchKind']?.toString() ?? ''),
          key: params['key']?.toString() ?? '',
          nodeId: widget.nodeId,
        );
        return null;
      case 'sys.open':
        if (!targetApp.capabilities.contains(_capIntentOpen) ||
            !desktopCanManageProcs) {
          throw const _HostRpcException(
            ClientErrorCodeDto.permissionDenied,
            'permission denied: $_capIntentOpen required',
          );
        }
        final path = params['path']?.toString() ?? '';
        final action = params['action']?.toString() ?? 'edit';
        final forceChooser = params['forceChooser'] == true;
        final res = await widget.controller.sysResolveOpen(
          callerPid: pid,
          path: path,
          action: action,
          forceChooser: forceChooser,
          nodeId: widget.nodeId,
        );
        if (res.decision == OpenDecisionDto.noHandler) {
          return <String, Object?>{
            'status': 'no_handler',
            'mime': res.mime,
          };
        }
        final String targetAppId;
        BindingScopeDto? saveScope;
        BindingMatchKindDto? saveMatchKind;
        if (res.decision == OpenDecisionDto.autoLaunch &&
            res.autoAppId != null) {
          targetAppId = res.autoAppId!;
        } else {
          final choice = await _withModalOverlay(() async {
            if (!mounted) return null;
            return showOpenWithChooserModal(context, res);
          });
          if (choice == null) {
            return <String, Object?>{
              'status': 'cancelled',
              'mime': res.mime,
            };
          }
          targetAppId = choice.appId;
          saveScope = choice.saveScope;
          saveMatchKind = choice.saveMatchKind;
        }
        final committed = await widget.controller.sysCommitOpen(
          callerPid: pid,
          desktopPid: desktopProc.pid,
          path: res.path,
          action: res.action,
          targetAppId: targetAppId,
          saveBindingScope: saveScope,
          saveBindingMatchKind: saveMatchKind,
          nodeId: widget.nodeId,
        );
        if (!committed.reusedExisting && committed.launched != null) {
          _childProcs[committed.launched!.pid] = committed.launched!;
        }
        final Map<String, Object?> processMap = committed.launched != null
            ? _launchedProcessToMap(committed.launched!)
            : (_childProcs[committed.pid] != null
                ? _launchedProcessToMap(_childProcs[committed.pid]!)
                : <String, Object?>{'pid': committed.pid.toInt()});
        return <String, Object?>{
          'status': 'opened',
          'mime': res.mime,
          'reusedExisting': committed.reusedExisting,
          'process': processMap,
          'target': _openTargetToMap(committed.target),
        };
      case 'sys.saveAs':
        _requireCapability(targetApp, _capIntentSaveAs);
        final rawSuggested = params['suggestedName']?.toString().trim();
        final picked = await _withModalOverlay(() async {
          if (!mounted) return null;
          final fallbackName = AppLocalizations.of(context)!.defaultUntitledFileName;
          final suggested = (rawSuggested != null && rawSuggested.isNotEmpty)
              ? rawSuggested
              : fallbackName;
          return showSaveAsModal(context, suggestedName: suggested);
        });
        if (picked == null) {
          return null;
        }
        final data = _extractBytesParam(params);
        final target = await widget.controller.sysCommitSaveAs(
          callerPid: pid,
          dirSubpath: picked.dirSubpath,
          fileName: picked.fileName,
          data: data,
          nodeId: widget.nodeId,
        );
        return _openTargetToMap(target);
      case 'sys.requestMount':
        if (proxyPid != null && !desktopCanManageProcs) {
          throw const _HostRpcException(
            ClientErrorCodeDto.permissionDenied,
            'permission denied: $_capWm required',
          );
        }
        final mp = params['mountPoint']?.toString() ?? '/space/shared';
        final sub = params['spaceSubpath']?.toString() ?? '/';
        final writable = params['writable'] == true;
        final spec = await _withModalOverlay(() async {
          if (!mounted) return null;
          return showDynamicMountGrantModal(
            context,
            appName: targetApp.name,
            mountPoint: mp,
            spaceSubpath: sub,
            writable: writable,
          );
        });
        if (spec == null) {
          throw const _HostRpcException(
            ClientErrorCodeDto.cancelled,
            'cancelled',
          );
        }
        final updated = await widget.controller.procGrantMount(
          pid: pid,
          mountPoint: spec.mountPoint,
          spaceSubpath: spec.spaceSubpath,
          writable: spec.writable,
          nodeId: widget.nodeId,
        );
        if (proxyPid != null) {
          final existing = _childProcs[pid];
          if (existing != null) {
            _childProcs[pid] = _withUpdatedMounts(existing, updated);
          }
        } else if (_desktopProc?.pid == pid) {
          _desktopProc = _withUpdatedMounts(_desktopProc!, updated);
        }
        return _mountsToList(updated);
      case 'sys.pickFiles':
        _requireCapability(targetApp, _capIntentPickFiles);
        final picked = await _withModalOverlay(() async {
          final custom = widget.onImportFiles;
          if (custom != null) {
            return custom();
          }
          final files = await openFiles();
          final out = <ImportedFilePayload>[];
          for (final file in files) {
            out.add(
              ImportedFilePayload(
                name: file.name,
                bytes: await file.readAsBytes(),
              ),
            );
          }
          return out;
        });
        return picked
            .map(
              (f) => <String, Object?>{
                'name': f.name,
                'bytes': Uint8List.fromList(f.bytes),
              },
            )
            .toList();
      case 'sys.connect':
      case 'sys.disconnect':
        throw const _HostRpcException(
          ClientErrorCodeDto.unsupported,
          'service connection bus is not yet active',
        );
      case 'vfs.stat':
        final st = await widget.controller.vfsStat(
          pid,
          params['path']?.toString() ?? '/',
          nodeId: widget.nodeId,
        );
        return <String, Object?>{
          'path': st.path,
          'kind': _vfsKindWire(st.kind),
          'size': st.size.toInt(),
          'readonly': st.readonly,
          'versionHex': st.versionHex,
          'resourceHex': st.resourceHex,
          'entryHex': st.entryHex,
        };
      case 'vfs.readdir':
        final entries = await widget.controller.vfsReaddir(
          pid,
          params['path']?.toString() ?? '/',
          nodeId: widget.nodeId,
        );
        return entries
            .map(
              (e) => <String, Object?>{
                'name': e.name,
                'kind': _vfsKindWire(e.kind),
                'size': e.size.toInt(),
                'readonly': e.readonly,
                'resourceHex': e.resourceHex,
                'entryHex': e.entryHex,
              },
            )
            .toList();
      case 'vfs.read':
        final bytes = await widget.controller.vfsRead(
          pid,
          params['path']?.toString() ?? '/',
          nodeId: widget.nodeId,
        );
        final encoding = params['encoding']?.toString();
        if (encoding == 'bytes') {
          return <String, Object?>{'bytes': bytes};
        }
        if (encoding == 'base64') {
          return <String, Object?>{'base64': base64Encode(bytes)};
        }
        return <String, Object?>{
          'text': utf8.decode(bytes, allowMalformed: true),
        };
      case 'vfs.write':
        final path = _requirePathParam(params);
        final data = _extractBytesParam(params);
        await widget.controller.vfsWrite(
          pid,
          path,
          data,
          nodeId: widget.nodeId,
        );
        return null;
      case 'vfs.open':
        final handleId = await widget.controller.vfsOpen(
          pid,
          params['path']?.toString() ?? '/',
          writable: params['writable'] == true,
          nodeId: widget.nodeId,
        );
        return handleId.toInt();
      case 'vfs.readRange':
        final handleId = _parseOptionalBigInt(params['handleId']);
        final offset = _parseOptionalBigInt(params['offset']) ?? BigInt.zero;
        final len = _parseOptionalBigInt(params['len']) ?? BigInt.zero;
        if (handleId == null) {
          throw ArgumentError('handleId is required');
        }
        final chunk = await widget.controller.vfsReadRange(
          pid,
          handleId,
          offset,
          len,
          nodeId: widget.nodeId,
        );
        return <String, Object?>{
          'data': chunk.data,
          'totalSize': chunk.totalSize.toInt(),
          'eof': chunk.eof,
        };
      case 'vfs.writeCas':
        final path = _requirePathParam(params);
        final expectedVer = params['expectedVersionHex']?.toString();
        final data = _extractBytesParam(params);
        return widget.controller.vfsWriteCas(
          pid,
          path,
          data,
          expectedVersionHex: expectedVer,
          nodeId: widget.nodeId,
        );
      case 'vfs.close':
        final handleId = _parseOptionalBigInt(params['handleId']);
        if (handleId == null) {
          throw ArgumentError('handleId is required');
        }
        await widget.controller.vfsClose(
          pid,
          handleId,
          nodeId: widget.nodeId,
        );
        return null;
      case 'vfs.readTips':
        final tips = await widget.controller.vfsReadTips(
          pid,
          params['path']?.toString() ?? '/',
          nodeId: widget.nodeId,
        );
        return tips
            .map(
              (t) => <String, Object?>{
                'versionHex': t.versionHex,
                'size': t.size.toInt(),
              },
            )
            .toList();
      case 'vfs.mergeWrite':
        final path = _requirePathParam(params);
        final rawParents = params['parentVersionHexes'];
        final parents = rawParents is List
            ? rawParents.map((e) => e.toString()).toList()
            : <String>[];
        final data = _extractBytesParam(params);
        return widget.controller.vfsMergeWrite(
          pid,
          path,
          parents,
          data,
          nodeId: widget.nodeId,
        );
      case 'vfs.mkdir':
        await widget.controller.vfsMkdir(
          pid,
          _requirePathParam(params),
          nodeId: widget.nodeId,
        );
        return null;
      case 'vfs.remove':
        await widget.controller.vfsRemove(
          pid,
          _requirePathParam(params),
          nodeId: widget.nodeId,
        );
        return null;
      case 'vfs.rename':
        await widget.controller.vfsRename(
          pid,
          _requirePathParam(params, 'from'),
          _requirePathParam(params, 'to'),
          nodeId: widget.nodeId,
        );
        return null;
      case 'vfs.mounts':
        final ms = await widget.controller.vfsListMounts(
          pid,
          nodeId: widget.nodeId,
        );
        return _mountsToList(ms);
      case 'vfs.history':
        final versions = await widget.controller.vfsFileHistory(
          pid,
          params['path']?.toString() ?? '/',
          nodeId: widget.nodeId,
        );
        return versions
            .map(
              (v) => <String, Object?>{
                'versionHex': v.versionHex,
                'authorUserHex': v.authorUserHex,
                'authorDeviceHex': v.authorDeviceHex,
                'totalLength': v.totalLength.toInt(),
                'parentCount': v.parentCount.toInt(),
              },
            )
            .toList();
      case 'crdt.open':
        final doc = await widget.controller.crdtOpen(
          pid,
          params['path']?.toString() ?? '/',
          nodeId: widget.nodeId,
        );
        return _crdtToMap(doc);
      case 'crdt.edit':
        final editRaw = params['edit'];
        final editJson =
            editRaw is String ? editRaw : jsonEncode(editRaw ?? const {});
        final doc = await widget.controller.crdtApplyEdit(
          pid,
          params['path']?.toString() ?? '/',
          editJson,
          nodeId: widget.nodeId,
        );
        return _crdtToMap(doc);
      case 'crdt.shallowSnapshot':
        final res = await widget.controller.crdtExportShallowSnapshot(
          pid,
          params['path']?.toString() ?? '/',
          params['destPath']?.toString() ?? '/',
          nodeId: widget.nodeId,
        );
        return <String, Object?>{
          'destPath': res.destPath,
          'byteLen': res.byteLen.toInt(),
          'state': _crdtToMap(res.state),
        };
      case 'crdt.cleanSnapshot':
        final res = await widget.controller.crdtExportCleanSnapshot(
          pid,
          params['path']?.toString() ?? '/',
          params['destPath']?.toString() ?? '/',
          nodeId: widget.nodeId,
        );
        return <String, Object?>{
          'destPath': res.destPath,
          'byteLen': res.byteLen.toInt(),
          'state': _crdtToMap(res.state),
        };
      case 'shell.exec':
        _requireCapability(targetApp, _capShellExec);
        final res = await _webShell.exec(
          pid,
          _webShellVfsBridge(pid),
          cwd: params['cwd']?.toString(),
          command: params['command']?.toString() ?? '',
        );
        return <String, Object?>{
          'stdout': res.stdout,
          'stderr': res.stderr,
          'exitCode': res.exitCode,
          'cwd': res.cwd,
        };
      case 'shell.ptyOpen':
        _requireCapability(targetApp, _capShellExec);
        final opened = await _webShell.ptyOpen(
          pid,
          _webShellVfsBridge(pid),
          initialCwd: params['initialCwd']?.toString(),
          rows: (params['rows'] as num?)?.toInt() ?? 24,
          cols: (params['cols'] as num?)?.toInt() ?? 80,
        );
        return <String, Object?>{
          'ptyId': opened.ptyId,
          'status': opened.status,
          'exitCode': opened.exitCode,
          'output': opened.output,
        };
      case 'shell.ptyWrite':
        _requireCapability(targetApp, _capShellExec);
        final ptyId = (params['ptyId'] as num?)?.toInt();
        if (ptyId == null) {
          throw ArgumentError('ptyId is required');
        }
        final inputBytes = _extractBytesParam(params, primaryKey: 'input');
        final polled = await _webShell.ptyWrite(pid, ptyId, inputBytes);
        return <String, Object?>{
          'status': polled.status,
          'exitCode': polled.exitCode,
          'output': polled.output,
        };
      case 'shell.ptyResize':
        _requireCapability(targetApp, _capShellExec);
        final ptyId = (params['ptyId'] as num?)?.toInt();
        if (ptyId == null) {
          throw ArgumentError('ptyId is required');
        }
        await _webShell.ptyResize(
          pid,
          ptyId,
          (params['rows'] as num?)?.toInt() ?? 24,
          (params['cols'] as num?)?.toInt() ?? 80,
        );
        return null;
      case 'shell.ptyTranscript':
        _requireCapability(targetApp, _capShellExec);
        final ptyId = (params['ptyId'] as num?)?.toInt();
        if (ptyId == null) {
          throw ArgumentError('ptyId is required');
        }
        final records = await _webShell.ptyTranscript(pid, ptyId);
        return records
            .map(
              (r) => <String, Object?>{
                'command': r.command,
                'output': r.output,
                'outputTruncated': r.outputTruncated,
                'exitCode': r.exitCode,
              },
            )
            .toList();
      case 'shell.ptyClose':
        _requireCapability(targetApp, _capShellExec);
        final ptyId = (params['ptyId'] as num?)?.toInt();
        if (ptyId == null) {
          throw ArgumentError('ptyId is required');
        }
        await _webShell.ptyClose(pid, ptyId);
        return null;
      case 'members.list':
        if (!(targetApp.capabilities.contains(_capMembersRead) ||
            targetApp.capabilities.contains(_capMembersManage))) {
          throw const _HostRpcException(
            ClientErrorCodeDto.permissionDenied,
            'permission denied: $_capMembersRead required',
          );
        }
        final list = await widget.controller.membersList(
          pid,
          nodeId: widget.nodeId,
        );
        return list
            .map(
              (m) => <String, Object?>{
                'userHex': m.userHex,
                'role': _memberRoleWire(m.role),
                'isOwner': m.isOwner,
              },
            )
            .toList();
      case 'members.createInvite':
        _requireCapability(targetApp, _capMembersManage);
        final requestedRole = _parseInviteRole(
          params['role']?.toString() ?? 'Editor',
        );
        final allowed = invitableRolesForRole(widget.space.role);
        if (!allowed.contains(requestedRole)) {
          throw _HostRpcException(
            ClientErrorCodeDto.permissionDenied,
            'permission denied: current role cannot invite ${_memberRoleWire(requestedRole)}',
          );
        }
        final rawExpected = params['expectedUserHex']?.toString().trim();
        final expectedUserHex =
            (rawExpected == null || rawExpected.isEmpty) ? null : rawExpected;
        final rawMaxUses = params['maxUses'];
        final int? parsedMaxUses = rawMaxUses is int
            ? rawMaxUses
            : (rawMaxUses is num
                ? rawMaxUses.toInt()
                : int.tryParse(rawMaxUses?.toString() ?? ''));
        final int? maxUses = expectedUserHex == null ? parsedMaxUses : null;
        final rawExpiry = params['expiresAtUnixSecs'];
        final BigInt? expiresAtUnixSecs = rawExpiry is int
            ? BigInt.from(rawExpiry)
            : (rawExpiry is num
                ? BigInt.from(rawExpiry.toInt())
                : (rawExpiry != null
                    ? BigInt.tryParse(rawExpiry.toString())
                    : null));
        final res = await _withModalOverlay(() async {
          if (!mounted) return null;
          return showTrustedInviteModal(
            context,
            spaceName: widget.space.name,
            requestedRole: requestedRole,
            expectedUserHex: expectedUserHex,
            maxUses: maxUses,
            expiresAtUnixSecs: expiresAtUnixSecs,
            onConfirm: (role, exp, uses, expAt) =>
                widget.controller.membersCreateInvitation(
              pid: pid,
              role: role,
              expectedUserHex: exp,
              maxUses: uses,
              expiresAtUnixSecs: expAt,
              nodeId: widget.nodeId,
            ),
          );
        });
        if (res == null) {
          return <String, Object?>{'cancelled': true};
        }
        return <String, Object?>{
          'created': true,
          'invitationHex': res.invitationHex,
          'domainHex': res.domainHex,
          'role': _memberRoleWire(res.role),
          'restricted': res.restricted,
        };
      case 'members.listGrants':
        _requireCapability(targetApp, _capMembersManage);
        final grants = await widget.controller.membersListGrants(
          pid,
          nodeId: widget.nodeId,
        );
        return grants
            .map(
              (g) => <String, Object?>{
                'grantIdHex': g.grantIdHex,
                'domainHex': g.domainHex,
                'spaceHex': g.spaceHex,
                'issuerHex': g.issuerHex,
                'role': _memberRoleWire(g.role),
                'includeHistory': g.includeHistory,
                'audienceKind': g.audienceKind == GrantAudienceDto.open
                    ? 'open'
                    : 'targeted',
                'targetUserHex': g.targetUserHex,
                'maxUses': g.maxUses,
                'expiresAtUnixSecs': g.expiresAtUnixSecs?.toInt(),
                'uses': g.uses,
                'revoked': g.revoked,
                'expired': g.expired,
                'exhausted': g.exhausted,
              },
            )
            .toList();
      case 'members.revokeGrant':
        _requireCapability(targetApp, _capMembersManage);
        final grantIdHex = params['grantIdHex']?.toString().trim() ?? '';
        if (grantIdHex.isEmpty) {
          throw ArgumentError('grantIdHex is required');
        }
        final actionRes = await widget.controller.membersRevokeGrant(
          pid,
          grantIdHex,
          nodeId: widget.nodeId,
        );
        return <String, Object?>{
          'executed': actionRes.executed,
          'controlHex': actionRes.controlHex,
          'operationHex': actionRes.operationHex,
        };
      default:
        throw ArgumentError('unsupported RPC method: $method');
    }
  }

  @override
  Widget build(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    final l10n = AppLocalizations.of(context)!;
    final routeCovered = !(ModalRoute.of(context)?.isCurrent ?? true);
    if (_routeCovered != routeCovered) {
      _routeCovered = routeCovered;
      _updateIframePointerEvents();
    }

    if (_loading) {
      return const Center(child: CircularProgressIndicator());
    }
    if (_error != null || _viewType == null || _desktopHtml == null) {
      return Center(
        child: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            Text(
              _error ?? l10n.errInternal,
              style: TextStyle(color: cs.error),
              textAlign: TextAlign.center,
            ),
            const SizedBox(height: 12),
            FilledButton.tonal(
              onPressed: _initDesktop,
              child: Text(l10n.retry),
            ),
          ],
        ),
      );
    }

    return IgnorePointer(
      ignoring: _isCovered,
      child: HtmlElementView(
        key: ValueKey(_viewType!),
        viewType: _viewType!,
      ),
    );
  }
}
