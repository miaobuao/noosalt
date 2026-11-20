import 'dart:async';
import 'dart:convert';
import 'dart:js_interop';
import 'dart:js_interop_unsafe';
import 'dart:ui_web' as ui_web;

import 'package:file_selector/file_selector.dart';
import 'package:flutter/material.dart';

import '../../../l10n/app_localizations.dart';
import '../../rust/api/dto.dart';
import '../../state/workspace_controller.dart';
import '../theme/design_tokens.dart';
import 'app_modals.dart';
import 'file_import.dart';

class DesktopSurface extends StatefulWidget {
  final WorkspaceController controller;
  final SpaceSummaryDto space;
  final FileImportHandler? onImportFiles;

  const DesktopSurface({
    super.key,
    required this.controller,
    required this.space,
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
  bool _isDark = false;

  @override
  void initState() {
    super.initState();
    _lastSpaceEventSeq = widget.controller.spaceEventSeq;
    _lastPackagesEventSeq = widget.controller.packagesEventSeq;
    widget.controller.addListener(_onControllerChanged);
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
    if (oldWidget.controller != widget.controller) {
      oldWidget.controller.removeListener(_onControllerChanged);
      widget.controller.addListener(_onControllerChanged);
      _lastSpaceEventSeq = widget.controller.spaceEventSeq;
      _lastPackagesEventSeq = widget.controller.packagesEventSeq;
    }
    if (oldWidget.space.spaceHex != widget.space.spaceHex ||
        oldWidget.controller != widget.controller) {
      unawaited(_closeAllProcesses());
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
    _closePort();
    unawaited(_closeAllProcesses());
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
      userHex: widget.controller.status?.userHex,
    );
  }

  void _onControllerChanged() {
    if (_disposed || !mounted) return;
    final ctrl = widget.controller;
    if (ctrl.spaceEventSeq != _lastSpaceEventSeq) {
      _lastSpaceEventSeq = ctrl.spaceEventSeq;
      _pushEvent('space-changed', <String, Object?>{'seq': _lastSpaceEventSeq});
    }
    if (ctrl.packagesEventSeq != _lastPackagesEventSeq) {
      _lastPackagesEventSeq = ctrl.packagesEventSeq;
      _pushEvent('packages-changed', <String, Object?>{
        'seq': _lastPackagesEventSeq,
      });
    }
    if (ctrl.selectedSpace?.spaceHex == widget.space.spaceHex) {
      final activeSpace = ctrl.selectedSpace ?? widget.space;
      _env = buildAppEnv(
        context,
        space: activeSpace,
        userHex: ctrl.status?.userHex,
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

  void _pushHostUpdate() {
    _pushEvent('host-update', <String, Object?>{
      'meta': <String, Object?>{'env': _env, 'tokens': _tokens},
    });
  }

  void _closePort() {
    try {
      _port1?.callMethod<JSAny?>('close'.toJS);
    } catch (_) {}
    _port1 = null;
  }

  Future<void> _closeAllProcesses() async {
    _childProcs.clear();
    final deskPid = _desktopProc?.pid;
    _desktopProc = null;
    if (deskPid != null) {
      try {
        await widget.controller.procKill(deskPid);
      } catch (_) {}
    }
  }

  Future<LaunchedProcessDto> _spawnDesktopWithFallback(String spaceHex) async {
    try {
      return await widget.controller.procSpawnDesktop(
        spaceHex,
        forceBuiltin: false,
      );
    } catch (_) {
      return widget.controller.procSpawnDesktop(
        spaceHex,
        forceBuiltin: true,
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
    try {
      final launched = await _spawnDesktopWithFallback(targetSpaceHex);
      final sdkBytes = await widget.controller.readSysAsset('/sys/sdk/noosalt.js');
      final uiKitBytes = launched.uiKit
          ? await widget.controller.readSysAsset('/sys/sdk/ui.css')
          : null;

      if (_disposed || widget.space.spaceHex != targetSpaceHex) {
        await widget.controller.procKill(launched.pid);
        return;
      }

      final tokensCss = renderDesignTokensCss(_tokens, isDark: _isDark);
      final html = injectAppShell(
        rawHtml: launched.entryHtml,
        tokensCss: tokensCss,
        sdkJs: utf8.decode(sdkBytes),
        uiKitCss: uiKitBytes != null ? utf8.decode(uiKitBytes) : null,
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
          style['pointerEvents'] =
              (_modalDepth > 0 || _routeCovered) ? 'none'.toJS : 'auto'.toJS;
        }
        iframe['srcdoc'] = html.toJS;
        iframe.callMethod<JSAny?>(
          'addEventListener'.toJS,
          'load'.toJS,
          ((JSObject _) {
            _attachChannel(iframe, launched);
          }).toJS,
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
        'kind': _processKindWire(launched.kind),
        'builtIn': launched.builtIn,
        'mounts': _mountsToList(launched.mounts),
        'capabilities': launched.capabilities,
        'env': _env,
        'tokens': _tokens,
      },
    }.jsify();

    contentWindow.callMethodVarArgs<JSAny?>(
      'postMessage'.toJS,
      <JSAny?>[initPayload, '*'.toJS, <JSAny>[port2].toJS],
    );
  }

  void _updateIframePointerEvents() {
    final style = _iframeElement?['style'] as JSObject?;
    if (style != null) {
      style['pointerEvents'] =
          (_modalDepth > 0 || _routeCovered) ? 'none'.toJS : 'auto'.toJS;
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

  String _formatRpcError(Object err) {
    if (err is ClientErrorDto) {
      return '${err.code.name}: ${err.message}';
    }
    return err.toString();
  }

  Future<void> _onRpcMessage(
    JSObject port1,
    LaunchedProcessDto desktopProc,
    JSObject ev,
  ) async {
    final raw = ev['data']?.dartify();
    if (raw is! Map) return;
    final id = raw['id'];
    if (id == null) return;
    final method = raw['method']?.toString() ?? '';
    final proxyPid = _parseOptionalBigInt(raw['proxyPid']);
    final rawParams = raw['params'];
    final params = rawParams is Map
        ? Map<String, dynamic>.from(
            rawParams.map((k, v) => MapEntry(k.toString(), v)),
          )
        : <String, dynamic>{};

    try {
      final result = await _dispatchRpc(desktopProc, proxyPid, method, params);
      if (_disposed) return;
      port1.callMethod<JSAny?>(
        'postMessage'.toJS,
        <String, Object?>{'id': id, 'ok': true, 'result': result}.jsify(),
      );
    } catch (err) {
      if (_disposed) return;
      port1.callMethod<JSAny?>(
        'postMessage'.toJS,
        <String, Object?>{
          'id': id,
          'ok': false,
          'error': _formatRpcError(err),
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

  String _prefScopeWire(OpenPrefScopeDto s) => switch (s) {
        OpenPrefScopeDto.global => 'Global',
        OpenPrefScopeDto.space => 'Space',
      };

  String _prefMatchKindWire(OpenPrefMatchKindDto k) => switch (k) {
        OpenPrefMatchKindDto.extension_ => 'Extension',
        OpenPrefMatchKindDto.mimeExact => 'MimeExact',
        OpenPrefMatchKindDto.mimeFamily => 'MimeFamily',
      };

  OpenPrefScopeDto _parsePrefScope(String raw) => switch (raw) {
        'Global' => OpenPrefScopeDto.global,
        'Space' => OpenPrefScopeDto.space,
        _ => throw ArgumentError('invalid open-with scope: $raw'),
      };

  OpenPrefMatchKindDto _parsePrefMatchKind(String raw) => switch (raw) {
        'Extension' => OpenPrefMatchKindDto.extension_,
        'MimeExact' => OpenPrefMatchKindDto.mimeExact,
        'MimeFamily' => OpenPrefMatchKindDto.mimeFamily,
        _ => throw ArgumentError('invalid open-with matchKind: $raw'),
      };

  String _vfsKindWire(VfsNodeKindDto k) => switch (k) {
        VfsNodeKindDto.file => 'File',
        VfsNodeKindDto.directory => 'Directory',
        VfsNodeKindDto.crdtDoc => 'CrdtDoc',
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
        'uiKit': p.uiKit,
        'launchMode': _launchModeWire(p.launchMode),
        'builtIn': p.builtIn,
        'overridesBuiltIn': p.overridesBuiltIn,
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
        'uiKit': p.uiKit,
        'launchMode': _launchModeWire(p.launchMode),
        'builtIn': p.builtIn,
        'treeHashHex': p.treeHashHex,
        'entryPath': p.entryPath,
        'entryHtml': p.entryHtml,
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

  void _requirePkgManage(LaunchedProcessDto proc) {
    if (!proc.capabilities.contains('pkg.manage')) {
      throw StateError('permission denied: pkg.manage required');
    }
  }

  Future<Object?> _dispatchRpc(
    LaunchedProcessDto desktopProc,
    BigInt? proxyPid,
    String method,
    Map<String, dynamic> params,
  ) async {
    final spaceHex = widget.space.spaceHex;
    final desktopCanManageProcs = desktopProc.capabilities.contains('proc.manage');

    final LaunchedProcessDto targetApp;
    final BigInt pid;
    if (proxyPid != null) {
      if (!desktopCanManageProcs) {
        throw StateError('permission denied: desktop lacks proc.manage');
      }
      final child = _childProcs[proxyPid];
      if (child == null) {
        throw StateError('permission denied: invalid child pid');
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
          throw StateError('permission denied: proc.manage required');
        }
        final appId = params['appId']?.toString() ?? '';
        final launched = await widget.controller.procSpawnApp(
          desktopPid: desktopProc.pid,
          appId: appId,
        );
        _childProcs[launched.pid] = launched;
        return _launchedProcessToMap(launched);
      case 'proc.list':
        if (proxyPid != null || !desktopCanManageProcs) {
          throw StateError('permission denied: proc.manage required');
        }
        final list = await widget.controller.procList(spaceHex);
        return list.map(_processSummaryToMap).toList();
      case 'proc.kill':
        if (proxyPid != null || !desktopCanManageProcs) {
          throw StateError('permission denied: proc.manage required');
        }
        final killPid = _parseOptionalBigInt(params['pid']);
        if (killPid == null || killPid == desktopProc.pid) {
          return const <int>[];
        }
        final killed = await widget.controller.procKill(killPid);
        for (final k in killed) {
          _childProcs.remove(k);
        }
        return killed.map((k) => k.toInt()).toList();
      case 'pkg.listInstalled':
        if (!(targetApp.capabilities.contains('pkg.read') ||
            targetApp.capabilities.contains('pkg.manage'))) {
          throw StateError('permission denied: pkg.read required');
        }
        final installed = await widget.controller.pkgListInstalled(spaceHex);
        return installed.map(_packageSummaryToMap).toList();
      case 'pkg.listCatalog':
        _requirePkgManage(targetApp);
        final catalog = await widget.controller.pkgListCatalog(spaceHex);
        return catalog.map(_packageSummaryToMap).toList();
      case 'pkg.inspect':
        _requirePkgManage(targetApp);
        final appId = params['appId']?.toString() ?? '';
        final summary = await widget.controller.pkgInspectCatalog(
          spaceHex,
          appId,
        );
        return _packageSummaryToMap(summary);
      case 'pkg.install':
      case 'pkg.update':
        _requirePkgManage(targetApp);
        final appId = params['appId']?.toString() ?? '';
        final summary = await widget.controller.pkgInspectCatalog(
          spaceHex,
          appId,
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
          spaceHex: spaceHex,
          appId: appId,
          approvedMounts: approval.mounts,
          approvedCapabilities: approval.capabilities,
          installedAtMs: DateTime.now().millisecondsSinceEpoch,
        );
        for (final k in outcome.killedPids) {
          _childProcs.remove(k);
        }
        return <String, Object?>{
          'summary': _packageSummaryToMap(outcome.summary),
          'killedPids': outcome.killedPids.map((k) => k.toInt()).toList(),
        };
      case 'pkg.uninstall':
        _requirePkgManage(targetApp);
        final appId = params['appId']?.toString() ?? '';
        final outcome = await widget.controller.pkgUninstall(spaceHex, appId);
        for (final k in outcome.killedPids) {
          _childProcs.remove(k);
        }
        return <String, Object?>{
          'removed': outcome.removed,
          'killedPids': outcome.killedPids.map((k) => k.toInt()).toList(),
        };
      case 'prefs.listOpenWith':
        if (!targetApp.capabilities.contains('prefs.manage')) {
          throw StateError('permission denied: prefs.manage required');
        }
        final prefs = await widget.controller.prefsListOpenWith(spaceHex);
        return prefs
            .map(
              (p) => <String, Object?>{
                'scope': _prefScopeWire(p.scope),
                'matchKind': _prefMatchKindWire(p.matchKind),
                'key': p.key,
                'appId': p.appId,
              },
            )
            .toList();
      case 'prefs.clearOpenWith':
        if (!targetApp.capabilities.contains('prefs.manage')) {
          throw StateError('permission denied: prefs.manage required');
        }
        await widget.controller.prefsClearOpenWith(
          spaceHex: spaceHex,
          scope: _parsePrefScope(params['scope']?.toString() ?? ''),
          matchKind: _parsePrefMatchKind(params['matchKind']?.toString() ?? ''),
          key: params['key']?.toString() ?? '',
        );
        return null;
      case 'sys.open':
        if (!targetApp.capabilities.contains('sys.open') ||
            !desktopCanManageProcs) {
          throw StateError('permission denied: sys.open required');
        }
        final path = params['path']?.toString() ?? '';
        final action = params['action']?.toString() ?? 'edit';
        final forceChooser = params['forceChooser'] == true;
        final res = await widget.controller.sysResolveOpen(
          callerPid: pid,
          path: path,
          action: action,
          forceChooser: forceChooser,
        );
        if (res.decision == OpenDecisionDto.noHandler) {
          return <String, Object?>{
            'status': 'no_handler',
            'mime': res.mime,
          };
        }
        final String targetAppId;
        OpenPrefScopeDto? saveScope;
        OpenPrefMatchKindDto? saveMatchKind;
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
          savePrefScope: saveScope,
          savePrefMatchKind: saveMatchKind,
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
        if (!targetApp.capabilities.contains('sys.save_as')) {
          throw StateError('permission denied: sys.save_as required');
        }
        final suggested = params['suggestedName']?.toString() ?? 'untitled.txt';
        final picked = await _withModalOverlay(() async {
          if (!mounted) return null;
          return showSaveAsModal(context, suggestedName: suggested);
        });
        if (picked == null) {
          return null;
        }
        final data = params.containsKey('base64')
            ? base64Decode(params['base64'].toString())
            : utf8.encode(params['text']?.toString() ?? '');
        final target = await widget.controller.sysCommitSaveAs(
          callerPid: pid,
          dirSubpath: picked.dirSubpath,
          fileName: picked.fileName,
          data: data,
        );
        return _openTargetToMap(target);
      case 'sys.requestMount':
        if (proxyPid != null && !desktopCanManageProcs) {
          throw StateError('permission denied: proc.manage required');
        }
        final mp = params['mountPoint']?.toString() ?? '/space/shared';
        final sub = params['spaceSubpath']?.toString() ?? '/';
        final writable = params['writable'] == true;
        final appName = params['appName']?.toString() ?? targetApp.name;
        final spec = await _withModalOverlay(() async {
          if (!mounted) return null;
          return showDynamicMountGrantModal(
            context,
            appName: appName,
            mountPoint: mp,
            spaceSubpath: sub,
            writable: writable,
          );
        });
        if (spec == null) {
          throw StateError('cancelled');
        }
        final updated = await widget.controller.procGrantMount(
          pid: pid,
          mountPoint: spec.mountPoint,
          spaceSubpath: spec.spaceSubpath,
          writable: spec.writable,
        );
        return _mountsToList(updated);
      case 'sys.pickFiles':
        if (!targetApp.capabilities.contains('host.pick_files')) {
          throw StateError('permission denied: process lacks host.pick_files');
        }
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
                'base64': base64Encode(f.bytes),
              },
            )
            .toList();
      case 'vfs.stat':
        final st = await widget.controller.vfsStat(
          pid,
          params['path']?.toString() ?? '/',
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
        );
        if (params['encoding']?.toString() == 'base64') {
          return <String, Object?>{'base64': base64Encode(bytes)};
        }
        return <String, Object?>{
          'text': utf8.decode(bytes, allowMalformed: true),
        };
      case 'vfs.write':
        final path = params['path']?.toString() ?? '/';
        final data = params.containsKey('base64')
            ? base64Decode(params['base64'].toString())
            : utf8.encode(params['text']?.toString() ?? '');
        await widget.controller.vfsWrite(pid, path, data);
        return null;
      case 'vfs.mkdir':
        await widget.controller.vfsMkdir(
          pid,
          params['path']?.toString() ?? '/',
        );
        return null;
      case 'vfs.remove':
        await widget.controller.vfsRemove(
          pid,
          params['path']?.toString() ?? '/',
        );
        return null;
      case 'vfs.rename':
        await widget.controller.vfsRename(
          pid,
          params['from']?.toString() ?? '/',
          params['to']?.toString() ?? '/',
        );
        return null;
      case 'vfs.mounts':
        final ms = await widget.controller.vfsListMounts(pid);
        return _mountsToList(ms);
      case 'vfs.history':
        final versions = await widget.controller.vfsFileHistory(
          pid,
          params['path']?.toString() ?? '/',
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
        );
        return _crdtToMap(doc);
      case 'crdt.shallowSnapshot':
        final res = await widget.controller.crdtExportShallowSnapshot(
          pid,
          params['path']?.toString() ?? '/',
          params['destPath']?.toString() ?? '/',
        );
        return <String, Object?>{
          'destPath': res.destPath,
          'byteLen': res.byteLen.toInt(),
          'state': _crdtToMap(res.state),
        };
      case 'shell.exec':
        if (!targetApp.capabilities.contains('shell.exec')) {
          throw StateError('permission denied: process lacks shell.exec');
        }
        final res = await widget.controller.shellExec(
          pid,
          params['command']?.toString() ?? '',
          cwd: params['cwd']?.toString(),
        );
        return <String, Object?>{
          'stdout': res.stdout,
          'stderr': res.stderr,
          'exitCode': res.exitCode,
          'cwd': res.cwd,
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
      ignoring: _modalDepth > 0 || _routeCovered,
      child: HtmlElementView(
        key: ValueKey(_viewType!),
        viewType: _viewType!,
      ),
    );
  }
}
