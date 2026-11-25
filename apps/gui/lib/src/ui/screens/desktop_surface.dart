import 'dart:async';
import 'dart:typed_data';

import 'package:file_selector/file_selector.dart';
import 'package:flutter/material.dart';

import '../../../l10n/app_localizations.dart';
import '../../runtime/app_web_surface_driver.dart';
import '../../runtime/host_rpc_dispatcher.dart';
import '../../rust/api/dto.dart';
import '../../state/workspace_controller.dart';
import '../theme/design_tokens.dart';
import 'app_modals.dart';
import 'app_web_surface_io.dart'
    if (dart.library.js_interop) 'app_web_surface_web.dart';
import 'file_import.dart';

class DesktopSurface extends StatefulWidget {
  final WorkspaceController controller;
  final BigInt nodeId;
  final SpaceSummaryDto space;
  final bool forceBuiltin;
  final bool hidden;
  final FileImportHandler? onImportFiles;
  final AppWebSurfaceDriver? driver;
  final ValueChanged<ActiveWindowInfo?>? onActiveWindowChanged;

  const DesktopSurface({
    super.key,
    required this.controller,
    required this.nodeId,
    required this.space,
    this.forceBuiltin = false,
    this.hidden = false,
    this.onImportFiles,
    this.driver,
    this.onActiveWindowChanged,
  });

  @override
  State<DesktopSurface> createState() => DesktopSurfaceState();
}

class DesktopSurfaceState extends State<DesktopSurface>
    implements HostUiDelegate {
  LaunchedProcessDto? _desktopProc;
  BigInt? _activeDesktopPid;
  HostRpcDispatcher? _dispatcher;
  AppWebSurfaceTransport? _transport;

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
  VoidCallback? _unsubServiceEvents;

  HostRpcDispatcher? get dispatcher => _dispatcher;
  AppWebSurfaceTransport? get transport => _transport;
  bool get canNavigateBack => _dispatcher?.activeWindowPid != null;
  bool navigateBack() => _dispatcher?.requestNavigateBack() ?? false;
  bool get isCovered =>
      widget.hidden ||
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
    _unsubServiceEvents = widget.controller.addServiceEventListener(
      widget.nodeId,
      _onServiceEvent,
    );
  }

  void _onServiceEvent(ServiceEventDto ev) {
    if (_disposed) return;
    _dispatcher?.dispatchServiceEvent(ev);
  }

  void _onRootModalDepthChanged() {
    if (_disposed || !mounted) return;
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
      _unsubServiceEvents?.call();
      widget.controller.addListener(_onControllerChanged);
      widget.controller.rootModalDepth.addListener(_onRootModalDepthChanged);
      _unsubServiceEvents = widget.controller.addServiceEventListener(
        widget.nodeId,
        _onServiceEvent,
      );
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
      _dispatcher?.updateSpace(widget.space);
      if (mounted) {
        _syncDesignState(context);
        _pushHostUpdate();
      }
    }
  }

  @override
  void dispose() {
    _disposed = true;
    _unsubServiceEvents?.call();
    _unsubServiceEvents = null;
    widget.controller.removeListener(_onControllerChanged);
    widget.controller.rootModalDepth.removeListener(_onRootModalDepthChanged);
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
    _dispatcher?.updateDesignState(
      tokens: _tokens,
      env: _env,
      isDark: _isDark,
    );
    _transport?.updateDesignState(
      tokens: _tokens,
      env: _env,
      isDark: _isDark,
    );
  }

  void _onControllerChanged() {
    if (_disposed || !mounted) return;
    final ctrl = widget.controller;
    final spaceSeq = ctrl.spaceEventSeqForNode(widget.nodeId);
    final pkgSeq = ctrl.packagesEventSeqForNode(widget.nodeId);
    if (spaceSeq != _lastSpaceEventSeq) {
      _lastSpaceEventSeq = spaceSeq;
      _dispatcher?.broadcastSpaceChanged(_lastSpaceEventSeq);
    }
    if (pkgSeq != _lastPackagesEventSeq) {
      _lastPackagesEventSeq = pkgSeq;
      _dispatcher?.broadcastPackagesChanged(_lastPackagesEventSeq);
    }
    if (ctrl.nodeId == widget.nodeId &&
        ctrl.selectedSpace?.spaceHex == widget.space.spaceHex) {
      final activeSpace = ctrl.selectedSpace ?? widget.space;
      _dispatcher?.updateSpace(activeSpace);
      _env = buildAppEnv(
        context,
        space: activeSpace,
        userHex: ctrl.statusForNode(widget.nodeId)?.userHex,
      );
      _dispatcher?.updateDesignState(
        tokens: _tokens,
        env: _env,
        isDark: _isDark,
      );
      _transport?.updateDesignState(
        tokens: _tokens,
        env: _env,
        isDark: _isDark,
      );
      _pushHostUpdate();
    }
  }

  void _pushHostUpdate({bool force = false}) {
    if (_disposed) return;
    _dispatcher?.broadcastHostUpdate(force: force);
  }

  Future<void> _closeAllProcesses({BigInt? nodeId}) async {
    final deskPid = _desktopProc?.pid ?? _activeDesktopPid;
    final prevDispatcher = _dispatcher;
    final prevTransport = _transport;
    _desktopProc = null;
    _activeDesktopPid = null;
    _dispatcher = null;
    _transport = null;
    if (!_disposed) {
      widget.onActiveWindowChanged?.call(null);
    }

    await prevDispatcher?.dispose();
    await prevTransport?.dispose();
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

  void _handleDesktopKilled() {
    if (_disposed || !mounted) return;
    scheduleMicrotask(() {
      if (!_disposed && mounted) {
        unawaited(_closeAllProcesses(nodeId: widget.nodeId));
        unawaited(_initDesktop());
      }
    });
  }

  Future<Uint8List> _readSysAssetAsync(String path) async =>
      widget.controller.readSysAsset(path);

  Future<void> _initDesktop() async {
    if (_disposed) return;
    if (mounted) {
      setState(() {
        _loading = true;
        _error = null;
      });
    }
    final targetSpaceHex = widget.space.spaceHex;
    final targetNodeId = widget.nodeId;
    try {
      final desktopFuture = _spawnDesktopWithFallback(
        targetSpaceHex,
        targetNodeId,
      );
      unawaited(desktopFuture.then<void>((_) {}, onError: (_) {}));
      final sdkFuture = _readSysAssetAsync('/sys/sdk/noosalt.js');
      final loaderFuture = kAppWebSurfaceUsesWebShell
          ? _readSysAssetAsync('/sys/sdk/loader.js')
          : Future<Uint8List?>.value(null);
      final uiKitFuture = _readSysAssetAsync('/sys/sdk/ui.css');
      final assetsFuture = (sdkFuture, loaderFuture, uiKitFuture).wait;
      unawaited(assetsFuture.then<void>((_) {}, onError: (_) {}));

      final launched = await desktopFuture;
      if (_disposed ||
          widget.space.spaceHex != targetSpaceHex ||
          widget.nodeId != targetNodeId) {
        await widget.controller.procKill(launched.pid, nodeId: targetNodeId);
        return;
      }
      _activeDesktopPid = launched.pid;

      final Uint8List sdkBytes;
      final Uint8List? loaderBytes;
      final Uint8List uiKitBytes;
      try {
        (sdkBytes, loaderBytes, uiKitBytes) = await assetsFuture;
      } catch (_) {
        _activeDesktopPid = null;
        try {
          await widget.controller.procKill(launched.pid, nodeId: targetNodeId);
        } catch (_) {}
        rethrow;
      }

      if (_disposed ||
          widget.space.spaceHex != targetSpaceHex ||
          widget.nodeId != targetNodeId) {
        _activeDesktopPid = null;
        await widget.controller.procKill(launched.pid, nodeId: targetNodeId);
        return;
      }

      final transport = AppWebSurfaceTransport(
        sdkJsBytes: sdkBytes,
        uiKitCssBytes: uiKitBytes,
        loaderJsBytes: loaderBytes,
      );
      final dispatcher = HostRpcDispatcher(
        controller: widget.controller,
        nodeId: targetNodeId,
        space: widget.space,
        uiDelegate: this,
        transportDelegate: transport,
        useWebShell: kAppWebSurfaceUsesWebShell,
        onDesktopKilled: _handleDesktopKilled,
        onActiveWindowChanged: (info) {
          if (!_disposed && mounted) {
            widget.onActiveWindowChanged?.call(info);
          }
        },
      );
      dispatcher.registerDesktop(launched);
      dispatcher.updateDesignState(
        tokens: _tokens,
        env: _env,
        isDark: _isDark,
      );
      transport.bindDispatcher(dispatcher);

      if (!_disposed && mounted) {
        setState(() {
          _desktopProc = launched;
          _dispatcher = dispatcher;
          _transport = transport;
          _loading = false;
        });
      } else {
        await dispatcher.dispose();
        await transport.dispose();
        await widget.controller.procKill(launched.pid, nodeId: targetNodeId);
      }
    } catch (e) {
      if (!_disposed && mounted) {
        setState(() {
          _error = e.toString();
          _loading = false;
        });
      }
    }
  }

  Future<T> _withModalOverlay<T>(Future<T> Function() action) async {
    if (mounted) {
      setState(() => _modalDepth++);
    } else {
      _modalDepth++;
    }
    try {
      return await action();
    } finally {
      if (mounted) {
        setState(() => _modalDepth = _modalDepth > 0 ? _modalDepth - 1 : 0);
      } else {
        _modalDepth = _modalDepth > 0 ? _modalDepth - 1 : 0;
      }
    }
  }

  Map<String, String> _spaceNamesMap() => <String, String>{
    for (final s in widget.controller.spaces) s.spaceHex: s.name,
  };

  @override
  Future<PackageApprovalResult?> showPackageApproval(
    PackageSummaryDto summary, {
    required bool isUpdate,
  }) => _withModalOverlay(() async {
    if (!mounted) return null;
    return showPackageApprovalModal(
      context,
      summary,
      isUpdate: isUpdate,
      currentSpaceHex: widget.space.spaceHex,
      spaceNames: _spaceNamesMap(),
    );
  });

  @override
  Future<OpenWithChoiceResult?> showOpenWithChooser(
    OpenResolutionDto resolution,
  ) => _withModalOverlay(() async {
    if (!mounted) return null;
    return showOpenWithChooserModal(
      context,
      resolution,
      currentSpaceHex: widget.space.spaceHex,
      spaceNames: _spaceNamesMap(),
    );
  });

  @override
  Future<SaveAsResult?> showSaveAs({String? suggestedName}) =>
      _withModalOverlay(() async {
        if (!mounted) return null;
        final fallbackName =
            AppLocalizations.of(context)!.defaultUntitledFileName;
        final suggested =
            (suggestedName != null && suggestedName.isNotEmpty)
                ? suggestedName
                : fallbackName;
        return showSaveAsModal(context, suggestedName: suggested);
      });

  @override
  Future<AppMountSpecDto?> showDynamicMountGrant({
    required String appName,
    required String mountPoint,
    required String spaceSubpath,
    required bool writable,
  }) => _withModalOverlay(() async {
    if (!mounted) return null;
    return showDynamicMountGrantModal(
      context,
      appName: appName,
      mountPoint: mountPoint,
      spaceSubpath: spaceSubpath,
      writable: writable,
    );
  });

  @override
  Future<List<ImportedFilePayload>> pickFiles() => _withModalOverlay(() async {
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

  @override
  Future<TrustedInviteResult?> showTrustedInvite({
    required String spaceName,
    required MemberRoleDto requestedRole,
    String? expectedUserHex,
    int? maxUses,
    BigInt? expiresAtUnixSecs,
    required Future<InvitationCreatedDto> Function(
      MemberRoleDto role,
      String? expectedUserHex,
      int? maxUses,
      BigInt? expiresAtUnixSecs,
    )
    onConfirm,
  }) => _withModalOverlay(() async {
    if (!mounted) return null;
    return showTrustedInviteModal(
      context,
      spaceName: spaceName,
      requestedRole: requestedRole,
      expectedUserHex: expectedUserHex,
      maxUses: maxUses,
      expiresAtUnixSecs: expiresAtUnixSecs,
      onConfirm: onConfirm,
    );
  });

  @override
  Widget build(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    final l10n = AppLocalizations.of(context)!;
    final routeCovered = !(ModalRoute.of(context)?.isCurrent ?? true);
    if (_routeCovered != routeCovered) {
      _routeCovered = routeCovered;
    }

    if (_loading) {
      return const Center(child: CircularProgressIndicator());
    }
    if (_error != null ||
        _desktopProc == null ||
        _dispatcher == null ||
        _transport == null) {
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

    return AppWebSurface(
      key: ValueKey('app_web_surface_${_desktopProc!.pid}'),
      transport: _transport!,
      dispatcher: _dispatcher!,
      desktopProcess: _desktopProc!,
      spaceHex: widget.space.spaceHex,
      isCovered: isCovered,
      driver: widget.driver,
    );
  }
}
