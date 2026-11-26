import 'dart:async';

import 'package:file_selector/file_selector.dart';
import 'package:flutter/material.dart';

import '../../../l10n/app_localizations.dart';
import '../../runtime/app_web_surface_driver.dart';
import '../../runtime/host_rpc_dispatcher.dart';
import '../../rust/api/dto.dart';
import '../../state/workspace_controller.dart';
import '../theme/app_theme.dart';
import '../theme/design_tokens.dart';
import '../widgets/workspace_primitives.dart';
import 'app_modals.dart';
import 'app_web_surface_io.dart'
    if (dart.library.js_interop) 'app_web_surface_web.dart';
import 'file_import.dart';

String _slugifyMountName(String name, String spaceHex) {
  final cleaned = name
      .trim()
      .toLowerCase()
      .replaceAll(RegExp(r'[^a-z0-9]+'), '-')
      .replaceAll(RegExp(r'^-+|-+$'), '');
  if (cleaned.isNotEmpty) {
    return cleaned.length > 24 ? cleaned.substring(0, 24) : cleaned;
  }
  final prefix = spaceHex.length >= 8 ? spaceHex.substring(0, 8) : spaceHex;
  return 'space-$prefix';
}

String? _extractSpaceHexFromSource(String source) {
  if (!source.startsWith('space:')) return null;
  final rest = source.substring('space:'.length);
  final colon = rest.indexOf(':');
  if (colon <= 0) return null;
  return rest.substring(0, colon);
}

String _extractSubpathFromSource(String source) {
  if (!source.startsWith('space:')) return '/';
  final rest = source.substring('space:'.length);
  final colon = rest.indexOf(':');
  if (colon <= 0) return '/';
  final sub = rest.substring(colon + 1);
  return sub.isEmpty ? '/' : sub;
}

class StandaloneAppSurface extends StatefulWidget {
  final WorkspaceController controller;
  final BigInt nodeId;
  final String appId;
  final String title;
  final IconData icon;
  final bool hidden;
  final bool expanded;
  final VoidCallback? onToggleExpand;
  final VoidCallback? onClose;
  final FileImportHandler? onImportFiles;
  final AppWebSurfaceDriver? driver;

  const StandaloneAppSurface({
    super.key,
    required this.controller,
    required this.nodeId,
    required this.appId,
    required this.title,
    this.icon = Icons.apps_rounded,
    this.hidden = false,
    this.expanded = false,
    this.onToggleExpand,
    this.onClose,
    this.onImportFiles,
    this.driver,
  });

  @override
  State<StandaloneAppSurface> createState() => StandaloneAppSurfaceState();
}

bool _canWriteSpace(SpaceSummaryDto space) =>
    space.role != null && space.role != MemberRoleDto.viewer;

sealed class _StandaloneLifecycle {
  const _StandaloneLifecycle();
}

final class _StandaloneLoading extends _StandaloneLifecycle {
  final BigInt? pendingPid;

  const _StandaloneLoading({this.pendingPid});
}

final class _StandaloneReady extends _StandaloneLifecycle {
  final LaunchedProcessDto appProc;
  final HostRpcDispatcher dispatcher;
  final AppWebSurfaceTransport transport;

  const _StandaloneReady({
    required this.appProc,
    required this.dispatcher,
    required this.transport,
  });
}

final class _StandaloneFailed extends _StandaloneLifecycle {
  final String error;

  const _StandaloneFailed(this.error);
}

class StandaloneAppSurfaceState extends State<StandaloneAppSurface>
    implements HostUiDelegate {
  _StandaloneLifecycle _lifecycle = const _StandaloneLoading();
  List<VfsMountDto> _mounts = const [];

  int _modalDepth = 0;
  bool _routeCovered = false;
  bool _startedInit = false;
  bool _mutatingMount = false;
  bool _disposed = false;
  int _lastSpaceEventSeq = 0;
  Map<String, String> _tokens = const {};
  Map<String, Object?> _env = const {};
  bool _isDark = false;

  LaunchedProcessDto? get _appProc => switch (_lifecycle) {
    _StandaloneReady(:final appProc) => appProc,
    _ => null,
  };
  HostRpcDispatcher? get dispatcher => switch (_lifecycle) {
    _StandaloneReady(:final dispatcher) => dispatcher,
    _ => null,
  };
  AppWebSurfaceTransport? get transport => switch (_lifecycle) {
    _StandaloneReady(:final transport) => transport,
    _ => null,
  };
  List<VfsMountDto> get mounts => List<VfsMountDto>.unmodifiable(_mounts);
  bool get isCovered =>
      widget.hidden ||
      _modalDepth > 0 ||
      _routeCovered ||
      widget.controller.rootModalDepth.value > 0;

  @override
  void initState() {
    super.initState();
    _lastSpaceEventSeq = widget.controller.spaceEventSeqForNode(widget.nodeId);
    widget.controller.addListener(_onControllerChanged);
    widget.controller.rootModalDepth.addListener(_onRootModalDepthChanged);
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
      unawaited(_initApp());
    } else {
      _pushHostUpdate();
    }
  }

  @override
  void didUpdateWidget(covariant StandaloneAppSurface oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.controller != widget.controller ||
        oldWidget.nodeId != widget.nodeId ||
        oldWidget.appId != widget.appId) {
      oldWidget.controller.removeListener(_onControllerChanged);
      oldWidget.controller.rootModalDepth.removeListener(
        _onRootModalDepthChanged,
      );
      widget.controller.addListener(_onControllerChanged);
      widget.controller.rootModalDepth.addListener(_onRootModalDepthChanged);
      _lastSpaceEventSeq = widget.controller.spaceEventSeqForNode(
        widget.nodeId,
      );
      unawaited(_closeProcess(nodeId: oldWidget.nodeId));
      unawaited(_initApp());
    }
  }

  @override
  void dispose() {
    _disposed = true;
    widget.controller.removeListener(_onControllerChanged);
    widget.controller.rootModalDepth.removeListener(_onRootModalDepthChanged);
    unawaited(_closeProcess(nodeId: widget.nodeId));
    super.dispose();
  }

  void _syncDesignState(BuildContext context) {
    final theme = Theme.of(context);
    final ctrl = widget.controller;
    _isDark = theme.brightness == Brightness.dark;
    _routeCovered = !(ModalRoute.of(context)?.isCurrent ?? true);
    _tokens = buildDesignTokens(context);
    _env = buildStandaloneAppEnv(
      context,
      activeSpace: ctrl.nodeId == widget.nodeId ? ctrl.selectedSpace : null,
      availableSpaces: ctrl.nodeId == widget.nodeId ? ctrl.spaces : const [],
      userHex: ctrl.statusForNode(widget.nodeId)?.userHex,
    );
    dispatcher?.updateDesignState(
      tokens: _tokens,
      env: _env,
      isDark: _isDark,
    );
    transport?.updateDesignState(
      tokens: _tokens,
      env: _env,
      isDark: _isDark,
    );
  }

  void _onControllerChanged() {
    if (_disposed || !mounted) return;
    final ctrl = widget.controller;
    final spaceSeq = ctrl.spaceEventSeqForNode(widget.nodeId);
    if (spaceSeq != _lastSpaceEventSeq) {
      _lastSpaceEventSeq = spaceSeq;
      dispatcher?.broadcastSpaceChanged(_lastSpaceEventSeq);
    }
    _syncDesignState(context);
    _pushHostUpdate();
    setState(() {});
  }

  void _pushHostUpdate({bool force = false}) {
    if (_disposed) return;
    dispatcher?.broadcastHostUpdate(force: force);
  }

  Future<void> _closeProcess({BigInt? nodeId}) async {
    final prev = _lifecycle;
    _lifecycle = const _StandaloneLoading();
    _mounts = const [];
    final BigInt? pid;
    final HostRpcDispatcher? prevDispatcher;
    final AppWebSurfaceTransport? prevTransport;
    switch (prev) {
      case _StandaloneLoading(:final pendingPid):
        pid = pendingPid;
        prevDispatcher = null;
        prevTransport = null;
      case _StandaloneReady(
        :final appProc,
        :final dispatcher,
        :final transport,
      ):
        pid = appProc.pid;
        prevDispatcher = dispatcher;
        prevTransport = transport;
      case _StandaloneFailed():
        pid = null;
        prevDispatcher = null;
        prevTransport = null;
    }

    await prevDispatcher?.dispose();
    await prevTransport?.dispose();
    if (pid != null) {
      try {
        await widget.controller.procKill(
          pid,
          nodeId: nodeId ?? widget.nodeId,
        );
      } catch (_) {}
    }
  }

  void _handleAppKilled() {
    if (_disposed || !mounted) return;
    scheduleMicrotask(() {
      if (!_disposed && mounted) {
        unawaited(_closeProcess(nodeId: widget.nodeId));
        unawaited(_initApp());
      }
    });
  }

  Future<void> _initApp() async {
    if (_disposed) return;
    if (mounted) {
      setState(() {
        _lifecycle = const _StandaloneLoading();
      });
    }
    final targetNodeId = widget.nodeId;
    final targetAppId = widget.appId;
    try {
      final launched = await widget.controller.procSpawnStandaloneApp(
        targetAppId,
        nodeId: targetNodeId,
      );
      if (_disposed ||
          widget.nodeId != targetNodeId ||
          widget.appId != targetAppId) {
        await widget.controller.procKill(launched.pid, nodeId: targetNodeId);
        return;
      }
      _lifecycle = _StandaloneLoading(pendingPid: launched.pid);

      final sdkBytes = await widget.controller.readSysAsset(
        '/sys/sdk/noosalt.js',
      );
      final loaderBytes = kAppWebSurfaceUsesWebShell
          ? await widget.controller.readSysAsset('/sys/sdk/loader.js')
          : null;
      final uiKitBytes = await widget.controller.readSysAsset(
        '/sys/sdk/ui.css',
      );

      if (_disposed ||
          widget.nodeId != targetNodeId ||
          widget.appId != targetAppId) {
        _lifecycle = const _StandaloneLoading();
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
        space: null,
        uiDelegate: this,
        transportDelegate: transport,
        useWebShell: kAppWebSurfaceUsesWebShell,
        onDesktopKilled: _handleAppKilled,
        onRequestSpaceMount: _showSpaceMountGrantModal,
        onRootMountsChanged: _handleMountsChanged,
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
          _lifecycle = _StandaloneReady(
            appProc: launched,
            dispatcher: dispatcher,
            transport: transport,
          );
          _mounts = List<VfsMountDto>.of(launched.mounts);
        });
      } else {
        await dispatcher.dispose();
        await transport.dispose();
        await widget.controller.procKill(launched.pid, nodeId: targetNodeId);
      }
    } catch (e) {
      if (!_disposed && mounted) {
        setState(() {
          _lifecycle = _StandaloneFailed(e.toString());
        });
      }
    }
  }

  void _handleMountsChanged(List<VfsMountDto> updated) {
    if (_disposed || !mounted) return;
    setState(() {
      _mounts = List<VfsMountDto>.of(updated);
    });
  }

  Future<T> _withModalOverlay<T>(Future<T> Function() action) async {
    widget.controller.rootModalDepth.value++;
    if (mounted) {
      setState(() => _modalDepth++);
    } else {
      _modalDepth++;
    }
    try {
      return await action();
    } finally {
      final rootDepth = widget.controller.rootModalDepth.value;
      widget.controller.rootModalDepth.value =
          rootDepth > 0 ? rootDepth - 1 : 0;
      if (mounted) {
        setState(() => _modalDepth = _modalDepth > 0 ? _modalDepth - 1 : 0);
      } else {
        _modalDepth = _modalDepth > 0 ? _modalDepth - 1 : 0;
      }
    }
  }

  List<SpaceSummaryDto> _mountableSpaces() => widget.controller.spaces
      .where((s) => !s.isPersonal)
      .toList(growable: false);

  List<VfsMountDto> _ctxMounts() => _mounts
      .where((m) => m.mountPoint.startsWith('/ctx/'))
      .toList(growable: false);

  String _uniqueMountPointForSpace(SpaceSummaryDto space) {
    final base = '/ctx/${_slugifyMountName(space.name, space.spaceHex)}';
    final existing = _mounts.map((m) => m.mountPoint).toSet();
    if (!existing.contains(base)) {
      return base;
    }
    for (var i = 2; i < 64; i++) {
      final candidate = '$base-$i';
      if (!existing.contains(candidate)) {
        return candidate;
      }
    }
    return '$base-${DateTime.now().millisecondsSinceEpoch % 10000}';
  }

  Future<void> _attachSpaceDirect(
    SpaceSummaryDto space, {
    bool? writableOverride,
  }) async {
    final proc = _appProc;
    final disp = dispatcher;
    if (proc == null || disp == null || _mutatingMount) return;
    setState(() => _mutatingMount = true);
    try {
      final mountPoint = _uniqueMountPointForSpace(space);
      final canWrite = _canWriteSpace(space);
      final writable = canWrite && (writableOverride ?? true);
      final updated = await widget.controller.procGrantSpaceMount(
        pid: proc.pid,
        spaceHex: space.spaceHex,
        mountPoint: mountPoint,
        spaceSubpath: '/',
        writable: writable,
        nodeId: widget.nodeId,
      );
      disp.applyRootMounts(updated);
    } finally {
      if (mounted) {
        setState(() => _mutatingMount = false);
      }
    }
  }

  Future<void> _setMountAccess(
    SpaceSummaryDto space,
    VfsMountDto existing, {
    required bool writable,
  }) async {
    final proc = _appProc;
    final disp = dispatcher;
    if (proc == null || disp == null || _mutatingMount) return;
    final canWrite = _canWriteSpace(space);
    final targetWritable = canWrite && writable;
    if ((!existing.readonly) == targetWritable) return;
    setState(() => _mutatingMount = true);
    try {
      final subpath = _extractSubpathFromSource(existing.source);
      await widget.controller.procRevokeMount(
        pid: proc.pid,
        mountPoint: existing.mountPoint,
        nodeId: widget.nodeId,
      );
      final updated = await widget.controller.procGrantSpaceMount(
        pid: proc.pid,
        spaceHex: space.spaceHex,
        mountPoint: existing.mountPoint,
        spaceSubpath: subpath,
        writable: targetWritable,
        nodeId: widget.nodeId,
      );
      disp.applyRootMounts(updated);
    } finally {
      if (mounted) {
        setState(() => _mutatingMount = false);
      }
    }
  }

  Future<void> _openContextPopover(BuildContext triggerContext) async {
    if (_appProc == null || !mounted) return;
    final box = triggerContext.findRenderObject() as RenderBox?;
    final overlay =
        Overlay.of(triggerContext).context.findRenderObject() as RenderBox?;
    final Offset anchor;
    final Size screenSize;
    if (box != null && overlay != null) {
      anchor = box.localToGlobal(Offset(0, box.size.height + 6), ancestor: overlay);
      screenSize = overlay.size;
    } else {
      screenSize = MediaQuery.sizeOf(triggerContext);
      anchor = Offset(screenSize.width - 360, 56);
    }

    final openCustomDialog = await _withModalOverlay<bool>(() async {
      if (!mounted) return false;
      final res = await showGeneralDialog<bool>(
        context: context,
        barrierDismissible: true,
        barrierLabel: 'Dismiss context menu',
        barrierColor: Colors.transparent,
        transitionDuration: const Duration(milliseconds: 140),
        pageBuilder: (dialogCtx, _, _) {
          const double popoverWidth = 336;
          final double left = anchor.dx
              .clamp(12.0, (screenSize.width - popoverWidth - 12.0).clamp(12.0, screenSize.width));
          final double top = anchor.dy
              .clamp(12.0, (screenSize.height - 260.0).clamp(12.0, screenSize.height));
          return Stack(
            children: [
              Positioned.fill(
                child: GestureDetector(
                  behavior: HitTestBehavior.opaque,
                  onTap: () => Navigator.of(dialogCtx).pop(false),
                ),
              ),
              Positioned(
                left: left,
                top: top,
                width: popoverWidth,
                child: Material(
                  color: Colors.transparent,
                  child: _ContextPopoverCard(
                    controller: widget.controller,
                    getMounts: _ctxMounts,
                    isMutating: () => _mutatingMount,
                    onMountSpace: (space, writable) => _attachSpaceDirect(
                      space,
                      writableOverride: writable,
                    ),
                    onSetAccess: (space, mount, writable) => _setMountAccess(
                      space,
                      mount,
                      writable: writable,
                    ),
                    onRevokeMount: _revokeMount,
                    onOpenCustomFolder: () => Navigator.of(dialogCtx).pop(true),
                  ),
                ),
              ),
            ],
          );
        },
        transitionBuilder: (ctx, anim, _, child) => FadeTransition(
          opacity: CurvedAnimation(parent: anim, curve: Curves.easeOutCubic),
          child: ScaleTransition(
            scale: Tween<double>(begin: 0.96, end: 1.0).animate(
              CurvedAnimation(parent: anim, curve: Curves.easeOutCubic),
            ),
            alignment: Alignment.topLeft,
            child: child,
          ),
        ),
      );
      return res ?? false;
    });

    if (openCustomDialog && mounted) {
      await _openMountSpaceDialog();
    }
  }

  Future<void> _revokeMount(String mountPoint) async {
    final proc = _appProc;
    final disp = dispatcher;
    if (proc == null || disp == null || _mutatingMount) return;
    setState(() => _mutatingMount = true);
    try {
      final updated = await widget.controller.procRevokeMount(
        pid: proc.pid,
        mountPoint: mountPoint,
        nodeId: widget.nodeId,
      );
      disp.applyRootMounts(updated);
    } finally {
      if (mounted) {
        setState(() => _mutatingMount = false);
      }
    }
  }

  Future<
    ({
      String spaceHex,
      String mountPoint,
      String spaceSubpath,
      bool writable,
    })?
  >
  _showSpaceMountGrantModal({
    required String appName,
    required String spaceHex,
    required String mountPoint,
    required String spaceSubpath,
    required bool writable,
  }) => _withModalOverlay(() async {
    if (!mounted) return null;
    final spaces = _mountableSpaces();
    if (spaces.isEmpty) {
      return null;
    }
    final initialSpace = spaces.firstWhere(
      (s) => s.spaceHex == spaceHex,
      orElse: () => spaces.first,
    );
    final suggestedMount =
        mountPoint.startsWith('/ctx/') && mountPoint.length > 5
            ? mountPoint
            : _uniqueMountPointForSpace(initialSpace);
    return showDialog<
      ({
        String spaceHex,
        String mountPoint,
        String spaceSubpath,
        bool writable,
      })
    >(
      context: context,
      barrierDismissible: false,
      builder: (ctx) => _MountSpaceDialog(
        appTitle: appName,
        spaces: spaces,
        initialSpaceHex: initialSpace.spaceHex,
        initialMountPoint: suggestedMount,
        initialSubpath: spaceSubpath.isEmpty ? '/' : spaceSubpath,
        initialWritable: writable && _canWriteSpace(initialSpace),
        computeMountPoint: _uniqueMountPointForSpace,
      ),
    );
  });

  Future<void> _openMountSpaceDialog() async {
    final proc = _appProc;
    final disp = dispatcher;
    if (proc == null || disp == null || _mutatingMount) return;
    final spaces = _mountableSpaces();
    final l10n = AppLocalizations.of(context)!;
    if (spaces.isEmpty) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(content: Text(l10n.standaloneNoMountableSpaces)),
        );
      }
      return;
    }
    final active = widget.controller.selectedSpace;
    final defaultSpace = (active != null && !active.isPersonal)
        ? active
        : spaces.first;
    final result = await _showSpaceMountGrantModal(
      appName: widget.title,
      spaceHex: defaultSpace.spaceHex,
      mountPoint: _uniqueMountPointForSpace(defaultSpace),
      spaceSubpath: '/',
      writable: _canWriteSpace(defaultSpace),
    );
    if (result == null || _disposed || !mounted) return;
    setState(() => _mutatingMount = true);
    try {
      final updated = await widget.controller.procGrantSpaceMount(
        pid: proc.pid,
        spaceHex: result.spaceHex,
        mountPoint: result.mountPoint,
        spaceSubpath: result.spaceSubpath,
        writable: result.writable,
        nodeId: widget.nodeId,
      );
      disp.applyRootMounts(updated);
    } finally {
      if (mounted) {
        setState(() => _mutatingMount = false);
      }
    }
  }

  @override
  Future<PackageApprovalResult?> showPackageApproval(
    PackageSummaryDto summary, {
    required bool isUpdate,
  }) async => null;

  @override
  Future<OpenWithChoiceResult?> showOpenWithChooser(
    OpenResolutionDto resolution,
  ) async => null;

  @override
  Future<SaveAsResult?> showSaveAs({String? suggestedName}) async => null;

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
  Future<HttpHostApprovalResult?> showHttpHostApproval({
    required String appName,
    required String scheme,
    required String host,
    required int port,
  }) => _withModalOverlay(() async {
    if (!mounted) return null;
    return showHttpHostApprovalModal(
      context,
      appName: appName,
      scheme: scheme,
      host: host,
      port: port,
    );
  });

  @override
  Future<TrustedInviteResult?> showTrustedInvite({
    required String spaceName,
    required GrantableRoleDto requestedRole,
    required GrantAudienceSpecDto audience,
    BigInt? expiresAtUnixSecs,
    required Future<InvitationCreatedDto> Function(
      GrantableRoleDto role,
      GrantAudienceSpecDto audience,
      BigInt? expiresAtUnixSecs,
    )
    onConfirm,
  }) async => null;

  Widget _buildTrustedHeaderAndContextBar(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    final l10n = AppLocalizations.of(context)!;
    final ctrl = widget.controller;
    final ctxMounts = _ctxMounts();
    final spacesByHex = <String, SpaceSummaryDto>{
      for (final s in ctrl.spaces) s.spaceHex: s,
    };
    final mountedSpaces = <SpaceSummaryDto>[];
    final seenHex = <String>{};
    for (final m in ctxMounts) {
      final hex = _extractSpaceHexFromSource(m.source);
      if (hex != null && seenHex.add(hex)) {
        final sp = spacesByHex[hex];
        if (sp != null) mountedSpaces.add(sp);
      }
    }

    final String triggerLabel;
    final String? singleModeBadge;
    if (ctxMounts.isEmpty) {
      triggerLabel = l10n.standaloneContextCount(0);
      singleModeBadge = null;
    } else if (ctxMounts.length == 1) {
      final m = ctxMounts.first;
      final hex = _extractSpaceHexFromSource(m.source) ?? '';
      triggerLabel =
          spacesByHex[hex]?.name ?? m.mountPoint.replaceFirst('/ctx/', '');
      singleModeBadge = m.readonly ? 'RO' : 'RW';
    } else {
      triggerLabel = l10n.standaloneContextCount(ctxMounts.length);
      singleModeBadge = null;
    }

    final isCompactActivity =
        widget.onToggleExpand == null && widget.onClose != null;
    return Container(
      height: isCompactActivity ? 52 : 44,
      padding: EdgeInsets.fromLTRB(isCompactActivity ? 6 : 12, 0, 8, 0),
      decoration: BoxDecoration(
        color: cs.surface,
        border: Border(
          bottom: BorderSide(
            color: cs.outlineVariant.withValues(alpha: 0.4),
            width: 1,
          ),
        ),
      ),
      child: Row(
        children: [
          if (isCompactActivity) ...[
            IconButton(
              key: const ValueKey('standalone_close_drawer_button'),
              style: IconButton.styleFrom(
                fixedSize: const Size(38, 38),
                minimumSize: const Size(38, 38),
                maximumSize: const Size(38, 38),
                padding: EdgeInsets.zero,
                tapTargetSize: MaterialTapTargetSize.shrinkWrap,
                foregroundColor: cs.onSurfaceVariant,
              ),
              iconSize: 21,
              tooltip: l10n.standaloneCloseDrawer(widget.title),
              onPressed: widget.onClose,
              icon: const Icon(Icons.arrow_back_rounded),
            ),
            const SizedBox(width: 4),
          ],
          Container(
            width: 24,
            height: 24,
            decoration: BoxDecoration(
              color: cs.primaryContainer,
              borderRadius: BorderRadius.circular(7),
            ),
            alignment: Alignment.center,
            child: Icon(
              widget.icon,
              size: 14,
              color: cs.onPrimaryContainer,
            ),
          ),
          const SizedBox(width: 8),
          Text(
            widget.title,
            style: TextStyle(
              color: cs.onSurface,
              fontSize: isCompactActivity ? 15.5 : 13.5,
              fontWeight: FontWeight.w700,
              letterSpacing: -0.2,
            ),
          ),
          const SizedBox(width: 10),
          Expanded(
            child: Align(
              alignment: Alignment.centerLeft,
              child: Builder(
                builder: (triggerCtx) {
                  final hasMounts = ctxMounts.isNotEmpty;
                  return Semantics(
                    container: true,
                    button: true,
                    label: triggerLabel,
                    onTap: _appProc == null
                        ? null
                        : () => unawaited(_openContextPopover(triggerCtx)),
                    child: ExcludeSemantics(
                      child: Material(
                        color: hasMounts
                            ? cs.secondaryContainer.withValues(alpha: 0.72)
                            : cs.surfaceContainerHigh.withValues(alpha: 0.65),
                        borderRadius: BorderRadius.circular(999),
                        clipBehavior: Clip.antiAlias,
                        child: InkWell(
                          key: const ValueKey('standalone_context_mount_bar'),
                          onTap: _appProc == null
                              ? null
                              : () => unawaited(_openContextPopover(triggerCtx)),
                          child: Container(
                            padding: const EdgeInsets.fromLTRB(8, 4, 6, 4),
                            decoration: BoxDecoration(
                              borderRadius: BorderRadius.circular(999),
                              border: Border.all(
                                color: hasMounts
                                    ? cs.primary.withValues(alpha: 0.25)
                                    : cs.outlineVariant.withValues(alpha: 0.5),
                              ),
                            ),
                            child: Row(
                              mainAxisSize: MainAxisSize.min,
                              children: [
                                if (mountedSpaces.isNotEmpty) ...[
                                  SizedBox(
                                    width: 16.0 + (mountedSpaces.take(3).length - 1) * 10.0,
                                    height: 16,
                                    child: Stack(
                                      children: [
                                        for (var i = 0; i < mountedSpaces.take(3).length; i++)
                                          Positioned(
                                            left: i * 10.0,
                                            child: Container(
                                              decoration: BoxDecoration(
                                                borderRadius: BorderRadius.circular(5),
                                                border: Border.all(
                                                  color: cs.surface,
                                                  width: 1,
                                                ),
                                              ),
                                              child: SpaceAvatar(
                                                spaceHex: mountedSpaces[i].spaceHex,
                                                name: mountedSpaces[i].name,
                                                iconDataUrl: mountedSpaces[i].iconDataUrl,
                                                size: 14,
                                                radius: 4,
                                              ),
                                            ),
                                          ),
                                      ],
                                    ),
                                  ),
                                  const SizedBox(width: 6),
                                ] else ...[
                                  Icon(
                                    Icons.link_rounded,
                                    size: 13,
                                    color: cs.onSurfaceVariant,
                                  ),
                                  const SizedBox(width: 4),
                                ],
                                Flexible(
                                  child: Text(
                                    triggerLabel,
                                    maxLines: 1,
                                    overflow: TextOverflow.ellipsis,
                                    style: TextStyle(
                                      color: hasMounts
                                          ? cs.onSecondaryContainer
                                          : cs.onSurfaceVariant,
                                      fontSize: 11.5,
                                      fontWeight: FontWeight.w600,
                                    ),
                                  ),
                                ),
                                if (singleModeBadge != null) ...[
                                  const SizedBox(width: 5),
                                  Container(
                                    padding: const EdgeInsets.symmetric(
                                      horizontal: 4,
                                      vertical: 1,
                                    ),
                                    decoration: BoxDecoration(
                                      color: singleModeBadge == 'RW'
                                          ? cs.primary.withValues(alpha: 0.16)
                                          : cs.surfaceContainerHighest,
                                      borderRadius: BorderRadius.circular(4),
                                    ),
                                    child: Text(
                                      singleModeBadge,
                                      style: TextStyle(
                                        color: singleModeBadge == 'RW'
                                            ? cs.primary
                                            : cs.onSurfaceVariant,
                                        fontSize: 9.5,
                                        fontWeight: FontWeight.w700,
                                        fontFamily: kMonoFontFallback.first,
                                        fontFamilyFallback: kMonoFontFallback,
                                      ),
                                    ),
                                  ),
                                ],
                                const SizedBox(width: 2),
                                Icon(
                                  Icons.keyboard_arrow_down_rounded,
                                  size: 14,
                                  color: hasMounts
                                      ? cs.onSecondaryContainer.withValues(alpha: 0.8)
                                      : cs.onSurfaceVariant,
                                ),
                              ],
                            ),
                          ),
                        ),
                      ),
                    ),
                  );
                },
              ),
            ),
          ),
          const SizedBox(width: 4),
          if (widget.onToggleExpand != null)
            IconButton(
              key: const ValueKey('standalone_expand_toggle_button'),
              visualDensity: VisualDensity.compact,
              iconSize: 17,
              tooltip: widget.expanded
                  ? l10n.standaloneCollapseDrawer
                  : l10n.standaloneExpandDrawer(widget.title),
              onPressed: widget.onToggleExpand,
              icon: Icon(
                widget.expanded
                    ? Icons.close_fullscreen_rounded
                    : Icons.open_in_full_rounded,
                color: cs.onSurfaceVariant,
              ),
            ),
          if (widget.onClose != null && !isCompactActivity)
            IconButton(
              key: const ValueKey('standalone_close_drawer_button'),
              visualDensity: VisualDensity.compact,
              iconSize: 17,
              tooltip: l10n.standaloneCloseDrawer(widget.title),
              onPressed: widget.onClose,
              icon: Icon(
                Icons.close_rounded,
                color: cs.onSurfaceVariant,
              ),
            ),
        ],
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    final l10n = AppLocalizations.of(context)!;
    final routeCovered = !(ModalRoute.of(context)?.isCurrent ?? true);
    if (_routeCovered != routeCovered) {
      _routeCovered = routeCovered;
    }

    final Widget surfaceBody = switch (_lifecycle) {
      _StandaloneLoading() => const Center(child: CircularProgressIndicator()),
      _StandaloneFailed(:final error) => Center(
        child: Padding(
          padding: const EdgeInsets.all(20),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              Text(
                error.isNotEmpty ? error : l10n.errInternal,
                style: TextStyle(color: cs.error),
                textAlign: TextAlign.center,
              ),
              const SizedBox(height: 12),
              FilledButton.tonal(
                onPressed: _initApp,
                child: Text(l10n.retry),
              ),
            ],
          ),
        ),
      ),
      _StandaloneReady(:final appProc, :final dispatcher, :final transport) =>
        AppWebSurface(
          key: ValueKey('standalone_web_surface_${appProc.pid}'),
          transport: transport,
          dispatcher: dispatcher,
          desktopProcess: appProc,
          spaceHex: '',
          isCovered: isCovered,
          driver: widget.driver,
        ),
    };

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        _buildTrustedHeaderAndContextBar(context),
        Expanded(child: surfaceBody),
      ],
    );
  }
}

class _ContextPopoverCard extends StatefulWidget {
  final WorkspaceController controller;
  final List<VfsMountDto> Function() getMounts;
  final bool Function() isMutating;
  final Future<void> Function(SpaceSummaryDto space, bool writable) onMountSpace;
  final Future<void> Function(
    SpaceSummaryDto space,
    VfsMountDto mount,
    bool writable,
  ) onSetAccess;
  final Future<void> Function(String mountPoint) onRevokeMount;
  final VoidCallback onOpenCustomFolder;

  const _ContextPopoverCard({
    required this.controller,
    required this.getMounts,
    required this.isMutating,
    required this.onMountSpace,
    required this.onSetAccess,
    required this.onRevokeMount,
    required this.onOpenCustomFolder,
  });

  @override
  State<_ContextPopoverCard> createState() => _ContextPopoverCardState();
}

class _ContextPopoverCardState extends State<_ContextPopoverCard> {
  Future<void> _run(Future<void> Function() action) async {
    await action();
    if (mounted) setState(() {});
  }

  @override
  Widget build(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    final l10n = AppLocalizations.of(context)!;
    final mounts = widget.getMounts();
    final mutating = widget.isMutating();
    final activeHex = widget.controller.selectedSpace?.spaceHex;
    final spaces = widget.controller.spaces
        .where((s) => !s.isPersonal)
        .toList()
      ..sort((a, b) {
        if (a.spaceHex == activeHex && b.spaceHex != activeHex) return -1;
        if (b.spaceHex == activeHex && a.spaceHex != activeHex) return 1;
        return a.name.toLowerCase().compareTo(b.name.toLowerCase());
      });

    final mountBySpaceHex = <String, VfsMountDto>{};
    for (final m in mounts) {
      final hex = _extractSpaceHexFromSource(m.source);
      if (hex != null) {
        mountBySpaceHex.putIfAbsent(hex, () => m);
      }
    }

    return Container(
      key: const ValueKey('standalone_context_popover'),
      decoration: BoxDecoration(
        color: cs.surface,
        borderRadius: BorderRadius.circular(16),
        border: Border.all(
          color: cs.outlineVariant.withValues(alpha: 0.65),
        ),
        boxShadow: [
          BoxShadow(
            color: Colors.black.withValues(alpha: 0.18),
            blurRadius: 28,
            offset: const Offset(0, 10),
          ),
        ],
      ),
      clipBehavior: Clip.antiAlias,
      child: Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Container(
            padding: const EdgeInsets.fromLTRB(14, 12, 14, 10),
            color: cs.surfaceContainerLow,
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Row(
                  children: [
                    Expanded(
                      child: Text(
                        l10n.standaloneContextPopoverTitle,
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: TextStyle(
                          color: cs.onSurface,
                          fontSize: 13,
                          fontWeight: FontWeight.w700,
                        ),
                      ),
                    ),
                    if (mounts.isNotEmpty) ...[
                      const SizedBox(width: 8),
                      Container(
                        padding: const EdgeInsets.symmetric(
                          horizontal: 7,
                          vertical: 2,
                        ),
                        decoration: BoxDecoration(
                          color: cs.primaryContainer,
                          borderRadius: BorderRadius.circular(999),
                        ),
                        child: Text(
                          l10n.standaloneContextCount(mounts.length),
                          style: TextStyle(
                            color: cs.onPrimaryContainer,
                            fontSize: 10.5,
                            fontWeight: FontWeight.w700,
                          ),
                        ),
                      ),
                    ],
                  ],
                ),
                const SizedBox(height: 3),
                Text(
                  l10n.standaloneContextPopoverSubtitle,
                  style: TextStyle(
                    color: cs.onSurfaceVariant,
                    fontSize: 11,
                  ),
                ),
              ],
            ),
          ),
          Divider(
            height: 1,
            color: cs.outlineVariant.withValues(alpha: 0.45),
          ),
          if (spaces.isEmpty)
            Padding(
              padding: const EdgeInsets.all(16),
              child: Text(
                l10n.standaloneNoMountableSpaces,
                textAlign: TextAlign.center,
                style: TextStyle(
                  color: cs.onSurfaceVariant,
                  fontSize: 12.5,
                ),
              ),
            )
          else
            ConstrainedBox(
              constraints: const BoxConstraints(maxHeight: 280),
              child: ListView.separated(
                shrinkWrap: true,
                padding: const EdgeInsets.symmetric(vertical: 6, horizontal: 8),
                itemCount: spaces.length,
                separatorBuilder: (_, _) => const SizedBox(height: 2),
                itemBuilder: (ctx, idx) {
                  final space = spaces[idx];
                  final mount = mountBySpaceHex[space.spaceHex];
                  final isMounted = mount != null;
                  final isRw = mount != null && !mount.readonly;
                  final canWrite = _canWriteSpace(space);
                  final isCurrent = space.spaceHex == activeHex;

                  return Container(
                    key: ValueKey('standalone_context_space_${space.spaceHex}'),
                    padding: const EdgeInsets.symmetric(
                      horizontal: 8,
                      vertical: 7,
                    ),
                    decoration: BoxDecoration(
                      color: isMounted
                          ? cs.secondaryContainer.withValues(alpha: 0.42)
                          : Colors.transparent,
                      borderRadius: BorderRadius.circular(11),
                    ),
                    child: Row(
                      children: [
                        SpaceAvatar(
                          spaceHex: space.spaceHex,
                          name: space.name,
                          iconDataUrl: space.iconDataUrl,
                          size: 26,
                          radius: 8,
                        ),
                        const SizedBox(width: 9),
                        Expanded(
                          child: Column(
                            crossAxisAlignment: CrossAxisAlignment.start,
                            mainAxisSize: MainAxisSize.min,
                            children: [
                              Row(
                                children: [
                                  Flexible(
                                    child: Text(
                                      space.name,
                                      maxLines: 1,
                                      overflow: TextOverflow.ellipsis,
                                      style: TextStyle(
                                        color: cs.onSurface,
                                        fontSize: 12.5,
                                        fontWeight: FontWeight.w600,
                                      ),
                                    ),
                                  ),
                                  if (isCurrent) ...[
                                    const SizedBox(width: 5),
                                    Container(
                                      padding: const EdgeInsets.symmetric(
                                        horizontal: 5,
                                        vertical: 1,
                                      ),
                                      decoration: BoxDecoration(
                                        color: cs.surfaceContainerHighest,
                                        borderRadius: BorderRadius.circular(999),
                                      ),
                                      child: Text(
                                        l10n.standaloneSpaceCurrentBadge,
                                        style: TextStyle(
                                          color: cs.onSurfaceVariant,
                                          fontSize: 9.5,
                                          fontWeight: FontWeight.w600,
                                        ),
                                      ),
                                    ),
                                  ],
                                ],
                              ),
                              if (isMounted)
                                Text(
                                  mount.mountPoint,
                                  maxLines: 1,
                                  overflow: TextOverflow.ellipsis,
                                  style: TextStyle(
                                    color: cs.onSurfaceVariant,
                                    fontSize: 10.5,
                                    fontFamily: kMonoFontFallback.first,
                                    fontFamilyFallback: kMonoFontFallback,
                                  ),
                                ),
                            ],
                          ),
                        ),
                        const SizedBox(width: 6),
                        if (isMounted) ...[
                          _ModeSegment(
                            isRw: isRw,
                            canWrite: canWrite,
                            disabled: mutating,
                            roKey: ValueKey('standalone_context_ro_${space.spaceHex}'),
                            rwKey: ValueKey('standalone_context_rw_${space.spaceHex}'),
                            onSelect: (nextRw) => unawaited(
                              _run(
                                () => widget.onSetAccess(
                                  space,
                                  mount,
                                  nextRw,
                                ),
                              ),
                            ),
                          ),
                          const SizedBox(width: 4),
                          IconButton(
                            key: ValueKey('standalone_mount_revoke_${mount.mountPoint}'),
                            visualDensity: VisualDensity.compact,
                            constraints: const BoxConstraints(
                              minWidth: 26,
                              minHeight: 26,
                            ),
                            padding: EdgeInsets.zero,
                            iconSize: 15,
                            tooltip: l10n.standaloneDetachMountTooltip(mount.mountPoint),
                            onPressed: mutating
                                ? null
                                : () => unawaited(
                                      _run(
                                        () => widget.onRevokeMount(mount.mountPoint),
                                      ),
                                    ),
                            icon: Icon(
                              Icons.close_rounded,
                              color: cs.onSurfaceVariant,
                            ),
                          ),
                        ] else ...[
                          _QuickMountButton(
                            key: ValueKey('standalone_context_mount_ro_${space.spaceHex}'),
                            label: 'RO',
                            primary: false,
                            disabled: mutating,
                            onTap: () => unawaited(
                              _run(() => widget.onMountSpace(space, false)),
                            ),
                          ),
                          if (canWrite) ...[
                            const SizedBox(width: 4),
                            _QuickMountButton(
                              key: ValueKey('standalone_context_mount_rw_${space.spaceHex}'),
                              label: 'RW',
                              primary: true,
                              disabled: mutating,
                              onTap: () => unawaited(
                                _run(() => widget.onMountSpace(space, true)),
                              ),
                            ),
                          ],
                        ],
                      ],
                    ),
                  );
                },
              ),
            ),
          Divider(
            height: 1,
            color: cs.outlineVariant.withValues(alpha: 0.45),
          ),
          InkWell(
            key: const ValueKey('standalone_mount_space_dialog_btn'),
            onTap: mutating ? null : widget.onOpenCustomFolder,
            child: Padding(
              padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 10),
              child: Row(
                children: [
                  Icon(
                    Icons.create_new_folder_outlined,
                    size: 15,
                    color: cs.onSurfaceVariant,
                  ),
                  const SizedBox(width: 8),
                  Expanded(
                    child: Text(
                      l10n.standaloneMountCustomFolder,
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: TextStyle(
                        color: cs.onSurfaceVariant,
                        fontSize: 12,
                        fontWeight: FontWeight.w600,
                      ),
                    ),
                  ),
                ],
              ),
            ),
          ),
        ],
      ),
    );
  }
}

class _ModeSegment extends StatelessWidget {
  final bool isRw;
  final bool canWrite;
  final bool disabled;
  final Key roKey;
  final Key rwKey;
  final ValueChanged<bool> onSelect;

  const _ModeSegment({
    required this.isRw,
    required this.canWrite,
    required this.disabled,
    required this.roKey,
    required this.rwKey,
    required this.onSelect,
  });

  @override
  Widget build(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    return Container(
      padding: const EdgeInsets.all(2),
      decoration: BoxDecoration(
        color: cs.surfaceContainerHighest,
        borderRadius: BorderRadius.circular(8),
      ),
      child: Row(
        mainAxisSize: MainAxisSize.min,
        children: [
          _ModeSegmentItem(
            key: roKey,
            label: 'RO',
            active: !isRw,
            disabled: disabled,
            onTap: () => onSelect(false),
          ),
          if (canWrite)
            _ModeSegmentItem(
              key: rwKey,
              label: 'RW',
              active: isRw,
              disabled: disabled,
              onTap: () => onSelect(true),
            ),
        ],
      ),
    );
  }
}

class _ModeSegmentItem extends StatelessWidget {
  final String label;
  final bool active;
  final bool disabled;
  final VoidCallback onTap;

  const _ModeSegmentItem({
    super.key,
    required this.label,
    required this.active,
    required this.disabled,
    required this.onTap,
  });

  @override
  Widget build(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    return InkWell(
      borderRadius: BorderRadius.circular(6),
      onTap: disabled || active ? null : onTap,
      child: Container(
        padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 3),
        decoration: BoxDecoration(
          color: active ? cs.primary : Colors.transparent,
          borderRadius: BorderRadius.circular(6),
        ),
        child: Text(
          label,
          style: TextStyle(
            color: active ? cs.onPrimary : cs.onSurfaceVariant,
            fontSize: 10,
            fontWeight: FontWeight.w700,
            fontFamily: kMonoFontFallback.first,
            fontFamilyFallback: kMonoFontFallback,
          ),
        ),
      ),
    );
  }
}

class _QuickMountButton extends StatelessWidget {
  final String label;
  final bool primary;
  final bool disabled;
  final VoidCallback onTap;

  const _QuickMountButton({
    super.key,
    required this.label,
    required this.primary,
    required this.disabled,
    required this.onTap,
  });

  @override
  Widget build(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    final buttonText = '+ $label';
    return Material(
      color: primary ? cs.primaryContainer : cs.surfaceContainerHigh,
      borderRadius: BorderRadius.circular(7),
      clipBehavior: Clip.antiAlias,
      child: InkWell(
        onTap: disabled ? null : onTap,
        child: Padding(
          padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 4),
          child: Text(
            buttonText,
            style: TextStyle(
              color: primary ? cs.onPrimaryContainer : cs.onSurfaceVariant,
              fontSize: 10.5,
              fontWeight: FontWeight.w700,
              fontFamily: kMonoFontFallback.first,
              fontFamilyFallback: kMonoFontFallback,
            ),
          ),
        ),
      ),
    );
  }
}

class _MountSpaceDialog extends StatefulWidget {
  final String appTitle;
  final List<SpaceSummaryDto> spaces;
  final String initialSpaceHex;
  final String initialMountPoint;
  final String initialSubpath;
  final bool initialWritable;
  final String Function(SpaceSummaryDto space) computeMountPoint;

  const _MountSpaceDialog({
    required this.appTitle,
    required this.spaces,
    required this.initialSpaceHex,
    required this.initialMountPoint,
    required this.initialSubpath,
    required this.initialWritable,
    required this.computeMountPoint,
  });

  @override
  State<_MountSpaceDialog> createState() => _MountSpaceDialogState();
}

class _MountSpaceDialogState extends State<_MountSpaceDialog> {
  late String _selectedSpaceHex;
  late final TextEditingController _subpathController;
  late final TextEditingController _mountPointController;
  late bool _writable;
  bool _showAdvanced = false;
  bool _mountEdited = false;

  SpaceSummaryDto get _selectedSpace => widget.spaces.firstWhere(
    (s) => s.spaceHex == _selectedSpaceHex,
    orElse: () => widget.spaces.first,
  );

  @override
  void initState() {
    super.initState();
    _selectedSpaceHex = widget.initialSpaceHex;
    _subpathController = TextEditingController(text: widget.initialSubpath);
    _mountPointController = TextEditingController(
      text: widget.initialMountPoint,
    );
    _writable = widget.initialWritable;
  }

  @override
  void dispose() {
    _subpathController.dispose();
    _mountPointController.dispose();
    super.dispose();
  }

  void _selectSpace(String spaceHex) {
    final space = widget.spaces.firstWhere(
      (s) => s.spaceHex == spaceHex,
      orElse: () => widget.spaces.first,
    );
    setState(() {
      _selectedSpaceHex = space.spaceHex;
      if (!_canWriteSpace(space)) {
        _writable = false;
      }
      if (!_mountEdited) {
        _mountPointController.text = widget.computeMountPoint(space);
      }
    });
  }

  @override
  Widget build(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    final l10n = AppLocalizations.of(context)!;
    final canWrite = _canWriteSpace(_selectedSpace);

    return Dialog(
      key: const ValueKey('standalone_mount_space_dialog'),
      insetPadding: const EdgeInsets.all(20),
      child: ConstrainedBox(
        constraints: const BoxConstraints(maxWidth: 460),
        child: Padding(
          padding: const EdgeInsets.all(24),
          child: SingleChildScrollView(
            child: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                Row(
                  children: [
                    Container(
                      width: 36,
                      height: 36,
                      decoration: BoxDecoration(
                        color: cs.primaryContainer,
                        borderRadius: BorderRadius.circular(11),
                      ),
                      alignment: Alignment.center,
                      child: Icon(
                        Icons.folder_shared_outlined,
                        size: 20,
                        color: cs.onPrimaryContainer,
                      ),
                    ),
                    const SizedBox(width: 12),
                    Expanded(
                      child: Text(
                        l10n.standaloneMountDialogTitle(widget.appTitle),
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: TextStyle(
                          color: cs.onSurface,
                          fontSize: 18,
                          fontWeight: FontWeight.w600,
                        ),
                      ),
                    ),
                  ],
                ),
                const SizedBox(height: 12),
                Text(
                  l10n.standaloneMountDialogSubtitle,
                  style: TextStyle(
                    color: cs.onSurfaceVariant,
                    fontSize: 13,
                    height: 1.45,
                  ),
                ),
                const SizedBox(height: 16),
                Text(
                  l10n.standaloneSelectSpaceLabel,
                  style: TextStyle(
                    color: cs.onSurfaceVariant,
                    fontSize: 12,
                    fontWeight: FontWeight.w600,
                  ),
                ),
                const SizedBox(height: 6),
                DropdownButtonFormField<String>(
                  key: const ValueKey('standalone_mount_space_dropdown'),
                  initialValue: _selectedSpaceHex,
                  items: [
                    for (final s in widget.spaces)
                      DropdownMenuItem<String>(
                        value: s.spaceHex,
                        child: Text(
                          s.name,
                          maxLines: 1,
                          overflow: TextOverflow.ellipsis,
                        ),
                      ),
                  ],
                  onChanged: (v) {
                    if (v != null) _selectSpace(v);
                  },
                ),
                const SizedBox(height: 12),
                Text(
                  l10n.spaceSubpathLabel,
                  style: TextStyle(
                    color: cs.onSurfaceVariant,
                    fontSize: 12,
                    fontWeight: FontWeight.w600,
                  ),
                ),
                const SizedBox(height: 6),
                TextField(
                  key: const ValueKey('standalone_mount_subpath_field'),
                  controller: _subpathController,
                  decoration: const InputDecoration(hintText: '/'),
                  style: TextStyle(
                    color: cs.onSurface,
                    fontSize: 13.5,
                    fontFamily: kMonoFontFallback.first,
                    fontFamilyFallback: kMonoFontFallback,
                  ),
                ),
                const SizedBox(height: 8),
                SwitchListTile(
                  key: const ValueKey('standalone_mount_writable_switch'),
                  contentPadding: EdgeInsets.zero,
                  value: canWrite && _writable,
                  onChanged: canWrite
                      ? (v) => setState(() => _writable = v)
                      : null,
                  title: Text(
                    l10n.allowWriteLabel,
                    style: TextStyle(
                      color: cs.onSurface,
                      fontSize: 14,
                    ),
                  ),
                ),
                InkWell(
                  borderRadius: BorderRadius.circular(12),
                  onTap: () => setState(() => _showAdvanced = !_showAdvanced),
                  child: Padding(
                    padding: const EdgeInsets.symmetric(
                      horizontal: 2,
                      vertical: 6,
                    ),
                    child: Row(
                      children: [
                        Icon(
                          _showAdvanced
                              ? Icons.expand_less_rounded
                              : Icons.expand_more_rounded,
                          size: 18,
                          color: cs.onSurfaceVariant,
                        ),
                        const SizedBox(width: 6),
                        Text(
                          l10n.advancedOptions,
                          style: TextStyle(
                            color: cs.onSurfaceVariant,
                            fontSize: 12.5,
                            fontWeight: FontWeight.w600,
                          ),
                        ),
                      ],
                    ),
                  ),
                ),
                if (_showAdvanced) ...[
                  const SizedBox(height: 8),
                  Text(
                    l10n.mountPointLabel,
                    style: TextStyle(
                      color: cs.onSurfaceVariant,
                      fontSize: 12,
                      fontWeight: FontWeight.w600,
                    ),
                  ),
                  const SizedBox(height: 6),
                  TextField(
                    key: const ValueKey('standalone_mount_point_field'),
                    controller: _mountPointController,
                    onChanged: (_) => _mountEdited = true,
                    decoration: const InputDecoration(hintText: '/ctx/workspace'),
                    style: TextStyle(
                      color: cs.onSurface,
                      fontSize: 13.5,
                      fontFamily: kMonoFontFallback.first,
                      fontFamilyFallback: kMonoFontFallback,
                    ),
                  ),
                ],
                const SizedBox(height: 18),
                OverflowBar(
                  alignment: MainAxisAlignment.end,
                  overflowAlignment: OverflowBarAlignment.end,
                  spacing: 8,
                  overflowSpacing: 8,
                  children: [
                    TextButton(
                      key: const ValueKey('standalone_mount_cancel'),
                      onPressed: () => Navigator.of(context).pop(null),
                      child: Text(l10n.cancel),
                    ),
                    FilledButton(
                      key: const ValueKey('standalone_mount_confirm'),
                      onPressed: () {
                        final rawMount = _mountPointController.text.trim();
                        final mountPoint = rawMount.startsWith('/ctx/') &&
                                rawMount.length > 5
                            ? rawMount
                            : widget.computeMountPoint(_selectedSpace);
                        final rawSub = _subpathController.text.trim();
                        final subpath = rawSub.isEmpty ? '/' : rawSub;
                        Navigator.of(context).pop((
                          spaceHex: _selectedSpaceHex,
                          mountPoint: mountPoint,
                          spaceSubpath: subpath,
                          writable: canWrite && _writable,
                        ));
                      },
                      child: Text(l10n.grantAccess),
                    ),
                  ],
                ),
              ],
            ),
          ),
        ),
      ),
    );
  }
}
