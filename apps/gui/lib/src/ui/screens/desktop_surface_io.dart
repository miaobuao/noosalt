import 'dart:async';
import 'dart:convert';
import 'dart:math' as math;

import 'package:file_selector/file_selector.dart';
import 'package:flutter/material.dart';

import '../../../l10n/app_localizations.dart';
import '../../../l10n/app_localizations_en.dart';
import '../../rust/api/dto.dart';
import '../../state/workspace_controller.dart';
import '../theme/app_theme.dart';
import '../widgets/workspace_primitives.dart';
import 'app_modals.dart';
import 'file_import.dart';
import 'modals.dart';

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
  State<DesktopSurface> createState() => _DesktopSurfaceIoState();
}

class _NativeWindowEntry {
  LaunchedProcessDto proc;
  OpenTargetDto? target;

  _NativeWindowEntry({required this.proc, this.target});

  BigInt get pid => proc.pid;
  String get appId => proc.appId;
}

class _DesktopSurfaceIoState extends State<DesktopSurface> {
  LaunchedProcessDto? _desktopProc;
  List<PackageSummaryDto> _installed = const [];
  final List<_NativeWindowEntry> _windows = [];
  BigInt? _activePid;
  bool _loading = true;
  String? _error;
  int _lastPackagesEventSeq = 0;

  @override
  void initState() {
    super.initState();
    _lastPackagesEventSeq = widget.controller.packagesEventSeqForNode(
      widget.nodeId,
    );
    widget.controller.addListener(_onControllerChanged);
    unawaited(_initDesktop());
  }

  @override
  void didUpdateWidget(covariant DesktopSurface oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.controller != widget.controller ||
        oldWidget.nodeId != widget.nodeId) {
      oldWidget.controller.removeListener(_onControllerChanged);
      widget.controller.addListener(_onControllerChanged);
      _lastPackagesEventSeq = widget.controller.packagesEventSeqForNode(
        widget.nodeId,
      );
    }
    if (oldWidget.space.spaceHex != widget.space.spaceHex ||
        oldWidget.controller != widget.controller ||
        oldWidget.nodeId != widget.nodeId ||
        oldWidget.forceBuiltin != widget.forceBuiltin) {
      unawaited(_closeAll(nodeId: oldWidget.nodeId));
      unawaited(_initDesktop());
    }
  }

  @override
  void dispose() {
    widget.controller.removeListener(_onControllerChanged);
    unawaited(_closeAll(nodeId: widget.nodeId));
    super.dispose();
  }

  void _onControllerChanged() {
    if (!mounted) return;
    final seq = widget.controller.packagesEventSeqForNode(widget.nodeId);
    if (seq != _lastPackagesEventSeq) {
      _lastPackagesEventSeq = seq;
      unawaited(_refreshInstalledAndSyncProcs());
    }
  }

  Future<void> _closeAll({BigInt? nodeId}) async {
    _windows.clear();
    _activePid = null;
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
    if (!mounted) return;
    setState(() {
      _loading = true;
      _error = null;
    });
    final targetSpaceHex = widget.space.spaceHex;
    final targetNodeId = widget.nodeId;
    try {
      final desk = await _spawnDesktopWithFallback(targetSpaceHex, targetNodeId);
      final installed = await widget.controller.pkgListInstalled(
        desk.pid,
        nodeId: targetNodeId,
      );
      if (!mounted ||
          widget.space.spaceHex != targetSpaceHex ||
          widget.nodeId != targetNodeId) {
        await widget.controller.procKill(desk.pid, nodeId: targetNodeId);
        return;
      }
      setState(() {
        _desktopProc = desk;
        _installed = installed;
        _windows.clear();
        _activePid = null;
        _loading = false;
      });
      final filesCandidates = installed.where((a) => a.appId == 'com.noosalt.files');
      if (filesCandidates.isNotEmpty) {
        await _openFromDock(filesCandidates.first);
      }
    } catch (e) {
      if (mounted) {
        setState(() {
          _error = e.toString();
          _loading = false;
        });
      }
    }
  }

  Future<void> _refreshInstalledAndSyncProcs() async {
    final desk = _desktopProc;
    if (desk == null) return;
    try {
      final installed = await widget.controller.pkgListInstalled(
        desk.pid,
        nodeId: widget.nodeId,
      );
      final live = await widget.controller.procList(
        desk.pid,
        nodeId: widget.nodeId,
      );
      final livePids = live.map((p) => p.pid).toSet();
      if (!mounted) return;
      setState(() {
        _installed = installed;
        _windows.removeWhere((w) => !livePids.contains(w.pid));
        if (_activePid != null && !_windows.any((w) => w.pid == _activePid)) {
          _activePid = _windows.isNotEmpty ? _windows.last.pid : null;
        }
      });
    } catch (e) {
      if (mounted) {
        setState(() => _error = e.toString());
      }
    }
  }

  Future<void> _openFromDock(PackageSummaryDto pkg) async {
    final desk = _desktopProc;
    if (desk == null) return;
    if (pkg.launchMode == LaunchModeDto.singleInstance) {
      final existingIdx = _windows.indexWhere((w) => w.appId == pkg.appId);
      if (existingIdx != -1) {
        setState(() => _activePid = _windows[existingIdx].pid);
        return;
      }
    }
    final launched = await widget.controller.procSpawnApp(
      desktopPid: desk.pid,
      appId: pkg.appId,
      nodeId: widget.nodeId,
    );
    if (!mounted) return;
    setState(() {
      _windows.add(_NativeWindowEntry(proc: launched));
      _activePid = launched.pid;
    });
  }

  Future<void> _closeWindow(BigInt pid) async {
    final idx = _windows.indexWhere((w) => w.pid == pid);
    if (idx == -1) return;
    setState(() {
      _windows.removeAt(idx);
      if (_activePid == pid) {
        if (_windows.isEmpty) {
          _activePid = null;
        } else {
          final nextIdx = math.min(idx, _windows.length - 1);
          _activePid = _windows[nextIdx].pid;
        }
      }
    });
    try {
      await widget.controller.procKill(pid, nodeId: widget.nodeId);
    } catch (_) {}
  }

  Future<void> _handleSysOpen({
    required BigInt callerPid,
    required String path,
    required bool forceChooser,
  }) async {
    final desk = _desktopProc;
    if (desk == null || !mounted) return;
    final l10n = AppLocalizations.of(context)!;
    final action = widget.space.role == MemberRoleDto.viewer ? 'view' : 'edit';
    final res = await widget.controller.sysResolveOpen(
      callerPid: callerPid,
      path: path,
      action: action,
      forceChooser: forceChooser,
      nodeId: widget.nodeId,
    );
    if (!mounted) return;
    if (res.decision == OpenDecisionDto.noHandler) {
      await showDialog<void>(
        context: context,
        builder: (ctx) => AlertDialog(
          title: Text(l10n.openWithNoHandlerTitle),
          content: Text(l10n.openWithNoHandlerBody(res.mime)),
          actions: [
            FilledButton(
              onPressed: () => Navigator.of(ctx).pop(),
              child: Text(l10n.close),
            ),
          ],
        ),
      );
      return;
    }

    final String targetAppId;
    BindingScopeDto? saveScope;
    BindingMatchKindDto? saveMatchKind;
    if (res.decision == OpenDecisionDto.autoLaunch && res.autoAppId != null) {
      targetAppId = res.autoAppId!;
    } else {
      final picked = await showOpenWithChooserModal(context, res);
      if (picked == null || !mounted) return;
      targetAppId = picked.appId;
      saveScope = picked.saveScope;
      saveMatchKind = picked.saveMatchKind;
    }

    final committed = await widget.controller.sysCommitOpen(
      callerPid: callerPid,
      desktopPid: desk.pid,
      path: res.path,
      action: res.action,
      targetAppId: targetAppId,
      saveBindingScope: saveScope,
      saveBindingMatchKind: saveMatchKind,
      nodeId: widget.nodeId,
    );
    if (!mounted) return;
    setState(() {
      final existingIdx = _windows.indexWhere((w) => w.pid == committed.pid);
      if (existingIdx != -1) {
        _windows[existingIdx].target = committed.target;
      } else if (committed.launched != null) {
        _windows.add(
          _NativeWindowEntry(
            proc: committed.launched!,
            target: committed.target,
          ),
        );
      }
      _activePid = committed.pid;
    });
  }

  Future<void> _grantDirectory() async {
    final idx = _windows.indexWhere((w) => w.pid == _activePid);
    if (idx == -1 || !mounted) return;
    final app = _windows[idx].proc;
    final spec = await showDynamicMountGrantModal(
      context,
      appName: app.name,
      mountPoint: '/space/shared',
      spaceSubpath: '/',
      writable: true,
    );
    if (spec == null) return;
    final updatedMounts = await widget.controller.procGrantMount(
      pid: app.pid,
      mountPoint: spec.mountPoint,
      spaceSubpath: spec.spaceSubpath,
      writable: spec.writable,
      nodeId: widget.nodeId,
    );
    if (!mounted) return;
    setState(() {
      final refreshIdx = _windows.indexWhere((w) => w.pid == app.pid);
      if (refreshIdx != -1) {
        final cur = _windows[refreshIdx].proc;
        _windows[refreshIdx].proc = LaunchedProcessDto(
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
          mounts: updatedMounts,
          capabilities: cur.capabilities,
        );
      }
    });
  }

  static final AppLocalizationsEn _enL10n = AppLocalizationsEn();

  String _localizedAppName(
    AppLocalizations l10n,
    String appId,
    String fallback, {
    bool builtIn = true,
  }) {
    if (!builtIn &&
        fallback.isNotEmpty &&
        fallback != _enL10n.appNameFiles &&
        fallback != _enL10n.appNameTextEditor &&
        fallback != _enL10n.appNameTerminal &&
        fallback != _enL10n.appNameMembers &&
        fallback != _enL10n.appNameAppStore &&
        fallback != _enL10n.appNameDesktop) {
      return fallback;
    }
    return switch (appId) {
      'com.noosalt.files' => l10n.appNameFiles,
      'com.noosalt.text-editor' => l10n.appNameTextEditor,
      'com.noosalt.terminal' => l10n.appNameTerminal,
      'com.noosalt.members' => l10n.appNameMembers,
      'com.noosalt.app-store' => l10n.appNameAppStore,
      'com.noosalt.desktop' => l10n.appNameDesktop,
      _ => fallback,
    };
  }

  String _windowTitle(AppLocalizations l10n, _NativeWindowEntry win) {
    final appName = _localizedAppName(
      l10n,
      win.appId,
      win.proc.name,
      builtIn: win.proc.builtIn,
    );
    if (win.target != null && win.target!.name.isNotEmpty) {
      return '${win.target!.name} · $appName';
    }
    return appName;
  }

  @override
  Widget build(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    final l10n = AppLocalizations.of(context)!;

    if (_loading) {
      return const Center(child: CircularProgressIndicator());
    }
    if (_error != null && _desktopProc == null) {
      return Center(
        child: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            Text(_error!, style: TextStyle(color: cs.error)),
            const SizedBox(height: 10),
            FilledButton.tonal(
              onPressed: _initDesktop,
              child: Text(l10n.retry),
            ),
          ],
        ),
      );
    }

    const systemDockOrder = {
      'com.noosalt.files': 0,
      'com.noosalt.text-editor': 1,
      'com.noosalt.terminal': 2,
      'com.noosalt.members': 3,
      'com.noosalt.app-store': 4,
    };
    final visible =
        _installed.where((a) => a.appId != 'com.noosalt.desktop').toList();
    final builtIns = visible.where((a) => a.builtIn).toList()
      ..sort((a, b) {
        final oa = systemDockOrder[a.appId] ?? 99;
        final ob = systemDockOrder[b.appId] ?? 99;
        if (oa != ob) return oa.compareTo(ob);
        return a.appId.compareTo(b.appId);
      });
    final customInstalled = visible.where((a) => !a.builtIn).toList();

    return LayoutBuilder(
      builder: (context, constraints) {
        final narrow = constraints.maxWidth < 680;
        final dock = _buildDock(context, l10n, builtIns, customInstalled, narrow);
        final stage = _buildStage(context, l10n);
        if (narrow) {
          return Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              SizedBox(height: 56, child: dock),
              const Divider(height: 1),
              Expanded(child: stage),
            ],
          );
        }
        return Row(
          children: [
            SizedBox(width: 212, child: dock),
            const VerticalDivider(width: 1),
            Expanded(child: stage),
          ],
        );
      },
    );
  }

  Widget _buildDock(
    BuildContext context,
    AppLocalizations l10n,
    List<PackageSummaryDto> builtIns,
    List<PackageSummaryDto> customInstalled,
    bool narrow,
  ) {
    final cs = Theme.of(context).colorScheme;
    final activeIdx = _windows.indexWhere((w) => w.pid == _activePid);
    final activeAppId = activeIdx == -1 ? null : _windows[activeIdx].appId;

    if (narrow) {
      final allApps = [...builtIns, ...customInstalled];
      return ListView(
        scrollDirection: Axis.horizontal,
        padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 8),
        children: [
          for (final pkg in allApps)
            Padding(
              padding: const EdgeInsets.only(right: 6),
              child: ChoiceChip(
                selected: activeAppId == pkg.appId,
                label: Text(
                  _localizedAppName(
                    l10n,
                    pkg.appId,
                    pkg.name,
                    builtIn: pkg.builtIn,
                  ),
                ),
                onSelected: (_) => unawaited(_openFromDock(pkg)),
              ),
            ),
          IconButton(
            visualDensity: VisualDensity.compact,
            onPressed: _refreshInstalledAndSyncProcs,
            tooltip: l10n.refreshApps,
            icon: const Icon(Icons.refresh_rounded, size: 18),
          ),
        ],
      );
    }

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Expanded(
          child: ListView(
            padding: const EdgeInsets.all(10),
            children: [
              Text(
                l10n.systemApps,
                style: TextStyle(
                  fontSize: 11,
                  fontWeight: FontWeight.w700,
                  color: cs.onSurfaceVariant,
                ),
              ),
              const SizedBox(height: 6),
              for (final pkg in builtIns)
                _buildAppTile(context, l10n, pkg, activeAppId == pkg.appId),
              const SizedBox(height: 12),
              Row(
                children: [
                  Expanded(
                    child: Text(
                      l10n.installedApps,
                      style: TextStyle(
                        fontSize: 11,
                        fontWeight: FontWeight.w700,
                        color: cs.onSurfaceVariant,
                      ),
                    ),
                  ),
                  IconButton(
                    visualDensity: VisualDensity.compact,
                    onPressed: _refreshInstalledAndSyncProcs,
                    tooltip: l10n.refreshApps,
                    icon: const Icon(Icons.refresh_rounded, size: 17),
                  ),
                ],
              ),
              const SizedBox(height: 4),
              if (customInstalled.isEmpty)
                Padding(
                  padding: const EdgeInsets.symmetric(vertical: 4),
                  child: Text(
                    l10n.noInstalledApps,
                    style: TextStyle(fontSize: 12, color: cs.onSurfaceVariant),
                  ),
                )
              else
                for (final pkg in customInstalled)
                  _buildAppTile(context, l10n, pkg, activeAppId == pkg.appId),
            ],
          ),
        ),
      ],
    );
  }

  Widget _buildAppTile(
    BuildContext context,
    AppLocalizations l10n,
    PackageSummaryDto pkg,
    bool selected,
  ) {
    final title = _localizedAppName(
      l10n,
      pkg.appId,
      pkg.name,
      builtIn: pkg.builtIn,
    );
    return Padding(
      padding: const EdgeInsets.only(bottom: 4),
      child: ListTile(
        dense: true,
        selected: selected,
        shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(14)),
        leading: AppIconBadge(
          appId: pkg.appId,
          iconDataUrl: pkg.iconDataUrl,
          accent: pkg.accent,
          size: 28,
        ),
        title: Text(title, maxLines: 1, overflow: TextOverflow.ellipsis),
        subtitle: pkg.builtIn
            ? null
            : Text(
                l10n.installStatusInstalled,
                style: const TextStyle(fontSize: 11),
              ),
        onTap: () => unawaited(_openFromDock(pkg)),
      ),
    );
  }

  Widget _buildStage(BuildContext context, AppLocalizations l10n) {
    final cs = Theme.of(context).colorScheme;
    if (_windows.isEmpty) {
      return Center(
        child: Padding(
          padding: const EdgeInsets.all(24),
          child: Text(
            l10n.selectAppPrompt,
            textAlign: TextAlign.center,
            style: TextStyle(color: cs.onSurfaceVariant),
          ),
        ),
      );
    }

    int activeIdx = _windows.indexWhere((w) => w.pid == _activePid);
    if (activeIdx == -1) {
      activeIdx = _windows.length - 1;
    }

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Container(
          padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 6),
          color: cs.surfaceContainerLow,
          child: Row(
            children: [
              Expanded(
                child: SingleChildScrollView(
                  scrollDirection: Axis.horizontal,
                  child: Row(
                    children: [
                      for (final w in _windows)
                        Padding(
                          padding: const EdgeInsets.only(right: 6),
                          child: InputChip(
                            selected: w.pid == _windows[activeIdx].pid,
                            label: Text(_windowTitle(l10n, w)),
                            deleteButtonTooltipMessage: l10n.closeTabTooltip,
                            onPressed: () => setState(() => _activePid = w.pid),
                            onDeleted: () => unawaited(_closeWindow(w.pid)),
                          ),
                        ),
                    ],
                  ),
                ),
              ),
              TextButton.icon(
                onPressed: _grantDirectory,
                icon: const Icon(Icons.folder_open_rounded, size: 16),
                label: Text(l10n.grantDirectory),
              ),
            ],
          ),
        ),
        Expanded(
          child: IndexedStack(
            index: activeIdx,
            children: [
              for (final w in _windows) _buildWindowBody(w),
            ],
          ),
        ),
      ],
    );
  }

  Widget _buildWindowBody(_NativeWindowEntry w) {
    final canWrite = widget.space.role != MemberRoleDto.viewer;
    return switch (w.appId) {
      'com.noosalt.files' => _NativeFilesApp(
          key: ValueKey('io-files-${w.pid}'),
          controller: widget.controller,
          nodeId: widget.nodeId,
          pid: w.pid,
          canWrite: canWrite,
          onImportFiles: widget.onImportFiles,
          onOpenPath: (path, forceChooser) => unawaited(
            _handleSysOpen(
              callerPid: w.pid,
              path: path,
              forceChooser: forceChooser,
            ),
          ),
        ),
      'com.noosalt.text-editor' => _NativeTextEditorApp(
          key: ValueKey('io-editor-${w.pid}'),
          controller: widget.controller,
          nodeId: widget.nodeId,
          pid: w.pid,
          canWrite: canWrite,
          target: w.target,
          onTargetChanged: (next) {
            if (!mounted) return;
            setState(() => w.target = next);
          },
        ),
      'com.noosalt.terminal' => _NativeTerminalApp(
          key: ValueKey('io-term-${w.pid}'),
          controller: widget.controller,
          nodeId: widget.nodeId,
          pid: w.pid,
        ),
      'com.noosalt.members' => _NativeMembersApp(
          key: ValueKey('io-members-${w.pid}'),
          controller: widget.controller,
          nodeId: widget.nodeId,
          pid: w.pid,
          space: widget.space,
          canManage:
              w.proc.capabilities.contains('com.noosalt.members@1:manage'),
        ),
      'com.noosalt.app-store' => _NativeAppStoreApp(
          key: ValueKey('io-store-${w.pid}'),
          controller: widget.controller,
          nodeId: widget.nodeId,
          pid: w.pid,
        ),
      _ => _NativeCustomAppView(
          key: ValueKey('io-app-${w.pid}'),
          launched: w.proc,
          target: w.target,
        ),
    };
  }
}

class _NativeFilesApp extends StatefulWidget {
  final WorkspaceController controller;
  final BigInt nodeId;
  final BigInt pid;
  final bool canWrite;
  final FileImportHandler? onImportFiles;
  final void Function(String path, bool forceChooser) onOpenPath;

  const _NativeFilesApp({
    super.key,
    required this.controller,
    required this.nodeId,
    required this.pid,
    required this.canWrite,
    required this.onImportFiles,
    required this.onOpenPath,
  });

  @override
  State<_NativeFilesApp> createState() => _NativeFilesAppState();
}

class _NativeFilesAppState extends State<_NativeFilesApp> {
  String _cwd = '/space';
  List<VfsDirEntryDto> _entries = const [];
  int _lastEventSeq = 0;

  @override
  void initState() {
    super.initState();
    _lastEventSeq = widget.controller.spaceEventSeqForNode(widget.nodeId);
    widget.controller.addListener(_onControllerChanged);
    unawaited(_refresh());
  }

  @override
  void dispose() {
    widget.controller.removeListener(_onControllerChanged);
    super.dispose();
  }

  void _onControllerChanged() {
    final seq = widget.controller.spaceEventSeqForNode(widget.nodeId);
    if (seq != _lastEventSeq) {
      _lastEventSeq = seq;
      unawaited(_refresh());
    }
  }

  Future<void> _refresh() async {
    try {
      final items = await widget.controller.vfsReaddir(
        widget.pid,
        _cwd,
        nodeId: widget.nodeId,
      );
      if (mounted) setState(() => _entries = items);
    } catch (_) {}
  }

  Future<void> _promptNewFile(AppLocalizations l10n) async {
    final name = await showNamePromptDialog(
      context,
      title: l10n.newFile,
      placeholder: l10n.fileNamePlaceholder,
      confirmLabel: l10n.create,
    );
    if (name == null || !mounted) return;
    final p = '${_cwd == '/' ? '' : _cwd}/$name';
    await widget.controller.vfsWrite(
      widget.pid,
      p,
      const [],
      nodeId: widget.nodeId,
    );
    await _refresh();
    if (mounted) widget.onOpenPath(p, false);
  }

  Future<void> _promptNewFolder(AppLocalizations l10n) async {
    final name = await showNamePromptDialog(
      context,
      title: l10n.newFolder,
      placeholder: l10n.namePlaceholder,
      confirmLabel: l10n.create,
    );
    if (name == null || !mounted) return;
    await widget.controller.vfsMkdir(
      widget.pid,
      '${_cwd == '/' ? '' : _cwd}/$name',
      nodeId: widget.nodeId,
    );
    await _refresh();
  }

  Future<void> _promptRename(
    AppLocalizations l10n,
    String fullPath,
    String oldName,
  ) async {
    final newName = await showNamePromptDialog(
      context,
      title: l10n.rename,
      placeholder: l10n.namePlaceholder,
      confirmLabel: l10n.save,
      initialValue: oldName,
    );
    if (newName == null || newName == oldName || !mounted) return;
    final nextPath = '${_cwd == '/' ? '' : _cwd}/$newName';
    await widget.controller.vfsRename(
      widget.pid,
      fullPath,
      nextPath,
      nodeId: widget.nodeId,
    );
    await _refresh();
  }

  Future<void> _confirmAndDelete(
    AppLocalizations l10n,
    String fullPath,
    String name,
    bool isDir,
  ) async {
    final confirmed = await showConfirmDialog(
      context,
      title: isDir
          ? l10n.deleteFolderTitle(name)
          : l10n.deleteFileTitle(name),
      message: isDir ? l10n.deleteFolderBody : l10n.deleteFileBody,
      confirmLabel: l10n.delete,
      destructive: true,
    );
    if (!confirmed || !mounted) return;
    await widget.controller.vfsRemove(
      widget.pid,
      fullPath,
      nodeId: widget.nodeId,
    );
    await _refresh();
  }

  Future<void> _importFiles() async {
    final batch = <ImportedFilePayload>[];
    final custom = widget.onImportFiles;
    if (custom != null) {
      batch.addAll(await custom());
    } else {
      final picked = await openFiles();
      for (final file in picked) {
        batch.add(
          ImportedFilePayload(name: file.name, bytes: await file.readAsBytes()),
        );
      }
    }
    for (final item in batch) {
      final p = '${_cwd == '/' ? '' : _cwd}/${item.name}';
      await widget.controller.vfsWrite(
        widget.pid,
        p,
        item.bytes,
        nodeId: widget.nodeId,
      );
    }
    await _refresh();
  }

  @override
  Widget build(BuildContext context) {
    final l10n = AppLocalizations.of(context)!;
    final cs = Theme.of(context).colorScheme;
    final parts = _cwd == '/space'
        ? const <String>[]
        : _cwd.replaceFirst('/space/', '').split('/');

    return Padding(
      padding: const EdgeInsets.all(12),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Row(
            children: [
              Expanded(
                child: SingleChildScrollView(
                  scrollDirection: Axis.horizontal,
                  child: Row(
                    children: [
                      TextButton(
                        onPressed: () {
                          setState(() => _cwd = '/space');
                          unawaited(_refresh());
                        },
                        child: Text(l10n.root),
                      ),
                      for (int i = 0; i < parts.length; i++) ...[
                        const Text('›'),
                        TextButton(
                          onPressed: () {
                            final sub = parts.sublist(0, i + 1).join('/');
                            setState(() => _cwd = '/space/$sub');
                            unawaited(_refresh());
                          },
                          child: Text(parts[i]),
                        ),
                      ],
                    ],
                  ),
                ),
              ),
              if (widget.canWrite) ...[
                IconButton.filledTonal(
                  onPressed: () => unawaited(_promptNewFile(l10n)),
                  tooltip: l10n.newFile,
                  icon: const Icon(Icons.note_add_outlined, size: 18),
                ),
                const SizedBox(width: 4),
                IconButton(
                  onPressed: () => unawaited(_promptNewFolder(l10n)),
                  tooltip: l10n.newFolder,
                  icon: const Icon(Icons.create_new_folder_outlined, size: 18),
                ),
                IconButton(
                  onPressed: () => unawaited(_importFiles()),
                  tooltip: l10n.importFile,
                  icon: const Icon(Icons.upload_file_outlined, size: 18),
                ),
              ],
            ],
          ),
          const SizedBox(height: 8),
          Expanded(
            child: _entries.isEmpty
                ? Center(
                    child: Column(
                      mainAxisSize: MainAxisSize.min,
                      children: [
                        Text(
                          l10n.emptyFolder,
                          style: TextStyle(color: cs.onSurfaceVariant),
                        ),
                        if (widget.canWrite) ...[
                          const SizedBox(height: 12),
                          Wrap(
                            spacing: 8,
                            children: [
                              FilledButton.tonal(
                                onPressed: () => unawaited(_promptNewFile(l10n)),
                                child: Text(l10n.newFile),
                              ),
                              OutlinedButton(
                                onPressed: () =>
                                    unawaited(_promptNewFolder(l10n)),
                                child: Text(l10n.newFolder),
                              ),
                            ],
                          ),
                        ],
                      ],
                    ),
                  )
                : ListView.builder(
                    itemCount: _entries.length,
                    itemBuilder: (ctx, i) {
                      final item = _entries[i];
                      final full = '${_cwd == '/' ? '' : _cwd}/${item.name}';
                      final isDir = item.kind == VfsNodeKindDto.directory;
                      return ListTile(
                        dense: true,
                        leading: Icon(
                          isDir
                              ? Icons.folder_outlined
                              : Icons.description_outlined,
                        ),
                        title: Text(item.name),
                        trailing: Row(
                          mainAxisSize: MainAxisSize.min,
                          children: [
                            if (!isDir)
                              IconButton(
                                icon: const Icon(
                                  Icons.open_in_new_rounded,
                                  size: 17,
                                ),
                                tooltip: l10n.openWithAction,
                                onPressed: () => widget.onOpenPath(full, true),
                              ),
                            if (widget.canWrite) ...[
                              IconButton(
                                icon: const Icon(Icons.edit_outlined, size: 17),
                                tooltip: l10n.rename,
                                onPressed: () => unawaited(
                                  _promptRename(l10n, full, item.name),
                                ),
                              ),
                              IconButton(
                                icon: const Icon(
                                  Icons.delete_outline_rounded,
                                  size: 18,
                                ),
                                tooltip: l10n.delete,
                                onPressed: () => unawaited(
                                  _confirmAndDelete(
                                    l10n,
                                    full,
                                    item.name,
                                    isDir,
                                  ),
                                ),
                              ),
                            ],
                          ],
                        ),
                        onTap: () {
                          if (isDir) {
                            setState(() => _cwd = full);
                            unawaited(_refresh());
                          } else {
                            widget.onOpenPath(full, false);
                          }
                        },
                      );
                    },
                  ),
          ),
        ],
      ),
    );
  }
}

class _NativeTextEditorApp extends StatefulWidget {
  final WorkspaceController controller;
  final BigInt nodeId;
  final BigInt pid;
  final bool canWrite;
  final OpenTargetDto? target;
  final void Function(OpenTargetDto target) onTargetChanged;

  const _NativeTextEditorApp({
    super.key,
    required this.controller,
    required this.nodeId,
    required this.pid,
    required this.canWrite,
    required this.target,
    required this.onTargetChanged,
  });

  @override
  State<_NativeTextEditorApp> createState() => _NativeTextEditorAppState();
}

class _NativeTextEditorAppState extends State<_NativeTextEditorApp> {
  final TextEditingController _editor = TextEditingController();
  String _savedText = '';
  String? _expectedVersionHex;
  bool _isBinary = false;
  int _binarySize = 0;
  bool _isSyncing = false;
  String? _loadError;
  String? _saveError;
  int _openSeq = 0;
  bool _showHistory = false;
  bool _saving = false;
  List<FileVersionDto> _versions = const [];
  int _lastEventSeq = 0;

  @override
  void initState() {
    super.initState();
    _lastEventSeq = widget.controller.spaceEventSeqForNode(widget.nodeId);
    widget.controller.addListener(_onControllerChanged);
    _editor.addListener(() {
      if (mounted) setState(() {});
    });
    if (widget.target != null) {
      unawaited(_loadTarget(widget.target!));
    }
  }

  @override
  void didUpdateWidget(covariant _NativeTextEditorApp oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (widget.target?.path != oldWidget.target?.path &&
        widget.target != null) {
      unawaited(_loadTarget(widget.target!));
    }
  }

  @override
  void dispose() {
    widget.controller.removeListener(_onControllerChanged);
    _editor.dispose();
    super.dispose();
  }

  void _onControllerChanged() {
    final seq = widget.controller.spaceEventSeqForNode(widget.nodeId);
    if (seq != _lastEventSeq) {
      _lastEventSeq = seq;
      final t = widget.target;
      if (t != null && (_isSyncing || _loadError != null)) {
        unawaited(_loadTarget(t));
      }
    }
  }

  Future<void> _loadTarget(OpenTargetDto target) async {
    final seq = ++_openSeq;
    if (mounted) {
      setState(() {
        _isSyncing = true;
        _loadError = null;
      });
    }
    try {
      final st = await widget.controller.vfsStat(
        widget.pid,
        target.path,
        nodeId: widget.nodeId,
      );
      final bytes = await widget.controller.vfsRead(
        widget.pid,
        target.path,
        nodeId: widget.nodeId,
      );
      final decoded = tryDecodeUtf8(bytes);
      final history = await widget.controller.vfsFileHistory(
        widget.pid,
        target.path,
        nodeId: widget.nodeId,
      );
      if (!mounted || seq != _openSeq || widget.target?.path != target.path) {
        return;
      }
      setState(() {
        _isSyncing = false;
        _loadError = null;
        _saveError = null;
        _expectedVersionHex = st.versionHex;
        _versions = history;
        if (decoded == null) {
          _isBinary = true;
          _binarySize = st.size.toInt();
          _savedText = '';
          _editor.clear();
        } else {
          _isBinary = false;
          _binarySize = bytes.length;
          _savedText = decoded;
          _editor.text = decoded;
        }
      });
    } on ClientErrorDto catch (e) {
      if (!mounted || seq != _openSeq || widget.target?.path != target.path) {
        return;
      }
      if (e.code == ClientErrorCodeDto.missingObject) {
        var history = const <FileVersionDto>[];
        try {
          history = await widget.controller.vfsFileHistory(
            widget.pid,
            target.path,
            nodeId: widget.nodeId,
          );
        } catch (_) {}
        if (!mounted || seq != _openSeq || widget.target?.path != target.path) {
          return;
        }
        setState(() {
          _isSyncing = true;
          _loadError = null;
          _versions = history;
        });
      } else {
        setState(() {
          _isSyncing = false;
          _loadError = '${e.code.name}: ${e.message}';
        });
      }
    } catch (e) {
      if (!mounted || seq != _openSeq || widget.target?.path != target.path) {
        return;
      }
      setState(() {
        _isSyncing = false;
        _loadError = e.toString();
      });
    }
  }

  Future<void> _save() async {
    if (_saving || !widget.canWrite) return;
    final l10n = AppLocalizations.of(context)!;
    final target = widget.target;
    if (target == null) {
      final picked = await showSaveAsModal(
        context,
        suggestedName: l10n.defaultUntitledFileName,
      );
      if (picked == null || !mounted) return;
      setState(() {
        _saving = true;
        _saveError = null;
      });
      try {
        final created = await widget.controller.sysCommitSaveAs(
          callerPid: widget.pid,
          dirSubpath: picked.dirSubpath,
          fileName: picked.fileName,
          data: utf8.encode(_editor.text),
          nodeId: widget.nodeId,
        );
        if (mounted) {
          _savedText = _editor.text;
          _expectedVersionHex = null;
          widget.onTargetChanged(created);
        }
      } on ClientErrorDto catch (e) {
        if (mounted) {
          final currentL10n = AppLocalizations.of(context)!;
          setState(
            () => _saveError = localizeClientError(
              currentL10n,
              e.code,
              e.message,
            ),
          );
        }
      } finally {
        if (mounted) setState(() => _saving = false);
      }
      return;
    }

    if (!target.writable || _editor.text == _savedText) return;
    setState(() {
      _saving = true;
      _saveError = null;
    });
    try {
      final nextVersion = await widget.controller.vfsWriteCas(
        widget.pid,
        target.path,
        utf8.encode(_editor.text),
        expectedVersionHex: _expectedVersionHex,
        nodeId: widget.nodeId,
      );
      if (mounted && nextVersion != null) {
        _expectedVersionHex = nextVersion;
      }
      await _loadTarget(target);
    } on ClientErrorDto catch (e) {
      if (mounted) {
        final currentL10n = AppLocalizations.of(context)!;
        setState(
          () => _saveError = localizeClientError(
            currentL10n,
            e.code,
            e.message,
          ),
        );
      }
    } finally {
      if (mounted) setState(() => _saving = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final l10n = AppLocalizations.of(context)!;
    final cs = Theme.of(context).colorScheme;
    final target = widget.target;
    final writable =
        widget.canWrite && (target == null || target.writable);
    final isDirty = !_isBinary &&
        !_isSyncing &&
        _loadError == null &&
        _editor.text != _savedText;
    final canSave = writable &&
        !_showHistory &&
        !_isBinary &&
        !_isSyncing &&
        _loadError == null &&
        !_saving &&
        (target == null || isDirty);

    return Padding(
      padding: const EdgeInsets.all(12),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Row(
            children: [
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      target != null ? target.name : l10n.untitledFile,
                      overflow: TextOverflow.ellipsis,
                      style: const TextStyle(
                        fontWeight: FontWeight.w700,
                        fontSize: 15,
                      ),
                    ),
                    if (target != null)
                      Text(
                        target.displayPath,
                        overflow: TextOverflow.ellipsis,
                        style: TextStyle(
                          fontSize: 11.5,
                          color: cs.onSurfaceVariant,
                          fontFamily: kMonoFontFallback.first,
                          fontFamilyFallback: kMonoFontFallback,
                        ),
                      ),
                  ],
                ),
              ),
              if (target != null) ...[
                SegmentedButton<bool>(
                  showSelectedIcon: false,
                  segments: [
                    ButtonSegment<bool>(
                      value: false,
                      label: Text(l10n.tabContent),
                    ),
                    ButtonSegment<bool>(
                      value: true,
                      label: Text(l10n.tabHistory),
                    ),
                  ],
                  selected: {_showHistory},
                  onSelectionChanged: (s) =>
                      setState(() => _showHistory = s.first),
                ),
                const SizedBox(width: 8),
              ],
              if (writable)
                FilledButton(
                  onPressed: canSave ? () => unawaited(_save()) : null,
                  child: Text(target == null ? l10n.saveAsEllipsis : l10n.save),
                ),
            ],
          ),
          if (_saveError != null && _saveError!.isNotEmpty) ...[
            const SizedBox(height: 8),
            Material(
              color: cs.errorContainer,
              borderRadius: BorderRadius.circular(12),
              child: Padding(
                padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 6),
                child: Row(
                  children: [
                    Expanded(
                      child: Text(
                        _saveError!,
                        style: TextStyle(
                          color: cs.onErrorContainer,
                          fontSize: 12.5,
                        ),
                      ),
                    ),
                    if (target != null)
                      TextButton(
                        onPressed: () => unawaited(_loadTarget(target)),
                        child: Text(l10n.reload),
                      ),
                    IconButton(
                      onPressed: () => setState(() => _saveError = null),
                      tooltip: l10n.close,
                      icon: Icon(
                        Icons.close_rounded,
                        size: 18,
                        color: cs.onErrorContainer,
                      ),
                    ),
                  ],
                ),
              ),
            ),
          ],
          const SizedBox(height: 10),
          Expanded(
            child: _showHistory && target != null
                ? (_versions.isEmpty
                    ? Center(child: Text(l10n.noHistoryYet))
                    : () {
                        final orderedVersions =
                            _versions.reversed.toList(growable: false);
                        return ListView.builder(
                          itemCount: orderedVersions.length,
                          itemBuilder: (_, idx) {
                            final v = orderedVersions[idx];
                            final verNum = orderedVersions.length - idx;
                            final shortVer = v.versionHex.substring(
                              0,
                              math.min(8, v.versionHex.length),
                            );
                            return ListTile(
                              dense: true,
                              title: Text(
                                '${l10n.versionNumber(verNum)} · ${l10n.versionTag(shortVer)}',
                              ),
                              subtitle: Text(
                                '${l10n.bytesCount(v.totalLength.toInt())} · ${formatShortHex(v.authorUserHex)}',
                              ),
                            );
                          },
                        );
                      }())
                : _isSyncing
                    ? Center(child: Text(l10n.errMissingObject))
                    : _loadError != null
                        ? Center(
                            child: Text(
                              _loadError!,
                              style: TextStyle(color: cs.error),
                            ),
                          )
                        : _isBinary
                            ? Center(child: Text(l10n.binaryFile(_binarySize)))
                            : TextField(
                                controller: _editor,
                                readOnly: !writable,
                                expands: true,
                                maxLines: null,
                                textAlignVertical: TextAlignVertical.top,
                                decoration: InputDecoration(
                                  hintText: l10n.editorPlaceholder,
                                  border: const OutlineInputBorder(),
                                ),
                              ),
          ),
        ],
      ),
    );
  }
}

class _NativeMembersApp extends StatefulWidget {
  final WorkspaceController controller;
  final BigInt nodeId;
  final BigInt pid;
  final SpaceSummaryDto space;
  final bool canManage;

  const _NativeMembersApp({
    super.key,
    required this.controller,
    required this.nodeId,
    required this.pid,
    required this.space,
    required this.canManage,
  });

  @override
  State<_NativeMembersApp> createState() => _NativeMembersAppState();
}

enum _InviteMaxUsesPreset { single, unlimited, custom }

enum _InviteExpiryPreset { never, oneHour, oneDay, sevenDays, custom }

enum _InviteExpiryUnit { minutes, hours, days }

class _NativeMembersAppState extends State<_NativeMembersApp> {
  final TextEditingController _searchController = TextEditingController();
  final TextEditingController _expectedUserController = TextEditingController();
  final TextEditingController _customMaxUsesController =
      TextEditingController(text: '5');
  final TextEditingController _customExpiryController =
      TextEditingController(text: '2');

  List<MemberDto> _members = const [];
  List<MemberDto> _sortedMembers = const [];
  String _sortedSelfHex = '';
  List<SpaceGrantDto> _grants = const [];
  MemberRoleDto _selectedRole = MemberRoleDto.editor;
  GrantAudienceDto _audience = GrantAudienceDto.open;
  _InviteMaxUsesPreset _maxUsesPreset = _InviteMaxUsesPreset.single;
  _InviteExpiryPreset _expiryPreset = _InviteExpiryPreset.never;
  _InviteExpiryUnit _expiryUnit = _InviteExpiryUnit.hours;
  final Set<String> _revokingGrantIds = <String>{};
  bool _loading = true;
  bool _busy = false;
  String? _error;
  String? _lastInviteShortId;
  int _lastSpaceSeq = 0;

  @override
  void initState() {
    super.initState();
    _lastSpaceSeq = widget.controller.spaceEventSeqForNode(widget.nodeId);
    widget.controller.addListener(_onControllerChanged);
    _searchController.addListener(() {
      if (mounted) setState(() {});
    });
    unawaited(_refresh());
  }

  @override
  void dispose() {
    widget.controller.removeListener(_onControllerChanged);
    _searchController.dispose();
    _expectedUserController.dispose();
    _customMaxUsesController.dispose();
    _customExpiryController.dispose();
    super.dispose();
  }

  void _onControllerChanged() {
    final seq = widget.controller.spaceEventSeqForNode(widget.nodeId);
    if (seq != _lastSpaceSeq) {
      _lastSpaceSeq = seq;
      unawaited(_refresh());
    }
  }

  Future<void> _refresh() async {
    try {
      final list = await widget.controller.membersList(
        widget.pid,
        nodeId: widget.nodeId,
      );
      final grants = widget.canManage
          ? await widget.controller.membersListGrants(
              widget.pid,
              nodeId: widget.nodeId,
            )
          : const <SpaceGrantDto>[];
      if (!mounted) return;
      final selfHex =
          widget.controller.statusForNode(widget.nodeId)?.userHex ?? '';
      final sorted = _sortMembers(list, selfHex);
      setState(() {
        _members = list;
        _sortedMembers = sorted;
        _sortedSelfHex = selfHex;
        _grants = grants;
        _loading = false;
        _error = null;
      });
    } on ClientErrorDto catch (e) {
      if (!mounted) return;
      final l10n = AppLocalizations.of(context)!;
      setState(() {
        _loading = false;
        _error = localizeClientError(l10n, e.code, e.message);
      });
    } catch (e) {
      if (!mounted) return;
      setState(() {
        _loading = false;
        _error = e.toString();
      });
    }
  }

  int? _resolvedMaxUses() {
    if (_audience != GrantAudienceDto.open) return null;
    return switch (_maxUsesPreset) {
      _InviteMaxUsesPreset.single => 1,
      _InviteMaxUsesPreset.unlimited => null,
      _InviteMaxUsesPreset.custom => math.max(
          1,
          int.tryParse(_customMaxUsesController.text.trim()) ?? 1,
        ),
    };
  }

  BigInt? _resolvedExpiresAtUnixSecs() {
    final int? offsetSecs = switch (_expiryPreset) {
      _InviteExpiryPreset.never => null,
      _InviteExpiryPreset.oneHour => 3600,
      _InviteExpiryPreset.oneDay => 86400,
      _InviteExpiryPreset.sevenDays => 7 * 86400,
      _InviteExpiryPreset.custom => (() {
          final raw = int.tryParse(_customExpiryController.text.trim());
          final n = math.max(1, raw ?? 1);
          final unitSecs = switch (_expiryUnit) {
            _InviteExpiryUnit.minutes => 60,
            _InviteExpiryUnit.hours => 3600,
            _InviteExpiryUnit.days => 86400,
          };
          return n * unitSecs;
        })(),
    };
    if (offsetSecs == null) return null;
    final nowSecs = DateTime.now().toUtc().millisecondsSinceEpoch ~/ 1000;
    return BigInt.from(nowSecs + offsetSecs);
  }

  Future<void> _requestInvite(MemberRoleDto activeRole) async {
    if (_busy) return;
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      final rawExpected = _expectedUserController.text.trim();
      final expectedUserHex =
          _audience == GrantAudienceDto.targeted && rawExpected.isNotEmpty
              ? rawExpected
              : null;
      final maxUses = expectedUserHex == null ? _resolvedMaxUses() : null;
      final expiresAtUnixSecs = _resolvedExpiresAtUnixSecs();
      final res = await showTrustedInviteModal(
        context,
        spaceName: widget.space.name,
        requestedRole: activeRole,
        expectedUserHex: expectedUserHex,
        maxUses: maxUses,
        expiresAtUnixSecs: expiresAtUnixSecs,
        onConfirm: (role, exp, uses, expAt) =>
            widget.controller.membersCreateInvitation(
          pid: widget.pid,
          role: role,
          expectedUserHex: exp,
          maxUses: uses,
          expiresAtUnixSecs: expAt,
          nodeId: widget.nodeId,
        ),
      );
      if (!mounted) return;
      if (res != null && res.invitationHex.isNotEmpty) {
        final len = math.min(8, res.invitationHex.length);
        setState(() {
          _lastInviteShortId = res.invitationHex.substring(0, len);
        });
        await _refresh();
      }
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _revokeGrant(String grantIdHex) async {
    if (_revokingGrantIds.contains(grantIdHex)) return;
    setState(() {
      _revokingGrantIds.add(grantIdHex);
      _error = null;
    });
    try {
      await widget.controller.membersRevokeGrant(
        widget.pid,
        grantIdHex,
        nodeId: widget.nodeId,
      );
      await _refresh();
    } on ClientErrorDto catch (e) {
      if (!mounted) return;
      final l10n = AppLocalizations.of(context)!;
      setState(() {
        _error = localizeClientError(l10n, e.code, e.message);
      });
    } catch (e) {
      if (!mounted) return;
      setState(() => _error = e.toString());
    } finally {
      if (mounted) {
        setState(() => _revokingGrantIds.remove(grantIdHex));
      }
    }
  }

  String _shortGrantHex(String hex) =>
      '#${hex.substring(0, math.min(8, hex.length))}';

  String _shortUserHex(String hex) {
    if (hex.length <= 12) return hex;
    return '${hex.substring(0, 6)}…${hex.substring(hex.length - 6)}';
  }

  String _formatGrantExpiry(BigInt unixSecs) {
    final dt = DateTime.fromMillisecondsSinceEpoch(
      unixSecs.toInt() * 1000,
      isUtc: true,
    ).toLocal();
    String two(int n) => n.toString().padLeft(2, '0');
    return '${dt.year}-${two(dt.month)}-${two(dt.day)} ${two(dt.hour)}:${two(dt.minute)}';
  }

  String _grantStatusLabel(AppLocalizations l10n, SpaceGrantDto g) {
    if (g.revoked) return l10n.grantStatusRevoked;
    if (g.expired) return l10n.grantStatusExpired;
    if (g.exhausted) return l10n.grantStatusExhausted;
    return l10n.grantStatusActive;
  }

  Color _grantStatusColor(ColorScheme cs, SpaceGrantDto g) {
    if (g.revoked || g.expired || g.exhausted) return cs.onSurfaceVariant;
    return emeraldAccent(cs);
  }

  int _roleRank(MemberDto m) {
    if (m.isOwner || m.role == MemberRoleDto.owner) return 0;
    return switch (m.role) {
      MemberRoleDto.owner => 0,
      MemberRoleDto.manager => 1,
      MemberRoleDto.editor => 2,
      MemberRoleDto.viewer => 3,
    };
  }

  List<MemberDto> _sortMembers(List<MemberDto> members, String selfHex) {
    final sorted = List<MemberDto>.of(members)
      ..sort((a, b) {
        final ra = _roleRank(a);
        final rb = _roleRank(b);
        if (ra != rb) return ra.compareTo(rb);
        final aSelf = a.userHex == selfHex;
        final bSelf = b.userHex == selfHex;
        if (aSelf != bSelf) return aSelf ? -1 : 1;
        return a.userHex.compareTo(b.userHex);
      });
    return sorted;
  }

  Widget _buildInviteComposerCard(
    BuildContext context,
    AppLocalizations l10n,
    ColorScheme cs,
    List<MemberRoleDto> invitable,
    MemberRoleDto activeRole,
  ) {
    return Padding(
      padding: const EdgeInsets.only(bottom: 14),
      child: Container(
        padding: const EdgeInsets.all(14),
        decoration: BoxDecoration(
          color: cs.surfaceContainerLow,
          borderRadius: BorderRadius.circular(18),
          border: Border.all(
            color: cs.outlineVariant.withValues(alpha: 0.45),
          ),
        ),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            if (invitable.length > 1) ...[
              SegmentedButton<MemberRoleDto>(
                showSelectedIcon: false,
                segments: [
                  for (final role in invitable)
                    ButtonSegment<MemberRoleDto>(
                      value: role,
                      label: Text(
                        localizeRole(l10n, role),
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                      ),
                    ),
                ],
                selected: {activeRole},
                onSelectionChanged: (set) {
                  if (set.isNotEmpty) {
                    setState(() => _selectedRole = set.first);
                  }
                },
              ),
              const SizedBox(height: 12),
            ],
            Text(
              l10n.inviteAudienceLabel,
              style: TextStyle(
                fontSize: 11.5,
                fontWeight: FontWeight.w600,
                color: cs.onSurfaceVariant,
              ),
            ),
            const SizedBox(height: 6),
            Wrap(
              spacing: 6,
              runSpacing: 6,
              children: [
                ChoiceChip(
                  key: const ValueKey('native_members_audience_open'),
                  showCheckmark: false,
                  selected: _audience == GrantAudienceDto.open,
                  onSelected: _busy
                      ? null
                      : (_) => setState(() {
                            _audience = GrantAudienceDto.open;
                            _expectedUserController.clear();
                          }),
                  label: Text(l10n.inviteAudienceOpen),
                ),
                ChoiceChip(
                  key: const ValueKey('native_members_audience_targeted'),
                  showCheckmark: false,
                  selected: _audience == GrantAudienceDto.targeted,
                  onSelected: _busy
                      ? null
                      : (_) => setState(() {
                            _audience = GrantAudienceDto.targeted;
                          }),
                  label: Text(l10n.inviteAudienceTargeted),
                ),
              ],
            ),
            if (_audience == GrantAudienceDto.targeted) ...[
              const SizedBox(height: 8),
              TextField(
                key: const ValueKey('native_members_target_user_field'),
                controller: _expectedUserController,
                decoration: InputDecoration(
                  isDense: true,
                  hintText: l10n.optionalUserHexPlaceholder,
                ),
                style: TextStyle(
                  fontSize: 13,
                  fontFamily: kMonoFontFallback.first,
                  fontFamilyFallback: kMonoFontFallback,
                ),
              ),
            ] else ...[
              const SizedBox(height: 10),
              Text(
                l10n.inviteMaxUsesLabel,
                style: TextStyle(
                  fontSize: 11.5,
                  fontWeight: FontWeight.w600,
                  color: cs.onSurfaceVariant,
                ),
              ),
              const SizedBox(height: 6),
              Wrap(
                spacing: 6,
                runSpacing: 6,
                crossAxisAlignment: WrapCrossAlignment.center,
                children: [
                  ChoiceChip(
                    key: const ValueKey('native_members_max_uses_single'),
                    showCheckmark: false,
                    selected: _maxUsesPreset == _InviteMaxUsesPreset.single,
                    onSelected: _busy
                        ? null
                        : (_) => setState(
                              () =>
                                  _maxUsesPreset = _InviteMaxUsesPreset.single,
                            ),
                    label: Text(l10n.inviteMaxUsesSingle),
                  ),
                  ChoiceChip(
                    key: const ValueKey('native_members_max_uses_unlimited'),
                    showCheckmark: false,
                    selected: _maxUsesPreset == _InviteMaxUsesPreset.unlimited,
                    onSelected: _busy
                        ? null
                        : (_) => setState(
                              () => _maxUsesPreset =
                                  _InviteMaxUsesPreset.unlimited,
                            ),
                    label: Text(l10n.inviteMaxUsesUnlimited),
                  ),
                  ChoiceChip(
                    key: const ValueKey('native_members_max_uses_custom'),
                    showCheckmark: false,
                    selected: _maxUsesPreset == _InviteMaxUsesPreset.custom,
                    onSelected: _busy
                        ? null
                        : (_) => setState(
                              () =>
                                  _maxUsesPreset = _InviteMaxUsesPreset.custom,
                            ),
                    label: Text(l10n.inviteMaxUsesCustom),
                  ),
                  if (_maxUsesPreset == _InviteMaxUsesPreset.custom)
                    SizedBox(
                      width: 88,
                      child: TextField(
                        key: const ValueKey('native_members_max_uses_input'),
                        controller: _customMaxUsesController,
                        keyboardType: TextInputType.number,
                        decoration: InputDecoration(
                          isDense: true,
                          hintText: l10n.inviteMaxUsesInputHint,
                        ),
                        style: const TextStyle(fontSize: 13),
                      ),
                    ),
                ],
              ),
            ],
            const SizedBox(height: 10),
            Text(
              l10n.inviteExpiryLabel,
              style: TextStyle(
                fontSize: 11.5,
                fontWeight: FontWeight.w600,
                color: cs.onSurfaceVariant,
              ),
            ),
            const SizedBox(height: 6),
            Wrap(
              spacing: 6,
              runSpacing: 6,
              crossAxisAlignment: WrapCrossAlignment.center,
              children: [
                ChoiceChip(
                  key: const ValueKey('native_members_expiry_never'),
                  showCheckmark: false,
                  selected: _expiryPreset == _InviteExpiryPreset.never,
                  onSelected: _busy
                      ? null
                      : (_) => setState(
                            () => _expiryPreset = _InviteExpiryPreset.never,
                          ),
                  label: Text(l10n.inviteExpiryNever),
                ),
                ChoiceChip(
                  key: const ValueKey('native_members_expiry_1h'),
                  showCheckmark: false,
                  selected: _expiryPreset == _InviteExpiryPreset.oneHour,
                  onSelected: _busy
                      ? null
                      : (_) => setState(
                            () => _expiryPreset = _InviteExpiryPreset.oneHour,
                          ),
                  label: Text(l10n.inviteExpiry1h),
                ),
                ChoiceChip(
                  key: const ValueKey('native_members_expiry_24h'),
                  showCheckmark: false,
                  selected: _expiryPreset == _InviteExpiryPreset.oneDay,
                  onSelected: _busy
                      ? null
                      : (_) => setState(
                            () => _expiryPreset = _InviteExpiryPreset.oneDay,
                          ),
                  label: Text(l10n.inviteExpiry24h),
                ),
                ChoiceChip(
                  key: const ValueKey('native_members_expiry_7d'),
                  showCheckmark: false,
                  selected: _expiryPreset == _InviteExpiryPreset.sevenDays,
                  onSelected: _busy
                      ? null
                      : (_) => setState(
                            () =>
                                _expiryPreset = _InviteExpiryPreset.sevenDays,
                          ),
                  label: Text(l10n.inviteExpiry7d),
                ),
                ChoiceChip(
                  key: const ValueKey('native_members_expiry_custom'),
                  showCheckmark: false,
                  selected: _expiryPreset == _InviteExpiryPreset.custom,
                  onSelected: _busy
                      ? null
                      : (_) => setState(
                            () => _expiryPreset = _InviteExpiryPreset.custom,
                          ),
                  label: Text(l10n.inviteExpiryCustom),
                ),
                if (_expiryPreset == _InviteExpiryPreset.custom) ...[
                  SizedBox(
                    width: 84,
                    child: TextField(
                      key: const ValueKey('native_members_expiry_input'),
                      controller: _customExpiryController,
                      keyboardType: TextInputType.number,
                      decoration: InputDecoration(
                        isDense: true,
                        hintText: l10n.inviteExpiryDurationHint,
                      ),
                      style: const TextStyle(fontSize: 13),
                    ),
                  ),
                  DropdownButton<_InviteExpiryUnit>(
                    value: _expiryUnit,
                    isDense: true,
                    onChanged: _busy
                        ? null
                        : (u) {
                            if (u != null) {
                              setState(() => _expiryUnit = u);
                            }
                          },
                    items: [
                      DropdownMenuItem(
                        value: _InviteExpiryUnit.minutes,
                        child: Text(l10n.inviteExpiryUnitMinutes),
                      ),
                      DropdownMenuItem(
                        value: _InviteExpiryUnit.hours,
                        child: Text(l10n.inviteExpiryUnitHours),
                      ),
                      DropdownMenuItem(
                        value: _InviteExpiryUnit.days,
                        child: Text(l10n.inviteExpiryUnitDays),
                      ),
                    ],
                  ),
                ],
              ],
            ),
            const SizedBox(height: 12),
            Row(
              children: [
                if (_lastInviteShortId != null)
                  Expanded(
                    child: Text(
                      '${l10n.bundleReady} · #$_lastInviteShortId',
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: TextStyle(
                        color: cs.primary,
                        fontSize: 12.5,
                        fontWeight: FontWeight.w600,
                      ),
                    ),
                  )
                else
                  const Spacer(),
                FilledButton.icon(
                  key: const ValueKey('native_members_create_invite_button'),
                  onPressed: _busy
                      ? null
                      : () => unawaited(_requestInvite(activeRole)),
                  icon: const Icon(Icons.link_rounded, size: 18),
                  label: Text(l10n.createInvite),
                ),
              ],
            ),
          ],
        ),
      ),
    );
  }

  Widget _buildGrantRow(
    AppLocalizations l10n,
    ColorScheme cs,
    SpaceGrantDto g,
  ) {
    return Padding(
      padding: const EdgeInsets.only(bottom: 8),
      child: Container(
        padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
        decoration: BoxDecoration(
          color: cs.surfaceContainer,
          borderRadius: BorderRadius.circular(14),
        ),
        child: Row(
          children: [
            Expanded(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                mainAxisSize: MainAxisSize.min,
                children: [
                  Wrap(
                    spacing: 6,
                    runSpacing: 4,
                    crossAxisAlignment: WrapCrossAlignment.center,
                    children: [
                      Text(
                        _shortGrantHex(g.grantIdHex),
                        style: TextStyle(
                          color: cs.onSurface,
                          fontSize: 12.5,
                          fontWeight: FontWeight.w700,
                          fontFamily: kMonoFontFallback.first,
                          fontFamilyFallback: kMonoFontFallback,
                        ),
                      ),
                      StatusPill(
                        label: localizeRole(l10n, g.role),
                        color: cs.primary,
                      ),
                      StatusPill(
                        label: _grantStatusLabel(l10n, g),
                        color: _grantStatusColor(cs, g),
                      ),
                    ],
                  ),
                  const SizedBox(height: 4),
                  Wrap(
                    spacing: 10,
                    runSpacing: 2,
                    children: [
                      Text(
                        g.audienceKind == GrantAudienceDto.open
                            ? l10n.inviteAudienceOpen
                            : _shortUserHex(g.targetUserHex ?? ''),
                        style: TextStyle(
                          color: cs.onSurfaceVariant,
                          fontSize: 12,
                        ),
                      ),
                      if (g.audienceKind == GrantAudienceDto.open)
                        Text(
                          g.maxUses != null
                              ? l10n.grantUsesSummary(g.uses, g.maxUses!)
                              : l10n.grantUsesUnlimitedSummary(g.uses),
                          style: TextStyle(
                            color: cs.onSurfaceVariant,
                            fontSize: 12,
                          ),
                        ),
                      if (g.expiresAtUnixSecs != null)
                        Text(
                          l10n.inviteExpiryAt(
                            _formatGrantExpiry(g.expiresAtUnixSecs!),
                          ),
                          style: TextStyle(
                            color: cs.onSurfaceVariant,
                            fontSize: 12,
                          ),
                        ),
                    ],
                  ),
                ],
              ),
            ),
            if (!g.revoked)
              TextButton(
                key: ValueKey('revoke_grant_${g.grantIdHex}'),
                onPressed: _revokingGrantIds.contains(g.grantIdHex)
                    ? null
                    : () => unawaited(_revokeGrant(g.grantIdHex)),
                child: Text(l10n.revokeInviteAction),
              ),
          ],
        ),
      ),
    );
  }

  Widget _buildMemberRow(
    AppLocalizations l10n,
    ColorScheme cs,
    String selfHex,
    MemberDto m,
  ) {
    return Padding(
      padding: const EdgeInsets.only(bottom: 8),
      child: Container(
        padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 8),
        decoration: BoxDecoration(
          color: cs.surfaceContainer,
          borderRadius: BorderRadius.circular(14),
        ),
        child: Row(
          children: [
            Expanded(
              child: IdentityKeyChip(
                userHex: m.userHex,
                compact: true,
                filled: false,
              ),
            ),
            if (m.userHex == selfHex) ...[
              const SizedBox(width: 6),
              StatusPill(
                label: l10n.youLabel,
                color: cs.onSurfaceVariant,
              ),
            ],
            const SizedBox(width: 6),
            StatusPill(
              label: localizeRole(l10n, m.role),
              color: m.isOwner ? emeraldAccent(cs) : cs.primary,
            ),
          ],
        ),
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final l10n = AppLocalizations.of(context)!;
    final cs = Theme.of(context).colorScheme;
    final selfHex = widget.controller.statusForNode(widget.nodeId)?.userHex ?? '';
    final invitable = invitableRolesForRole(widget.space.role);
    final canInvite = widget.canManage && invitable.isNotEmpty;
    final activeRole = invitable.contains(_selectedRole)
        ? _selectedRole
        : (invitable.contains(MemberRoleDto.editor)
            ? MemberRoleDto.editor
            : (invitable.isNotEmpty ? invitable.first : MemberRoleDto.editor));

    if (_sortedSelfHex != selfHex && _members.isNotEmpty) {
      _sortedMembers = _sortMembers(_members, selfHex);
      _sortedSelfHex = selfHex;
    }

    final query = _searchController.text.trim().toLowerCase();
    final filtered = query.isEmpty
        ? _sortedMembers
        : _sortedMembers.where((m) {
            final roleText = localizeRole(l10n, m.role).toLowerCase();
            return m.userHex.toLowerCase().contains(query) ||
                roleText.contains(query);
          }).toList(growable: false);

    final int inviteComposerCount = canInvite ? 1 : 0;
    final int grantsHeaderCount = widget.canManage ? 1 : 0;
    final int grantsBodyCount =
        widget.canManage ? (_grants.isEmpty ? 1 : _grants.length) : 0;
    const int membersHeaderCount = 1;
    final int totalItemCount = inviteComposerCount +
        grantsHeaderCount +
        grantsBodyCount +
        membersHeaderCount +
        filtered.length;

    return Padding(
      padding: const EdgeInsets.all(12),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Row(
            children: [
              Text(
                l10n.appNameMembers,
                style: const TextStyle(
                  fontWeight: FontWeight.w700,
                  fontSize: 16,
                ),
              ),
              const SizedBox(width: 8),
              StatusPill(
                label: '${_members.length}',
                color: cs.primary,
              ),
              const SizedBox(width: 12),
              Expanded(
                child: TextField(
                  key: const ValueKey('native_members_search_field'),
                  controller: _searchController,
                  decoration: InputDecoration(
                    isDense: true,
                    hintText: l10n.searchMembersPlaceholder,
                    prefixIcon: const Icon(Icons.search_rounded, size: 18),
                  ),
                ),
              ),
              const SizedBox(width: 6),
              IconButton(
                onPressed: _refresh,
                tooltip: l10n.refreshApps,
                icon: const Icon(Icons.refresh_rounded, size: 19),
              ),
            ],
          ),
          if (_error != null && _error!.isNotEmpty) ...[
            const SizedBox(height: 10),
            Material(
              color: cs.errorContainer,
              borderRadius: BorderRadius.circular(12),
              child: Padding(
                padding: const EdgeInsets.symmetric(
                  horizontal: 12,
                  vertical: 8,
                ),
                child: Text(
                  _error!,
                  style: TextStyle(color: cs.onErrorContainer, fontSize: 12.5),
                ),
              ),
            ),
          ],
          const SizedBox(height: 12),
          Expanded(
            child: _loading
                ? const Center(child: CircularProgressIndicator())
                : ListView.builder(
                    itemCount: totalItemCount,
                    itemBuilder: (ctx, index) {
                      var cursor = index;
                      if (canInvite) {
                        if (cursor == 0) {
                          return _buildInviteComposerCard(
                            ctx,
                            l10n,
                            cs,
                            invitable,
                            activeRole,
                          );
                        }
                        cursor--;
                      }
                      if (widget.canManage) {
                        if (cursor == 0) {
                          return Padding(
                            padding: const EdgeInsets.only(bottom: 8),
                            child: Text(
                              l10n.activeInvitesTitle,
                              style: TextStyle(
                                fontSize: 12,
                                fontWeight: FontWeight.w700,
                                color: cs.onSurfaceVariant,
                              ),
                            ),
                          );
                        }
                        cursor--;
                        if (_grants.isEmpty) {
                          if (cursor == 0) {
                            return Padding(
                              padding: const EdgeInsets.only(bottom: 18),
                              child: Text(
                                l10n.noActiveInvites,
                                style: TextStyle(
                                  color: cs.onSurfaceVariant,
                                  fontSize: 12.5,
                                ),
                              ),
                            );
                          }
                          cursor--;
                        } else if (cursor < _grants.length) {
                          final isLastGrant = cursor == _grants.length - 1;
                          final row = _buildGrantRow(l10n, cs, _grants[cursor]);
                          return isLastGrant
                              ? Padding(
                                  padding: const EdgeInsets.only(bottom: 6),
                                  child: row,
                                )
                              : row;
                        } else {
                          cursor -= _grants.length;
                        }
                      }
                      if (cursor == 0) {
                        return Padding(
                          padding: const EdgeInsets.only(bottom: 8),
                          child: Text(
                            l10n.members,
                            style: TextStyle(
                              fontSize: 12,
                              fontWeight: FontWeight.w700,
                              color: cs.onSurfaceVariant,
                            ),
                          ),
                        );
                      }
                      cursor--;
                      return _buildMemberRow(l10n, cs, selfHex, filtered[cursor]);
                    },
                  ),
          ),
        ],
      ),
    );
  }
}

const String _nativeDesktopContract = 'com.noosalt.surface.desktop@1';
const String _nativeBuiltinDesktopId = 'com.noosalt.desktop';

class _NativeAppStoreApp extends StatefulWidget {
  final WorkspaceController controller;
  final BigInt nodeId;
  final BigInt pid;

  const _NativeAppStoreApp({
    super.key,
    required this.controller,
    required this.nodeId,
    required this.pid,
  });

  @override
  State<_NativeAppStoreApp> createState() => _NativeAppStoreAppState();
}

class _NativeAppStoreAppState extends State<_NativeAppStoreApp> {
  List<PackageSummaryDto> _catalog = const [];
  List<BindingEntryDto> _bindings = const [];
  bool _showDefaults = false;
  bool _busy = false;
  int _lastSpaceSeq = 0;
  int _lastPkgSeq = 0;

  @override
  void initState() {
    super.initState();
    _lastSpaceSeq = widget.controller.spaceEventSeqForNode(widget.nodeId);
    _lastPkgSeq = widget.controller.packagesEventSeqForNode(widget.nodeId);
    widget.controller.addListener(_onControllerChanged);
    unawaited(_refresh());
  }

  @override
  void dispose() {
    widget.controller.removeListener(_onControllerChanged);
    super.dispose();
  }

  void _onControllerChanged() {
    final c = widget.controller;
    final spaceSeq = c.spaceEventSeqForNode(widget.nodeId);
    final pkgSeq = c.packagesEventSeqForNode(widget.nodeId);
    if (spaceSeq != _lastSpaceSeq || pkgSeq != _lastPkgSeq) {
      _lastSpaceSeq = spaceSeq;
      _lastPkgSeq = pkgSeq;
      unawaited(_refresh());
    }
  }

  Future<void> _refresh() async {
    try {
      final cat = await widget.controller.pkgListCatalog(
        widget.pid,
        nodeId: widget.nodeId,
      );
      final bd = await widget.controller.bindingsList(
        widget.pid,
        nodeId: widget.nodeId,
      );
      if (mounted) {
        setState(() {
          _catalog = cat;
          _bindings = bd;
        });
      }
    } catch (_) {}
  }

  Future<void> _installOrUpdate(PackageSummaryDto pkg) async {
    if (_busy) return;
    final approval = await showPackageApprovalModal(
      context,
      pkg,
      isUpdate: pkg.installStatus == PackageInstallStatusDto.updateAvailable,
    );
    if (approval == null || !mounted) return;
    setState(() => _busy = true);
    try {
      await widget.controller.pkgInstallOrUpdate(
        pid: widget.pid,
        appId: pkg.appId,
        approvedMounts: approval.mounts,
        approvedCapabilities: approval.capabilities,
        installedAtMs: DateTime.now().millisecondsSinceEpoch,
        nodeId: widget.nodeId,
      );
      await _refresh();
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _uninstall(PackageSummaryDto pkg) async {
    if (_busy) return;
    setState(() => _busy = true);
    try {
      await widget.controller.pkgUninstall(
        widget.pid,
        pkg.appId,
        nodeId: widget.nodeId,
      );
      await _refresh();
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _clearBinding(BindingEntryDto binding) async {
    if (_busy) return;
    setState(() => _busy = true);
    try {
      await widget.controller.bindingsClear(
        pid: widget.pid,
        scope: binding.scope,
        matchKind: binding.matchKind,
        key: binding.key,
        nodeId: widget.nodeId,
      );
      await _refresh();
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _setDesktopBinding(
    String targetPackageId,
    String? targetUnitId,
  ) async {
    if (_busy) return;
    setState(() => _busy = true);
    try {
      await widget.controller.bindingsSet(
        pid: widget.pid,
        scope: BindingScopeDto.space,
        matchKind: BindingMatchKindDto.contract,
        key: _nativeDesktopContract,
        targetPackageId: targetPackageId,
        targetUnitId: targetUnitId,
        nodeId: widget.nodeId,
      );
      await _refresh();
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _resetDesktopBinding() async {
    if (_busy) return;
    setState(() => _busy = true);
    try {
      await widget.controller.bindingsClear(
        pid: widget.pid,
        scope: BindingScopeDto.space,
        matchKind: BindingMatchKindDto.contract,
        key: _nativeDesktopContract,
        nodeId: widget.nodeId,
      );
      await _refresh();
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  BindingEntryDto? _activeDesktopBinding() {
    BindingEntryDto? globalMatch;
    for (final b in _bindings) {
      if (b.matchKind == BindingMatchKindDto.contract &&
          b.key == _nativeDesktopContract) {
        if (b.scope == BindingScopeDto.space) return b;
        globalMatch ??= b;
      }
    }
    return globalMatch;
  }

  String _bindingMatchLabel(AppLocalizations l10n, BindingMatchKindDto kind) =>
      switch (kind) {
        BindingMatchKindDto.contract => l10n.bindingKindContract,
        BindingMatchKindDto.extension_ => l10n.bindingKindExtension,
        BindingMatchKindDto.mimeExact => l10n.bindingKindMime,
        BindingMatchKindDto.mimeFamily => l10n.bindingKindMimeFamily,
      };

  @override
  Widget build(BuildContext context) {
    final l10n = AppLocalizations.of(context)!;
    final cs = Theme.of(context).colorScheme;
    final spacePkgs =
        _catalog.where((p) => p.sourcePath.startsWith('/space')).toList();
    final sysPkgs =
        _catalog.where((p) => !p.sourcePath.startsWith('/space')).toList();
    final activeDesktopId =
        _activeDesktopBinding()?.targetPackageId ?? _nativeBuiltinDesktopId;
    final hasExplicitSpaceDesktop = _bindings.any(
      (b) =>
          b.scope == BindingScopeDto.space &&
          b.matchKind == BindingMatchKindDto.contract &&
          b.key == _nativeDesktopContract,
    );

    return Padding(
      padding: const EdgeInsets.all(12),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Row(
            children: [
              Expanded(
                child: Text(
                  l10n.appNameAppStore,
                  style: const TextStyle(
                    fontWeight: FontWeight.w700,
                    fontSize: 16,
                  ),
                ),
              ),
              SegmentedButton<bool>(
                showSelectedIcon: false,
                segments: [
                  ButtonSegment<bool>(
                    value: false,
                    label: Text(l10n.packagesTab),
                  ),
                  ButtonSegment<bool>(
                    value: true,
                    label: Text(l10n.defaultAppsTab),
                  ),
                ],
                selected: {_showDefaults},
                onSelectionChanged: (s) =>
                    setState(() => _showDefaults = s.first),
              ),
            ],
          ),
          const SizedBox(height: 12),
          Expanded(
            child: _showDefaults
                ? _buildDefaults(l10n, cs)
                : ListView(
                    children: [
                      Text(
                        l10n.spacePackagesLabel,
                        style: TextStyle(
                          fontSize: 12,
                          fontWeight: FontWeight.w700,
                          color: cs.onSurfaceVariant,
                        ),
                      ),
                      const SizedBox(height: 8),
                      if (spacePkgs.isEmpty)
                        Padding(
                          padding: const EdgeInsets.only(bottom: 14),
                          child: Text(
                            l10n.noSpacePackages,
                            style: TextStyle(color: cs.onSurfaceVariant),
                          ),
                        )
                      else
                        for (final p in spacePkgs)
                          _buildPkgCard(
                            l10n,
                            p,
                            activeDesktopId,
                            hasExplicitSpaceDesktop,
                          ),
                      const SizedBox(height: 12),
                      Text(
                        l10n.systemPackagesLabel,
                        style: TextStyle(
                          fontSize: 12,
                          fontWeight: FontWeight.w700,
                          color: cs.onSurfaceVariant,
                        ),
                      ),
                      const SizedBox(height: 8),
                      for (final p in sysPkgs)
                        _buildPkgCard(
                          l10n,
                          p,
                          activeDesktopId,
                          hasExplicitSpaceDesktop,
                        ),
                    ],
                  ),
          ),
        ],
      ),
    );
  }

  Widget _buildPkgCard(
    AppLocalizations l10n,
    PackageSummaryDto pkg,
    String activeDesktopId,
    bool hasExplicitSpaceDesktop,
  ) {
    final statusText = localizePackageInstallStatus(l10n, pkg.installStatus);
    String? desktopUnitId;
    for (final u in pkg.units) {
      if (u.provides.contains(_nativeDesktopContract)) {
        desktopUnitId = u.id;
        break;
      }
    }
    final providesDesktop =
        pkg.provides.contains(_nativeDesktopContract) || desktopUnitId != null;
    final isReadyDesktop = providesDesktop &&
        (pkg.installStatus == PackageInstallStatusDto.builtIn ||
            pkg.installStatus == PackageInstallStatusDto.installed ||
            pkg.installStatus == PackageInstallStatusDto.updateAvailable);
    final isActiveDesktop = providesDesktop && activeDesktopId == pkg.appId;

    return Card(
      margin: const EdgeInsets.only(bottom: 10),
      child: Padding(
        padding: const EdgeInsets.all(14),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Row(
              children: [
                AppIconBadge(
                  appId: pkg.appId,
                  iconDataUrl: pkg.iconDataUrl,
                  accent: pkg.accent,
                  size: 40,
                ),
                const SizedBox(width: 12),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(
                        pkg.name,
                        style: const TextStyle(
                          fontWeight: FontWeight.w700,
                          fontSize: 15,
                        ),
                      ),
                      Text(
                        '${pkg.appId} · v${pkg.version}',
                        style: TextStyle(
                          fontSize: 12,
                          fontFamily: kMonoFontFallback.first,
                          fontFamilyFallback: kMonoFontFallback,
                        ),
                      ),
                    ],
                  ),
                ),
                if (isActiveDesktop) ...[
                  Chip(label: Text(l10n.activeDesktopBadge)),
                  const SizedBox(width: 6),
                ],
                Chip(label: Text(statusText)),
              ],
            ),
            if (pkg.description != null && pkg.description!.isNotEmpty) ...[
              const SizedBox(height: 6),
              Text(pkg.description!),
            ],
            const SizedBox(height: 8),
            OverflowBar(
              alignment: MainAxisAlignment.end,
              spacing: 8,
              children: [
                if (isReadyDesktop && !isActiveDesktop)
                  FilledButton.tonal(
                    onPressed: _busy
                        ? null
                        : () => unawaited(
                            _setDesktopBinding(pkg.appId, desktopUnitId),
                          ),
                    child: Text(l10n.useAsDesktopAction),
                  ),
                if (isReadyDesktop &&
                    isActiveDesktop &&
                    hasExplicitSpaceDesktop)
                  OutlinedButton(
                    onPressed:
                        _busy ? null : () => unawaited(_resetDesktopBinding()),
                    child: Text(l10n.resetDesktopAction),
                  ),
                if (pkg.installStatus == PackageInstallStatusDto.installed ||
                    pkg.installStatus ==
                        PackageInstallStatusDto.updateAvailable)
                  OutlinedButton(
                    onPressed: _busy ? null : () => unawaited(_uninstall(pkg)),
                    child: Text(l10n.uninstallAction),
                  ),
                if (pkg.installStatus == PackageInstallStatusDto.notInstalled)
                  FilledButton(
                    onPressed:
                        _busy ? null : () => unawaited(_installOrUpdate(pkg)),
                    child: Text(l10n.installPackageAction),
                  ),
                if (pkg.installStatus ==
                    PackageInstallStatusDto.updateAvailable)
                  FilledButton(
                    onPressed:
                        _busy ? null : () => unawaited(_installOrUpdate(pkg)),
                    child: Text(l10n.updatePackageAction),
                  ),
              ],
            ),
          ],
        ),
      ),
    );
  }

  Widget _buildDefaults(AppLocalizations l10n, ColorScheme cs) {
    if (_bindings.isEmpty) {
      return Center(
        child: Text(
          l10n.noDefaultApps,
          style: TextStyle(color: cs.onSurfaceVariant),
        ),
      );
    }
    return ListView.builder(
      itemCount: _bindings.length,
      itemBuilder: (_, i) {
        final b = _bindings[i];
        final scopeLabel = b.scope == BindingScopeDto.space
            ? l10n.openWithScopeSpace
            : l10n.openWithScopeGlobal;
        final kindLabel = _bindingMatchLabel(l10n, b.matchKind);
        final targetLabel = b.targetUnitId != null && b.targetUnitId!.isNotEmpty
            ? '${b.targetPackageId} · ${b.targetUnitId}'
            : b.targetPackageId;
        return ListTile(
          title: Text('${b.key} → $targetLabel'),
          subtitle: Text('$scopeLabel · $kindLabel'),
          trailing: OutlinedButton(
            onPressed: _busy ? null : () => unawaited(_clearBinding(b)),
            child: Text(l10n.resetAction),
          ),
        );
      },
    );
  }
}

class _NativeTerminalApp extends StatefulWidget {
  final WorkspaceController controller;
  final BigInt nodeId;
  final BigInt pid;

  const _NativeTerminalApp({
    super.key,
    required this.controller,
    required this.nodeId,
    required this.pid,
  });

  @override
  State<_NativeTerminalApp> createState() => _NativeTerminalAppState();
}

class _NativeTerminalAppState extends State<_NativeTerminalApp> {
  static final RegExp _ansiEscapeRe = RegExp(
    r'\x1B(?:\][^\x07]*\x07|\[[0-9;?]*[ -/]*[@-~])',
  );

  final TextEditingController _inputController = TextEditingController();
  final ScrollController _scrollController = ScrollController();
  final StringBuffer _outputBuffer = StringBuffer();

  BigInt? _ptyId;
  ShellPtyStatusDto _status = ShellPtyStatusDto.idle;
  int? _exitCode;
  bool _connecting = true;
  bool _busy = false;
  String? _error;

  @override
  void initState() {
    super.initState();
    unawaited(_startSession());
  }

  @override
  void dispose() {
    final activePty = _ptyId;
    _ptyId = null;
    if (activePty != null) {
      unawaited(
        widget.controller.shellPtyClose(
          widget.pid,
          activePty,
          nodeId: widget.nodeId,
        ),
      );
    }
    _inputController.dispose();
    _scrollController.dispose();
    super.dispose();
  }

  String _cleanOutput(List<int> bytes) {
    final text = utf8.decode(bytes, allowMalformed: true);
    return text.replaceAll(_ansiEscapeRe, '').replaceAll('\r', '');
  }

  void _appendOutput(List<int> bytes) {
    final cleaned = _cleanOutput(bytes);
    if (cleaned.isEmpty) return;
    _outputBuffer.write(cleaned);
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (_scrollController.hasClients) {
        _scrollController.jumpTo(_scrollController.position.maxScrollExtent);
      }
    });
  }

  Future<void> _startSession() async {
    final prevPty = _ptyId;
    _ptyId = null;
    if (prevPty != null) {
      try {
        await widget.controller.shellPtyClose(
          widget.pid,
          prevPty,
          nodeId: widget.nodeId,
        );
      } catch (_) {}
    }
    if (!mounted) return;
    setState(() {
      _outputBuffer.clear();
      _connecting = true;
      _error = null;
      _exitCode = null;
      _status = ShellPtyStatusDto.idle;
    });
    try {
      final opened = await widget.controller.shellPtyOpen(
        widget.pid,
        initialCwd: '/space',
        rows: 24,
        cols: 80,
        nodeId: widget.nodeId,
      );
      if (!mounted) {
        await widget.controller.shellPtyClose(
          widget.pid,
          opened.ptyId,
          nodeId: widget.nodeId,
        );
        return;
      }
      _ptyId = opened.ptyId;
      _appendOutput(opened.output);
      setState(() {
        _connecting = false;
        _status = opened.status;
        _exitCode = opened.exitCode;
      });
    } catch (e) {
      if (mounted) {
        setState(() {
          _connecting = false;
          _error = e.toString();
        });
      }
    }
  }

  Future<void> _runCommand() async {
    final ptyId = _ptyId;
    if (ptyId == null || _busy || _status == ShellPtyStatusDto.exited) return;
    final cmd = _inputController.text;
    _inputController.clear();
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      final res = await widget.controller.shellPtyWrite(
        widget.pid,
        ptyId,
        utf8.encode('$cmd\n'),
        nodeId: widget.nodeId,
      );
      if (!mounted) return;
      _appendOutput(res.output);
      setState(() {
        _status = res.status;
        _exitCode = res.exitCode;
      });
    } catch (e) {
      if (mounted) {
        setState(() => _error = e.toString());
      }
    } finally {
      if (mounted) {
        setState(() => _busy = false);
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    final l10n = AppLocalizations.of(context)!;
    final cs = Theme.of(context).colorScheme;
    final exited = _status == ShellPtyStatusDto.exited;
    return Padding(
      padding: const EdgeInsets.all(12),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Row(
            children: [
              Expanded(
                child: Text(
                  l10n.appNameTerminal,
                  style: const TextStyle(
                    fontWeight: FontWeight.w700,
                    fontSize: 16,
                  ),
                ),
              ),
              if (_connecting)
                Text(
                  l10n.terminalConnecting,
                  style: TextStyle(fontSize: 12, color: cs.onSurfaceVariant),
                )
              else if (exited) ...[
                Text(
                  l10n.terminalExited(_exitCode?.toString() ?? '0'),
                  style: TextStyle(fontSize: 12, color: cs.onSurfaceVariant),
                ),
                const SizedBox(width: 8),
                FilledButton.tonal(
                  onPressed: _startSession,
                  child: Text(l10n.terminalRestartAction),
                ),
              ],
            ],
          ),
          if (_error != null) ...[
            const SizedBox(height: 8),
            Text(_error!, style: TextStyle(color: cs.error, fontSize: 12.5)),
          ],
          const SizedBox(height: 8),
          Expanded(
            child: Container(
              padding: const EdgeInsets.all(12),
              decoration: BoxDecoration(
                color: cs.surfaceContainerLow,
                borderRadius: BorderRadius.circular(14),
                border: Border.all(color: cs.outlineVariant),
              ),
              child: SingleChildScrollView(
                controller: _scrollController,
                child: SelectableText(
                  _outputBuffer.toString(),
                  style: TextStyle(
                    fontSize: 12.5,
                    height: 1.4,
                    fontFamily: kMonoFontFallback.first,
                    fontFamilyFallback: kMonoFontFallback,
                  ),
                ),
              ),
            ),
          ),
          const SizedBox(height: 8),
          Row(
            children: [
              Expanded(
                child: TextField(
                  controller: _inputController,
                  enabled: !_connecting && !exited && _ptyId != null,
                  onSubmitted: (_) => unawaited(_runCommand()),
                  decoration: InputDecoration(
                    hintText: l10n.terminalPromptPlaceholder,
                    isDense: true,
                    border: const OutlineInputBorder(),
                  ),
                  style: TextStyle(
                    fontSize: 13,
                    fontFamily: kMonoFontFallback.first,
                    fontFamilyFallback: kMonoFontFallback,
                  ),
                ),
              ),
              const SizedBox(width: 8),
              FilledButton(
                onPressed: (!_connecting && !exited && !_busy && _ptyId != null)
                    ? () => unawaited(_runCommand())
                    : null,
                child: Text(l10n.terminalRunAction),
              ),
            ],
          ),
        ],
      ),
    );
  }
}

class _NativeCustomAppView extends StatelessWidget {
  final LaunchedProcessDto launched;
  final OpenTargetDto? target;

  const _NativeCustomAppView({
    super.key,
    required this.launched,
    required this.target,
  });

  @override
  Widget build(BuildContext context) {
    final l10n = AppLocalizations.of(context)!;
    final cs = Theme.of(context).colorScheme;
    return ListView(
      padding: const EdgeInsets.all(14),
      children: [
        if (target != null) ...[
          Chip(
            label: Text(
              '${target!.displayPath} (${target!.mime})',
              style: TextStyle(
                fontSize: 12,
                fontFamily: kMonoFontFallback.first,
                fontFamilyFallback: kMonoFontFallback,
              ),
            ),
          ),
          const SizedBox(height: 10),
        ],
        Text(
          l10n.mountsLabel,
          style: TextStyle(
            fontSize: 12,
            fontWeight: FontWeight.w700,
            color: cs.onSurfaceVariant,
          ),
        ),
        const SizedBox(height: 6),
        Wrap(
          spacing: 6,
          runSpacing: 6,
          children: [
            for (final m in launched.mounts)
              Chip(
                label: Text(
                  '${m.mountPoint} (${m.readonly ? l10n.readOnlyMount : l10n.writableMount})',
                  style: TextStyle(
                    fontSize: 12,
                    fontFamily: kMonoFontFallback.first,
                    fontFamilyFallback: kMonoFontFallback,
                  ),
                ),
              ),
          ],
        ),
        const SizedBox(height: 12),
        Text(
          l10n.sourceHashLabel,
          style: TextStyle(
            fontSize: 12,
            fontWeight: FontWeight.w700,
            color: cs.onSurfaceVariant,
          ),
        ),
        const SizedBox(height: 4),
        SelectableText(
          launched.treeHashHex,
          style: TextStyle(
            fontSize: 12,
            fontFamily: kMonoFontFallback.first,
            fontFamilyFallback: kMonoFontFallback,
          ),
        ),
        const SizedBox(height: 12),
        Text(
          l10n.preview,
          style: TextStyle(
            fontSize: 12,
            fontWeight: FontWeight.w700,
            color: cs.onSurfaceVariant,
          ),
        ),
        const SizedBox(height: 6),
        Container(
          padding: const EdgeInsets.all(10),
          decoration: BoxDecoration(
            color: cs.surfaceContainerLow,
            borderRadius: BorderRadius.circular(12),
          ),
          child: SelectableText(
            launched.entryHtml,
            style: TextStyle(
              fontSize: 12,
              fontFamily: kMonoFontFallback.first,
              fontFamilyFallback: kMonoFontFallback,
            ),
          ),
        ),
      ],
    );
  }
}
