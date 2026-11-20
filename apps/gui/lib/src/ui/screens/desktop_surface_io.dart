import 'dart:async';
import 'dart:convert';
import 'dart:math' as math;

import 'package:file_selector/file_selector.dart';
import 'package:flutter/material.dart';

import '../../../l10n/app_localizations.dart';
import '../../rust/api/dto.dart';
import '../../state/workspace_controller.dart';
import '../theme/app_theme.dart';
import '../widgets/workspace_primitives.dart';
import 'app_modals.dart';
import 'file_import.dart';
import 'modals.dart';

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
    _lastPackagesEventSeq = widget.controller.packagesEventSeq;
    widget.controller.addListener(_onControllerChanged);
    unawaited(_initDesktop());
  }

  @override
  void didUpdateWidget(covariant DesktopSurface oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.controller != widget.controller) {
      oldWidget.controller.removeListener(_onControllerChanged);
      widget.controller.addListener(_onControllerChanged);
      _lastPackagesEventSeq = widget.controller.packagesEventSeq;
    }
    if (oldWidget.space.spaceHex != widget.space.spaceHex ||
        oldWidget.controller != widget.controller) {
      unawaited(_closeAll());
      unawaited(_initDesktop());
    }
  }

  @override
  void dispose() {
    widget.controller.removeListener(_onControllerChanged);
    unawaited(_closeAll());
    super.dispose();
  }

  void _onControllerChanged() {
    if (!mounted) return;
    final ctrl = widget.controller;
    if (ctrl.packagesEventSeq != _lastPackagesEventSeq) {
      _lastPackagesEventSeq = ctrl.packagesEventSeq;
      unawaited(_refreshInstalledAndSyncProcs());
    }
  }

  Future<void> _closeAll() async {
    _windows.clear();
    _activePid = null;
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
    if (!mounted) return;
    setState(() {
      _loading = true;
      _error = null;
    });
    final targetSpaceHex = widget.space.spaceHex;
    try {
      final desk = await _spawnDesktopWithFallback(targetSpaceHex);
      final installed = await widget.controller.pkgListInstalled(targetSpaceHex);
      if (!mounted || widget.space.spaceHex != targetSpaceHex) {
        await widget.controller.procKill(desk.pid);
        return;
      }
      setState(() {
        _desktopProc = desk;
        _installed = installed;
        _windows.clear();
        _activePid = null;
        _loading = false;
      });
      final filesCandidates = installed.where((a) => a.appId == 'files');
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
    try {
      final installed = await widget.controller.pkgListInstalled(
        widget.space.spaceHex,
      );
      final live = await widget.controller.procList(widget.space.spaceHex);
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
      await widget.controller.procKill(pid);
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
    OpenPrefScopeDto? saveScope;
    OpenPrefMatchKindDto? saveMatchKind;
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
      savePrefScope: saveScope,
      savePrefMatchKind: saveMatchKind,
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
          uiKit: cur.uiKit,
          launchMode: cur.launchMode,
          builtIn: cur.builtIn,
          treeHashHex: cur.treeHashHex,
          entryPath: cur.entryPath,
          entryHtml: cur.entryHtml,
          mounts: updatedMounts,
          capabilities: cur.capabilities,
        );
      }
    });
  }

  String _localizedAppName(
    AppLocalizations l10n,
    String appId,
    String fallback, {
    bool builtIn = true,
  }) {
    if (!builtIn &&
        fallback.isNotEmpty &&
        fallback != 'Files' &&
        fallback != 'Text Editor' &&
        fallback != 'App Store' &&
        fallback != 'Desktop') {
      return fallback;
    }
    return switch (appId) {
      'files' => l10n.appNameFiles,
      'text-editor' => l10n.appNameTextEditor,
      'app-store' => l10n.appNameAppStore,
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

    const systemDockOrder = {'files': 0, 'text-editor': 1, 'app-store': 2};
    final visible = _installed.where((a) => a.appId != 'desktop').toList();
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
      'files' => _NativeFilesApp(
          key: ValueKey('io-files-${w.pid}'),
          controller: widget.controller,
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
      'text-editor' => _NativeTextEditorApp(
          key: ValueKey('io-editor-${w.pid}'),
          controller: widget.controller,
          pid: w.pid,
          canWrite: canWrite,
          target: w.target,
          onTargetChanged: (next) {
            if (!mounted) return;
            setState(() => w.target = next);
          },
        ),
      'app-store' => _NativeAppStoreApp(
          key: ValueKey('io-store-${w.pid}'),
          controller: widget.controller,
          spaceHex: widget.space.spaceHex,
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
  final BigInt pid;
  final bool canWrite;
  final FileImportHandler? onImportFiles;
  final void Function(String path, bool forceChooser) onOpenPath;

  const _NativeFilesApp({
    super.key,
    required this.controller,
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
    _lastEventSeq = widget.controller.spaceEventSeq;
    widget.controller.addListener(_onControllerChanged);
    unawaited(_refresh());
  }

  @override
  void dispose() {
    widget.controller.removeListener(_onControllerChanged);
    super.dispose();
  }

  void _onControllerChanged() {
    if (widget.controller.spaceEventSeq != _lastEventSeq) {
      _lastEventSeq = widget.controller.spaceEventSeq;
      unawaited(_refresh());
    }
  }

  Future<void> _refresh() async {
    try {
      final items = await widget.controller.vfsReaddir(widget.pid, _cwd);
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
    await widget.controller.vfsWrite(widget.pid, p, const []);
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
    await widget.controller.vfsRename(widget.pid, fullPath, nextPath);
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
      await widget.controller.vfsWrite(widget.pid, p, item.bytes);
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
                                onPressed: () async {
                                  await widget.controller.vfsRemove(
                                    widget.pid,
                                    full,
                                  );
                                  await _refresh();
                                },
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
  final BigInt pid;
  final bool canWrite;
  final OpenTargetDto? target;
  final void Function(OpenTargetDto target) onTargetChanged;

  const _NativeTextEditorApp({
    super.key,
    required this.controller,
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
  bool _isBinary = false;
  int _binarySize = 0;
  bool _isSyncing = false;
  String? _loadError;
  int _openSeq = 0;
  bool _showHistory = false;
  bool _saving = false;
  List<FileVersionDto> _versions = const [];
  int _lastEventSeq = 0;

  @override
  void initState() {
    super.initState();
    _lastEventSeq = widget.controller.spaceEventSeq;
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
    if (widget.controller.spaceEventSeq != _lastEventSeq) {
      _lastEventSeq = widget.controller.spaceEventSeq;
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
      final st = await widget.controller.vfsStat(widget.pid, target.path);
      final bytes = await widget.controller.vfsRead(widget.pid, target.path);
      final decoded = tryDecodeUtf8(bytes);
      final history = await widget.controller.vfsFileHistory(
        widget.pid,
        target.path,
      );
      if (!mounted || seq != _openSeq || widget.target?.path != target.path) {
        return;
      }
      setState(() {
        _isSyncing = false;
        _loadError = null;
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
    final target = widget.target;
    if (target == null) {
      final picked = await showSaveAsModal(
        context,
        suggestedName: 'untitled.txt',
      );
      if (picked == null || !mounted) return;
      setState(() => _saving = true);
      try {
        final created = await widget.controller.sysCommitSaveAs(
          callerPid: widget.pid,
          dirSubpath: picked.dirSubpath,
          fileName: picked.fileName,
          data: utf8.encode(_editor.text),
        );
        if (mounted) {
          _savedText = _editor.text;
          widget.onTargetChanged(created);
        }
      } finally {
        if (mounted) setState(() => _saving = false);
      }
      return;
    }

    if (!target.writable || _editor.text == _savedText) return;
    setState(() => _saving = true);
    try {
      await widget.controller.vfsWrite(
        widget.pid,
        target.path,
        utf8.encode(_editor.text),
      );
      await _loadTarget(target);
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
          const SizedBox(height: 10),
          Expanded(
            child: _showHistory && target != null
                ? (_versions.isEmpty
                    ? Center(child: Text(l10n.noHistoryYet))
                    : ListView.builder(
                        itemCount: _versions.length,
                        itemBuilder: (_, idx) {
                          final ord = _versions.reversed.toList();
                          final v = ord[idx];
                          final verNum = ord.length - idx;
                          return ListTile(
                            dense: true,
                            title: Text(
                              'v$verNum · #${v.versionHex.substring(0, math.min(8, v.versionHex.length))}',
                            ),
                            subtitle: Text(
                              '${l10n.bytesCount(v.totalLength.toInt())} · ${formatShortHex(v.authorUserHex)}',
                            ),
                          );
                        },
                      ))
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

class _NativeAppStoreApp extends StatefulWidget {
  final WorkspaceController controller;
  final String spaceHex;

  const _NativeAppStoreApp({
    super.key,
    required this.controller,
    required this.spaceHex,
  });

  @override
  State<_NativeAppStoreApp> createState() => _NativeAppStoreAppState();
}

class _NativeAppStoreAppState extends State<_NativeAppStoreApp> {
  List<PackageSummaryDto> _catalog = const [];
  List<OpenPrefEntryDto> _prefs = const [];
  bool _showDefaults = false;
  bool _busy = false;
  int _lastSpaceSeq = 0;
  int _lastPkgSeq = 0;

  @override
  void initState() {
    super.initState();
    _lastSpaceSeq = widget.controller.spaceEventSeq;
    _lastPkgSeq = widget.controller.packagesEventSeq;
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
    if (c.spaceEventSeq != _lastSpaceSeq || c.packagesEventSeq != _lastPkgSeq) {
      _lastSpaceSeq = c.spaceEventSeq;
      _lastPkgSeq = c.packagesEventSeq;
      unawaited(_refresh());
    }
  }

  Future<void> _refresh() async {
    try {
      final cat = await widget.controller.pkgListCatalog(widget.spaceHex);
      final pf = await widget.controller.prefsListOpenWith(widget.spaceHex);
      if (mounted) {
        setState(() {
          _catalog = cat;
          _prefs = pf;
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
        spaceHex: widget.spaceHex,
        appId: pkg.appId,
        approvedMounts: approval.mounts,
        approvedCapabilities: approval.capabilities,
        installedAtMs: DateTime.now().millisecondsSinceEpoch,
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
      await widget.controller.pkgUninstall(widget.spaceHex, pkg.appId);
      await _refresh();
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _clearPref(OpenPrefEntryDto pref) async {
    if (_busy) return;
    setState(() => _busy = true);
    try {
      await widget.controller.prefsClearOpenWith(
        spaceHex: widget.spaceHex,
        scope: pref.scope,
        matchKind: pref.matchKind,
        key: pref.key,
      );
      await _refresh();
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final l10n = AppLocalizations.of(context)!;
    final cs = Theme.of(context).colorScheme;
    final spacePkgs =
        _catalog.where((p) => p.sourcePath.startsWith('/space')).toList();
    final sysPkgs =
        _catalog.where((p) => !p.sourcePath.startsWith('/space')).toList();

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
                        for (final p in spacePkgs) _buildPkgCard(l10n, p),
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
                      for (final p in sysPkgs) _buildPkgCard(l10n, p),
                    ],
                  ),
          ),
        ],
      ),
    );
  }

  Widget _buildPkgCard(AppLocalizations l10n, PackageSummaryDto pkg) {
    final statusText = localizePackageInstallStatus(l10n, pkg.installStatus);
    return Card(
      margin: const EdgeInsets.only(bottom: 10),
      child: Padding(
        padding: const EdgeInsets.all(14),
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
                if (pkg.installStatus == PackageInstallStatusDto.installed ||
                    pkg.installStatus ==
                        PackageInstallStatusDto.updateAvailable)
                  OutlinedButton(
                    onPressed: _busy ? null : () => unawaited(_uninstall(pkg)),
                    child: Text(
                      pkg.overridesBuiltIn
                          ? l10n.restoreBuiltInAction
                          : l10n.uninstallAction,
                    ),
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
    if (_prefs.isEmpty) {
      return Center(
        child: Text(
          l10n.noDefaultApps,
          style: TextStyle(color: cs.onSurfaceVariant),
        ),
      );
    }
    return ListView.builder(
      itemCount: _prefs.length,
      itemBuilder: (_, i) {
        final p = _prefs[i];
        final scopeLabel = p.scope == OpenPrefScopeDto.space
            ? l10n.openWithScopeSpace
            : l10n.openWithScopeGlobal;
        return ListTile(
          title: Text('${p.key} → ${p.appId}'),
          subtitle: Text(scopeLabel),
          trailing: OutlinedButton(
            onPressed: _busy ? null : () => unawaited(_clearPref(p)),
            child: Text(l10n.resetAction),
          ),
        );
      },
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
