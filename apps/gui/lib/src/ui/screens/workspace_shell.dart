import 'dart:async';
import 'dart:math' as math;

import 'package:desktop_drop/desktop_drop.dart';
import 'package:file_selector/file_selector.dart';
import 'package:flutter/foundation.dart' show defaultTargetPlatform;
import 'package:flutter/material.dart';

import '../../../l10n/app_localizations.dart';
import '../../rust/api/dto.dart';
import '../../state/workspace_controller.dart';
import '../theme/app_theme.dart';
import '../widgets/workspace_primitives.dart';
import 'modals.dart';

class ImportedFilePayload {
  final String name;
  final List<int> bytes;

  const ImportedFilePayload({
    required this.name,
    required this.bytes,
  });
}

typedef FileImportHandler = Future<List<ImportedFilePayload>> Function();

class WorkspaceShell extends StatefulWidget {
  final WorkspaceController controller;
  final FileImportHandler? onImportFiles;

  const WorkspaceShell({
    super.key,
    required this.controller,
    this.onImportFiles,
  });

  @override
  State<WorkspaceShell> createState() => _WorkspaceShellState();
}

class _WorkspaceShellState extends State<WorkspaceShell> {
  final TextEditingController _editorController = TextEditingController();
  bool _dragHover = false;
  String? _loadedFileKey;
  String? _loadedResourceIdentity;
  int _loadedReloadGeneration = 0;
  String? _cachedFileText;

  @override
  void initState() {
    super.initState();
    widget.controller.addListener(_onControllerChanged);
    _editorController.addListener(_onEditorTextChanged);
    _syncEditorFromController();
  }

  @override
  void didUpdateWidget(covariant WorkspaceShell oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.controller != widget.controller) {
      oldWidget.controller.removeListener(_onControllerChanged);
      widget.controller.addListener(_onControllerChanged);
      _loadedFileKey = null;
      _loadedResourceIdentity = null;
      _loadedReloadGeneration = 0;
      _cachedFileText = null;
      _syncEditorFromController();
    }
  }

  @override
  void dispose() {
    widget.controller.removeListener(_onControllerChanged);
    _editorController.removeListener(_onEditorTextChanged);
    _editorController.dispose();
    super.dispose();
  }

  void _onControllerChanged() {
    _syncEditorFromController();
  }

  void _onEditorTextChanged() {
    widget.controller.setHasUnsavedEdits(_hasUnsavedEdits);
  }

  void _syncEditorFromController() {
    final file = widget.controller.openedFile;
    if (file == null) {
      if (_loadedFileKey != null || _cachedFileText != null) {
        _loadedFileKey = null;
        _loadedResourceIdentity = null;
        _loadedReloadGeneration = 0;
        _cachedFileText = null;
        _editorController.clear();
        widget.controller.setHasUnsavedEdits(false);
      }
      return;
    }
    final nextKey = '${file.domainHex}:${file.resourceHex}@${file.versionHex}';
    final nextIdentity = '${file.domainHex}:${file.resourceHex}';
    final nextReloadGen = widget.controller.reloadGeneration;
    if (_loadedFileKey == nextKey && _loadedReloadGeneration == nextReloadGen) {
      return;
    }
    final previousCached = _cachedFileText;
    final nextText = tryDecodeUtf8(file.bytes);
    final sameResourceWithoutReload =
        _loadedResourceIdentity == nextIdentity &&
        _loadedReloadGeneration == nextReloadGen;
    final userHasNewerLiveEdits =
        sameResourceWithoutReload &&
        previousCached != null &&
        _editorController.text != previousCached &&
        _editorController.text != nextText;
    _loadedFileKey = nextKey;
    _loadedResourceIdentity = nextIdentity;
    _loadedReloadGeneration = nextReloadGen;
    _cachedFileText = nextText;
    if (!userHasNewerLiveEdits) {
      if (nextText != null) {
        if (_editorController.text != nextText) {
          _editorController.value = TextEditingValue(
            text: nextText,
            selection: TextSelection.collapsed(offset: nextText.length),
          );
        }
      } else {
        _editorController.clear();
      }
    }
    widget.controller.setHasUnsavedEdits(_hasUnsavedEdits);
  }

  Map<String, int> _duplicateNameCounts(List<DirectoryEntryDto> entries) {
    final counts = <String, int>{};
    for (final entry in entries) {
      counts[entry.name] = (counts[entry.name] ?? 0) + 1;
    }
    return counts;
  }

  String _entryShortTag(DirectoryEntryDto entry) {
    final hex = entry.entryHex;
    return '#${hex.substring(0, math.min(6, hex.length))}';
  }

  String _entryDisplayName(
    DirectoryEntryDto entry,
    Map<String, int> nameCounts,
  ) {
    if ((nameCounts[entry.name] ?? 0) > 1) {
      return '${entry.name} (${_entryShortTag(entry)})';
    }
    return entry.name;
  }

  bool get _isTouchPlatform =>
      defaultTargetPlatform == TargetPlatform.iOS ||
      defaultTargetPlatform == TargetPlatform.android;

  bool get _hasUnsavedEdits {
    final ctrl = widget.controller;
    final entry = ctrl.selectedEntry;
    final saved = _cachedFileText;
    if (!ctrl.canEditSelectedSpace ||
        entry == null ||
        entry.kind != EntryKindDto.file ||
        ctrl.openedFile == null ||
        saved == null) {
      return false;
    }
    return _editorController.text != saved;
  }

  Future<bool> _confirmDiscardUnsavedEditsIfNeeded() async {
    if (!_hasUnsavedEdits) {
      return true;
    }
    final l10n = AppLocalizations.of(context)!;
    final name = widget.controller.selectedEntry?.name ?? '';
    return showConfirmDialog(
      context,
      title: l10n.discardChangesTitle,
      message: l10n.discardChangesBody(name),
      confirmLabel: l10n.discard,
      destructive: true,
    );
  }

  Future<bool> _confirmOverwriteIfNeeded(String fileName) async {
    final trimmed = fileName.trim();
    final exists = widget.controller.entries.any(
      (e) => e.name == trimmed && e.kind == EntryKindDto.file,
    );
    if (!exists) {
      return true;
    }
    final l10n = AppLocalizations.of(context)!;
    return showConfirmDialog(
      context,
      title: l10n.overwriteFileTitle(trimmed),
      message: l10n.overwriteFileBody,
      confirmLabel: l10n.replace,
      destructive: true,
    );
  }

  Future<void> _confirmDeleteEntry(DirectoryEntryDto entry) async {
    final l10n = AppLocalizations.of(context)!;
    final isDir = entry.kind == EntryKindDto.directory;
    final displayName = _entryDisplayName(
      entry,
      _duplicateNameCounts(widget.controller.entries),
    );
    final confirmed = await showConfirmDialog(
      context,
      title: isDir
          ? l10n.deleteFolderTitle(displayName)
          : l10n.deleteFileTitle(displayName),
      message: isDir ? l10n.deleteFolderBody : l10n.deleteFileBody,
      confirmLabel: l10n.delete,
      destructive: true,
      icon: Icons.delete_outline_rounded,
    );
    if (confirmed && mounted) {
      await widget.controller.removeEntry(entry);
    }
  }

  Future<void> _promptNewSpace() async {
    final l10n = AppLocalizations.of(context)!;
    final name = await showNamePromptDialog(
      context,
      title: l10n.newSpace,
      placeholder: l10n.namePlaceholder,
      confirmLabel: l10n.create,
    );
    if (name == null || !mounted) {
      return;
    }
    await widget.controller.createSpace(name);
  }

  Future<void> _openJoinSpace() async {
    await showJoinSpaceModal(context, widget.controller);
  }

  Future<void> _promptNewFolder() async {
    final l10n = AppLocalizations.of(context)!;
    final name = await showNamePromptDialog(
      context,
      title: l10n.newFolder,
      placeholder: l10n.namePlaceholder,
      confirmLabel: l10n.create,
    );
    if (name != null && mounted) {
      await widget.controller.createFolder(name);
    }
  }

  Future<void> _promptNewFile() async {
    if (!await _confirmDiscardUnsavedEditsIfNeeded() || !mounted) {
      return;
    }
    final l10n = AppLocalizations.of(context)!;
    final name = await showNamePromptDialog(
      context,
      title: l10n.newFile,
      placeholder: l10n.fileNamePlaceholder,
      confirmLabel: l10n.create,
    );
    if (name == null || !mounted) {
      return;
    }
    if (!await _confirmOverwriteIfNeeded(name) || !mounted) {
      return;
    }
    await widget.controller.createFile(name, const []);
  }

  Future<void> _promptRename(DirectoryEntryDto entry) async {
    final l10n = AppLocalizations.of(context)!;
    final displayName = _entryDisplayName(
      entry,
      _duplicateNameCounts(widget.controller.entries),
    );
    final newName = await showNamePromptDialog(
      context,
      title: displayName == entry.name ? l10n.rename : '${l10n.rename}: $displayName',
      placeholder: l10n.namePlaceholder,
      confirmLabel: l10n.save,
      initialValue: entry.name,
    );
    if (newName != null && mounted) {
      await widget.controller.renameEntry(entry, newName);
    }
  }

  Future<void> _importFiles() async {
    final custom = widget.onImportFiles;
    final batch = <({String name, List<int> bytes})>[];
    if (custom != null) {
      final items = await custom();
      for (final item in items) {
        if (!mounted || !await _confirmOverwriteIfNeeded(item.name)) {
          continue;
        }
        batch.add((name: item.name, bytes: item.bytes));
      }
    } else {
      final files = await openFiles();
      for (final file in files) {
        if (!mounted || !await _confirmOverwriteIfNeeded(file.name)) {
          continue;
        }
        final bytes = await file.readAsBytes();
        batch.add((name: file.name, bytes: bytes));
      }
    }
    if (batch.isNotEmpty &&
        mounted &&
        await _confirmDiscardUnsavedEditsIfNeeded() &&
        mounted) {
      await widget.controller.importFilesBatch(batch);
    }
  }

  Future<void> _selectSpace(SpaceSummaryDto space) async {
    if (widget.controller.selectedSpace?.spaceHex == space.spaceHex) {
      return;
    }
    if (!await _confirmDiscardUnsavedEditsIfNeeded() || !mounted) {
      return;
    }
    await widget.controller.selectSpace(space);
  }

  Future<void> _openEntry(DirectoryEntryDto entry) async {
    if (entry.kind == EntryKindDto.unknown) {
      return;
    }
    if (entry.kind == EntryKindDto.file &&
        widget.controller.selectedEntry?.entryHex == entry.entryHex) {
      return;
    }
    if (!await _confirmDiscardUnsavedEditsIfNeeded() || !mounted) {
      return;
    }
    await widget.controller.openEntry(entry);
  }

  Future<void> _navigateBreadcrumbWithCheck(int depth) async {
    if (!await _confirmDiscardUnsavedEditsIfNeeded() || !mounted) {
      return;
    }
    await widget.controller.navigateBreadcrumb(depth);
  }

  Future<void> _closeInspectorWithCheck() async {
    if (!await _confirmDiscardUnsavedEditsIfNeeded() || !mounted) {
      return;
    }
    widget.controller.closeOpenedEntry();
  }

  Future<void> _exitSpaceOnCompactWithCheck() async {
    if (!await _confirmDiscardUnsavedEditsIfNeeded() || !mounted) {
      return;
    }
    widget.controller.clearSelectedSpace();
  }

  @override
  Widget build(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    final l10n = AppLocalizations.of(context)!;
    final ctrl = widget.controller;

    return LayoutBuilder(
      builder: (context, constraints) {
        final width = constraints.maxWidth;
        final bool isCompact = width < 640;
        final bool isExpanded = width >= 1024;
        final double sidebarWidth = width >= 1200 ? 256 : (isExpanded ? 236 : 244);
        final double dirWidth = width >= 1200 ? 312 : 276;

        if (!isCompact &&
            ctrl.selectedSpace == null &&
            ctrl.spaces.isNotEmpty &&
            !ctrl.desktopAutoSelectedOnce) {
          ctrl.desktopAutoSelectedOnce = true;
          WidgetsBinding.instance.addPostFrameCallback((_) {
            if (mounted &&
                ctrl.selectedSpace == null &&
                ctrl.spaces.isNotEmpty) {
              Router.neglect(
                context,
                () => unawaited(ctrl.selectSpace(ctrl.spaces.first)),
              );
            }
          });
        }

        Widget body;
        if (isExpanded) {
          body = KeyedSubtree(
            key: const ValueKey('layout_expanded'),
            child: Row(
              children: [
                SizedBox(
                  width: sidebarWidth,
                  child: _buildDesktopSidebar(context),
                ),
                const SizedBox(width: 12),
                if (ctrl.selectedSpace == null)
                  Expanded(child: _buildEmptyWorkspaceStage(context))
                else ...[
                  SizedBox(
                    width: dirWidth,
                    child: Material(
                      color: cs.surface,
                      borderRadius: BorderRadius.circular(24),
                      clipBehavior: Clip.antiAlias,
                      child: _buildDirectoryPane(
                        context,
                        isCompact: false,
                        showSpacesBack: false,
                      ),
                    ),
                  ),
                  const SizedBox(width: 12),
                  Expanded(
                    child: Material(
                      color: cs.surface,
                      borderRadius: BorderRadius.circular(24),
                      clipBehavior: Clip.antiAlias,
                      child: _buildInspectorPane(
                        context,
                        isCompact: false,
                        showBackButton: false,
                        onBack: () {},
                      ),
                    ),
                  ),
                ],
              ],
            ),
          );
        } else if (!isCompact) {
          body = KeyedSubtree(
            key: const ValueKey('layout_medium'),
            child: Row(
              children: [
                SizedBox(
                  width: sidebarWidth,
                  child: _buildDesktopSidebar(context),
                ),
                const SizedBox(width: 12),
                if (ctrl.selectedSpace == null)
                  Expanded(child: _buildEmptyWorkspaceStage(context))
                else
                  Expanded(
                    child: Material(
                      color: cs.surface,
                      borderRadius: BorderRadius.circular(24),
                      clipBehavior: Clip.antiAlias,
                      child: Navigator(
                        key: const ValueKey('medium_navigator'),
                        onDidRemovePage: (page) {
                          final key = page.key;
                          if (key is ValueKey<String> &&
                              key.value.startsWith('medium_file_') &&
                              ctrl.selectedEntry != null) {
                            ctrl.closeOpenedEntry();
                          }
                        },
                        pages: [
                          MaterialPage<void>(
                            key: ValueKey(
                              'medium_dir_${ctrl.selectedSpace!.spaceHex}',
                            ),
                            child: Material(
                              color: cs.surface,
                              child: _buildDirectoryPane(
                                context,
                                isCompact: false,
                                showSpacesBack: false,
                              ),
                            ),
                          ),
                          if (ctrl.selectedEntry != null)
                            MaterialPage<void>(
                              key: ValueKey(
                                'medium_file_${ctrl.selectedEntry!.entryHex}',
                              ),
                              child: PopScope(
                                canPop: !_hasUnsavedEdits,
                                onPopInvokedWithResult: (didPop, _) {
                                  if (!didPop) {
                                    unawaited(_closeInspectorWithCheck());
                                  }
                                },
                                child: Material(
                                  color: cs.surface,
                                  child: _buildInspectorPane(
                                    context,
                                    isCompact: false,
                                    showBackButton: true,
                                    onBack: _closeInspectorWithCheck,
                                  ),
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
        } else {
          body = KeyedSubtree(
            key: const ValueKey('layout_compact'),
            child: Navigator(
              key: const ValueKey('compact_navigator'),
              onDidRemovePage: (page) {
                final key = page.key;
                if (key is ValueKey<String>) {
                  if (key.value.startsWith('compact_file_') &&
                      ctrl.selectedEntry != null) {
                    ctrl.closeOpenedEntry();
                  } else if (key.value.startsWith('compact_space_') &&
                      ctrl.selectedSpace != null) {
                    ctrl.clearSelectedSpace();
                  }
                }
              },
              pages: [
                MaterialPage<void>(
                  key: const ValueKey('compact_spaces_page'),
                  child: _buildMobileSpacesHome(context),
                ),
                if (ctrl.selectedSpace != null)
                  MaterialPage<void>(
                    key: ValueKey(
                      'compact_space_${ctrl.selectedSpace!.spaceHex}',
                    ),
                    child: PopScope(
                      canPop: ctrl.breadcrumbs.isEmpty && !_hasUnsavedEdits,
                      onPopInvokedWithResult: (didPop, _) {
                        if (!didPop) {
                          if (ctrl.breadcrumbs.isNotEmpty) {
                            unawaited(
                              _navigateBreadcrumbWithCheck(
                                ctrl.breadcrumbs.length - 1,
                              ),
                            );
                          } else {
                            unawaited(_exitSpaceOnCompactWithCheck());
                          }
                        }
                      },
                      child: Material(
                        color: cs.surface,
                        child: _buildDirectoryPane(
                          context,
                          isCompact: true,
                          showSpacesBack: true,
                        ),
                      ),
                    ),
                  ),
                if (ctrl.selectedSpace != null && ctrl.selectedEntry != null)
                  MaterialPage<void>(
                    key: ValueKey(
                      'compact_file_${ctrl.selectedEntry!.entryHex}',
                    ),
                    child: PopScope(
                      canPop: !_hasUnsavedEdits,
                      onPopInvokedWithResult: (didPop, _) {
                        if (!didPop) {
                          unawaited(_closeInspectorWithCheck());
                        }
                      },
                      child: Material(
                        color: cs.surface,
                        child: _buildInspectorPane(
                          context,
                          isCompact: true,
                          showBackButton: true,
                          onBack: _closeInspectorWithCheck,
                        ),
                      ),
                    ),
                  ),
              ],
            ),
          );
        }

        return Scaffold(
          backgroundColor: isCompact ? cs.surface : cs.surfaceContainer,
          body: SafeArea(
            child: Padding(
              padding:
                  isCompact ? EdgeInsets.zero : const EdgeInsets.all(12),
              child: Column(
                children: [
                  if (ctrl.hasError &&
                      (ModalRoute.of(context)?.isCurrent ?? true))
                    Padding(
                      padding: EdgeInsets.only(
                        bottom: isCompact ? 0 : 10,
                      ),
                      child: Material(
                        color: cs.errorContainer,
                        borderRadius: isCompact
                            ? BorderRadius.zero
                            : BorderRadius.circular(14),
                        child: Padding(
                          padding: const EdgeInsets.symmetric(
                            horizontal: 14,
                            vertical: 8,
                          ),
                          child: Row(
                            children: [
                              Expanded(
                                child: Text(
                                  localizeClientError(
                                    l10n,
                                    ctrl.errorCode,
                                    ctrl.errorDetail,
                                  ),
                                  maxLines: 2,
                                  overflow: TextOverflow.ellipsis,
                                  style: TextStyle(
                                    color: cs.onErrorContainer,
                                    fontSize: 12.5,
                                  ),
                                ),
                              ),
                              IconButton(
                                onPressed: ctrl.clearError,
                                tooltip: l10n.close,
                                icon: Icon(
                                  Icons.close_rounded,
                                  color: cs.onErrorContainer,
                                ),
                              ),
                            ],
                          ),
                        ),
                      ),
                    ),
                  Expanded(child: body),
                ],
              ),
            ),
          ),
        );
      },
    );
  }

  Widget _buildDesktopSidebar(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    final l10n = AppLocalizations.of(context)!;
    final ctrl = widget.controller;
    final userHex = ctrl.status?.userHex;

    return Container(
      color: cs.surfaceContainer,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          PaneHeaderBar(
            showDivider: false,
            padding: const EdgeInsets.symmetric(horizontal: 8),
            child: Row(
              children: [
                const BrandLogo(
                  key: ValueKey('sidebar_brand_logo'),
                  size: 28,
                ),
                const SizedBox(width: 10),
                Expanded(
                  child: Text(
                    l10n.appTitle,
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                    style: TextStyle(
                      color: cs.onSurface,
                      fontSize: 17,
                      fontWeight: FontWeight.w700,
                      letterSpacing: -0.2,
                    ),
                  ),
                ),
                SyncBreathDot(
                  active: ctrl.busy || ctrl.syncingPulse,
                  online: ctrl.nodeId != null,
                ),
              ],
            ),
          ),
          Expanded(
            child: ctrl.spaces.isEmpty
                ? const SizedBox.shrink()
                : Column(
                    crossAxisAlignment: CrossAxisAlignment.stretch,
                    children: [
                      Padding(
                        padding: const EdgeInsets.fromLTRB(12, 8, 4, 6),
                        child: Row(
                          children: [
                            Expanded(
                              child: Text(
                                l10n.spaces,
                                maxLines: 1,
                                overflow: TextOverflow.ellipsis,
                                style: TextStyle(
                                  color: cs.onSurfaceVariant,
                                  fontSize: 12,
                                  fontWeight: FontWeight.w600,
                                ),
                              ),
                            ),
                            IconButton(
                              key: const ValueKey('desktop_join_space_button'),
                              onPressed: ctrl.busy ? null : _openJoinSpace,
                              tooltip: l10n.joinSpace,
                              icon: const Icon(Icons.group_add_outlined),
                            ),
                            const SizedBox(width: 4),
                            IconButton.filledTonal(
                              key: const ValueKey('desktop_new_space_button'),
                              onPressed: ctrl.busy ? null : _promptNewSpace,
                              tooltip: l10n.newSpace,
                              icon: const Icon(Icons.add_rounded),
                            ),
                          ],
                        ),
                      ),
                      Expanded(
                        child: ListView.separated(
                          padding: const EdgeInsets.symmetric(
                            horizontal: 4,
                            vertical: 2,
                          ),
                          itemCount: ctrl.spaces.length,
                          separatorBuilder: (_, _) =>
                              const SizedBox(height: 4),
                          itemBuilder: (context, index) {
                            final space = ctrl.spaces[index];
                            final selected =
                                ctrl.selectedSpace?.spaceHex == space.spaceHex;
                            return _SpaceNavItem(
                              space: space,
                              selected: selected,
                              roleLabel: localizeRole(l10n, space.role),
                              onTap: () => _selectSpace(space),
                            );
                          },
                        ),
                      ),
                    ],
                  ),
          ),
          Padding(
            padding: const EdgeInsets.fromLTRB(4, 8, 4, 2),
            child: Container(
              padding: const EdgeInsets.all(12),
              decoration: BoxDecoration(
                color: cs.surfaceContainerHigh,
                borderRadius: BorderRadius.circular(20),
              ),
              child: Column(
                mainAxisSize: MainAxisSize.min,
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  if (userHex != null) ...[
                    IdentityKeyChip(
                      key: const ValueKey('desktop_identity_key_chip'),
                      userHex: userHex,
                      compact: false,
                      filled: true,
                    ),
                    const SizedBox(height: 10),
                  ],
                  Row(
                    children: [
                      Expanded(
                        child: FilledButton.tonalIcon(
                          key: const ValueKey('desktop_pairing_button'),
                          style: FilledButton.styleFrom(
                            minimumSize: const Size(0, 36),
                            padding:
                                const EdgeInsets.symmetric(horizontal: 10),
                            shape: const StadiumBorder(),
                          ),
                          onPressed: () => showPairingModal(context, ctrl),
                          icon: const Icon(Icons.devices_rounded, size: 16),
                          label: Text(
                            ctrl.pendingPairingsCount > 0
                                ? l10n.pairingWithCount(
                                    ctrl.pendingPairingsCount,
                                  )
                                : l10n.pairing,
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                          ),
                        ),
                      ),
                      const SizedBox(width: 6),
                      IconButton.filledTonal(
                        key: const ValueKey('desktop_sync_button'),
                        onPressed: ctrl.busy ? null : ctrl.triggerSync,
                        tooltip: l10n.syncNow,
                        icon: const Icon(Icons.sync_rounded),
                      ),
                    ],
                  ),
                ],
              ),
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildMobileSpacesHome(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    final l10n = AppLocalizations.of(context)!;
    final ctrl = widget.controller;
    final userHex = ctrl.status?.userHex;

    return ColoredBox(
      color: cs.surface,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          PaneHeaderBar(
            showDivider: true,
            padding: const EdgeInsets.symmetric(horizontal: 14),
            child: Row(
              children: [
                const BrandLogo(
                  key: ValueKey('mobile_brand_logo'),
                  size: 26,
                ),
                const SizedBox(width: 8),
                Expanded(
                  child: Text(
                    l10n.appTitle,
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                    style: TextStyle(
                      color: cs.onSurface,
                      fontSize: 17,
                      fontWeight: FontWeight.w700,
                      letterSpacing: -0.2,
                    ),
                  ),
                ),
                SyncBreathDot(
                  active: ctrl.busy || ctrl.syncingPulse,
                  online: ctrl.nodeId != null,
                ),
                const SizedBox(width: 8),
                Badge.count(
                  isLabelVisible: ctrl.pendingPairingsCount > 0,
                  count: ctrl.pendingPairingsCount,
                  child: IconButton.filledTonal(
                    key: const ValueKey('mobile_pairing_button'),
                    onPressed: () => showPairingModal(context, ctrl),
                    tooltip: l10n.pairing,
                    icon: const Icon(Icons.devices_rounded),
                  ),
                ),
                const SizedBox(width: 6),
                IconButton.filledTonal(
                  key: const ValueKey('mobile_sync_button'),
                  onPressed: ctrl.busy ? null : ctrl.triggerSync,
                  tooltip: l10n.syncNow,
                  icon: const Icon(Icons.sync_rounded),
                ),
              ],
            ),
          ),
          if (userHex != null)
            Padding(
              padding: const EdgeInsets.fromLTRB(16, 10, 16, 0),
              child: IdentityKeyChip(
                key: const ValueKey('mobile_identity_key_chip'),
                userHex: userHex,
                compact: true,
                filled: true,
              ),
            ),
          Expanded(
            child: ctrl.spaces.isEmpty
                ? Center(
                    child: Padding(
                      padding: const EdgeInsets.all(24),
                      child: Column(
                        mainAxisSize: MainAxisSize.min,
                        children: [
                          Container(
                            width: 68,
                            height: 68,
                            decoration: BoxDecoration(
                              color: cs.primaryContainer.withValues(alpha: 0.28),
                              borderRadius: BorderRadius.circular(22),
                            ),
                            alignment: Alignment.center,
                            child: const BrandLogo(size: 42),
                          ),
                          const SizedBox(height: 16),
                          Text(
                            l10n.noSpaces,
                            style: TextStyle(
                              color: cs.onSurface,
                              fontSize: 18,
                              fontWeight: FontWeight.w600,
                            ),
                          ),
                          const SizedBox(height: 20),
                          Wrap(
                            spacing: 10,
                            runSpacing: 10,
                            alignment: WrapAlignment.center,
                            children: [
                              FilledButton.icon(
                                key: const ValueKey(
                                  'mobile_empty_new_space_button',
                                ),
                                onPressed: ctrl.busy ? null : _promptNewSpace,
                                icon: const Icon(Icons.add_rounded, size: 18),
                                label: Text(l10n.newSpace),
                              ),
                              FilledButton.tonalIcon(
                                key: const ValueKey(
                                  'mobile_empty_join_space_button',
                                ),
                                onPressed: ctrl.busy ? null : _openJoinSpace,
                                icon: const Icon(
                                  Icons.group_add_rounded,
                                  size: 18,
                                ),
                                label: Text(l10n.joinSpace),
                              ),
                            ],
                          ),
                        ],
                      ),
                    ),
                  )
                : ListView.separated(
                    padding: const EdgeInsets.fromLTRB(16, 14, 16, 14),
                    itemCount: ctrl.spaces.length,
                    separatorBuilder: (_, _) => const SizedBox(height: 10),
                    itemBuilder: (context, index) {
                      final space = ctrl.spaces[index];
                      return _MobileSpaceCard(
                        space: space,
                        roleLabel: localizeRole(l10n, space.role),
                        memberCountLabel:
                            l10n.memberCount(space.memberCount.toInt()),
                        onTap: () => _selectSpace(space),
                      );
                    },
                  ),
          ),
          if (ctrl.spaces.isNotEmpty)
            Container(
              padding: const EdgeInsets.fromLTRB(16, 10, 16, 12),
              decoration: BoxDecoration(
                color: cs.surfaceContainerLow,
                border: Border(
                  top: BorderSide(
                    color: cs.outlineVariant.withValues(alpha: 0.4),
                    width: 1,
                  ),
                ),
              ),
              child: Row(
                children: [
                  Expanded(
                    child: FilledButton.icon(
                      key: const ValueKey('mobile_bar_new_space_button'),
                      style: FilledButton.styleFrom(
                        minimumSize: const Size(0, 44),
                      ),
                      onPressed: ctrl.busy ? null : _promptNewSpace,
                      icon: const Icon(Icons.add_rounded, size: 18),
                      label: Text(l10n.newSpace),
                    ),
                  ),
                  const SizedBox(width: 10),
                  Expanded(
                    child: FilledButton.tonalIcon(
                      key: const ValueKey('mobile_bar_join_space_button'),
                      style: FilledButton.styleFrom(
                        minimumSize: const Size(0, 44),
                      ),
                      onPressed: ctrl.busy ? null : _openJoinSpace,
                      icon: const Icon(Icons.group_add_rounded, size: 18),
                      label: Text(l10n.joinSpace),
                    ),
                  ),
                ],
              ),
            ),
        ],
      ),
    );
  }

  Widget _buildEmptyWorkspaceStage(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    final l10n = AppLocalizations.of(context)!;
    final ctrl = widget.controller;

    return Material(
      color: cs.surface,
      borderRadius: BorderRadius.circular(24),
      clipBehavior: Clip.antiAlias,
      child: Column(
        children: [
          const PaneHeaderBar(child: SizedBox.shrink()),
          Expanded(
            child: Center(
              child: ConstrainedBox(
                constraints: const BoxConstraints(maxWidth: 380),
                child: Padding(
                  padding: const EdgeInsets.all(24),
                  child: Column(
                    mainAxisSize: MainAxisSize.min,
                    children: [
                      Container(
                        width: 72,
                        height: 72,
                        decoration: BoxDecoration(
                          color: cs.primaryContainer.withValues(alpha: 0.28),
                          borderRadius: BorderRadius.circular(22),
                        ),
                        alignment: Alignment.center,
                        child: const BrandLogo(
                          key: ValueKey('empty_stage_brand_logo'),
                          size: 46,
                        ),
                      ),
                      const SizedBox(height: 18),
                      Text(
                        ctrl.spaces.isEmpty ? l10n.noSpaces : l10n.spaces,
                        style: TextStyle(
                          color: cs.onSurface,
                          fontSize: 18,
                          fontWeight: FontWeight.w600,
                        ),
                      ),
                      const SizedBox(height: 20),
                      Wrap(
                        spacing: 10,
                        runSpacing: 10,
                        alignment: WrapAlignment.center,
                        children: [
                          FilledButton.icon(
                            key: const ValueKey('empty_stage_new_space_button'),
                            onPressed: ctrl.busy ? null : _promptNewSpace,
                            icon: const Icon(Icons.add_rounded, size: 18),
                            label: Text(l10n.newSpace),
                          ),
                          FilledButton.tonalIcon(
                            key: const ValueKey('empty_stage_join_space_button'),
                            onPressed: ctrl.busy ? null : _openJoinSpace,
                            icon:
                                const Icon(Icons.group_add_rounded, size: 18),
                            label: Text(l10n.joinSpace),
                          ),
                        ],
                      ),
                    ],
                  ),
                ),
              ),
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildDirectoryPane(
    BuildContext context, {
    required bool isCompact,
    required bool showSpacesBack,
  }) {
    final cs = Theme.of(context).colorScheme;
    final l10n = AppLocalizations.of(context)!;
    final ctrl = widget.controller;
    final space = ctrl.selectedSpace;
    final canEdit = ctrl.canEditSelectedSpace;
    final nameCounts = _duplicateNameCounts(ctrl.entries);
    final touchFriendly = isCompact || _isTouchPlatform;
    final membersTooltip =
        ctrl.canInviteToSelectedSpace ? l10n.membersAndInvite : l10n.members;

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        PaneHeaderBar(
          padding: EdgeInsets.symmetric(horizontal: isCompact ? 10 : 16),
          child: Row(
            children: [
              if (showSpacesBack) ...[
                TextButton.icon(
                  key: const ValueKey('compact_back_to_spaces'),
                  style: TextButton.styleFrom(
                    minimumSize: const Size(0, 36),
                    padding: const EdgeInsets.symmetric(horizontal: 8),
                  ),
                  onPressed: _exitSpaceOnCompactWithCheck,
                  icon: const Icon(Icons.arrow_back_rounded, size: 17),
                  label: Text(l10n.spaces),
                ),
                const SizedBox(width: 4),
              ],
              Expanded(
                child: Text(
                  space?.name ?? l10n.spaces,
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: TextStyle(
                    color: cs.onSurface,
                    fontSize: 16,
                    fontWeight: FontWeight.w700,
                  ),
                ),
              ),
              if (isCompact) ...[
                const SizedBox(width: 4),
                IconButton(
                  onPressed: ctrl.busy ? null : ctrl.triggerSync,
                  tooltip: l10n.syncNow,
                  icon: const Icon(Icons.sync_rounded),
                ),
              ] else if (space != null) ...[
                const SizedBox(width: 6),
                if (canEdit) ...[
                  IconButton(
                    key: const ValueKey('desktop_new_file_button'),
                    onPressed: ctrl.busy ? null : _promptNewFile,
                    tooltip: l10n.newFile,
                    icon: const Icon(Icons.note_add_outlined),
                  ),
                  IconButton(
                    key: const ValueKey('desktop_new_folder_button'),
                    onPressed: ctrl.busy ? null : _promptNewFolder,
                    tooltip: l10n.newFolder,
                    icon: const Icon(Icons.create_new_folder_outlined),
                  ),
                  IconButton(
                    key: const ValueKey('desktop_import_file_button'),
                    onPressed: ctrl.busy ? null : _importFiles,
                    tooltip: l10n.importFile,
                    icon: const Icon(Icons.upload_file_outlined),
                  ),
                ],
                IconButton(
                  key: const ValueKey('desktop_space_members_button'),
                  onPressed: () => showSpaceMembersModal(context, ctrl),
                  tooltip: membersTooltip,
                  icon: const Icon(Icons.group_outlined),
                ),
              ],
            ],
          ),
        ),
        if (space != null && ctrl.breadcrumbs.isNotEmpty)
          Container(
            constraints: const BoxConstraints(minHeight: 36),
            padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 4),
            decoration: BoxDecoration(
              color: cs.surfaceContainerLow,
              border: Border(
                bottom: BorderSide(
                  color: cs.outlineVariant.withValues(alpha: 0.4),
                  width: 1,
                ),
              ),
            ),
            child: SingleChildScrollView(
              scrollDirection: Axis.horizontal,
              child: Row(
                children: [
                  TextButton(
                    style: TextButton.styleFrom(
                      minimumSize: const Size(0, 32),
                      padding: const EdgeInsets.symmetric(
                        horizontal: 8,
                        vertical: 4,
                      ),
                    ),
                    onPressed: () => _navigateBreadcrumbWithCheck(0),
                    child: Text(
                      l10n.root,
                      style: TextStyle(
                        color: cs.primary,
                        fontSize: 12.5,
                        fontWeight: FontWeight.w600,
                      ),
                    ),
                  ),
                  for (int i = 0; i < ctrl.breadcrumbs.length; i++) ...[
                    Icon(
                      Icons.chevron_right_rounded,
                      size: 16,
                      color: cs.onSurfaceVariant,
                    ),
                    TextButton(
                      style: TextButton.styleFrom(
                        minimumSize: const Size(0, 32),
                        padding: const EdgeInsets.symmetric(
                          horizontal: 8,
                          vertical: 4,
                        ),
                      ),
                      onPressed: () => _navigateBreadcrumbWithCheck(i + 1),
                      child: Text(
                        ctrl.breadcrumbs[i].name,
                        style: TextStyle(
                          color: i == ctrl.breadcrumbs.length - 1
                              ? cs.onSurface
                              : cs.primary,
                          fontSize: 12.5,
                          fontWeight: FontWeight.w600,
                        ),
                      ),
                    ),
                  ],
                ],
              ),
            ),
          ),
        Expanded(
          child: space == null
              ? Center(
                  child: Text(
                    l10n.noSpaces,
                    style: TextStyle(
                      color: cs.onSurfaceVariant,
                      fontSize: 14,
                    ),
                  ),
                )
              : DropTarget(
                  enable: canEdit,
                  onDragEntered: (_) {
                    if (canEdit) {
                      setState(() => _dragHover = true);
                    }
                  },
                  onDragExited: (_) => setState(() => _dragHover = false),
                  onDragDone: (details) async {
                    setState(() => _dragHover = false);
                    if (!canEdit) {
                      return;
                    }
                    final batch = <({String name, List<int> bytes})>[];
                    for (final file in details.files) {
                      if (!mounted ||
                          !await _confirmOverwriteIfNeeded(file.name)) {
                        continue;
                      }
                      final bytes = await file.readAsBytes();
                      batch.add((name: file.name, bytes: bytes));
                    }
                    if (batch.isNotEmpty &&
                        mounted &&
                        await _confirmDiscardUnsavedEditsIfNeeded() &&
                        mounted) {
                      await ctrl.importFilesBatch(batch);
                    }
                  },
                  child: Stack(
                    children: [
                      if (ctrl.entries.isEmpty)
                        Center(
                          child: Column(
                            mainAxisSize: MainAxisSize.min,
                            children: [
                              Container(
                                width: 56,
                                height: 56,
                                decoration: BoxDecoration(
                                  color: cs.surfaceContainerLow,
                                  borderRadius: BorderRadius.circular(18),
                                ),
                                alignment: Alignment.center,
                                child: Icon(
                                  Icons.folder_open_rounded,
                                  size: 26,
                                  color: cs.onSurfaceVariant,
                                ),
                              ),
                              const SizedBox(height: 12),
                              Text(
                                l10n.emptyFolder,
                                style: TextStyle(
                                  color: cs.onSurfaceVariant,
                                  fontSize: 14,
                                  fontWeight: FontWeight.w500,
                                ),
                              ),
                            ],
                          ),
                        )
                      else
                        ListView.separated(
                          padding: isCompact
                              ? const EdgeInsets.fromLTRB(10, 10, 10, 96)
                              : const EdgeInsets.all(10),
                          itemCount: ctrl.entries.length,
                          separatorBuilder: (_, _) =>
                              const SizedBox(height: 2),
                          itemBuilder: (context, index) {
                            final entry = ctrl.entries[index];
                            final selected =
                                ctrl.selectedEntry?.entryHex == entry.entryHex;
                            final disambiguator =
                                (nameCounts[entry.name] ?? 0) > 1
                                    ? _entryShortTag(entry)
                                    : null;
                            return _DirectoryEntryTile(
                              entry: entry,
                              disambiguator: disambiguator,
                              selected: selected,
                              forceActionsVisible: touchFriendly,
                              touchFriendly: touchFriendly,
                              renameTooltip: l10n.rename,
                              deleteTooltip: l10n.delete,
                              onTap: () => _openEntry(entry),
                              onRename: canEdit && !ctrl.busy
                                  ? () => _promptRename(entry)
                                  : null,
                              onDelete: canEdit && !ctrl.busy
                                  ? () => _confirmDeleteEntry(entry)
                                  : null,
                            );
                          },
                        ),
                      AnimatedOpacity(
                        opacity: _dragHover ? 1.0 : 0.0,
                        duration: const Duration(milliseconds: 160),
                        child: IgnorePointer(
                          ignoring: !_dragHover,
                          child: Container(
                            margin: const EdgeInsets.all(12),
                            decoration: BoxDecoration(
                              color: cs.primaryContainer.withValues(alpha: 0.4),
                              borderRadius: BorderRadius.circular(18),
                              border: Border.all(color: cs.primary, width: 2),
                            ),
                            child: Center(
                              child: StatusPill(
                                label: l10n.dropFilesHere,
                                color: cs.primary,
                              ),
                            ),
                          ),
                        ),
                      ),
                      if (isCompact)
                        Positioned(
                          left: 12,
                          right: 12,
                          bottom: 16,
                          child: Center(
                            child: SingleChildScrollView(
                              scrollDirection: Axis.horizontal,
                              child: _buildMobileFloatingToolbar(
                                context,
                                canEdit: canEdit,
                                membersTooltip: membersTooltip,
                              ),
                            ),
                          ),
                        ),
                    ],
                  ),
                ),
        ),
      ],
    );
  }

  Widget _buildMobileFloatingToolbar(
    BuildContext context, {
    required bool canEdit,
    required String membersTooltip,
  }) {
    final cs = Theme.of(context).colorScheme;
    final l10n = AppLocalizations.of(context)!;
    final ctrl = widget.controller;

    if (!canEdit) {
      return FilledButton.tonalIcon(
        key: const ValueKey('mobile_readonly_members_button'),
        style: FilledButton.styleFrom(
          minimumSize: const Size(0, 44),
          padding: const EdgeInsets.symmetric(horizontal: 18, vertical: 8),
          shape: const StadiumBorder(),
        ),
        onPressed: () => showSpaceMembersModal(context, ctrl),
        icon: const Icon(Icons.group_outlined, size: 19),
        label: Text(l10n.members),
      );
    }

    return Material(
      key: const ValueKey('mobile_floating_toolbar'),
      elevation: 3,
      shadowColor: cs.shadow.withValues(alpha: 0.22),
      color: cs.surfaceContainerHigh,
      shape: const StadiumBorder(),
      child: Padding(
        padding: const EdgeInsets.all(8),
        child: Row(
          mainAxisSize: MainAxisSize.min,
          children: [
            FilledButton.icon(
              key: const ValueKey('mobile_new_file_button'),
              style: FilledButton.styleFrom(
                minimumSize: const Size(0, 48),
                padding: const EdgeInsets.symmetric(
                  horizontal: 18,
                  vertical: 8,
                ),
                shape: const StadiumBorder(),
              ),
              onPressed: ctrl.busy ? null : _promptNewFile,
              icon: const Icon(Icons.add_rounded, size: 18),
              label: Text(l10n.newFile),
            ),
            const SizedBox(width: 6),
            SizedBox(
              width: 44,
              height: 44,
              child: IconButton(
                key: const ValueKey('mobile_new_folder_button'),
                style: IconButton.styleFrom(
                  minimumSize: const Size(44, 44),
                  fixedSize: const Size(44, 44),
                ),
                onPressed: ctrl.busy ? null : _promptNewFolder,
                tooltip: l10n.newFolder,
                icon: const Icon(Icons.create_new_folder_outlined, size: 21),
              ),
            ),
            SizedBox(
              width: 44,
              height: 44,
              child: IconButton(
                key: const ValueKey('mobile_import_file_button'),
                style: IconButton.styleFrom(
                  minimumSize: const Size(44, 44),
                  fixedSize: const Size(44, 44),
                ),
                onPressed: ctrl.busy ? null : _importFiles,
                tooltip: l10n.importFile,
                icon: const Icon(Icons.upload_file_rounded, size: 21),
              ),
            ),
            Container(
              width: 1,
              height: 22,
              margin: const EdgeInsets.symmetric(horizontal: 4),
              color: cs.outlineVariant.withValues(alpha: 0.6),
            ),
            SizedBox(
              width: 44,
              height: 44,
              child: IconButton(
                key: const ValueKey('mobile_space_members_button'),
                style: IconButton.styleFrom(
                  minimumSize: const Size(44, 44),
                  fixedSize: const Size(44, 44),
                ),
                onPressed: () => showSpaceMembersModal(context, ctrl),
                tooltip: membersTooltip,
                icon: const Icon(Icons.group_outlined, size: 21),
              ),
            ),
          ],
        ),
      ),
    );
  }

  Widget _buildInspectorPane(
    BuildContext context, {
    required bool isCompact,
    required bool showBackButton,
    required VoidCallback onBack,
  }) {
    final cs = Theme.of(context).colorScheme;
    final l10n = AppLocalizations.of(context)!;
    final ctrl = widget.controller;
    final entry = ctrl.selectedEntry;
    final file = ctrl.openedFile;
    final nameCounts = _duplicateNameCounts(ctrl.entries);
    final entryTitle = entry == null
        ? null
        : _entryDisplayName(entry, nameCounts);
    final bool canEditSpace = ctrl.canEditSelectedSpace;
    final bool hasEditableUtf8File = canEditSpace &&
        entry != null &&
        entry.kind == EntryKindDto.file &&
        file != null &&
        _cachedFileText != null;
    final bool showReadOnlyBadge =
        !canEditSpace && entry != null && entry.kind == EntryKindDto.file;
    final bool canSave = hasEditableUtf8File &&
        ctrl.inspectorTab == InspectorTab.content &&
        !ctrl.busy;
    final String fallbackHeaderTitle =
        canEditSpace ? l10n.inspector : l10n.preview;
    final IconData fallbackHeaderIcon =
        canEditSpace ? Icons.edit_note_rounded : Icons.visibility_outlined;

    final segmented = SegmentedButton<InspectorTab>(
      key: const ValueKey('editor_tab_segmented'),
      showSelectedIcon: false,
      segments: [
        ButtonSegment<InspectorTab>(
          value: InspectorTab.content,
          label: Text(
            l10n.tabContent,
            maxLines: 1,
            overflow: TextOverflow.ellipsis,
          ),
        ),
        ButtonSegment<InspectorTab>(
          value: InspectorTab.history,
          label: Text(
            l10n.tabHistory,
            maxLines: 1,
            overflow: TextOverflow.ellipsis,
          ),
        ),
      ],
      selected: {ctrl.inspectorTab},
      onSelectionChanged: (set) {
        if (set.isNotEmpty) {
          ctrl.setInspectorTab(set.first);
        }
      },
    );

    final Widget saveButton = FilledButton.icon(
      key: const ValueKey('save_file_button'),
      style: FilledButton.styleFrom(
        minimumSize: const Size(64, 36),
        padding: const EdgeInsets.symmetric(horizontal: 14),
        shape: const StadiumBorder(),
      ),
      onPressed:
          canSave ? () => ctrl.saveOpenedTextFile(_editorController.text) : null,
      icon: const Icon(Icons.check_rounded, size: 16),
      label: Text(l10n.save),
    );

    final Widget? headerTrailingAction = hasEditableUtf8File
        ? saveButton
        : showReadOnlyBadge
            ? StatusPill(
                key: const ValueKey('read_only_badge'),
                label: l10n.roleViewer,
                color: cs.onSurfaceVariant,
              )
            : null;

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        PaneHeaderBar(
          padding: EdgeInsets.symmetric(horizontal: isCompact ? 10 : 18),
          child: showBackButton
              ? Row(
                  children: [
                    TextButton.icon(
                      style: TextButton.styleFrom(
                        minimumSize: const Size(0, 36),
                        padding: const EdgeInsets.symmetric(horizontal: 8),
                      ),
                      onPressed: onBack,
                      icon: const Icon(Icons.arrow_back_rounded, size: 17),
                      label: Text(l10n.back),
                    ),
                    const SizedBox(width: 4),
                    Expanded(
                      child: Row(
                        children: [
                          Icon(
                            entry != null
                                ? Icons.description_outlined
                                : fallbackHeaderIcon,
                            size: 18,
                            color: cs.primary,
                          ),
                          const SizedBox(width: 8),
                          Flexible(
                            child: Text(
                              entryTitle ?? fallbackHeaderTitle,
                              maxLines: 1,
                              overflow: TextOverflow.ellipsis,
                              style: TextStyle(
                                color: cs.onSurface,
                                fontSize: 16,
                                fontWeight: FontWeight.w700,
                              ),
                            ),
                          ),
                        ],
                      ),
                    ),
                    if (headerTrailingAction != null) ...[
                      const SizedBox(width: 8),
                      headerTrailingAction,
                    ],
                  ],
                )
              : Row(
                  children: [
                    Expanded(
                      child: Row(
                        children: [
                          Icon(
                            entry != null
                                ? Icons.description_outlined
                                : fallbackHeaderIcon,
                            size: 18,
                            color: cs.primary,
                          ),
                          const SizedBox(width: 8),
                          Flexible(
                            child: Text(
                              entryTitle ?? fallbackHeaderTitle,
                              maxLines: 1,
                              overflow: TextOverflow.ellipsis,
                              style: TextStyle(
                                color: cs.onSurface,
                                fontSize: 16,
                                fontWeight: FontWeight.w700,
                              ),
                            ),
                          ),
                        ],
                      ),
                    ),
                    Padding(
                      padding: const EdgeInsets.symmetric(horizontal: 8),
                      child: segmented,
                    ),
                    Expanded(
                      child: Align(
                        alignment: Alignment.centerRight,
                        child: headerTrailingAction ?? const SizedBox.shrink(),
                      ),
                    ),
                  ],
                ),
        ),
        if (showBackButton)
          Container(
            constraints: const BoxConstraints(minHeight: 48),
            padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 6),
            decoration: BoxDecoration(
              color: cs.surfaceContainerLow,
              border: Border(
                bottom: BorderSide(
                  color: cs.outlineVariant.withValues(alpha: 0.4),
                  width: 1,
                ),
              ),
            ),
            alignment: Alignment.center,
            child: segmented,
          ),
        if ((ctrl.remoteFileUpdateAvailable || ctrl.remoteFileRemoved) &&
            ctrl.inspectorTab == InspectorTab.content)
          Padding(
            padding: EdgeInsets.fromLTRB(
              isCompact ? 12 : 18,
              10,
              isCompact ? 12 : 18,
              0,
            ),
            child: Material(
              key: const ValueKey('remote_update_banner'),
              color: ctrl.remoteFileRemoved
                  ? cs.errorContainer
                  : cs.secondaryContainer,
              borderRadius: BorderRadius.circular(14),
              child: Padding(
                padding: const EdgeInsets.symmetric(
                  horizontal: 14,
                  vertical: 8,
                ),
                child: Row(
                  children: [
                    Icon(
                      ctrl.remoteFileRemoved
                          ? Icons.warning_amber_rounded
                          : Icons.sync_rounded,
                      size: 18,
                      color: ctrl.remoteFileRemoved
                          ? cs.onErrorContainer
                          : cs.onSecondaryContainer,
                    ),
                    const SizedBox(width: 10),
                    Expanded(
                      child: Text(
                        ctrl.remoteFileRemoved
                            ? l10n.remoteFileRemoved
                            : l10n.remoteFileUpdated,
                        style: TextStyle(
                          color: ctrl.remoteFileRemoved
                              ? cs.onErrorContainer
                              : cs.onSecondaryContainer,
                          fontSize: 13,
                          fontWeight: FontWeight.w600,
                        ),
                      ),
                    ),
                    TextButton(
                      key: const ValueKey('reload_remote_file_button'),
                      onPressed: ctrl.busy
                          ? null
                          : ctrl.remoteFileRemoved
                              ? _closeInspectorWithCheck
                              : ctrl.reloadOpenedFile,
                      child: Text(
                        ctrl.remoteFileRemoved ? l10n.close : l10n.reload,
                      ),
                    ),
                  ],
                ),
              ),
            ),
          ),
        Expanded(
          child: AnimatedSwitcher(
            duration: const Duration(milliseconds: 220),
            switchInCurve: Easing.standard,
            child: switch (ctrl.inspectorTab) {
              InspectorTab.content => _buildContentTab(
                  context,
                  l10n,
                  entry,
                  file,
                  canEditSpace,
                  isCompact,
                ),
              InspectorTab.history =>
                _buildHistoryTab(context, l10n, entry, isCompact),
            },
          ),
        ),
      ],
    );
  }

  Widget _buildContentTab(
    BuildContext context,
    AppLocalizations l10n,
    DirectoryEntryDto? entry,
    FileContentDto? file,
    bool canEditSpace,
    bool isCompact,
  ) {
    final cs = Theme.of(context).colorScheme;
    if (entry == null || entry.kind != EntryKindDto.file || file == null) {
      return Center(
        key: const ValueKey('tab_content_empty'),
        child: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            Container(
              width: 56,
              height: 56,
              decoration: BoxDecoration(
                color: cs.surfaceContainerLow,
                borderRadius: BorderRadius.circular(18),
              ),
              alignment: Alignment.center,
              child: Icon(
                Icons.description_outlined,
                size: 26,
                color: cs.onSurfaceVariant,
              ),
            ),
            const SizedBox(height: 12),
            Text(
              l10n.selectFile,
              style: TextStyle(
                color: cs.onSurfaceVariant,
                fontSize: 14,
                fontWeight: FontWeight.w500,
              ),
            ),
          ],
        ),
      );
    }

    final decoded = _cachedFileText;
    if (decoded == null) {
      return Center(
        key: const ValueKey('tab_content_binary'),
        child: Container(
          padding: const EdgeInsets.symmetric(horizontal: 24, vertical: 20),
          decoration: BoxDecoration(
            color: cs.surfaceContainerLow,
            borderRadius: BorderRadius.circular(20),
          ),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              Icon(
                Icons.insert_drive_file_rounded,
                size: 32,
                color: cs.primary,
              ),
              const SizedBox(height: 12),
              StatusPill(
                label: l10n.binaryFile(file.bytes.length),
                color: cs.primary,
                monospace: true,
              ),
            ],
          ),
        ),
      );
    }

    if (!canEditSpace) {
      if (decoded.isEmpty) {
        return Center(
          key: const ValueKey('file_readonly_empty'),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              Icon(
                Icons.article_outlined,
                size: 28,
                color: cs.onSurfaceVariant,
              ),
              const SizedBox(height: 10),
              Text(
                l10n.emptyFile,
                style: TextStyle(
                  color: cs.onSurfaceVariant,
                  fontSize: 14,
                  fontWeight: FontWeight.w500,
                ),
              ),
            ],
          ),
        );
      }
      return Align(
        key: const ValueKey('tab_content_readonly'),
        alignment: Alignment.topCenter,
        child: ConstrainedBox(
          constraints: const BoxConstraints(maxWidth: 740),
          child: SingleChildScrollView(
            padding: EdgeInsets.symmetric(
              horizontal: isCompact ? 16 : 32,
              vertical: isCompact ? 16 : 24,
            ),
            child: Container(
              width: double.infinity,
              padding: EdgeInsets.symmetric(
                horizontal: isCompact ? 18 : 28,
                vertical: isCompact ? 16 : 24,
              ),
              decoration: BoxDecoration(
                color: cs.surfaceContainerLowest,
                borderRadius: BorderRadius.circular(20),
                border: Border.all(
                  color: cs.outlineVariant.withValues(alpha: 0.45),
                ),
              ),
              child: SelectableText(
                decoded,
                key: const ValueKey('file_readonly_view'),
                style: TextStyle(
                  color: cs.onSurface,
                  fontSize: 15.5,
                  height: 1.65,
                ),
              ),
            ),
          ),
        ),
      );
    }

    return Center(
      key: const ValueKey('tab_content_editor'),
      child: ConstrainedBox(
        constraints: const BoxConstraints(maxWidth: 740),
        child: Padding(
          padding: EdgeInsets.symmetric(
            horizontal: isCompact ? 18 : 36,
            vertical: isCompact ? 16 : 28,
          ),
          child: TextField(
            key: const ValueKey('file_editor_field'),
            controller: _editorController,
            maxLines: null,
            expands: true,
            textAlignVertical: TextAlignVertical.top,
            decoration: InputDecoration.collapsed(
              hintText: l10n.editorPlaceholder,
              hintStyle: TextStyle(
                color: cs.onSurfaceVariant.withValues(alpha: 0.55),
                fontSize: 15.5,
              ),
            ),
            style: TextStyle(
              color: cs.onSurface,
              fontSize: 15.5,
              height: 1.65,
            ),
          ),
        ),
      ),
    );
  }

  Widget _buildHistoryTab(
    BuildContext context,
    AppLocalizations l10n,
    DirectoryEntryDto? entry,
    bool isCompact,
  ) {
    final cs = Theme.of(context).colorScheme;
    final versions = widget.controller.fileVersions;
    if (versions.isEmpty) {
      return Center(
        key: const ValueKey('tab_history_empty'),
        child: Text(
          entry == null ? l10n.selectFile : l10n.noHistoryYet,
          style: TextStyle(color: cs.onSurfaceVariant, fontSize: 14),
        ),
      );
    }
    return Align(
      alignment: Alignment.topCenter,
      child: ConstrainedBox(
        constraints: const BoxConstraints(maxWidth: 640),
        child: ListView.separated(
          key: const ValueKey('tab_history_list'),
          padding: EdgeInsets.all(isCompact ? 16 : 24),
          itemCount: versions.length,
          separatorBuilder: (_, _) => const SizedBox(height: 8),
          itemBuilder: (context, index) {
            final v = versions[index];
            return Container(
              padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 14),
              decoration: BoxDecoration(
                color: cs.surfaceContainerLow,
                borderRadius: BorderRadius.circular(16),
              ),
              child: Row(
                crossAxisAlignment: CrossAxisAlignment.start,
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
                      Icons.history_rounded,
                      size: 18,
                      color: cs.onPrimaryContainer,
                    ),
                  ),
                  const SizedBox(width: 12),
                  Expanded(
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      mainAxisSize: MainAxisSize.min,
                      children: [
                        Text(
                          l10n.versionTag(v.versionHex),
                          maxLines: 1,
                          overflow: TextOverflow.ellipsis,
                          style: TextStyle(
                            color: cs.onSurface,
                            fontSize: 13.5,
                            fontWeight: FontWeight.w600,
                            fontFamily: kMonoFontFallback.first,
                            fontFamilyFallback: kMonoFontFallback,
                          ),
                        ),
                        const SizedBox(height: 3),
                        Text(
                          v.authorUserHex,
                          maxLines: 1,
                          overflow: TextOverflow.ellipsis,
                          style: TextStyle(
                            color: cs.onSurfaceVariant,
                            fontSize: 12,
                            fontFamily: kMonoFontFallback.first,
                            fontFamilyFallback: kMonoFontFallback,
                          ),
                        ),
                        const SizedBox(height: 8),
                        Wrap(
                          spacing: 6,
                          runSpacing: 6,
                          children: [
                            StatusPill(
                              label: l10n.bytesCount(v.totalLength.toInt()),
                              color: cs.primary,
                              monospace: true,
                            ),
                            StatusPill(
                              label: l10n.parentsCount(v.parentCount.toInt()),
                              color: cs.onSurfaceVariant,
                            ),
                          ],
                        ),
                      ],
                    ),
                  ),
                ],
              ),
            );
          },
        ),
      ),
    );
  }
}

class _MobileSpaceCard extends StatelessWidget {
  final SpaceSummaryDto space;
  final String roleLabel;
  final String memberCountLabel;
  final VoidCallback onTap;

  const _MobileSpaceCard({
    required this.space,
    required this.roleLabel,
    required this.memberCountLabel,
    required this.onTap,
  });

  @override
  Widget build(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    return Semantics(
      button: true,
      label: '${space.name}, $roleLabel, $memberCountLabel',
      child: Material(
        key: ValueKey('mobile_space_card_${space.spaceHex}'),
        color: cs.surfaceContainerLow,
        borderRadius: BorderRadius.circular(22),
        clipBehavior: Clip.antiAlias,
        child: InkWell(
          onTap: onTap,
          child: Padding(
            padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 14),
            child: Row(
              children: [
                Container(
                  width: 44,
                  height: 44,
                  decoration: BoxDecoration(
                    color: cs.primaryContainer,
                    borderRadius: BorderRadius.circular(14),
                  ),
                  alignment: Alignment.center,
                  child: Icon(
                    Icons.folder_rounded,
                    size: 22,
                    color: cs.onPrimaryContainer,
                  ),
                ),
                const SizedBox(width: 12),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    mainAxisSize: MainAxisSize.min,
                    children: [
                      Text(
                        space.name,
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: TextStyle(
                          color: cs.onSurface,
                          fontSize: 16,
                          fontWeight: FontWeight.w600,
                        ),
                      ),
                      const SizedBox(height: 6),
                      Row(
                        children: [
                          StatusPill(
                            label: roleLabel,
                            color: cs.primary,
                          ),
                          const SizedBox(width: 8),
                          Flexible(
                            child: Text(
                              memberCountLabel,
                              maxLines: 1,
                              overflow: TextOverflow.ellipsis,
                              style: TextStyle(
                                color: cs.onSurfaceVariant,
                                fontSize: 12.5,
                                fontWeight: FontWeight.w500,
                              ),
                            ),
                          ),
                        ],
                      ),
                    ],
                  ),
                ),
                const SizedBox(width: 8),
                Icon(
                  Icons.chevron_right_rounded,
                  color: cs.onSurfaceVariant,
                ),
              ],
            ),
          ),
        ),
      ),
    );
  }
}

class _SpaceNavItem extends StatefulWidget {
  final SpaceSummaryDto space;
  final bool selected;
  final String roleLabel;
  final VoidCallback onTap;

  const _SpaceNavItem({
    required this.space,
    required this.selected,
    required this.roleLabel,
    required this.onTap,
  });

  @override
  State<_SpaceNavItem> createState() => _SpaceNavItemState();
}

class _SpaceNavItemState extends State<_SpaceNavItem> {
  bool _hovered = false;

  @override
  Widget build(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    final bg = widget.selected
        ? cs.secondaryContainer
        : _hovered
            ? cs.onSurface.withValues(alpha: 0.06)
            : const Color(0x00000000);
    return Semantics(
      button: true,
      selected: widget.selected,
      label: '${widget.space.name}, ${widget.roleLabel}',
      child: Material(
        color: bg,
        borderRadius: BorderRadius.circular(widget.selected ? 24 : 14),
        clipBehavior: Clip.antiAlias,
        child: InkWell(
          onTap: widget.onTap,
          onHover: (v) => setState(() => _hovered = v),
          child: ConstrainedBox(
            constraints: const BoxConstraints(minHeight: 48),
            child: Padding(
              padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 8),
              child: Row(
                children: [
                  Icon(
                    widget.selected
                        ? Icons.folder_rounded
                        : Icons.folder_outlined,
                    size: 20,
                    color: widget.selected
                        ? cs.onSecondaryContainer
                        : cs.onSurfaceVariant,
                  ),
                  const SizedBox(width: 10),
                  Expanded(
                    child: Text(
                      widget.space.name,
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: TextStyle(
                        color: widget.selected
                            ? cs.onSecondaryContainer
                            : cs.onSurface,
                        fontSize: 14,
                        fontWeight: widget.selected
                            ? FontWeight.w600
                            : FontWeight.w500,
                      ),
                    ),
                  ),
                  const SizedBox(width: 6),
                  StatusPill(
                    label: widget.roleLabel,
                    color: widget.selected ? cs.primary : cs.onSurfaceVariant,
                  ),
                ],
              ),
            ),
          ),
        ),
      ),
    );
  }
}

class _DirectoryEntryTile extends StatefulWidget {
  final DirectoryEntryDto entry;
  final String? disambiguator;
  final bool selected;
  final bool forceActionsVisible;
  final bool touchFriendly;
  final String renameTooltip;
  final String deleteTooltip;
  final VoidCallback onTap;
  final VoidCallback? onRename;
  final VoidCallback? onDelete;

  const _DirectoryEntryTile({
    required this.entry,
    this.disambiguator,
    required this.selected,
    required this.forceActionsVisible,
    required this.touchFriendly,
    required this.renameTooltip,
    required this.deleteTooltip,
    required this.onTap,
    this.onRename,
    this.onDelete,
  });

  @override
  State<_DirectoryEntryTile> createState() => _DirectoryEntryTileState();
}

class _DirectoryEntryTileState extends State<_DirectoryEntryTile> {
  bool _hovered = false;

  @override
  Widget build(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    final kind = widget.entry.kind;
    final showActions =
        _hovered || widget.selected || widget.forceActionsVisible;
    final actionMinSize = widget.touchFriendly
        ? const Size(44, 44)
        : const Size(36, 36);
    final semanticLabel = widget.disambiguator == null
        ? widget.entry.name
        : '${widget.entry.name} (${widget.disambiguator})';
    final bg = widget.selected
        ? cs.secondaryContainer
        : _hovered
            ? cs.surfaceContainerLow
            : const Color(0x00000000);
    final iconColor = switch (kind) {
      EntryKindDto.directory => cs.primary,
      EntryKindDto.file => emeraldAccent(cs),
      EntryKindDto.unknown => cs.onSurfaceVariant,
    };
    final iconData = switch (kind) {
      EntryKindDto.directory => Icons.folder_rounded,
      EntryKindDto.file => Icons.description_rounded,
      EntryKindDto.unknown => Icons.insert_drive_file_outlined,
    };

    return Semantics(
      button: kind != EntryKindDto.unknown,
      selected: widget.selected,
      label: semanticLabel,
      child: Material(
        color: bg,
        borderRadius: BorderRadius.circular(widget.selected ? 23 : 12),
        clipBehavior: Clip.antiAlias,
        child: InkWell(
          onTap: kind == EntryKindDto.unknown ? null : widget.onTap,
          onHover: (v) => setState(() => _hovered = v),
          child: ConstrainedBox(
            constraints: const BoxConstraints(minHeight: 46),
            child: Padding(
              padding: const EdgeInsets.only(left: 10, right: 6, top: 2, bottom: 2),
              child: Row(
                children: [
                  Container(
                    width: 30,
                    height: 30,
                    decoration: BoxDecoration(
                      color: iconColor.withValues(alpha: 0.12),
                      borderRadius: BorderRadius.circular(9),
                    ),
                    alignment: Alignment.center,
                    child: Icon(
                      iconData,
                      size: 17,
                      color: iconColor,
                    ),
                  ),
                  const SizedBox(width: 10),
                  Expanded(
                    child: Row(
                      children: [
                        Flexible(
                          child: Text(
                            widget.entry.name,
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                            style: TextStyle(
                              color: widget.selected
                                  ? cs.onSecondaryContainer
                                  : cs.onSurface,
                              fontSize: 14,
                              fontWeight: widget.selected
                                  ? FontWeight.w600
                                  : FontWeight.w500,
                            ),
                          ),
                        ),
                        if (widget.disambiguator != null) ...[
                          const SizedBox(width: 6),
                          Container(
                            padding: const EdgeInsets.symmetric(
                              horizontal: 6,
                              vertical: 2,
                            ),
                            decoration: BoxDecoration(
                              color: cs.surfaceContainerHighest.withValues(
                                alpha: 0.75,
                              ),
                              borderRadius: BorderRadius.circular(6),
                            ),
                            child: Text(
                              widget.disambiguator!,
                              style: TextStyle(
                                color: cs.onSurfaceVariant,
                                fontSize: 11,
                                fontWeight: FontWeight.w600,
                                fontFamily: kMonoFontFallback.first,
                                fontFamilyFallback: kMonoFontFallback,
                              ),
                            ),
                          ),
                        ],
                      ],
                    ),
                  ),
                  if (showActions &&
                      (widget.onRename != null || widget.onDelete != null)) ...[
                    if (widget.onRename != null)
                      IconButton(
                        style: IconButton.styleFrom(
                          minimumSize: actionMinSize,
                          padding: EdgeInsets.zero,
                          iconSize: 17,
                        ),
                        onPressed: widget.onRename,
                        tooltip: widget.renameTooltip,
                        icon: Icon(
                          Icons.edit_outlined,
                          color: cs.onSurfaceVariant,
                        ),
                      ),
                    if (widget.onDelete != null)
                      IconButton(
                        key: ValueKey('delete_entry_${widget.entry.entryHex}'),
                        style: IconButton.styleFrom(
                          minimumSize: actionMinSize,
                          padding: EdgeInsets.zero,
                          iconSize: 17,
                        ),
                        onPressed: widget.onDelete,
                        tooltip: widget.deleteTooltip,
                        icon: Icon(
                          Icons.delete_outline_rounded,
                          color: cs.onSurfaceVariant,
                        ),
                      ),
                  ],
                ],
              ),
            ),
          ),
        ),
      ),
    );
  }
}
