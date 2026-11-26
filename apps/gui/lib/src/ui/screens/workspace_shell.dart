import 'dart:async';

import 'package:file_selector/file_selector.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import '../../../l10n/app_localizations.dart';
import '../../runtime/host_rpc_dispatcher.dart';
import '../../rust/api/dto.dart';
import '../../state/workspace_controller.dart';
import '../theme/app_theme.dart';
import '../widgets/workspace_primitives.dart';
import 'desktop_surface.dart';
import 'file_import.dart';
import 'modals.dart';
import 'settings_screen.dart';
import 'standalone_app_surface.dart';

export 'file_import.dart';

const String kPkgAgent = 'com.noosalt.agent';

enum _SpaceMenuAction {
  setIcon,
  resetIcon,
  toggleSafeMode,
}

class WorkspaceShell extends StatefulWidget {
  final WorkspaceController controller;
  final FileImportHandler? onImportFiles;
  final SpaceIconPicker? onPickSpaceIcon;

  const WorkspaceShell({
    super.key,
    required this.controller,
    this.onImportFiles,
    this.onPickSpaceIcon,
  });

  @override
  State<WorkspaceShell> createState() => _WorkspaceShellState();
}

sealed class _AgentDrawerState {
  const _AgentDrawerState();
}

final class _AgentDrawerNeverOpened extends _AgentDrawerState {
  const _AgentDrawerNeverOpened();
}

final class _AgentDrawerHidden extends _AgentDrawerState {
  const _AgentDrawerHidden();
}

final class _AgentDrawerSplit extends _AgentDrawerState {
  const _AgentDrawerSplit();
}

final class _AgentDrawerFullscreen extends _AgentDrawerState {
  const _AgentDrawerFullscreen();
}

class _WorkspaceShellState extends State<WorkspaceShell> {
  final Set<String> _safeModeSpaces = <String>{};
  bool _sidebarExpanded = false;
  bool _autoSelectScheduled = false;
  _AgentDrawerState _agentDrawer = const _AgentDrawerNeverOpened();
  double _agentWidth = 420;
  final GlobalKey<DesktopSurfaceState> _compactDesktopKey =
      GlobalKey<DesktopSurfaceState>();
  ({String spaceHex, ActiveWindowInfo info})? _compactActiveWindow;

  bool get _agentEverOpened => _agentDrawer is! _AgentDrawerNeverOpened;
  bool get _agentOpen =>
      _agentDrawer is _AgentDrawerSplit ||
      _agentDrawer is _AgentDrawerFullscreen;
  bool get _agentExpanded => _agentDrawer is _AgentDrawerFullscreen;

  void _handleCompactActiveWindowChanged(
    String spaceHex,
    ActiveWindowInfo? info,
  ) {
    if (!mounted) return;
    final next = info != null ? (spaceHex: spaceHex, info: info) : null;
    if (_compactActiveWindow == next) {
      return;
    }
    setState(() {
      _compactActiveWindow = next;
    });
  }

  void _handleCompactActivityBack() {
    final popped = _compactDesktopKey.currentState?.navigateBack() ?? false;
    if (!popped) {
      setState(() {
        _compactActiveWindow = null;
      });
      widget.controller.clearSelectedSpace();
    }
  }

  void _toggleAgentDrawer() {
    if (widget.controller.nodeId == null) return;
    setState(() {
      _agentDrawer = _agentOpen
          ? const _AgentDrawerHidden()
          : const _AgentDrawerSplit();
    });
  }

  void _closeAgentDrawer() {
    if (!_agentOpen) return;
    setState(() {
      _agentDrawer = const _AgentDrawerHidden();
    });
  }

  String _safeModeKey(String spaceHex) =>
      '${widget.controller.activeAccountId ?? ''}:$spaceHex';

  Future<void> _pickAndSetSpaceIcon(SpaceSummaryDto space) async {
    final l10n = AppLocalizations.of(context)!;
    final String fileName;
    final Uint8List bytes;
    final customPicker = widget.onPickSpaceIcon;
    if (customPicker != null) {
      final picked = await customPicker();
      if (picked == null || !mounted) {
        return;
      }
      fileName = picked.name;
      bytes = picked.bytes;
    } else {
      final picked = await openFile(
        acceptedTypeGroups: [
          XTypeGroup(
            label: l10n.setSpaceIcon,
            extensions: const ['svg', 'png', 'jpg', 'jpeg', 'webp'],
          ),
        ],
      );
      if (picked == null || !mounted) {
        return;
      }
      fileName = picked.name;
      bytes = await picked.readAsBytes();
      if (!mounted) {
        return;
      }
    }
    await widget.controller.setSpaceIcon(space.spaceHex, fileName, bytes);
  }

  Future<void> _showSpaceContextMenu(
    BuildContext itemContext,
    SpaceSummaryDto space,
    Offset? globalPosition,
  ) async {
    final l10n = AppLocalizations.of(itemContext)!;
    final safeKey = _safeModeKey(space.spaceHex);
    final isSafe = _safeModeSpaces.contains(safeKey);
    final canEditIcon = space.role == MemberRoleDto.owner ||
        space.role == MemberRoleDto.manager;
    final hasCustomIcon =
        space.iconDataUrl != null && space.iconDataUrl!.isNotEmpty;
    final overlay =
        Overlay.of(itemContext).context.findRenderObject() as RenderBox?;
    final RelativeRect position;
    if (globalPosition != null && overlay != null) {
      position = RelativeRect.fromRect(
        Rect.fromLTWH(globalPosition.dx, globalPosition.dy, 1, 1),
        Offset.zero & overlay.size,
      );
    } else {
      final box = itemContext.findRenderObject() as RenderBox?;
      if (box != null && overlay != null) {
        final topLeft = box.localToGlobal(Offset.zero, ancestor: overlay);
        position = RelativeRect.fromRect(
          topLeft & box.size,
          Offset.zero & overlay.size,
        );
      } else {
        position = const RelativeRect.fromLTRB(24, 24, 24, 24);
      }
    }
    widget.controller.rootModalDepth.value++;
    final _SpaceMenuAction? action;
    try {
      action = await showMenu<_SpaceMenuAction>(
        context: itemContext,
        position: position,
        items: [
          if (canEditIcon)
            PopupMenuItem<_SpaceMenuAction>(
              key: ValueKey('space_set_icon_menu_${space.spaceHex}'),
              value: _SpaceMenuAction.setIcon,
              child: Row(
                mainAxisSize: MainAxisSize.min,
                children: [
                  const Icon(Icons.image_outlined, size: 18),
                  const SizedBox(width: 10),
                  Flexible(
                    child: Text(
                      l10n.setSpaceIcon,
                      maxLines: 2,
                      overflow: TextOverflow.ellipsis,
                    ),
                  ),
                ],
              ),
            ),
          if (canEditIcon && hasCustomIcon)
            PopupMenuItem<_SpaceMenuAction>(
              key: ValueKey('space_reset_icon_menu_${space.spaceHex}'),
              value: _SpaceMenuAction.resetIcon,
              child: Row(
                mainAxisSize: MainAxisSize.min,
                children: [
                  const Icon(Icons.restart_alt_rounded, size: 18),
                  const SizedBox(width: 10),
                  Flexible(
                    child: Text(
                      l10n.resetSpaceIcon,
                      maxLines: 2,
                      overflow: TextOverflow.ellipsis,
                    ),
                  ),
                ],
              ),
            ),
          if (canEditIcon) const PopupMenuDivider(),
          PopupMenuItem<_SpaceMenuAction>(
            key: ValueKey('space_safe_mode_menu_${space.spaceHex}'),
            value: _SpaceMenuAction.toggleSafeMode,
            child: Row(
              mainAxisSize: MainAxisSize.min,
              children: [
                Icon(
                  isSafe
                      ? Icons.shield_outlined
                      : Icons.admin_panel_settings_outlined,
                  size: 18,
                ),
                const SizedBox(width: 10),
                Flexible(
                  child: Text(
                    isSafe ? l10n.exitSafeMode : l10n.openInSafeMode,
                    maxLines: 2,
                    overflow: TextOverflow.ellipsis,
                  ),
                ),
              ],
            ),
          ),
        ],
      );
    } finally {
      final depth = widget.controller.rootModalDepth.value;
      widget.controller.rootModalDepth.value = depth > 0 ? depth - 1 : 0;
    }
    if (action == null || !mounted) return;
    switch (action) {
      case _SpaceMenuAction.setIcon:
        await _pickAndSetSpaceIcon(space);
      case _SpaceMenuAction.resetIcon:
        await widget.controller.clearSpaceIcon(space.spaceHex);
      case _SpaceMenuAction.toggleSafeMode:
        setState(() {
          if (isSafe) {
            _safeModeSpaces.remove(safeKey);
          } else {
            _safeModeSpaces.add(safeKey);
          }
        });
        if (widget.controller.selectedSpace?.spaceHex != space.spaceHex) {
          await widget.controller.selectSpace(space);
        }
    }
  }

  Widget _buildSafeModeBanner(BuildContext context, String spaceHex) {
    final cs = Theme.of(context).colorScheme;
    final l10n = AppLocalizations.of(context)!;
    return Material(
      key: ValueKey('safe_mode_banner_$spaceHex'),
      color: cs.tertiaryContainer,
      child: Padding(
        padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 6),
        child: Row(
          children: [
            Icon(
              Icons.shield_outlined,
              size: 17,
              color: cs.onTertiaryContainer,
            ),
            const SizedBox(width: 8),
            Expanded(
              child: Text(
                l10n.safeModeBanner,
                maxLines: 1,
                overflow: TextOverflow.ellipsis,
                style: TextStyle(
                  color: cs.onTertiaryContainer,
                  fontSize: 12.5,
                  fontWeight: FontWeight.w600,
                ),
              ),
            ),
            TextButton(
              key: ValueKey('exit_safe_mode_button_$spaceHex'),
              style: TextButton.styleFrom(
                foregroundColor: cs.onTertiaryContainer,
                minimumSize: const Size(0, 30),
                padding: const EdgeInsets.symmetric(horizontal: 10),
              ),
              onPressed: () =>
                  setState(() => _safeModeSpaces.remove(_safeModeKey(spaceHex))),
              child: Text(l10n.exitSafeMode),
            ),
          ],
        ),
      ),
    );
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

  Future<void> _selectSpace(SpaceSummaryDto space) async {
    if (widget.controller.selectedSpace?.spaceHex == space.spaceHex) {
      return;
    }
    await widget.controller.selectSpace(space);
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
        final double expandedSidebarWidth =
            width >= 1200 ? 268 : (isExpanded ? 252 : 252);
        final double sidebarWidth =
            _sidebarExpanded ? expandedSidebarWidth : 72;

        if (!isCompact &&
            ctrl.selectedSpace == null &&
            ctrl.spaces.isNotEmpty &&
            !ctrl.desktopAutoSelectedOnce &&
            !_autoSelectScheduled) {
          _autoSelectScheduled = true;
          WidgetsBinding.instance.addPostFrameCallback((_) {
            _autoSelectScheduled = false;
            if (!mounted ||
                ctrl.desktopAutoSelectedOnce ||
                ctrl.selectedSpace != null ||
                ctrl.spaces.isEmpty) {
              return;
            }
            ctrl.desktopAutoSelectedOnce = true;
            if (Router.maybeOf(context) != null) {
              Router.neglect(
                context,
                () => unawaited(ctrl.selectSpace(ctrl.spaces.first)),
              );
            } else {
              unawaited(ctrl.selectSpace(ctrl.spaces.first));
            }
          });
        }

        final Widget body;
        if (!isCompact) {
          final showAgentSplit = _agentOpen && ctrl.nodeId != null;
          final showAgentFullscreen = showAgentSplit && _agentExpanded;
          final isDarkShell = Theme.of(context).brightness == Brightness.dark;
          final stageShadows = isDarkShell
              ? [
                  BoxShadow(
                    color: Colors.black.withValues(alpha: 0.34),
                    blurRadius: 12,
                    offset: const Offset(0, 3),
                  ),
                  BoxShadow(
                    color: Colors.black.withValues(alpha: 0.22),
                    blurRadius: 3,
                    offset: const Offset(0, 1),
                  ),
                ]
              : [
                  BoxShadow(
                    color: const Color(0xFF0F172A).withValues(alpha: 0.06),
                    blurRadius: 12,
                    offset: const Offset(0, 3),
                  ),
                  BoxShadow(
                    color: const Color(0xFF0F172A).withValues(alpha: 0.035),
                    blurRadius: 3,
                    offset: const Offset(0, 1),
                  ),
                ];
          final agentShadows = isDarkShell
              ? [
                  BoxShadow(
                    color: Colors.black.withValues(alpha: 0.40),
                    blurRadius: 14,
                    offset: const Offset(0, 4),
                  ),
                  BoxShadow(
                    color: Colors.black.withValues(alpha: 0.24),
                    blurRadius: 3,
                    offset: const Offset(0, 1),
                  ),
                ]
              : [
                  BoxShadow(
                    color: const Color(0xFF0F172A).withValues(alpha: 0.08),
                    blurRadius: 14,
                    offset: const Offset(0, 4),
                  ),
                  BoxShadow(
                    color: const Color(0xFF0F172A).withValues(alpha: 0.04),
                    blurRadius: 3,
                    offset: const Offset(0, 1),
                  ),
                ];
          final Widget spaceStage = Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              if (ctrl.selectedSpace == null)
                Expanded(child: _buildEmptyWorkspaceStage(context))
              else
                Expanded(
                  child: DecoratedBox(
                    decoration: BoxDecoration(
                      borderRadius: BorderRadius.circular(18),
                      boxShadow: stageShadows,
                    ),
                    child: Material(
                      key: ValueKey(
                        'desktop_surface_stage_${ctrl.selectedSpace!.spaceHex}',
                      ),
                      color: cs.surface,
                      shape: RoundedRectangleBorder(
                        borderRadius: BorderRadius.circular(18),
                        side: BorderSide(
                          color: isDarkShell
                              ? Colors.white.withValues(alpha: 0.08)
                              : cs.outlineVariant.withValues(alpha: 0.55),
                          width: 1,
                        ),
                      ),
                      clipBehavior: Clip.antiAlias,
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.stretch,
                        children: [
                          if (_safeModeSpaces.contains(
                            _safeModeKey(ctrl.selectedSpace!.spaceHex),
                          ))
                            _buildSafeModeBanner(
                              context,
                              ctrl.selectedSpace!.spaceHex,
                            ),
                          Expanded(
                            child: DesktopSurface(
                              key: ValueKey(
                                'desktop_surface_${ctrl.activeAccountId}_${ctrl.selectedSpace!.spaceHex}',
                              ),
                              controller: ctrl,
                              nodeId: ctrl.nodeId!,
                              space: ctrl.selectedSpace!,
                              forceBuiltin: _safeModeSpaces.contains(
                                _safeModeKey(
                                  ctrl.selectedSpace!.spaceHex,
                                ),
                              ),
                              hidden: showAgentFullscreen,
                              onImportFiles: widget.onImportFiles,
                            ),
                          ),
                        ],
                      ),
                    ),
                  ),
                ),
            ],
          );

          final Widget? agentCard = (_agentEverOpened && ctrl.nodeId != null)
              ? DecoratedBox(
                  decoration: BoxDecoration(
                    borderRadius: BorderRadius.circular(18),
                    boxShadow: agentShadows,
                  ),
                  child: Material(
                    key: const ValueKey('desktop_agent_drawer_card'),
                    color: cs.surface,
                    shape: RoundedRectangleBorder(
                      borderRadius: BorderRadius.circular(18),
                      side: BorderSide(
                        color: isDarkShell
                            ? Colors.white.withValues(alpha: 0.10)
                            : cs.outlineVariant.withValues(alpha: 0.60),
                        width: 1,
                      ),
                    ),
                    clipBehavior: Clip.antiAlias,
                    child: StandaloneAppSurface(
                      key: ValueKey(
                        'standalone_app_surface_${kPkgAgent}_${ctrl.activeAccountId}_${ctrl.nodeId}',
                      ),
                      controller: ctrl,
                      nodeId: ctrl.nodeId!,
                      appId: kPkgAgent,
                      title: l10n.appNameAgent,
                      icon: Icons.auto_awesome_rounded,
                      hidden: !_agentOpen,
                      expanded: _agentExpanded,
                      onToggleExpand: () => setState(() {
                        _agentDrawer = _agentExpanded
                            ? const _AgentDrawerSplit()
                            : const _AgentDrawerFullscreen();
                      }),
                      onClose: _closeAgentDrawer,
                      onImportFiles: widget.onImportFiles,
                    ),
                  ),
                )
              : null;

          body = Row(
            children: [
              AnimatedContainer(
                duration: const Duration(milliseconds: 220),
                curve: Curves.easeOutCubic,
                width: sidebarWidth,
                child: LayoutBuilder(
                  builder: (context, railConstraints) => _buildDesktopSidebar(
                    context,
                    showExpanded:
                        _sidebarExpanded && railConstraints.maxWidth >= 200,
                  ),
                ),
              ),
              const SizedBox(width: 4),
              Expanded(
                child: LayoutBuilder(
                  builder: (context, mainConstraints) {
                    final mainWidth = mainConstraints.maxWidth;
                    final mainHeight = mainConstraints.maxHeight;
                    final handleWidth =
                        (agentCard != null &&
                            showAgentSplit &&
                            !showAgentFullscreen)
                        ? 8.0
                        : 0.0;
                    final maxDrawerWidth =
                        (mainWidth - 340.0).clamp(300.0, 680.0);
                    final effectiveAgentWidth =
                        _agentWidth.clamp(300.0, maxDrawerWidth);
                    final double spaceSlotWidth;
                    final double agentSlotWidth;
                    if (agentCard != null && showAgentFullscreen) {
                      spaceSlotWidth = 0.0;
                      agentSlotWidth = mainWidth;
                    } else if (agentCard != null && showAgentSplit) {
                      agentSlotWidth = effectiveAgentWidth.clamp(
                        0.0,
                        (mainWidth - handleWidth).clamp(0.0, mainWidth),
                      );
                      spaceSlotWidth =
                          (mainWidth - handleWidth - agentSlotWidth).clamp(
                            0.0,
                            mainWidth,
                          );
                    } else {
                      spaceSlotWidth = mainWidth;
                      agentSlotWidth = 0.0;
                    }

                    // Keep identical widget ancestry across closed/split/fullscreen
                    // transitions so neither DesktopSurface nor StandaloneAppSurface
                    // (and their underlying iframes) ever unmounts or reloads.
                    return Row(
                      children: [
                        SizedBox(
                          key: const ValueKey('desktop_space_stage_slot'),
                          width: spaceSlotWidth,
                          height: mainHeight,
                          child: ClipRect(
                            clipBehavior: spaceSlotWidth > 0
                                ? Clip.none
                                : Clip.hardEdge,
                            child: IgnorePointer(
                              ignoring: showAgentFullscreen,
                              child: OverflowBox(
                                alignment: Alignment.topLeft,
                                minWidth: spaceSlotWidth > 0
                                    ? spaceSlotWidth
                                    : 480.0,
                                maxWidth: spaceSlotWidth > 0
                                    ? spaceSlotWidth
                                    : 480.0,
                                minHeight: mainHeight,
                                maxHeight: mainHeight,
                                child: spaceStage,
                              ),
                            ),
                          ),
                        ),
                        SizedBox(
                          key: const ValueKey('desktop_agent_resize_slot'),
                          width: handleWidth,
                          height: mainHeight,
                          child: handleWidth > 0
                              ? MouseRegion(
                                  cursor: SystemMouseCursors.resizeColumn,
                                  child: GestureDetector(
                                    key: const ValueKey(
                                      'desktop_agent_resize_handle',
                                    ),
                                    behavior: HitTestBehavior.translucent,
                                    onHorizontalDragUpdate: (details) {
                                      setState(() {
                                        _agentWidth =
                                            (_agentWidth - details.delta.dx)
                                                .clamp(300.0, maxDrawerWidth);
                                      });
                                    },
                                    child: Center(
                                      child: Container(
                                        width: 3,
                                        height: 36,
                                        decoration: BoxDecoration(
                                          color: cs.outlineVariant.withValues(
                                            alpha: 0.55,
                                          ),
                                          borderRadius: BorderRadius.circular(
                                            999,
                                          ),
                                        ),
                                      ),
                                    ),
                                  ),
                                )
                              : const SizedBox.shrink(),
                        ),
                        if (agentCard != null)
                          SizedBox(
                            key: const ValueKey('desktop_agent_stage_slot'),
                            width: agentSlotWidth,
                            height: mainHeight,
                            child: ClipRect(
                              clipBehavior: agentSlotWidth > 0
                                  ? Clip.none
                                  : Clip.hardEdge,
                              child: IgnorePointer(
                                ignoring: !showAgentSplit,
                                child: OverflowBox(
                                  alignment: Alignment.topLeft,
                                  minWidth: agentSlotWidth > 0
                                      ? agentSlotWidth
                                      : effectiveAgentWidth,
                                  maxWidth: agentSlotWidth > 0
                                      ? agentSlotWidth
                                      : effectiveAgentWidth,
                                  minHeight: mainHeight,
                                  maxHeight: mainHeight,
                                  child: agentCard,
                                ),
                              ),
                            ),
                          ),
                      ],
                    );
                  },
                ),
              ),
            ],
          );
        } else {
          body = KeyedSubtree(
            key: const ValueKey('layout_compact'),
            child: Navigator(
              key: const ValueKey('compact_navigator'),
              onDidRemovePage: (page) {
                final key = page.key;
                if (key is ValueKey<String> &&
                    key.value == 'compact_agent_page' &&
                    _agentOpen) {
                  setState(() {
                    _agentDrawer = const _AgentDrawerHidden();
                  });
                } else if (key is ValueKey<String> &&
                    key.value.startsWith('compact_space_') &&
                    ctrl.selectedSpace != null) {
                  ctrl.clearSelectedSpace();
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
                    child: Builder(
                      builder: (spaceCtx) {
                        final space = ctrl.selectedSpace!;
                        final compactEntry = _compactActiveWindow;
                        final activeWin =
                            compactEntry != null &&
                                    compactEntry.spaceHex == space.spaceHex
                                ? compactEntry.info
                                : null;
                        final headerIconStyle = IconButton.styleFrom(
                          fixedSize: const Size(38, 38),
                          minimumSize: const Size(38, 38),
                          maximumSize: const Size(38, 38),
                          padding: EdgeInsets.zero,
                          tapTargetSize: MaterialTapTargetSize.shrinkWrap,
                          foregroundColor: cs.onSurfaceVariant,
                        );
                        return PopScope(
                          canPop: activeWin == null,
                          onPopInvokedWithResult: (didPop, _) {
                            if (!didPop && activeWin != null) {
                              _handleCompactActivityBack();
                            }
                          },
                          child: Material(
                            color: cs.surface,
                            child: Column(
                              crossAxisAlignment: CrossAxisAlignment.stretch,
                              children: [
                                PaneHeaderBar(
                                  padding: const EdgeInsets.fromLTRB(6, 0, 8, 0),
                                  child: Row(
                                    children: [
                                      if (activeWin == null)
                                        Semantics(
                                          button: true,
                                          label: l10n.spaces,
                                          child: IconButton(
                                            key: const ValueKey(
                                              'compact_back_to_spaces',
                                            ),
                                            style: headerIconStyle,
                                            onPressed: () {
                                              FocusManager.instance.primaryFocus
                                                  ?.unfocus();
                                              setState(() {
                                                _compactActiveWindow = null;
                                              });
                                              ctrl.clearSelectedSpace();
                                            },
                                            iconSize: 20,
                                            icon: const Icon(
                                              Icons.arrow_back_rounded,
                                            ),
                                          ),
                                        )
                                      else
                                        Semantics(
                                          button: true,
                                          label: space.name,
                                          child: IconButton(
                                            key: const ValueKey(
                                              'compact_activity_back',
                                            ),
                                            style: headerIconStyle,
                                            onPressed: () {
                                              FocusManager.instance.primaryFocus
                                                  ?.unfocus();
                                              _handleCompactActivityBack();
                                            },
                                            iconSize: 20,
                                            icon: const Icon(
                                              Icons.arrow_back_rounded,
                                            ),
                                          ),
                                        ),
                                      const SizedBox(width: 4),
                                      if (activeWin == null) ...[
                                        SpaceAvatar(
                                          spaceHex: space.spaceHex,
                                          name: space.name,
                                          iconDataUrl: space.iconDataUrl,
                                          isPersonal: space.isPersonal,
                                          size: 26,
                                          radius: 8,
                                        ),
                                        const SizedBox(width: 9),
                                        Expanded(
                                          child: Text(
                                            space.name,
                                            maxLines: 1,
                                            overflow: TextOverflow.ellipsis,
                                            style: TextStyle(
                                              color: cs.onSurface,
                                              fontSize: 15.5,
                                              fontWeight: FontWeight.w600,
                                              letterSpacing: -0.2,
                                            ),
                                          ),
                                        ),
                                      ] else
                                        Expanded(
                                          child: Column(
                                            mainAxisAlignment:
                                                MainAxisAlignment.center,
                                            crossAxisAlignment:
                                                CrossAxisAlignment.start,
                                            children: [
                                              Text(
                                                activeWin.title,
                                                key: const ValueKey(
                                                  'compact_activity_title',
                                                ),
                                                maxLines: 1,
                                                overflow: TextOverflow.ellipsis,
                                                style: TextStyle(
                                                  color: cs.onSurface,
                                                  fontSize: 15,
                                                  fontWeight: FontWeight.w600,
                                                  letterSpacing: -0.2,
                                                  height: 1.18,
                                                ),
                                              ),
                                              Text(
                                                activeWin.subtitle ??
                                                    space.name,
                                                maxLines: 1,
                                                overflow: TextOverflow.ellipsis,
                                                style: TextStyle(
                                                  color: cs.onSurfaceVariant,
                                                  fontSize: 11.5,
                                                  fontWeight: FontWeight.w400,
                                                  height: 1.18,
                                                ),
                                              ),
                                            ],
                                          ),
                                        ),
                                      const SizedBox(width: 4),
                                      IconButton(
                                        key: const ValueKey(
                                          'mobile_space_agent_toggle_button',
                                        ),
                                        style: headerIconStyle.copyWith(
                                          backgroundColor:
                                              WidgetStatePropertyAll(
                                            _agentOpen
                                                ? cs.primaryContainer
                                                : Colors.transparent,
                                          ),
                                          foregroundColor:
                                              WidgetStatePropertyAll(
                                            _agentOpen
                                                ? cs.onPrimaryContainer
                                                : cs.onSurfaceVariant,
                                          ),
                                        ),
                                        iconSize: 20,
                                        onPressed: ctrl.nodeId == null
                                            ? null
                                            : _toggleAgentDrawer,
                                        tooltip: l10n.toggleAgentDrawer,
                                        icon: Icon(
                                          _agentOpen
                                              ? Icons.auto_awesome_rounded
                                              : Icons.auto_awesome_outlined,
                                        ),
                                      ),
                                      const SizedBox(width: 2),
                                      IconButton(
                                        style: headerIconStyle,
                                        iconSize: 20,
                                        onPressed: ctrl.busy
                                            ? null
                                            : ctrl.triggerSync,
                                        tooltip: l10n.syncNow,
                                        icon: const Icon(Icons.sync_rounded),
                                      ),
                                    ],
                                  ),
                                ),
                                if (_safeModeSpaces.contains(
                                  _safeModeKey(space.spaceHex),
                                ))
                                  _buildSafeModeBanner(
                                    spaceCtx,
                                    space.spaceHex,
                                  ),
                                Expanded(
                                  child: DesktopSurface(
                                    key: _compactDesktopKey,
                                    controller: ctrl,
                                    nodeId: ctrl.nodeId!,
                                    space: space,
                                    forceBuiltin: _safeModeSpaces.contains(
                                      _safeModeKey(space.spaceHex),
                                    ),
                                    hidden: _agentOpen,
                                    onImportFiles: widget.onImportFiles,
                                    onActiveWindowChanged: (info) =>
                                        _handleCompactActiveWindowChanged(
                                      space.spaceHex,
                                      info,
                                    ),
                                  ),
                                ),
                              ],
                            ),
                          ),
                        );
                      },
                    ),
                  ),
                if (_agentOpen && ctrl.nodeId != null)
                  MaterialPage<void>(
                    key: const ValueKey('compact_agent_page'),
                    child: Material(
                      color: cs.surface,
                      child: StandaloneAppSurface(
                        key: ValueKey(
                          'standalone_app_surface_mobile_${kPkgAgent}_${ctrl.activeAccountId}_${ctrl.nodeId}',
                        ),
                        controller: ctrl,
                        nodeId: ctrl.nodeId!,
                        appId: kPkgAgent,
                        title: l10n.appNameAgent,
                        icon: Icons.auto_awesome_rounded,
                        hidden: false,
                        expanded: true,
                        onClose: _closeAgentDrawer,
                        onImportFiles: widget.onImportFiles,
                      ),
                    ),
                  ),
              ],
            ),
          );
        }

        return CallbackShortcuts(
          bindings: <ShortcutActivator, VoidCallback>{
            const SingleActivator(LogicalKeyboardKey.keyJ, control: true):
                _toggleAgentDrawer,
            const SingleActivator(LogicalKeyboardKey.keyJ, meta: true):
                _toggleAgentDrawer,
          },
          child: Scaffold(
          backgroundColor: isCompact ? cs.surface : cs.surfaceContainer,
          body: SafeArea(
            child: Padding(
              padding: isCompact
                  ? EdgeInsets.zero
                  : const EdgeInsets.fromLTRB(0, 8, 8, 8),
              child: Column(
                children: [
                  if (ctrl.hasError &&
                      (ModalRoute.of(context)?.isCurrent ?? true))
                    Padding(
                      padding: EdgeInsets.only(bottom: isCompact ? 0 : 10),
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
        ),
        );
      },
    );
  }

  Widget _buildAccountProfileTrigger(
    BuildContext context, {
    required WorkspaceController ctrl,
    required bool isMobile,
  }) {
    final cs = Theme.of(context).colorScheme;
    final l10n = AppLocalizations.of(context)!;
    final account = ctrl.activeAccount;
    final userHex = ctrl.status?.userHex;
    final trimmedLabel = account?.label?.trim();
    final hasLabel = trimmedLabel != null && trimmedLabel.isNotEmpty;
    final shortUserHex = userHex != null ? formatShortHex(userHex) : null;

    final Widget textBlock;
    if (hasLabel) {
      textBlock = Column(
        key: ValueKey(
          isMobile
              ? 'account_pill_text_column_mobile'
              : 'account_pill_text_column_desktop',
        ),
        crossAxisAlignment: CrossAxisAlignment.start,
        mainAxisSize: MainAxisSize.min,
        children: [
          Text(
            trimmedLabel,
            maxLines: 1,
            overflow: TextOverflow.ellipsis,
            style: TextStyle(
              color: cs.onSurface,
              fontSize: isMobile ? 15 : 14,
              fontWeight: FontWeight.w700,
              letterSpacing: -0.2,
              height: 1.15,
            ),
          ),
          if (shortUserHex != null) ...[
            const SizedBox(height: 1),
            Text(
              shortUserHex,
              maxLines: 1,
              overflow: TextOverflow.ellipsis,
              style: TextStyle(
                color: cs.onSurfaceVariant,
                fontSize: 11,
                fontWeight: FontWeight.w500,
                fontFamily: kMonoFontFallback.first,
                fontFamilyFallback: kMonoFontFallback,
                height: 1.15,
              ),
            ),
          ],
        ],
      );
    } else {
      textBlock = Text(
        shortUserHex ?? l10n.accountsTitle,
        maxLines: 1,
        overflow: TextOverflow.ellipsis,
        style: TextStyle(
          color: cs.onSurface,
          fontSize: isMobile ? 15 : 14,
          fontWeight: FontWeight.w700,
          letterSpacing: -0.2,
          fontFamily: shortUserHex != null ? kMonoFontFallback.first : null,
          fontFamilyFallback: shortUserHex != null ? kMonoFontFallback : null,
        ),
      );
    }

    return Tooltip(
      message: l10n.switchAccount,
      child: Material(
        color: Colors.transparent,
        borderRadius: BorderRadius.circular(12),
        clipBehavior: Clip.antiAlias,
        child: InkWell(
          key: ValueKey(
            isMobile
                ? 'account_switcher_mobile_button'
                : 'account_switcher_button',
          ),
          onTap: () => unawaited(showAccountSwitcherModal(context, ctrl)),
          child: ConstrainedBox(
            constraints: BoxConstraints(minHeight: isMobile ? 42 : 40),
            child: Padding(
              padding: EdgeInsets.symmetric(
                horizontal: isMobile ? 6 : 6,
                vertical: 4,
              ),
              child: Row(
                mainAxisSize: isMobile ? MainAxisSize.min : MainAxisSize.max,
                crossAxisAlignment: CrossAxisAlignment.center,
                children: [
                  Badge.count(
                    isLabelVisible: ctrl.otherAccountsPendingPairingsCount > 0,
                    count: ctrl.otherAccountsPendingPairingsCount,
                    child: IdentityAvatar(
                      size: isMobile ? 32 : 30,
                      seedHex: userHex ?? ctrl.activeAccountId,
                      label: account?.label,
                      showPresence: true,
                      online: ctrl.nodeId != null,
                      syncing: ctrl.busy || ctrl.syncingPulse,
                      presenceCutoutColor:
                          isMobile ? cs.surface : cs.surfaceContainer,
                    ),
                  ),
                  const SizedBox(width: 9),
                  if (isMobile)
                    Flexible(child: textBlock)
                  else
                    Expanded(child: textBlock),
                  const SizedBox(width: 4),
                  Icon(
                    Icons.unfold_more_rounded,
                    key: ValueKey(
                      isMobile
                          ? 'account_pill_chevron_mobile'
                          : 'account_pill_chevron_desktop',
                    ),
                    size: 18,
                    color: cs.onSurfaceVariant,
                  ),
                ],
              ),
            ),
          ),
        ),
      ),
    );
  }

  Widget _buildDesktopSidebar(
    BuildContext context, {
    required bool showExpanded,
  }) {
    if (!showExpanded) {
      return _buildCollapsedSpaceRail(context);
    }

    final cs = Theme.of(context).colorScheme;
    final l10n = AppLocalizations.of(context)!;
    final ctrl = widget.controller;

    return Container(
      color: cs.surfaceContainer,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          PaneHeaderBar(
            showDivider: false,
            padding: const EdgeInsets.fromLTRB(8, 6, 4, 6),
            child: Row(
              children: [
                Expanded(
                  child: _buildAccountProfileTrigger(
                    context,
                    ctrl: ctrl,
                    isMobile: false,
                  ),
                ),
                const SizedBox(width: 2),
                IconButton(
                  key: const ValueKey('desktop_sidebar_toggle'),
                  visualDensity: VisualDensity.compact,
                  onPressed: () => setState(() => _sidebarExpanded = false),
                  tooltip: l10n.collapseSidebar,
                  icon: const Icon(Icons.chevron_left_rounded),
                ),
              ],
            ),
          ),
          Expanded(
            child: (ctrl.spaces.isEmpty && ctrl.pendingInvitations.isEmpty)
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
                          itemCount:
                              ctrl.spaces.length + ctrl.pendingInvitations.length,
                          separatorBuilder: (_, _) =>
                              const SizedBox(height: 4),
                          itemBuilder: (context, index) {
                            if (index < ctrl.spaces.length) {
                              final space = ctrl.spaces[index];
                              final selected =
                                  ctrl.selectedSpace?.spaceHex == space.spaceHex;
                              return Builder(
                                builder: (itemContext) => _SpaceNavItem(
                                  space: space,
                                  selected: selected,
                                  roleLabel: localizeRole(l10n, space.role),
                                  progress:
                                      ctrl.domainSyncProgress[space.domainHex],
                                  onTap: () => unawaited(_selectSpace(space)),
                                  onLongPress: () => unawaited(
                                    _showSpaceContextMenu(
                                      itemContext,
                                      space,
                                      null,
                                    ),
                                  ),
                                  onSecondaryTapUp: (details) => unawaited(
                                    _showSpaceContextMenu(
                                      itemContext,
                                      space,
                                      details.globalPosition,
                                    ),
                                  ),
                                ),
                              );
                            }
                            final pending = ctrl.pendingInvitations[
                                index - ctrl.spaces.length];
                            return _PendingSpaceNavItem(
                              pending: pending,
                              progress:
                                  ctrl.domainSyncProgress[pending.domainHex],
                              l10n: l10n,
                              onCancel: () => unawaited(
                                ctrl.cancelPendingInvitation(
                                  pending.invitationHex,
                                ),
                              ),
                            );
                          },
                        ),
                      ),
                    ],
                  ),
          ),
          Divider(
            indent: 12,
            endIndent: 12,
            height: 1,
            color: cs.outlineVariant.withValues(alpha: 0.45),
          ),
          Padding(
            padding: const EdgeInsets.all(10),
            child: Builder(
              builder: (context) {
                final footerButtonShape = RoundedRectangleBorder(
                  borderRadius: BorderRadius.circular(10),
                );
                final footerIconStyle = IconButton.styleFrom(
                  fixedSize: const Size(36, 36),
                  minimumSize: const Size(36, 36),
                  maximumSize: const Size(36, 36),
                  padding: EdgeInsets.zero,
                  tapTargetSize: MaterialTapTargetSize.shrinkWrap,
                  backgroundColor: cs.surfaceContainerHigh,
                  foregroundColor: cs.onSurfaceVariant,
                  shape: footerButtonShape,
                );
                return Row(
                  children: [
                    Expanded(
                      child: FilledButton.tonalIcon(
                        key: const ValueKey('desktop_pairing_button'),
                        style: FilledButton.styleFrom(
                          fixedSize: const Size.fromHeight(36),
                          minimumSize: const Size(0, 36),
                          maximumSize: const Size(double.infinity, 36),
                          padding: const EdgeInsets.symmetric(horizontal: 10),
                          tapTargetSize: MaterialTapTargetSize.shrinkWrap,
                          backgroundColor: cs.surfaceContainerHigh,
                          foregroundColor: cs.onSurface,
                          shape: footerButtonShape,
                          textStyle: const TextStyle(
                            fontSize: 13,
                            fontWeight: FontWeight.w600,
                          ),
                        ),
                        onPressed: () => showPairingModal(context, ctrl),
                        icon: const Icon(Icons.devices_rounded, size: 16),
                        label: Text(
                          ctrl.pendingPairingsCount > 0
                              ? l10n.devicesAndPairingWithCount(
                                  ctrl.pendingPairingsCount,
                                )
                              : l10n.devicesAndPairing,
                          maxLines: 1,
                          overflow: TextOverflow.ellipsis,
                        ),
                      ),
                    ),
                    const SizedBox(width: 6),
                    IconButton(
                      key: const ValueKey('desktop_agent_toggle_button'),
                      style: _agentOpen
                          ? footerIconStyle.copyWith(
                              backgroundColor: WidgetStatePropertyAll(
                                cs.primaryContainer,
                              ),
                              foregroundColor: WidgetStatePropertyAll(
                                cs.onPrimaryContainer,
                              ),
                            )
                          : footerIconStyle,
                      onPressed:
                          ctrl.nodeId == null ? null : _toggleAgentDrawer,
                      tooltip: l10n.toggleAgentDrawer,
                      iconSize: 18,
                      icon: Icon(
                        _agentOpen
                            ? Icons.auto_awesome_rounded
                            : Icons.auto_awesome_outlined,
                      ),
                    ),
                    const SizedBox(width: 6),
                    IconButton(
                      key: const ValueKey('desktop_sync_button'),
                      style: footerIconStyle,
                      onPressed: ctrl.busy ? null : ctrl.triggerSync,
                      tooltip: l10n.syncNow,
                      iconSize: 18,
                      icon: const Icon(Icons.sync_rounded),
                    ),
                    const SizedBox(width: 6),
                    IconButton(
                      key: const ValueKey('desktop_settings_button'),
                      style: footerIconStyle,
                      onPressed: () => unawaited(
                        showClientSettings(context, ctrl),
                      ),
                      tooltip: l10n.settingsTitle,
                      iconSize: 18,
                      icon: const Icon(Icons.settings_outlined),
                    ),
                  ],
                );
              },
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildCollapsedSpaceRail(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    final l10n = AppLocalizations.of(context)!;
    final ctrl = widget.controller;
    final userHex = ctrl.status?.userHex;

    return Container(
      color: cs.surfaceContainer,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.center,
        children: [
          Padding(
            padding: const EdgeInsets.fromLTRB(0, 10, 0, 8),
            child: Badge.count(
              isLabelVisible: ctrl.otherAccountsPendingPairingsCount > 0,
              count: ctrl.otherAccountsPendingPairingsCount,
              child: IconButton(
                key: const ValueKey('account_switcher_rail_button'),
                padding: EdgeInsets.zero,
                constraints: const BoxConstraints.tightFor(
                  width: 42,
                  height: 42,
                ),
                onPressed: () => unawaited(
                  showAccountSwitcherModal(context, ctrl),
                ),
                tooltip: l10n.switchAccount,
                icon: IdentityAvatar(
                  size: 34,
                  seedHex: userHex ?? ctrl.activeAccountId,
                  label: ctrl.activeAccount?.label,
                  showPresence: true,
                  online: ctrl.nodeId != null,
                  syncing: ctrl.busy || ctrl.syncingPulse,
                  presenceCutoutColor: cs.surfaceContainer,
                ),
              ),
            ),
          ),
          Divider(
            indent: 18,
            endIndent: 18,
            height: 10,
            color: cs.outlineVariant.withValues(alpha: 0.45),
          ),
          Expanded(
            child: ListView(
              padding: const EdgeInsets.symmetric(vertical: 4),
              children: [
                for (int i = 0; i < ctrl.spaces.length; i++) ...[
                  if (i > 0 &&
                      ctrl.spaces[i - 1].isPersonal &&
                      !ctrl.spaces[i].isPersonal)
                    Padding(
                      padding: const EdgeInsets.fromLTRB(22, 2, 22, 8),
                      child: Container(
                        height: 2,
                        decoration: BoxDecoration(
                          color: cs.outlineVariant.withValues(alpha: 0.55),
                          borderRadius: BorderRadius.circular(2),
                        ),
                      ),
                    ),
                  Padding(
                    padding: const EdgeInsets.only(bottom: 8),
                    child: Builder(
                      builder: (itemContext) => _SpaceRailItem(
                        space: ctrl.spaces[i],
                        selected: ctrl.selectedSpace?.spaceHex ==
                            ctrl.spaces[i].spaceHex,
                        roleLabel: localizeRole(l10n, ctrl.spaces[i].role),
                        progress:
                            ctrl.domainSyncProgress[ctrl.spaces[i].domainHex],
                        onTap: () => unawaited(_selectSpace(ctrl.spaces[i])),
                        onLongPress: () => unawaited(
                          _showSpaceContextMenu(
                            itemContext,
                            ctrl.spaces[i],
                            null,
                          ),
                        ),
                        onSecondaryTapUp: (details) => unawaited(
                          _showSpaceContextMenu(
                            itemContext,
                            ctrl.spaces[i],
                            details.globalPosition,
                          ),
                        ),
                      ),
                    ),
                  ),
                ],
                for (final pending in ctrl.pendingInvitations)
                  Padding(
                    padding: const EdgeInsets.only(bottom: 8),
                    child: _PendingSpaceRailItem(
                      pending: pending,
                      progress: ctrl.domainSyncProgress[pending.domainHex],
                      l10n: l10n,
                      onTap: () => setState(() => _sidebarExpanded = true),
                    ),
                  ),
                const SizedBox(height: 4),
                Center(
                  child: IconButton.filledTonal(
                    key: const ValueKey('desktop_new_space_button'),
                    onPressed: ctrl.busy ? null : _promptNewSpace,
                    tooltip: l10n.newSpace,
                    icon: const Icon(Icons.add_rounded),
                  ),
                ),
                const SizedBox(height: 4),
                Center(
                  child: IconButton(
                    key: const ValueKey('desktop_join_space_button'),
                    onPressed: ctrl.busy ? null : _openJoinSpace,
                    tooltip: l10n.joinSpace,
                    icon: const Icon(Icons.group_add_outlined),
                  ),
                ),
              ],
            ),
          ),
          Divider(
            indent: 18,
            endIndent: 18,
            height: 10,
            color: cs.outlineVariant.withValues(alpha: 0.45),
          ),
          Padding(
            padding: const EdgeInsets.only(bottom: 8),
            child: Column(
              mainAxisSize: MainAxisSize.min,
              children: [
                IconButton(
                  key: const ValueKey('desktop_agent_toggle_button'),
                  style: _agentOpen
                      ? IconButton.styleFrom(
                          backgroundColor: cs.primaryContainer,
                          foregroundColor: cs.onPrimaryContainer,
                        )
                      : null,
                  onPressed: ctrl.nodeId == null ? null : _toggleAgentDrawer,
                  tooltip: l10n.toggleAgentDrawer,
                  icon: Icon(
                    _agentOpen
                        ? Icons.auto_awesome_rounded
                        : Icons.auto_awesome_outlined,
                    size: 20,
                  ),
                ),
                Badge.count(
                  isLabelVisible: ctrl.pendingPairingsCount > 0,
                  count: ctrl.pendingPairingsCount,
                  child: IconButton(
                    key: const ValueKey('desktop_pairing_button'),
                    onPressed: () => showPairingModal(context, ctrl),
                    tooltip: l10n.devicesAndPairing,
                    icon: const Icon(Icons.devices_rounded, size: 20),
                  ),
                ),
                IconButton(
                  key: const ValueKey('desktop_sync_button'),
                  onPressed: ctrl.busy ? null : ctrl.triggerSync,
                  tooltip: l10n.syncNow,
                  icon: const Icon(Icons.sync_rounded, size: 20),
                ),
                IconButton(
                  key: const ValueKey('desktop_settings_button'),
                  onPressed: () => unawaited(showClientSettings(context, ctrl)),
                  tooltip: l10n.settingsTitle,
                  icon: const Icon(Icons.settings_outlined, size: 20),
                ),
                IconButton(
                  key: const ValueKey('desktop_sidebar_toggle'),
                  onPressed: () => setState(() => _sidebarExpanded = true),
                  tooltip: l10n.expandSidebar,
                  icon: const Icon(Icons.chevron_right_rounded, size: 20),
                ),
              ],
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

    return ColoredBox(
      color: cs.surfaceContainerLow,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          ColoredBox(
            color: cs.surface,
            child: PaneHeaderBar(
              showDivider: true,
              padding: const EdgeInsets.fromLTRB(12, 8, 8, 8),
              child: Row(
              children: [
                Expanded(
                  child: Align(
                    alignment: Alignment.centerLeft,
                    child: _buildAccountProfileTrigger(
                      context,
                      ctrl: ctrl,
                      isMobile: true,
                    ),
                  ),
                ),
                const SizedBox(width: 4),
                IconButton(
                  key: const ValueKey('mobile_agent_toggle_button'),
                  style: IconButton.styleFrom(
                    fixedSize: const Size(38, 38),
                    minimumSize: const Size(38, 38),
                    maximumSize: const Size(38, 38),
                    padding: EdgeInsets.zero,
                    tapTargetSize: MaterialTapTargetSize.shrinkWrap,
                    backgroundColor:
                        _agentOpen ? cs.primaryContainer : Colors.transparent,
                    foregroundColor: _agentOpen
                        ? cs.onPrimaryContainer
                        : cs.onSurfaceVariant,
                  ),
                  iconSize: 21,
                  onPressed: ctrl.nodeId == null ? null : _toggleAgentDrawer,
                  tooltip: l10n.toggleAgentDrawer,
                  icon: Icon(
                    _agentOpen
                        ? Icons.auto_awesome_rounded
                        : Icons.auto_awesome_outlined,
                  ),
                ),
                const SizedBox(width: 2),
                Badge.count(
                  isLabelVisible: ctrl.pendingPairingsCount > 0,
                  count: ctrl.pendingPairingsCount,
                  child: IconButton(
                    key: const ValueKey('mobile_pairing_button'),
                    style: IconButton.styleFrom(
                      fixedSize: const Size(38, 38),
                      minimumSize: const Size(38, 38),
                      maximumSize: const Size(38, 38),
                      padding: EdgeInsets.zero,
                      tapTargetSize: MaterialTapTargetSize.shrinkWrap,
                      foregroundColor: cs.onSurfaceVariant,
                    ),
                    iconSize: 21,
                    onPressed: () => showPairingModal(context, ctrl),
                    tooltip: l10n.devicesAndPairing,
                    icon: const Icon(Icons.devices_rounded),
                  ),
                ),
                const SizedBox(width: 2),
                IconButton(
                  key: const ValueKey('mobile_settings_button'),
                  style: IconButton.styleFrom(
                    fixedSize: const Size(38, 38),
                    minimumSize: const Size(38, 38),
                    maximumSize: const Size(38, 38),
                    padding: EdgeInsets.zero,
                    tapTargetSize: MaterialTapTargetSize.shrinkWrap,
                    foregroundColor: cs.onSurfaceVariant,
                  ),
                  iconSize: 21,
                  onPressed: () => unawaited(showClientSettings(context, ctrl)),
                  tooltip: l10n.settingsTitle,
                  icon: const Icon(Icons.settings_outlined),
                ),
              ],
            ),
            ),
          ),
          Expanded(
            child: RefreshIndicator(
              key: const ValueKey('mobile_spaces_refresh_indicator'),
              onRefresh: ctrl.triggerSync,
              child: (ctrl.spaces.isEmpty && ctrl.pendingInvitations.isEmpty)
                  ? LayoutBuilder(
                      builder: (ctx, boxConstraints) => SingleChildScrollView(
                        physics: const AlwaysScrollableScrollPhysics(),
                        child: ConstrainedBox(
                          constraints: BoxConstraints(
                            minHeight: boxConstraints.maxHeight,
                          ),
                          child: Center(
                            child: Padding(
                              padding: const EdgeInsets.all(24),
                              child: Column(
                                mainAxisSize: MainAxisSize.min,
                                children: [
                                  Container(
                                    width: 68,
                                    height: 68,
                                    decoration: BoxDecoration(
                                      color: cs.primaryContainer
                                          .withValues(alpha: 0.28),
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
                                        onPressed:
                                            ctrl.busy ? null : _promptNewSpace,
                                        icon:
                                            const Icon(Icons.add_rounded, size: 18),
                                        label: Text(l10n.newSpace),
                                      ),
                                      FilledButton.tonalIcon(
                                        key: const ValueKey(
                                          'mobile_empty_join_space_button',
                                        ),
                                        onPressed:
                                            ctrl.busy ? null : _openJoinSpace,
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
                          ),
                        ),
                      ),
                    )
                  : ListView(
                      physics: const AlwaysScrollableScrollPhysics(),
                      padding: const EdgeInsets.fromLTRB(16, 14, 16, 24),
                      children: [
                        Padding(
                          padding: const EdgeInsets.fromLTRB(2, 0, 0, 10),
                          child: Row(
                            children: [
                              Expanded(
                                child: Text(
                                  l10n.spaces.toUpperCase(),
                                  style: TextStyle(
                                    color: cs.onSurfaceVariant,
                                    fontSize: 11,
                                    fontWeight: FontWeight.w600,
                                    letterSpacing: 0.7,
                                  ),
                                ),
                              ),
                              TextButton.icon(
                                key: const ValueKey(
                                  'mobile_bar_join_space_button',
                                ),
                                style: TextButton.styleFrom(
                                  minimumSize: const Size(0, 32),
                                  padding: const EdgeInsets.symmetric(
                                    horizontal: 10,
                                  ),
                                  foregroundColor: cs.onSurfaceVariant,
                                  textStyle: const TextStyle(
                                    fontSize: 12.5,
                                    fontWeight: FontWeight.w500,
                                  ),
                                ),
                                onPressed: ctrl.busy ? null : _openJoinSpace,
                                icon: const Icon(
                                  Icons.group_add_outlined,
                                  size: 15,
                                ),
                                label: Text(l10n.joinSpace),
                              ),
                              const SizedBox(width: 4),
                              FilledButton.tonalIcon(
                                key: const ValueKey(
                                  'mobile_bar_new_space_button',
                                ),
                                style: FilledButton.styleFrom(
                                  minimumSize: const Size(0, 32),
                                  padding: const EdgeInsets.symmetric(
                                    horizontal: 11,
                                  ),
                                  backgroundColor: cs.primaryContainer,
                                  foregroundColor: cs.onPrimaryContainer,
                                  textStyle: const TextStyle(
                                    fontSize: 12.5,
                                    fontWeight: FontWeight.w600,
                                  ),
                                ),
                                onPressed: ctrl.busy ? null : _promptNewSpace,
                                icon: const Icon(Icons.add_rounded, size: 15),
                                label: Text(l10n.newSpace),
                              ),
                            ],
                          ),
                        ),
                        for (var index = 0;
                            index <
                                ctrl.spaces.length +
                                    ctrl.pendingInvitations.length;
                            index++) ...[
                          if (index > 0) const SizedBox(height: 8),
                          if (index < ctrl.spaces.length)
                            Builder(
                              builder: (itemContext) {
                                final space = ctrl.spaces[index];
                                return _MobileSpaceCard(
                                  space: space,
                                  roleLabel: localizeRole(l10n, space.role),
                                  memberCountLabel: l10n.memberCount(
                                    space.memberCount.toInt(),
                                  ),
                                  progress:
                                      ctrl.domainSyncProgress[space.domainHex],
                                  onTap: () => unawaited(_selectSpace(space)),
                                  onLongPress: () => unawaited(
                                    _showSpaceContextMenu(
                                      itemContext,
                                      space,
                                      null,
                                    ),
                                  ),
                                  onMenuPressed: (menuContext) => unawaited(
                                    _showSpaceContextMenu(
                                      menuContext,
                                      space,
                                      null,
                                    ),
                                  ),
                                );
                              },
                            )
                          else
                            _PendingMobileSpaceCard(
                              pending: ctrl.pendingInvitations[
                                  index - ctrl.spaces.length],
                              progress: ctrl.domainSyncProgress[
                                  ctrl.pendingInvitations[
                                          index - ctrl.spaces.length]
                                      .domainHex],
                              l10n: l10n,
                              onCancel: () => unawaited(
                                ctrl.cancelPendingInvitation(
                                  ctrl.pendingInvitations[
                                          index - ctrl.spaces.length]
                                      .invitationHex,
                                ),
                              ),
                            ),
                        ],
                      ],
                    ),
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
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(18),
        side: BorderSide(
          color: cs.outlineVariant.withValues(alpha: 0.45),
          width: 1,
        ),
      ),
      clipBehavior: Clip.antiAlias,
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
                  (ctrl.spaces.isEmpty && ctrl.pendingInvitations.isEmpty)
                      ? l10n.noSpaces
                      : l10n.spaces,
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
                      icon: const Icon(Icons.group_add_rounded, size: 18),
                      label: Text(l10n.joinSpace),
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

class _MobileSpaceCard extends StatelessWidget {
  final SpaceSummaryDto space;
  final String roleLabel;
  final String memberCountLabel;
  final DomainSyncProgressDto? progress;
  final VoidCallback onTap;
  final VoidCallback? onLongPress;
  final void Function(BuildContext menuContext)? onMenuPressed;

  const _MobileSpaceCard({
    required this.space,
    required this.roleLabel,
    required this.memberCountLabel,
    this.progress,
    required this.onTap,
    this.onLongPress,
    this.onMenuPressed,
  });

  @override
  Widget build(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    final l10n = AppLocalizations.of(context)!;
    final String? subtitle = space.isPersonal
        ? (space.name.trim().toLowerCase() ==
                l10n.personalSpaceBadge.trim().toLowerCase()
            ? null
            : l10n.personalSpaceBadge)
        : '$roleLabel · $memberCountLabel';
    return Semantics(
      button: true,
      child: Material(
        key: ValueKey('mobile_space_card_${space.spaceHex}'),
        color: cs.surface,
        shape: RoundedRectangleBorder(
          borderRadius: BorderRadius.circular(14),
          side: BorderSide(
            color: cs.outlineVariant.withValues(alpha: 0.9),
            width: 1,
          ),
        ),
        clipBehavior: Clip.antiAlias,
        child: InkWell(
          onTap: onTap,
          onLongPress: onLongPress,
          child: Stack(
            children: [
              Padding(
                padding: const EdgeInsets.fromLTRB(12, 11, 4, 11),
                child: Row(
                  children: [
                    SpaceAvatar(
                      spaceHex: space.spaceHex,
                      name: space.name,
                      iconDataUrl: space.iconDataUrl,
                      isPersonal: space.isPersonal,
                      size: 40,
                      radius: 11,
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
                              fontSize: 15,
                              fontWeight: FontWeight.w600,
                              letterSpacing: -0.1,
                            ),
                          ),
                          if (subtitle != null) ...[
                            const SizedBox(height: 2),
                            Text(
                              subtitle,
                              maxLines: 1,
                              overflow: TextOverflow.ellipsis,
                              style: TextStyle(
                                color: cs.onSurfaceVariant,
                                fontSize: 12.5,
                                fontWeight: FontWeight.w400,
                              ),
                            ),
                          ],
                        ],
                      ),
                    ),
                    const SizedBox(width: 2),
                    Builder(
                      builder: (menuContext) => IconButton(
                        key: ValueKey('mobile_space_menu_${space.spaceHex}'),
                        onPressed: onMenuPressed == null
                            ? null
                            : () => onMenuPressed!(menuContext),
                        visualDensity: VisualDensity.compact,
                        icon: Icon(
                          Icons.more_horiz_rounded,
                          size: 19,
                          color: cs.onSurfaceVariant,
                        ),
                      ),
                    ),
                  ],
                ),
              ),
              _SpaceBottomProgressBar(
                progress: progress,
                progressKey: ValueKey('mobile_space_progress_${space.spaceHex}'),
              ),
            ],
          ),
        ),
      ),
    );
  }
}

class _SpaceRailItem extends StatelessWidget {
  final SpaceSummaryDto space;
  final bool selected;
  final String roleLabel;
  final DomainSyncProgressDto? progress;
  final VoidCallback onTap;
  final VoidCallback? onLongPress;
  final void Function(TapUpDetails)? onSecondaryTapUp;

  const _SpaceRailItem({
    required this.space,
    required this.selected,
    required this.roleLabel,
    this.progress,
    required this.onTap,
    this.onLongPress,
    this.onSecondaryTapUp,
  });

  @override
  Widget build(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    final l10n = AppLocalizations.of(context)!;
    final tooltipLabel = space.isPersonal
        ? '${space.name} · ${l10n.personalSpaceBadge}'
        : '${space.name} · $roleLabel';
    return Semantics(
      button: true,
      selected: selected,
      label: tooltipLabel,
      child: Tooltip(
        message: tooltipLabel,
        child: SizedBox(
          height: 46,
          child: Stack(
            alignment: Alignment.centerLeft,
            children: [
              AnimatedContainer(
                duration: const Duration(milliseconds: 180),
                curve: Curves.easeOutCubic,
                width: 4,
                height: selected ? 28 : 0,
                decoration: BoxDecoration(
                  color: cs.primary,
                  borderRadius: const BorderRadius.horizontal(
                    right: Radius.circular(4),
                  ),
                ),
              ),
              Center(
                child: Material(
                  key: ValueKey('space_nav_item_${space.spaceHex}'),
                  color: Colors.transparent,
                  borderRadius: BorderRadius.circular(selected ? 13 : 21),
                  clipBehavior: Clip.antiAlias,
                  child: InkWell(
                    onTap: onTap,
                    onLongPress: onLongPress,
                    onSecondaryTapUp: onSecondaryTapUp,
                    child: Stack(
                      alignment: Alignment.center,
                      children: [
                        SpaceAvatar(
                          spaceHex: space.spaceHex,
                          name: space.name,
                          iconDataUrl: space.iconDataUrl,
                          isPersonal: space.isPersonal,
                          size: 42,
                          radius: selected ? 13 : 21,
                        ),
                        _SpaceBottomProgressBar(
                          progress: progress,
                          progressKey:
                              ValueKey('space_rail_progress_${space.spaceHex}'),
                        ),
                      ],
                    ),
                  ),
                ),
              ),
            ],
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
  final DomainSyncProgressDto? progress;
  final VoidCallback onTap;
  final VoidCallback? onLongPress;
  final void Function(TapUpDetails)? onSecondaryTapUp;

  const _SpaceNavItem({
    required this.space,
    required this.selected,
    required this.roleLabel,
    this.progress,
    required this.onTap,
    this.onLongPress,
    this.onSecondaryTapUp,
  });

  @override
  State<_SpaceNavItem> createState() => _SpaceNavItemState();
}

class _SpaceNavItemState extends State<_SpaceNavItem> {
  bool _hovered = false;

  @override
  Widget build(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    final l10n = AppLocalizations.of(context)!;
    final bg = widget.selected
        ? cs.secondaryContainer
        : _hovered
            ? cs.onSurface.withValues(alpha: 0.06)
            : const Color(0x00000000);
    return Semantics(
      button: true,
      selected: widget.selected,
      child: Material(
        key: ValueKey('space_nav_item_${widget.space.spaceHex}'),
        color: bg,
        borderRadius: BorderRadius.circular(widget.selected ? 24 : 14),
        clipBehavior: Clip.antiAlias,
        child: InkWell(
          onTap: widget.onTap,
          onLongPress: widget.onLongPress,
          onSecondaryTapUp: widget.onSecondaryTapUp,
          onHover: (v) => setState(() => _hovered = v),
          child: Stack(
            children: [
              ConstrainedBox(
                constraints: const BoxConstraints(minHeight: 48),
                child: Padding(
                  padding: const EdgeInsets.symmetric(
                    horizontal: 14,
                    vertical: 8,
                  ),
                  child: Row(
                    children: [
                      SpaceAvatar(
                        spaceHex: widget.space.spaceHex,
                        name: widget.space.name,
                        iconDataUrl: widget.space.iconDataUrl,
                        isPersonal: widget.space.isPersonal,
                        size: 28,
                        radius: 9,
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
                      if (widget.space.isPersonal)
                        StatusPill(
                          label: l10n.personalSpaceBadge,
                          color: cs.tertiary,
                        )
                      else
                        StatusPill(
                          label: widget.roleLabel,
                          color: widget.selected
                              ? cs.primary
                              : cs.onSurfaceVariant,
                        ),
                    ],
                  ),
                ),
              ),
              _SpaceBottomProgressBar(
                progress: widget.progress,
                progressKey: ValueKey(
                  'space_nav_progress_${widget.space.spaceHex}',
                ),
              ),
            ],
          ),
        ),
      ),
    );
  }
}

String _shortDomainHex(String hex) {
  if (hex.length <= 12) return hex;
  return '${hex.substring(0, 6)}…${hex.substring(hex.length - 6)}';
}

String _pendingDisplayTitle(PendingInvitationDto pending) {
  final hint = pending.hintSpaceName?.trim();
  if (hint != null && hint.isNotEmpty) return hint;
  return _shortDomainHex(pending.domainHex);
}

bool _isSyncProgressActive(DomainSyncProgressDto? p) =>
    p != null && p.phase != DomainSyncPhaseDto.idle;

double? _syncProgressValue(DomainSyncProgressDto? p) {
  if (p == null) return null;
  return switch (p.phase) {
    DomainSyncPhaseDto.syncingMetadata => p.metaTotal > BigInt.zero
        ? (p.metaDone.toDouble() / p.metaTotal.toDouble()).clamp(0.0, 1.0)
        : null,
    DomainSyncPhaseDto.syncingBodies => p.bytesTotal > BigInt.zero
        ? (p.bytesDone.toDouble() / p.bytesTotal.toDouble()).clamp(0.0, 1.0)
        : (p.filesTotal > BigInt.zero
            ? (p.filesDone.toDouble() / p.filesTotal.toDouble()).clamp(0.0, 1.0)
            : null),
    DomainSyncPhaseDto.connecting ||
    DomainSyncPhaseDto.waitingPeer ||
    DomainSyncPhaseDto.waitingHost ||
    DomainSyncPhaseDto.idle =>
      null,
  };
}

String _pendingStatusText(
  AppLocalizations l10n,
  PendingInvitationDto pending,
  DomainSyncProgressDto? progress,
) {
  if (progress != null && progress.phase != DomainSyncPhaseDto.idle) {
    return switch (progress.phase) {
      DomainSyncPhaseDto.syncingMetadata => l10n.joiningSpaceProgressMeta,
      DomainSyncPhaseDto.syncingBodies => l10n.joiningSpaceProgressBodies,
      DomainSyncPhaseDto.waitingHost => l10n.joiningSpaceWaitingHost,
      DomainSyncPhaseDto.waitingPeer => l10n.joiningSpaceApplying,
      DomainSyncPhaseDto.connecting ||
      DomainSyncPhaseDto.idle =>
        l10n.joiningSpaceSyncing,
    };
  }
  return switch (pending.phase) {
    InvitationPhaseDto.pendingHost => l10n.joiningSpaceWaitingHost,
    InvitationPhaseDto.admitted => l10n.joiningSpaceSyncing,
    InvitationPhaseDto.rejected => l10n.joiningSpaceApplying,
  };
}

class _SpaceBottomProgressBar extends StatelessWidget {
  final DomainSyncProgressDto? progress;
  final bool forceIndeterminateWhenActive;
  final Key? progressKey;

  const _SpaceBottomProgressBar({
    this.progress,
    this.forceIndeterminateWhenActive = false,
    this.progressKey,
  });

  @override
  Widget build(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    final active =
        forceIndeterminateWhenActive || _isSyncProgressActive(progress);
    final value = _syncProgressValue(progress);
    return Positioned(
      left: 0,
      right: 0,
      bottom: 0,
      child: ExcludeSemantics(
        child: IgnorePointer(
          child: AnimatedOpacity(
            opacity: active ? 1.0 : 0.0,
            duration: const Duration(milliseconds: 220),
            curve: Curves.easeOut,
            child: active
                ? LinearProgressIndicator(
                    key: progressKey,
                    value: value,
                    minHeight: 2.5,
                    color: cs.primary,
                    backgroundColor: cs.primary.withValues(alpha: 0.14),
                  )
                : Container(
                    height: 2.5,
                    color: cs.primary,
                  ),
          ),
        ),
      ),
    );
  }
}

class _PendingSpaceRailItem extends StatelessWidget {
  final PendingInvitationDto pending;
  final DomainSyncProgressDto? progress;
  final AppLocalizations l10n;
  final VoidCallback onTap;

  const _PendingSpaceRailItem({
    required this.pending,
    this.progress,
    required this.l10n,
    required this.onTap,
  });

  @override
  Widget build(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    final title = _pendingDisplayTitle(pending);
    final status = _pendingStatusText(l10n, pending, progress);
    final accent = spaceAccentColor(pending.domainHex);
    return Semantics(
      button: true,
      child: Tooltip(
        message: '$title · $status',
        child: Center(
          child: Material(
            key: ValueKey('pending_space_rail_${pending.invitationHex}'),
            color: cs.secondaryContainer.withValues(alpha: 0.45),
            borderRadius: BorderRadius.circular(16),
            clipBehavior: Clip.antiAlias,
            child: InkWell(
              onTap: onTap,
              child: Stack(
                children: [
                  SizedBox(
                    width: 60,
                    child: Padding(
                      padding: const EdgeInsets.symmetric(
                        horizontal: 4,
                        vertical: 5,
                      ),
                      child: Column(
                        mainAxisSize: MainAxisSize.min,
                        children: [
                          Container(
                            width: 38,
                            height: 38,
                            decoration: BoxDecoration(
                              borderRadius: BorderRadius.circular(16),
                              color: accent.withValues(alpha: 0.18),
                              border: Border.all(
                                color: accent.withValues(alpha: 0.45),
                              ),
                            ),
                            alignment: Alignment.center,
                            child: Text(
                              spaceMonogram(title),
                              style: TextStyle(
                                color: cs.onSurface,
                                fontSize: 16,
                                fontWeight: FontWeight.w700,
                                height: 1,
                              ),
                            ),
                          ),
                          const SizedBox(height: 3),
                          Text(
                            title,
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                            textAlign: TextAlign.center,
                            style: TextStyle(
                              fontSize: 10.5,
                              fontWeight: FontWeight.w500,
                              color: cs.onSurfaceVariant,
                            ),
                          ),
                        ],
                      ),
                    ),
                  ),
                  _SpaceBottomProgressBar(
                    progress: progress,
                    forceIndeterminateWhenActive: true,
                    progressKey: ValueKey(
                      'pending_rail_progress_${pending.invitationHex}',
                    ),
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

class _PendingSpaceNavItem extends StatelessWidget {
  final PendingInvitationDto pending;
  final DomainSyncProgressDto? progress;
  final AppLocalizations l10n;
  final VoidCallback onCancel;

  const _PendingSpaceNavItem({
    required this.pending,
    this.progress,
    required this.l10n,
    required this.onCancel,
  });

  @override
  Widget build(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    final title = _pendingDisplayTitle(pending);
    final detail = _pendingStatusText(l10n, pending, progress);
    final accent = spaceAccentColor(pending.domainHex);
    return Material(
      key: ValueKey('pending_space_nav_${pending.invitationHex}'),
      color: cs.secondaryContainer.withValues(alpha: 0.42),
      borderRadius: BorderRadius.circular(14),
      clipBehavior: Clip.antiAlias,
      child: Stack(
        children: [
          ConstrainedBox(
            constraints: const BoxConstraints(minHeight: 48),
            child: Padding(
              padding: const EdgeInsets.fromLTRB(12, 8, 6, 10),
              child: Row(
                children: [
                  Container(
                    width: 28,
                    height: 28,
                    decoration: BoxDecoration(
                      color: accent.withValues(alpha: 0.18),
                      borderRadius: BorderRadius.circular(9),
                      border: Border.all(
                        color: accent.withValues(alpha: 0.45),
                      ),
                    ),
                    alignment: Alignment.center,
                    child: Text(
                      spaceMonogram(title),
                      style: TextStyle(
                        color: cs.onSurface,
                        fontSize: 13,
                        fontWeight: FontWeight.w700,
                        height: 1,
                      ),
                    ),
                  ),
                  const SizedBox(width: 10),
                  Expanded(
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      mainAxisSize: MainAxisSize.min,
                      children: [
                        Text(
                          title,
                          maxLines: 1,
                          overflow: TextOverflow.ellipsis,
                          style: TextStyle(
                            color: cs.onSurface,
                            fontSize: 13.5,
                            fontWeight: FontWeight.w600,
                          ),
                        ),
                        Text(
                          detail,
                          maxLines: 1,
                          overflow: TextOverflow.ellipsis,
                          style: TextStyle(
                            color: cs.onSurfaceVariant,
                            fontSize: 11.5,
                          ),
                        ),
                      ],
                    ),
                  ),
                  IconButton(
                    key: ValueKey(
                      'cancel_pending_invitation_${pending.invitationHex}',
                    ),
                    onPressed: onCancel,
                    tooltip: l10n.joiningSpaceCancelTooltip,
                    visualDensity: VisualDensity.compact,
                    iconSize: 16,
                    icon: const Icon(Icons.close_rounded),
                  ),
                ],
              ),
            ),
          ),
          _SpaceBottomProgressBar(
            progress: progress,
            forceIndeterminateWhenActive: true,
            progressKey: ValueKey(
              'pending_nav_progress_${pending.invitationHex}',
            ),
          ),
        ],
      ),
    );
  }
}

class _PendingMobileSpaceCard extends StatelessWidget {
  final PendingInvitationDto pending;
  final DomainSyncProgressDto? progress;
  final AppLocalizations l10n;
  final VoidCallback onCancel;

  const _PendingMobileSpaceCard({
    required this.pending,
    this.progress,
    required this.l10n,
    required this.onCancel,
  });

  @override
  Widget build(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    final title = _pendingDisplayTitle(pending);
    final detail = _pendingStatusText(l10n, pending, progress);
    final accent = spaceAccentColor(pending.domainHex);
    return Material(
      key: ValueKey('pending_mobile_space_card_${pending.invitationHex}'),
      color: cs.surface,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(14),
        side: BorderSide(
          color: cs.outlineVariant.withValues(alpha: 0.9),
          width: 1,
        ),
      ),
      clipBehavior: Clip.antiAlias,
      child: Stack(
        children: [
          Padding(
            padding: const EdgeInsets.fromLTRB(12, 11, 6, 12),
            child: Row(
              children: [
                Container(
                  width: 40,
                  height: 40,
                  decoration: BoxDecoration(
                    color: accent.withValues(alpha: 0.14),
                    borderRadius: BorderRadius.circular(11),
                    border: Border.all(
                      color: accent.withValues(alpha: 0.35),
                    ),
                  ),
                  alignment: Alignment.center,
                  child: Text(
                    spaceMonogram(title),
                    style: TextStyle(
                      color: cs.onSurface,
                      fontSize: 17,
                      fontWeight: FontWeight.w700,
                      height: 1,
                    ),
                  ),
                ),
                const SizedBox(width: 12),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    mainAxisSize: MainAxisSize.min,
                    children: [
                      Text(
                        title,
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: TextStyle(
                          color: cs.onSurface,
                          fontSize: 15,
                          fontWeight: FontWeight.w600,
                          letterSpacing: -0.1,
                        ),
                      ),
                      const SizedBox(height: 2),
                      Text(
                        detail,
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: TextStyle(
                          color: cs.onSurfaceVariant,
                          fontSize: 12.5,
                          fontWeight: FontWeight.w400,
                        ),
                      ),
                    ],
                  ),
                ),
                IconButton(
                  key: ValueKey(
                    'cancel_pending_invitation_${pending.invitationHex}',
                  ),
                  onPressed: onCancel,
                  visualDensity: VisualDensity.compact,
                  icon: Icon(
                    Icons.close_rounded,
                    size: 19,
                    color: cs.onSurfaceVariant,
                  ),
                ),
              ],
            ),
          ),
          _SpaceBottomProgressBar(
            progress: progress,
            forceIndeterminateWhenActive: true,
            progressKey: ValueKey(
              'pending_mobile_progress_${pending.invitationHex}',
            ),
          ),
        ],
      ),
    );
  }
}
