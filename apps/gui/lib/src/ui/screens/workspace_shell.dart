import 'dart:async';

import 'package:flutter/material.dart';

import '../../../l10n/app_localizations.dart';
import '../../rust/api/dto.dart';
import '../../state/workspace_controller.dart';
import '../widgets/workspace_primitives.dart';
import 'desktop_surface.dart';
import 'file_import.dart';
import 'modals.dart';

export 'file_import.dart';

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
        final double sidebarWidth = width >= 1200 ? 256 : (isExpanded ? 236 : 244);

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

        final Widget body;
        if (!isCompact) {
          body = KeyedSubtree(
            key: ValueKey(isExpanded ? 'layout_expanded' : 'layout_medium'),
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
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.stretch,
                      children: [
                        _buildDesktopSpaceBar(
                          context,
                          showMembersLabel: isExpanded || width >= 820,
                        ),
                        const SizedBox(height: 10),
                        Expanded(
                          child: Material(
                            key: ValueKey(
                              'desktop_surface_stage_${ctrl.selectedSpace!.spaceHex}',
                            ),
                            color: cs.surface,
                            borderRadius: BorderRadius.circular(24),
                            clipBehavior: Clip.antiAlias,
                            child: DesktopSurface(
                              key: ValueKey(
                                'desktop_surface_${ctrl.selectedSpace!.spaceHex}',
                              ),
                              controller: ctrl,
                              space: ctrl.selectedSpace!,
                              onImportFiles: widget.onImportFiles,
                            ),
                          ),
                        ),
                      ],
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
                if (key is ValueKey<String> &&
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
                    child: Material(
                      color: cs.surface,
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.stretch,
                        children: [
                          PaneHeaderBar(
                            padding: const EdgeInsets.symmetric(horizontal: 10),
                            child: Row(
                              children: [
                                TextButton.icon(
                                  key: const ValueKey('compact_back_to_spaces'),
                                  style: TextButton.styleFrom(
                                    minimumSize: const Size(0, 36),
                                    padding: const EdgeInsets.symmetric(
                                      horizontal: 8,
                                    ),
                                  ),
                                  onPressed: ctrl.clearSelectedSpace,
                                  icon: const Icon(
                                    Icons.arrow_back_rounded,
                                    size: 17,
                                  ),
                                  label: Text(l10n.spaces),
                                ),
                                const SizedBox(width: 4),
                                Expanded(
                                  child: Text(
                                    ctrl.selectedSpace!.name,
                                    maxLines: 1,
                                    overflow: TextOverflow.ellipsis,
                                    style: TextStyle(
                                      color: cs.onSurface,
                                      fontSize: 16,
                                      fontWeight: FontWeight.w700,
                                    ),
                                  ),
                                ),
                                IconButton(
                                  onPressed: () =>
                                      showSpaceMembersModal(context, ctrl),
                                  tooltip: ctrl.canInviteToSelectedSpace
                                      ? l10n.membersAndInvite
                                      : l10n.members,
                                  icon: const Icon(Icons.group_outlined),
                                ),
                                IconButton(
                                  onPressed:
                                      ctrl.busy ? null : ctrl.triggerSync,
                                  tooltip: l10n.syncNow,
                                  icon: const Icon(Icons.sync_rounded),
                                ),
                              ],
                            ),
                          ),
                          Expanded(
                            child: DesktopSurface(
                              key: ValueKey(
                                'desktop_surface_${ctrl.selectedSpace!.spaceHex}',
                              ),
                              controller: ctrl,
                              space: ctrl.selectedSpace!,
                              onImportFiles: widget.onImportFiles,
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

        return Scaffold(
          backgroundColor: isCompact ? cs.surface : cs.surfaceContainer,
          body: SafeArea(
            child: Padding(
              padding: isCompact ? EdgeInsets.zero : const EdgeInsets.all(12),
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
                  tooltip: (ctrl.busy || ctrl.syncingPulse)
                      ? l10n.syncingStatus
                      : (ctrl.nodeId != null
                          ? l10n.onlineStatus
                          : l10n.offlineStatus),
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
                              onTap: () => unawaited(_selectSpace(space)),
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

  Widget _buildDesktopSpaceBar(
    BuildContext context, {
    required bool showMembersLabel,
  }) {
    final cs = Theme.of(context).colorScheme;
    final l10n = AppLocalizations.of(context)!;
    final ctrl = widget.controller;
    final space = ctrl.selectedSpace!;
    final membersTooltip =
        ctrl.canInviteToSelectedSpace ? l10n.membersAndInvite : l10n.members;

    return Material(
      color: cs.surface,
      borderRadius: BorderRadius.circular(20),
      clipBehavior: Clip.antiAlias,
      child: ConstrainedBox(
        constraints: const BoxConstraints(minHeight: 54),
        child: Padding(
          padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 8),
          child: Row(
            children: [
              Container(
                width: 32,
                height: 32,
                decoration: BoxDecoration(
                  color: cs.primaryContainer.withValues(alpha: 0.7),
                  borderRadius: BorderRadius.circular(10),
                ),
                alignment: Alignment.center,
                child: Icon(
                  Icons.apps_rounded,
                  size: 18,
                  color: cs.onPrimaryContainer,
                ),
              ),
              const SizedBox(width: 10),
              Expanded(
                child: Text(
                  space.name,
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: TextStyle(
                    color: cs.onSurface,
                    fontSize: 16,
                    fontWeight: FontWeight.w700,
                    letterSpacing: -0.2,
                  ),
                ),
              ),
              const SizedBox(width: 8),
              if (showMembersLabel)
                Tooltip(
                  message: membersTooltip,
                  child: FilledButton.tonalIcon(
                    key: const ValueKey('desktop_space_members_button'),
                    style: FilledButton.styleFrom(
                      minimumSize: const Size(0, 36),
                      padding: const EdgeInsets.symmetric(horizontal: 14),
                      shape: const StadiumBorder(),
                    ),
                    onPressed: () => showSpaceMembersModal(context, ctrl),
                    icon: const Icon(Icons.group_outlined, size: 17),
                    label: Text(l10n.members),
                  ),
                )
              else
                IconButton.filledTonal(
                  key: const ValueKey('desktop_space_members_button'),
                  onPressed: () => showSpaceMembersModal(context, ctrl),
                  tooltip: membersTooltip,
                  icon: const Icon(Icons.group_outlined),
                ),
            ],
          ),
        ),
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
                  tooltip: (ctrl.busy || ctrl.syncingPulse)
                      ? l10n.syncingStatus
                      : (ctrl.nodeId != null
                          ? l10n.onlineStatus
                          : l10n.offlineStatus),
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
                        onTap: () => unawaited(_selectSpace(space)),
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
