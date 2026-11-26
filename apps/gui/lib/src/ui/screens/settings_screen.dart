import 'dart:async';

import 'package:flutter/material.dart';

import '../../../l10n/app_localizations.dart';
import '../../rust/api/dto.dart';
import '../../state/account_session.dart';
import '../../state/workspace_controller.dart';
import '../theme/app_theme.dart';
import '../utils/clipboard_helper.dart';
import '../widgets/workspace_primitives.dart';
import 'modals.dart';

enum ClientSettingsSection {
  account,
  devices,
  appearance,
  storage,
}

Future<void> showClientSettings(
  BuildContext context,
  WorkspaceController controller, {
  ClientSettingsSection initialSection = ClientSettingsSection.account,
}) {
  final width = MediaQuery.sizeOf(context).width;
  if (width >= 720) {
    return showDialog<void>(
      context: context,
      builder: (ctx) => _DesktopSettingsDialog(
        controller: controller,
        initialSection: initialSection,
      ),
    );
  }
  return Navigator.of(context).push<void>(
    MaterialPageRoute<void>(
      builder: (ctx) => _MobileSettingsScreen(controller: controller),
    ),
  );
}

class _DesktopSettingsDialog extends StatefulWidget {
  final WorkspaceController controller;
  final ClientSettingsSection initialSection;

  const _DesktopSettingsDialog({
    required this.controller,
    required this.initialSection,
  });

  @override
  State<_DesktopSettingsDialog> createState() => _DesktopSettingsDialogState();
}

class _DesktopSettingsDialogState extends State<_DesktopSettingsDialog> {
  late ClientSettingsSection _section = widget.initialSection;

  @override
  Widget build(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    final l10n = AppLocalizations.of(context)!;
    return ListenableBuilder(
      listenable: widget.controller,
      builder: (context, _) {
        final ctrl = widget.controller;
        final active = ctrl.activeAccount;
        final userHex = ctrl.status?.userHex ?? active?.effectiveUserHex;
        final activeTitle = active?.label?.trim().isNotEmpty == true
            ? active!.label!
            : (userHex != null ? formatShortHex(userHex) : l10n.unnamedAccount);

        return Dialog(
          key: const ValueKey('client_settings_dialog'),
          insetPadding: const EdgeInsets.all(24),
          clipBehavior: Clip.antiAlias,
          backgroundColor: cs.surface,
          shape: RoundedRectangleBorder(
            borderRadius: BorderRadius.circular(28),
          ),
          child: ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 840, maxHeight: 580),
            child: Row(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                Container(
                  width: 236,
                  color: cs.surfaceContainerLow,
                  padding: const EdgeInsets.fromLTRB(12, 22, 12, 14),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.stretch,
                    children: [
                      Padding(
                        padding: const EdgeInsets.fromLTRB(12, 0, 8, 18),
                        child: Text(
                          l10n.settingsTitle,
                          maxLines: 1,
                          overflow: TextOverflow.ellipsis,
                          style: TextStyle(
                            color: cs.onSurface,
                            fontSize: 19,
                            fontWeight: FontWeight.w700,
                            letterSpacing: -0.3,
                          ),
                        ),
                      ),
                      _SettingsNavTile(
                        key: const ValueKey('settings_nav_account'),
                        icon: Icons.person_outline_rounded,
                        selectedIcon: Icons.person_rounded,
                        label: l10n.settingsAccountSection,
                        selected: _section == ClientSettingsSection.account,
                        onTap: () => setState(
                          () => _section = ClientSettingsSection.account,
                        ),
                      ),
                      const SizedBox(height: 4),
                      _SettingsNavTile(
                        key: const ValueKey('settings_nav_devices'),
                        icon: Icons.devices_outlined,
                        selectedIcon: Icons.devices_rounded,
                        label: l10n.devicesAndPairing,
                        badgeCount: ctrl.pendingPairingsCount,
                        selected: _section == ClientSettingsSection.devices,
                        onTap: () => setState(
                          () => _section = ClientSettingsSection.devices,
                        ),
                      ),
                      const SizedBox(height: 4),
                      _SettingsNavTile(
                        key: const ValueKey('settings_nav_appearance'),
                        icon: Icons.palette_outlined,
                        selectedIcon: Icons.palette_rounded,
                        label: l10n.settingsAppearanceSection,
                        selected: _section == ClientSettingsSection.appearance,
                        onTap: () => setState(
                          () => _section = ClientSettingsSection.appearance,
                        ),
                      ),
                      const SizedBox(height: 4),
                      _SettingsNavTile(
                        key: const ValueKey('settings_nav_storage'),
                        icon: Icons.storage_outlined,
                        selectedIcon: Icons.storage_rounded,
                        label: l10n.settingsStorageSection,
                        selected: _section == ClientSettingsSection.storage,
                        onTap: () => setState(
                          () => _section = ClientSettingsSection.storage,
                        ),
                      ),
                      if (active != null) ...[
                        const Spacer(),
                        Divider(
                          height: 16,
                          indent: 8,
                          endIndent: 8,
                          color: cs.outlineVariant.withValues(alpha: 0.35),
                        ),
                        Padding(
                          padding: const EdgeInsets.fromLTRB(10, 4, 10, 4),
                          child: Row(
                            children: [
                              IdentityAvatar(
                                size: 28,
                                seedHex: userHex ?? active.accountId,
                                label: active.label,
                                showPresence: true,
                                online: ctrl.nodeId != null,
                                syncing: ctrl.busy || ctrl.syncingPulse,
                                presenceCutoutColor: cs.surfaceContainerLow,
                              ),
                              const SizedBox(width: 10),
                              Expanded(
                                child: Column(
                                  crossAxisAlignment: CrossAxisAlignment.start,
                                  mainAxisSize: MainAxisSize.min,
                                  children: [
                                    Text(
                                      activeTitle,
                                      maxLines: 1,
                                      overflow: TextOverflow.ellipsis,
                                      style: TextStyle(
                                        color: cs.onSurface,
                                        fontSize: 12.5,
                                        fontWeight: FontWeight.w600,
                                      ),
                                    ),
                                    Text(
                                      _connectionStatusText(l10n, ctrl),
                                      maxLines: 1,
                                      overflow: TextOverflow.ellipsis,
                                      style: TextStyle(
                                        color: cs.onSurfaceVariant,
                                        fontSize: 11,
                                      ),
                                    ),
                                  ],
                                ),
                              ),
                            ],
                          ),
                        ),
                      ],
                    ],
                  ),
                ),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.stretch,
                    children: [
                      Padding(
                        padding: const EdgeInsets.fromLTRB(32, 20, 20, 10),
                        child: Row(
                          children: [
                            Expanded(
                              child: Text(
                                _sectionTitle(l10n, _section),
                                style: TextStyle(
                                  color: cs.onSurface,
                                  fontSize: 20,
                                  fontWeight: FontWeight.w600,
                                  letterSpacing: -0.3,
                                ),
                              ),
                            ),
                            IconButton(
                              key: const ValueKey('settings_close_button'),
                              onPressed: () => Navigator.of(context).pop(),
                              tooltip: l10n.close,
                              icon: const Icon(Icons.close_rounded),
                            ),
                          ],
                        ),
                      ),
                      Expanded(
                        child: SingleChildScrollView(
                          padding: const EdgeInsets.fromLTRB(32, 6, 32, 28),
                          child: Align(
                            alignment: Alignment.topCenter,
                            child: ConstrainedBox(
                              constraints: const BoxConstraints(maxWidth: 520),
                              child: _buildDesktopSection(
                                context,
                                ctrl,
                                _section,
                              ),
                            ),
                          ),
                        ),
                      ),
                    ],
                  ),
                ),
              ],
            ),
          ),
        );
      },
    );
  }

  Widget _buildDesktopSection(
    BuildContext context,
    WorkspaceController ctrl,
    ClientSettingsSection section,
  ) {
    return switch (section) {
      ClientSettingsSection.account => _AccountSettingsSection(
          controller: ctrl,
          isCompact: false,
        ),
      ClientSettingsSection.devices => PairingAndDevicesPanel(
          controller: ctrl,
          embedded: true,
        ),
      ClientSettingsSection.appearance => _AppearanceSettingsSection(
          controller: ctrl,
          isCompact: false,
        ),
      ClientSettingsSection.storage => _StorageSettingsSection(
          controller: ctrl,
          isCompact: false,
        ),
    };
  }
}

class _MobileSettingsScreen extends StatelessWidget {
  final WorkspaceController controller;

  const _MobileSettingsScreen({required this.controller});

  void _openMobileDevicesSubPage(BuildContext context) {
    unawaited(
      Navigator.of(context).push<void>(
        MaterialPageRoute<void>(
          builder: (ctx) {
            final l10n = AppLocalizations.of(ctx)!;
            final cs = Theme.of(ctx).colorScheme;
            return Scaffold(
              backgroundColor: cs.surfaceContainerLow,
              appBar: AppBar(
                backgroundColor: cs.surfaceContainerLow,
                surfaceTintColor: Colors.transparent,
                title: Text(l10n.devicesAndPairing),
              ),
              body: SingleChildScrollView(
                padding: const EdgeInsets.fromLTRB(16, 8, 16, 28),
                child: Container(
                  padding: const EdgeInsets.all(18),
                  decoration: BoxDecoration(
                    color: cs.surface,
                    borderRadius: BorderRadius.circular(22),
                  ),
                  child: PairingAndDevicesPanel(
                    controller: controller,
                    embedded: true,
                  ),
                ),
              ),
            );
          },
        ),
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    final l10n = AppLocalizations.of(context)!;
    final isDark = cs.brightness == Brightness.dark;
    final pageBg = isDark ? cs.surfaceContainerLowest : cs.surfaceContainerLow;

    return ListenableBuilder(
      listenable: controller,
      builder: (context, _) {
        final active = controller.activeAccount;
        return Scaffold(
          key: const ValueKey('mobile_settings_scaffold'),
          backgroundColor: pageBg,
          appBar: AppBar(
            backgroundColor: pageBg,
            surfaceTintColor: Colors.transparent,
            leading: IconButton(
              key: const ValueKey('settings_back_button'),
              tooltip: l10n.close,
              onPressed: () => Navigator.of(context).pop(),
              icon: const Icon(Icons.arrow_back_rounded),
            ),
            title: Text(
              l10n.settingsTitle,
              style: const TextStyle(fontWeight: FontWeight.w600),
            ),
          ),
          body: ListView(
            padding: const EdgeInsets.fromLTRB(16, 4, 16, 36),
            children: [
              _SettingsGroupHeading(title: l10n.settingsAccountSection),
              _AccountSettingsSection(
                controller: controller,
                isCompact: true,
                showRemoveAction: false,
              ),
              if (controller.isOnboarded) ...[
                const SizedBox(height: 12),
                _SettingsSurface(
                  color: cs.surface,
                  padding: EdgeInsets.zero,
                  child: InkWell(
                    key: const ValueKey('settings_mobile_devices_tile'),
                    borderRadius: BorderRadius.circular(20),
                    onTap: () => _openMobileDevicesSubPage(context),
                    child: Padding(
                      padding: const EdgeInsets.symmetric(
                        horizontal: 18,
                        vertical: 16,
                      ),
                      child: Row(
                        children: [
                          Container(
                            width: 38,
                            height: 38,
                            decoration: BoxDecoration(
                              color: cs.secondaryContainer,
                              borderRadius: BorderRadius.circular(12),
                            ),
                            alignment: Alignment.center,
                            child: Icon(
                              Icons.devices_rounded,
                              size: 20,
                              color: cs.onSecondaryContainer,
                            ),
                          ),
                          const SizedBox(width: 14),
                          Expanded(
                            child: Column(
                              crossAxisAlignment: CrossAxisAlignment.start,
                              children: [
                                Text(
                                  l10n.devicesAndPairing,
                                  style: TextStyle(
                                    color: cs.onSurface,
                                    fontSize: 15,
                                    fontWeight: FontWeight.w600,
                                  ),
                                ),
                                const SizedBox(height: 2),
                                Text(
                                  l10n.devicesCountSummary(
                                    controller.devices.length,
                                  ),
                                  style: TextStyle(
                                    color: cs.onSurfaceVariant,
                                    fontSize: 12.5,
                                  ),
                                ),
                              ],
                            ),
                          ),
                          if (controller.pendingPairingsCount > 0) ...[
                            Badge.count(count: controller.pendingPairingsCount),
                            const SizedBox(width: 8),
                          ],
                          Icon(
                            Icons.chevron_right_rounded,
                            color: cs.onSurfaceVariant,
                          ),
                        ],
                      ),
                    ),
                  ),
                ),
              ],
              const SizedBox(height: 22),
              _SettingsGroupHeading(title: l10n.settingsAppearanceSection),
              _AppearanceSettingsSection(
                controller: controller,
                isCompact: true,
              ),
              const SizedBox(height: 22),
              _SettingsGroupHeading(title: l10n.settingsStorageSection),
              _StorageSettingsSection(
                controller: controller,
                isCompact: true,
              ),
              if (active != null) ...[
                const SizedBox(height: 20),
                _RemoveAccountRow(
                  controller: controller,
                  account: active,
                  surfaceColor: cs.surface,
                ),
              ],
            ],
          ),
        );
      },
    );
  }
}

class _SettingsNavTile extends StatelessWidget {
  final IconData icon;
  final IconData selectedIcon;
  final String label;
  final int badgeCount;
  final bool selected;
  final VoidCallback onTap;

  const _SettingsNavTile({
    super.key,
    required this.icon,
    required this.selectedIcon,
    required this.label,
    this.badgeCount = 0,
    required this.selected,
    required this.onTap,
  });

  @override
  Widget build(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    return Material(
      color: selected ? cs.secondaryContainer : Colors.transparent,
      borderRadius: BorderRadius.circular(999),
      clipBehavior: Clip.antiAlias,
      child: InkWell(
        onTap: onTap,
        child: Padding(
          padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 11),
          child: Row(
            children: [
              Icon(
                selected ? selectedIcon : icon,
                size: 19,
                color: selected ? cs.onSecondaryContainer : cs.onSurfaceVariant,
              ),
              const SizedBox(width: 11),
              Expanded(
                child: Text(
                  label,
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: TextStyle(
                    color: selected ? cs.onSecondaryContainer : cs.onSurface,
                    fontSize: 13.5,
                    fontWeight: selected ? FontWeight.w600 : FontWeight.w500,
                  ),
                ),
              ),
              if (badgeCount > 0) ...[
                const SizedBox(width: 6),
                Badge.count(count: badgeCount),
              ],
            ],
          ),
        ),
      ),
    );
  }
}

class _SettingsGroupHeading extends StatelessWidget {
  final String title;

  const _SettingsGroupHeading({required this.title});

  @override
  Widget build(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    return Padding(
      padding: const EdgeInsets.fromLTRB(4, 2, 4, 8),
      child: Text(
        title,
        style: TextStyle(
          color: cs.primary,
          fontSize: 12.5,
          fontWeight: FontWeight.w700,
          letterSpacing: 0.2,
        ),
      ),
    );
  }
}

class _SettingsSurface extends StatelessWidget {
  final Widget child;
  final EdgeInsetsGeometry padding;
  final Color color;

  const _SettingsSurface({
    required this.child,
    required this.color,
    this.padding = EdgeInsets.zero,
  });

  @override
  Widget build(BuildContext context) {
    return Material(
      color: color,
      borderRadius: BorderRadius.circular(20),
      clipBehavior: Clip.antiAlias,
      child: padding == EdgeInsets.zero
          ? child
          : Padding(padding: padding, child: child),
    );
  }
}

class _AccountSettingsSection extends StatelessWidget {
  final WorkspaceController controller;
  final bool isCompact;
  final bool showRemoveAction;

  const _AccountSettingsSection({
    required this.controller,
    required this.isCompact,
    this.showRemoveAction = true,
  });

  Future<void> _renameActive(
    BuildContext context,
    AccountSession active,
  ) async {
    final next = await showRenameAccountDialog(
      context,
      initialLabel: active.label ?? '',
    );
    if (next == null) {
      return;
    }
    await controller.renameAccount(
      active.accountId,
      next.trim().isEmpty ? null : next,
    );
  }

  @override
  Widget build(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    final l10n = AppLocalizations.of(context)!;
    final active = controller.activeAccount;
    if (active == null) {
      return const SizedBox.shrink();
    }
    final userHex = controller.status?.userHex ?? active.effectiveUserHex;
    final cardSurface = isCompact ? cs.surface : cs.surfaceContainerLow;
    final isSyncing = controller.busy || controller.syncingPulse;
    final isOnline = controller.nodeId != null;
    final statusColor = isSyncing
        ? cs.primary
        : isOnline
            ? emeraldAccent(cs)
            : cs.onSurfaceVariant;

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        _SettingsSurface(
          color: cardSurface,
          padding: const EdgeInsets.all(20),
          child: Row(
            children: [
              IdentityAvatar(
                size: 56,
                seedHex: userHex ?? active.accountId,
                label: active.label,
                showPresence: true,
                online: isOnline,
                syncing: isSyncing,
                presenceCutoutColor: cardSurface,
              ),
              const SizedBox(width: 16),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Row(
                      children: [
                        Flexible(
                          child: Text(
                            active.label?.trim().isNotEmpty == true
                                ? active.label!
                                : l10n.unnamedAccount,
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                            style: TextStyle(
                              color: cs.onSurface,
                              fontSize: 18,
                              fontWeight: FontWeight.w700,
                              letterSpacing: -0.25,
                            ),
                          ),
                        ),
                        const SizedBox(width: 4),
                        IconButton(
                          key: const ValueKey('settings_rename_account_button'),
                          onPressed: controller.busy
                              ? null
                              : () => unawaited(_renameActive(context, active)),
                          tooltip: l10n.renameAccount,
                          visualDensity: VisualDensity.compact,
                          padding: EdgeInsets.zero,
                          constraints: const BoxConstraints.tightFor(
                            width: 30,
                            height: 30,
                          ),
                          iconSize: 17,
                          icon: Icon(
                            Icons.edit_outlined,
                            color: cs.onSurfaceVariant,
                          ),
                        ),
                      ],
                    ),
                    const SizedBox(height: 2),
                    Text(
                      _connectionStatusText(l10n, controller),
                      style: TextStyle(
                        color: statusColor,
                        fontSize: 12.5,
                        fontWeight: FontWeight.w600,
                      ),
                    ),
                  ],
                ),
              ),
            ],
          ),
        ),
        const SizedBox(height: 12),
        _SettingsSurface(
          color: cardSurface,
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              if (userHex != null) ...[
                Padding(
                  padding: const EdgeInsets.fromLTRB(18, 16, 10, 14),
                  child: Row(
                    children: [
                      Expanded(
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: [
                            Text(
                              l10n.identityIdLabel,
                              style: TextStyle(
                                color: cs.onSurfaceVariant,
                                fontSize: 12,
                                fontWeight: FontWeight.w600,
                              ),
                            ),
                            const SizedBox(height: 5),
                            SelectableText(
                              formatHexGroups(userHex),
                              style: TextStyle(
                                color: cs.onSurface,
                                fontSize: 12.5,
                                fontWeight: FontWeight.w500,
                                height: 1.45,
                                fontFamily: kMonoFontFallback.first,
                                fontFamilyFallback: kMonoFontFallback,
                              ),
                            ),
                          ],
                        ),
                      ),
                      const SizedBox(width: 8),
                      CopyIdentityIconButton(
                        key: const ValueKey('settings_copy_identity_button'),
                        userHex: userHex,
                        tooltip: l10n.copyIdentityId,
                      ),
                    ],
                  ),
                ),
                Divider(
                  height: 1,
                  indent: 18,
                  endIndent: 18,
                  color: cs.outlineVariant.withValues(alpha: 0.35),
                ),
              ],
              Padding(
                padding: const EdgeInsets.fromLTRB(18, 10, 12, 10),
                child: Row(
                  children: [
                    Icon(
                      Icons.switch_account_outlined,
                      size: 19,
                      color: cs.onSurfaceVariant,
                    ),
                    const SizedBox(width: 12),
                    Expanded(
                      child: Text(
                        l10n.localAccountsCount(controller.accounts.length),
                        style: TextStyle(
                          color: cs.onSurface,
                          fontSize: 14,
                          fontWeight: FontWeight.w500,
                        ),
                      ),
                    ),
                    TextButton(
                      key: const ValueKey('settings_switch_account_button'),
                      onPressed: () => unawaited(
                        showAccountSwitcherModal(
                          context,
                          controller,
                          showSettingsAction: false,
                        ),
                      ),
                      child: Text(l10n.switchAccount),
                    ),
                  ],
                ),
              ),
            ],
          ),
        ),
        if (showRemoveAction) ...[
          const SizedBox(height: 14),
          _RemoveAccountRow(
            controller: controller,
            account: active,
            surfaceColor: cardSurface,
          ),
        ],
      ],
    );
  }
}

class _RemoveAccountRow extends StatelessWidget {
  final WorkspaceController controller;
  final AccountSession account;
  final Color surfaceColor;

  const _RemoveAccountRow({
    required this.controller,
    required this.account,
    required this.surfaceColor,
  });

  Future<void> _confirmAndRemove(BuildContext context) async {
    final confirmed = await showRemoveAccountConfirmDialog(
      context,
      account: account,
    );
    if (confirmed != true) {
      return;
    }
    await controller.removeAccount(account.accountId);
    if (context.mounted && !controller.isOnboarded) {
      Navigator.of(context).pop();
    }
  }

  @override
  Widget build(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    final l10n = AppLocalizations.of(context)!;
    return _SettingsSurface(
      color: surfaceColor,
      child: InkWell(
        key: const ValueKey('settings_remove_account_button'),
        borderRadius: BorderRadius.circular(20),
        onTap: controller.busy
            ? null
            : () => unawaited(_confirmAndRemove(context)),
        child: Padding(
          padding: const EdgeInsets.symmetric(horizontal: 18, vertical: 15),
          child: Row(
            children: [
              Icon(
                Icons.delete_outline_rounded,
                size: 19,
                color: cs.error,
              ),
              const SizedBox(width: 12),
              Expanded(
                child: Text(
                  l10n.removeAccount,
                  style: TextStyle(
                    color: cs.error,
                    fontSize: 14,
                    fontWeight: FontWeight.w600,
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

class _AppearanceSettingsSection extends StatelessWidget {
  final WorkspaceController controller;
  final bool isCompact;

  const _AppearanceSettingsSection({
    required this.controller,
    required this.isCompact,
  });

  @override
  Widget build(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    final l10n = AppLocalizations.of(context)!;
    final prefs = controller.preferences;
    final cardSurface = isCompact ? cs.surface : cs.surfaceContainerLow;

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Padding(
          padding: const EdgeInsets.fromLTRB(4, 0, 4, 10),
          child: Text(
            l10n.themeLabel,
            style: TextStyle(
              color: cs.onSurfaceVariant,
              fontSize: 12.5,
              fontWeight: FontWeight.w600,
            ),
          ),
        ),
        KeyedSubtree(
          key: const ValueKey('settings_theme_selector'),
          child: Row(
            children: [
              Expanded(
                child: _ThemePreviewCard(
                  cardKey: const ValueKey('theme_option_system'),
                  mode: ClientThemeModeDto.system,
                  label: l10n.themeSystem,
                  selected: prefs.themeMode == ClientThemeModeDto.system,
                  surfaceColor: cardSurface,
                  onTap: () => unawaited(
                    controller.updateClientPreferences(
                      themeMode: ClientThemeModeDto.system,
                    ),
                  ),
                ),
              ),
              const SizedBox(width: 12),
              Expanded(
                child: _ThemePreviewCard(
                  cardKey: const ValueKey('theme_option_light'),
                  mode: ClientThemeModeDto.light,
                  label: l10n.themeLight,
                  selected: prefs.themeMode == ClientThemeModeDto.light,
                  surfaceColor: cardSurface,
                  onTap: () => unawaited(
                    controller.updateClientPreferences(
                      themeMode: ClientThemeModeDto.light,
                    ),
                  ),
                ),
              ),
              const SizedBox(width: 12),
              Expanded(
                child: _ThemePreviewCard(
                  cardKey: const ValueKey('theme_option_dark'),
                  mode: ClientThemeModeDto.dark,
                  label: l10n.themeDark,
                  selected: prefs.themeMode == ClientThemeModeDto.dark,
                  surfaceColor: cardSurface,
                  onTap: () => unawaited(
                    controller.updateClientPreferences(
                      themeMode: ClientThemeModeDto.dark,
                    ),
                  ),
                ),
              ),
            ],
          ),
        ),
        const SizedBox(height: 24),
        Padding(
          padding: const EdgeInsets.fromLTRB(4, 0, 4, 10),
          child: Text(
            l10n.languageLabel,
            style: TextStyle(
              color: cs.onSurfaceVariant,
              fontSize: 12.5,
              fontWeight: FontWeight.w600,
            ),
          ),
        ),
        KeyedSubtree(
          key: const ValueKey('settings_language_selector'),
          child: _SettingsSurface(
            color: cardSurface,
            child: Column(
              children: [
                _LocaleOptionRow(
                  key: const ValueKey('language_option_system'),
                  label: l10n.languageSystem,
                  selected: prefs.locale == ClientLocaleDto.system,
                  onTap: () => unawaited(
                    controller.updateClientPreferences(
                      locale: ClientLocaleDto.system,
                    ),
                  ),
                ),
                Divider(
                  height: 1,
                  indent: 18,
                  endIndent: 18,
                  color: cs.outlineVariant.withValues(alpha: 0.35),
                ),
                _LocaleOptionRow(
                  key: const ValueKey('language_option_en'),
                  label: l10n.languageEnglish,
                  selected: prefs.locale == ClientLocaleDto.enUs,
                  onTap: () => unawaited(
                    controller.updateClientPreferences(
                      locale: ClientLocaleDto.enUs,
                    ),
                  ),
                ),
                Divider(
                  height: 1,
                  indent: 18,
                  endIndent: 18,
                  color: cs.outlineVariant.withValues(alpha: 0.35),
                ),
                _LocaleOptionRow(
                  key: const ValueKey('language_option_zh'),
                  label: l10n.languageChinese,
                  selected: prefs.locale == ClientLocaleDto.zhCn,
                  onTap: () => unawaited(
                    controller.updateClientPreferences(
                      locale: ClientLocaleDto.zhCn,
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
}

class _ThemePreviewCard extends StatelessWidget {
  final Key cardKey;
  final ClientThemeModeDto mode;
  final String label;
  final bool selected;
  final Color surfaceColor;
  final VoidCallback onTap;

  const _ThemePreviewCard({
    required this.cardKey,
    required this.mode,
    required this.label,
    required this.selected,
    required this.surfaceColor,
    required this.onTap,
  });

  @override
  Widget build(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    return Material(
      color: selected
          ? cs.primaryContainer.withValues(alpha: 0.28)
          : surfaceColor,
      borderRadius: BorderRadius.circular(18),
      clipBehavior: Clip.antiAlias,
      child: InkWell(
        key: cardKey,
        onTap: onTap,
        borderRadius: BorderRadius.circular(18),
        child: Container(
          padding: const EdgeInsets.fromLTRB(10, 10, 10, 12),
          decoration: BoxDecoration(
            borderRadius: BorderRadius.circular(18),
            border: Border.all(
              color: selected
                  ? cs.primary
                  : cs.outlineVariant.withValues(alpha: 0.35),
              width: selected ? 2 : 1,
            ),
          ),
          child: Column(
            children: [
              SizedBox(
                height: 68,
                width: double.infinity,
                child: ClipRRect(
                  borderRadius: BorderRadius.circular(11),
                  child: _buildPreviewThumb(mode),
                ),
              ),
              const SizedBox(height: 10),
              Row(
                mainAxisAlignment: MainAxisAlignment.center,
                children: [
                  if (selected) ...[
                    Icon(
                      Icons.check_circle_rounded,
                      size: 15,
                      color: cs.primary,
                    ),
                    const SizedBox(width: 5),
                  ],
                  Flexible(
                    child: Text(
                      label,
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: TextStyle(
                        color: selected ? cs.primary : cs.onSurface,
                        fontSize: 13,
                        fontWeight: selected ? FontWeight.w700 : FontWeight.w500,
                      ),
                    ),
                  ),
                ],
              ),
            ],
          ),
        ),
      ),
    );
  }

  Widget _buildPreviewThumb(ClientThemeModeDto mode) {
    return switch (mode) {
      ClientThemeModeDto.light => const _MiniWorkspacePreview(
          bg: Color(0xFFEEEFF7),
          sidebar: Color(0xFFE6E8F2),
          card: Color(0xFFFFFFFF),
          line: Color(0xFFD5D9E8),
          accent: Color(0xFF3145D2),
        ),
      ClientThemeModeDto.dark => const _MiniWorkspacePreview(
          bg: Color(0xFF14151C),
          sidebar: Color(0xFF1C1D27),
          card: Color(0xFF252734),
          line: Color(0xFF383B4D),
          accent: Color(0xFF759BFF),
        ),
      ClientThemeModeDto.system => const Row(
          children: [
            Expanded(
              child: _MiniWorkspacePreview(
                bg: Color(0xFFEEEFF7),
                sidebar: Color(0xFFE6E8F2),
                card: Color(0xFFFFFFFF),
                line: Color(0xFFD5D9E8),
                accent: Color(0xFF3145D2),
                splitHalf: true,
              ),
            ),
            Expanded(
              child: _MiniWorkspacePreview(
                bg: Color(0xFF14151C),
                sidebar: Color(0xFF1C1D27),
                card: Color(0xFF252734),
                line: Color(0xFF383B4D),
                accent: Color(0xFF759BFF),
                rightHalf: true,
              ),
            ),
          ],
        ),
    };
  }
}

class _MiniWorkspacePreview extends StatelessWidget {
  final Color bg;
  final Color sidebar;
  final Color card;
  final Color line;
  final Color accent;
  final bool splitHalf;
  final bool rightHalf;

  const _MiniWorkspacePreview({
    required this.bg,
    required this.sidebar,
    required this.card,
    required this.line,
    required this.accent,
    this.splitHalf = false,
    this.rightHalf = false,
  });

  @override
  Widget build(BuildContext context) {
    return ColoredBox(
      color: bg,
      child: Padding(
        padding: EdgeInsets.only(
          left: rightHalf ? 3 : 6,
          right: splitHalf ? 3 : 6,
          top: 6,
          bottom: 6,
        ),
        child: Row(
          children: [
            if (!rightHalf) ...[
              Container(
                width: splitHalf ? 18 : 24,
                decoration: BoxDecoration(
                  color: sidebar,
                  borderRadius: BorderRadius.circular(5),
                ),
                padding: const EdgeInsets.all(4),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Container(
                      width: 9,
                      height: 9,
                      decoration: BoxDecoration(
                        shape: BoxShape.circle,
                        color: accent.withValues(alpha: 0.35),
                      ),
                    ),
                    const SizedBox(height: 5),
                    Container(
                      height: 4,
                      decoration: BoxDecoration(
                        color: line,
                        borderRadius: BorderRadius.circular(2),
                      ),
                    ),
                    const SizedBox(height: 3),
                    Container(
                      height: 4,
                      width: 10,
                      decoration: BoxDecoration(
                        color: accent,
                        borderRadius: BorderRadius.circular(2),
                      ),
                    ),
                  ],
                ),
              ),
              const SizedBox(width: 5),
            ],
            Expanded(
              child: Container(
                decoration: BoxDecoration(
                  color: card,
                  borderRadius: BorderRadius.circular(6),
                ),
                padding: const EdgeInsets.all(6),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Container(
                      width: 24,
                      height: 5,
                      decoration: BoxDecoration(
                        color: line,
                        borderRadius: BorderRadius.circular(3),
                      ),
                    ),
                    const SizedBox(height: 6),
                    Container(
                      height: 16,
                      decoration: BoxDecoration(
                        color: bg,
                        borderRadius: BorderRadius.circular(4),
                      ),
                    ),
                    const Spacer(),
                    Align(
                      alignment: Alignment.centerRight,
                      child: Container(
                        width: 18,
                        height: 6,
                        decoration: BoxDecoration(
                          color: accent,
                          borderRadius: BorderRadius.circular(999),
                        ),
                      ),
                    ),
                  ],
                ),
              ),
            ),
          ],
        ),
      ),
    );
  }
}

class _LocaleOptionRow extends StatelessWidget {
  final String label;
  final bool selected;
  final VoidCallback onTap;

  const _LocaleOptionRow({
    super.key,
    required this.label,
    required this.selected,
    required this.onTap,
  });

  @override
  Widget build(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    return InkWell(
      onTap: onTap,
      child: Padding(
        padding: const EdgeInsets.symmetric(horizontal: 18, vertical: 14),
        child: Row(
          children: [
            Expanded(
              child: Text(
                label,
                style: TextStyle(
                  color: selected ? cs.primary : cs.onSurface,
                  fontSize: 14,
                  fontWeight: selected ? FontWeight.w600 : FontWeight.w500,
                ),
              ),
            ),
            if (selected)
              Icon(
                Icons.check_rounded,
                size: 19,
                color: cs.primary,
              ),
          ],
        ),
      ),
    );
  }
}

class _StorageSettingsSection extends StatelessWidget {
  final WorkspaceController controller;
  final bool isCompact;

  const _StorageSettingsSection({
    required this.controller,
    required this.isCompact,
  });

  @override
  Widget build(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    final l10n = AppLocalizations.of(context)!;
    final status = controller.status;
    final active = controller.activeAccount;
    final deviceHex = status?.deviceHex ?? active?.effectiveDeviceHex;
    final cardSurface = isCompact ? cs.surface : cs.surfaceContainerLow;
    final dividerColor = cs.outlineVariant.withValues(alpha: 0.35);

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        _SettingsSurface(
          color: cardSurface,
          padding: const EdgeInsets.symmetric(horizontal: 18, vertical: 16),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              _StorageInfoRow(
                label: l10n.workspaceStorageLabel,
                value: controller.dataDir,
                monospace: true,
                copyValue: controller.dataDir,
              ),
              Divider(height: 22, color: dividerColor),
              _StorageInfoRow(
                label: l10n.accountsTitle,
                value: l10n.localAccountsCount(controller.accounts.length),
              ),
              if (deviceHex != null && deviceHex.isNotEmpty) ...[
                Divider(height: 22, color: dividerColor),
                _StorageInfoRow(
                  label: l10n.deviceIdLabel,
                  value: formatShortHex(deviceHex),
                  monospace: true,
                  copyValue: deviceHex,
                ),
              ],
              if (status != null && status.endpointHex.isNotEmpty) ...[
                Divider(height: 22, color: dividerColor),
                _StorageInfoRow(
                  label: l10n.nodeEndpointLabel,
                  value: formatShortHex(status.endpointHex),
                  monospace: true,
                  copyValue: status.endpointHex,
                ),
              ],
              if (status != null && status.addrs.isNotEmpty) ...[
                Divider(height: 22, color: dividerColor),
                _StorageInfoRow(
                  label: l10n.listeningAddressesLabel,
                  value: status.addrs.join('\n'),
                  monospace: true,
                ),
              ],
            ],
          ),
        ),
        const SizedBox(height: 20),
        Padding(
          padding: const EdgeInsets.symmetric(horizontal: 6),
          child: Row(
            children: [
              const BrandLogo(size: 28),
              const SizedBox(width: 14),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      l10n.appTitle,
                      style: TextStyle(
                        color: cs.onSurface,
                        fontSize: 14.5,
                        fontWeight: FontWeight.w700,
                      ),
                    ),
                    const SizedBox(height: 2),
                    Text(
                      l10n.aboutClientSummary,
                      style: TextStyle(
                        color: cs.onSurfaceVariant,
                        fontSize: 12.5,
                      ),
                    ),
                  ],
                ),
              ),
            ],
          ),
        ),
      ],
    );
  }
}

class _StorageInfoRow extends StatelessWidget {
  final String label;
  final String value;
  final bool monospace;
  final String? copyValue;

  const _StorageInfoRow({
    required this.label,
    required this.value,
    this.monospace = false,
    this.copyValue,
  });

  @override
  Widget build(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    final l10n = AppLocalizations.of(context)!;
    return Row(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Expanded(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text(
                label,
                style: TextStyle(
                  color: cs.onSurfaceVariant,
                  fontSize: 12,
                  fontWeight: FontWeight.w600,
                ),
              ),
              const SizedBox(height: 4),
              SelectableText(
                value,
                style: TextStyle(
                  color: cs.onSurface,
                  fontSize: 13,
                  fontFamily: monospace ? kMonoFontFallback.first : null,
                  fontFamilyFallback: monospace ? kMonoFontFallback : null,
                ),
              ),
            ],
          ),
        ),
        if (copyValue != null)
          IconButton(
            tooltip: l10n.copyCode,
            visualDensity: VisualDensity.compact,
            onPressed: () => unawaited(copyTextToClipboard(copyValue!)),
            icon: const Icon(Icons.copy_rounded, size: 17),
          ),
      ],
    );
  }
}

String _sectionTitle(AppLocalizations l10n, ClientSettingsSection section) {
  return switch (section) {
    ClientSettingsSection.account => l10n.settingsAccountSection,
    ClientSettingsSection.devices => l10n.devicesAndPairing,
    ClientSettingsSection.appearance => l10n.settingsAppearanceSection,
    ClientSettingsSection.storage => l10n.settingsStorageSection,
  };
}

String _connectionStatusText(
  AppLocalizations l10n,
  WorkspaceController controller,
) {
  if (controller.busy || controller.syncingPulse) {
    return l10n.syncingStatus;
  }
  return controller.nodeId != null ? l10n.onlineStatus : l10n.offlineStatus;
}
