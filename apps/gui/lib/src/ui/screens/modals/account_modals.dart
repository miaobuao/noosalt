import 'dart:async';
import 'dart:math' as math;

import 'package:flutter/material.dart';

import '../../../../l10n/app_localizations.dart';
import '../../../state/account_session.dart';
import '../../../state/workspace_controller.dart';
import '../../theme/app_theme.dart';
import '../../widgets/workspace_primitives.dart';
import '../settings_screen.dart';

enum _AccountSwitcherResult {
  openSettings,
}

Future<String?> showRenameAccountDialog(
  BuildContext context, {
  required String initialLabel,
}) {
  return showDialog<String?>(
    context: context,
    builder: (ctx) => _RenameAccountDialog(initialLabel: initialLabel),
  );
}

Future<bool?> showRemoveAccountConfirmDialog(
  BuildContext context, {
  required AccountSession account,
}) {
  return showDialog<bool>(
    context: context,
    builder: (ctx) => _RemoveAccountConfirmDialog(account: account),
  );
}

Future<void> showAccountSwitcherModal(
  BuildContext context,
  WorkspaceController controller, {
  bool showSettingsAction = true,
}) async {
  final result = await showDialog<_AccountSwitcherResult?>(
    context: context,
    builder: (ctx) => _AccountSwitcherDialog(
      controller: controller,
      showSettingsAction: showSettingsAction,
    ),
  );
  if (result == _AccountSwitcherResult.openSettings && context.mounted) {
    await showClientSettings(context, controller);
  }
}

class _AccountSwitcherDialog extends StatelessWidget {
  final WorkspaceController controller;
  final bool showSettingsAction;

  const _AccountSwitcherDialog({
    required this.controller,
    this.showSettingsAction = true,
  });

  Future<void> _rename(
    BuildContext context,
    AccountSession acct,
  ) async {
    final next = await showRenameAccountDialog(
      context,
      initialLabel: acct.label ?? '',
    );
    if (next == null) {
      return;
    }
    await controller.renameAccount(
      acct.accountId,
      next.trim().isEmpty ? null : next,
    );
  }

  Future<void> _remove(
    BuildContext context,
    AccountSession acct,
  ) async {
    final confirmed = await showRemoveAccountConfirmDialog(
      context,
      account: acct,
    );
    if (confirmed != true) {
      return;
    }
    await controller.removeAccount(acct.accountId);
    if (context.mounted && !controller.isOnboarded) {
      Navigator.of(context).pop();
    }
  }

  @override
  Widget build(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    final l10n = AppLocalizations.of(context)!;
    return ListenableBuilder(
      listenable: controller,
      builder: (context, _) {
        final ctrl = controller;
        final accounts = ctrl.accounts;
        return Dialog(
          insetPadding: const EdgeInsets.all(20),
          child: ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 460, maxHeight: 560),
            child: Padding(
              padding: const EdgeInsets.fromLTRB(20, 20, 20, 16),
              child: Column(
                mainAxisSize: MainAxisSize.min,
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  Row(
                    children: [
                      Icon(
                        Icons.switch_account_rounded,
                        size: 22,
                        color: cs.primary,
                      ),
                      const SizedBox(width: 10),
                      Expanded(
                        child: Text(
                          l10n.accountsTitle,
                          style: TextStyle(
                            color: cs.onSurface,
                            fontSize: 19,
                            fontWeight: FontWeight.w600,
                          ),
                        ),
                      ),
                      IconButton(
                        onPressed: () => Navigator.of(context).pop(),
                        tooltip: l10n.close,
                        icon: const Icon(Icons.close_rounded),
                      ),
                    ],
                  ),
                  const SizedBox(height: 10),
                  Flexible(
                    child: Builder(
                      builder: (ctx) {
                        final textScale = MediaQuery.textScalerOf(ctx)
                            .scale(1.0)
                            .clamp(1.0, 2.0);
                        final rowHeight = 76.0 * textScale;
                        final maxListHeight = math.min(
                          400.0,
                          math.max(rowHeight, accounts.length * rowHeight),
                        );
                        return SizedBox(
                          height: maxListHeight,
                          child: ListView.builder(
                            itemCount: accounts.length,
                            itemBuilder: (itemContext, index) {
                              final acct = accounts[index];
                              final isActive =
                                  acct.accountId == ctrl.activeAccountId;
                              final userHex = acct.effectiveUserHex;
                              final title = acct.label ??
                                  (userHex != null
                                      ? shortHex(userHex)
                                      : l10n.newAccountSlot);
                              final String? subtitle;
                              if (acct.hasOpenError) {
                                subtitle = localizeClientError(
                                  l10n,
                                  acct.openError?.code,
                                  acct.openError?.message,
                                );
                              } else if (acct.isEnrolleePairingActive) {
                                subtitle = l10n.pairingInProgress;
                              } else if (acct.label != null &&
                                  userHex != null) {
                                subtitle = shortHex(userHex);
                              } else {
                                subtitle = null;
                              }
                              final pendingCount =
                                  acct.pendingApproverPairingsCount;
                              return Padding(
                                padding: const EdgeInsets.only(bottom: 6),
                                child: Material(
                                  key: ValueKey('account_row_${acct.accountId}'),
                                  color: isActive
                                      ? cs.primaryContainer
                                          .withValues(alpha: 0.42)
                                      : cs.surfaceContainer,
                                  borderRadius: BorderRadius.circular(16),
                                  child: InkWell(
                                    borderRadius: BorderRadius.circular(16),
                                    onTap: () async {
                                      Navigator.of(context).pop();
                                      await ctrl.switchAccount(acct.accountId);
                                    },
                                    child: Padding(
                                      padding: const EdgeInsets.symmetric(
                                        horizontal: 12,
                                        vertical: 10,
                                      ),
                                      child: Row(
                                        children: [
                                          IdentityAvatar(
                                            size: 36,
                                            seedHex: userHex ?? acct.accountId,
                                            label: acct.label,
                                          ),
                                          const SizedBox(width: 12),
                                          Expanded(
                                            child: Column(
                                              crossAxisAlignment:
                                                  CrossAxisAlignment.start,
                                              mainAxisSize: MainAxisSize.min,
                                              children: [
                                                Row(
                                                  children: [
                                                    Flexible(
                                                      child: Text(
                                                        title,
                                                        maxLines: 1,
                                                        overflow: TextOverflow
                                                            .ellipsis,
                                                        style: TextStyle(
                                                          color: cs.onSurface,
                                                          fontSize: 14.5,
                                                          fontWeight:
                                                              FontWeight.w600,
                                                        ),
                                                      ),
                                                    ),
                                                    if (isActive) ...[
                                                      const SizedBox(width: 8),
                                                      Container(
                                                        padding:
                                                            const EdgeInsets
                                                                .symmetric(
                                                          horizontal: 7,
                                                          vertical: 2,
                                                        ),
                                                        decoration:
                                                            BoxDecoration(
                                                          color: cs.primary,
                                                          borderRadius:
                                                              BorderRadius
                                                                  .circular(
                                                            999,
                                                          ),
                                                        ),
                                                        child: Text(
                                                          l10n
                                                              .activeAccountBadge,
                                                          style: TextStyle(
                                                            color: cs.onPrimary,
                                                            fontSize: 10.5,
                                                            fontWeight:
                                                                FontWeight.w700,
                                                          ),
                                                        ),
                                                      ),
                                                    ],
                                                  ],
                                                ),
                                                if (subtitle != null) ...[
                                                  const SizedBox(height: 2),
                                                  Text(
                                                    subtitle,
                                                    maxLines: 2,
                                                    overflow:
                                                        TextOverflow.ellipsis,
                                                    style: TextStyle(
                                                      color: acct.hasOpenError
                                                          ? cs.error
                                                          : cs.onSurfaceVariant,
                                                      fontSize: 12,
                                                      fontFamily: (!acct
                                                                  .hasOpenError &&
                                                              !acct
                                                                  .isEnrolleePairingActive &&
                                                              acct.label !=
                                                                  null &&
                                                              userHex != null)
                                                          ? kMonoFontFallback
                                                              .first
                                                          : null,
                                                      fontFamilyFallback: (!acct
                                                                  .hasOpenError &&
                                                              !acct
                                                                  .isEnrolleePairingActive &&
                                                              acct.label !=
                                                                  null &&
                                                              userHex != null)
                                                          ? kMonoFontFallback
                                                          : null,
                                                    ),
                                                  ),
                                                ],
                                              ],
                                            ),
                                          ),
                                          if (acct.syncingPulse) ...[
                                            const SizedBox(width: 6),
                                            SyncBreathDot(
                                              active: true,
                                              online: acct.nodeId != null,
                                              tooltip: l10n.syncingStatus,
                                            ),
                                          ],
                                          if (pendingCount > 0) ...[
                                            const SizedBox(width: 6),
                                            Badge.count(count: pendingCount),
                                          ],
                                          if (acct.hasOpenError)
                                            IconButton(
                                              key: ValueKey(
                                                'retry_account_button_${acct.accountId}',
                                              ),
                                              tooltip: l10n.retry,
                                              onPressed: ctrl.busy
                                                  ? null
                                                  : () => unawaited(
                                                        ctrl.retryOpenAccount(
                                                          acct.accountId,
                                                        ),
                                                      ),
                                              icon: const Icon(
                                                Icons.refresh_rounded,
                                                size: 18,
                                              ),
                                            ),
                                          if (userHex != null)
                                            CopyIdentityIconButton(
                                              key: ValueKey(
                                                'copy_account_id_${acct.accountId}',
                                              ),
                                              userHex: userHex,
                                              tooltip: l10n.copyIdentityId,
                                            ),
                                          PopupMenuButton<String>(
                                            key: ValueKey(
                                              'account_menu_${acct.accountId}',
                                            ),
                                            onSelected: (action) {
                                              if (action == 'rename') {
                                                unawaited(
                                                  _rename(context, acct),
                                                );
                                              } else if (action == 'remove') {
                                                unawaited(
                                                  _remove(context, acct),
                                                );
                                              }
                                            },
                                            itemBuilder: (_) => [
                                              PopupMenuItem<String>(
                                                value: 'rename',
                                                child: Row(
                                                  mainAxisSize:
                                                      MainAxisSize.min,
                                                  children: [
                                                    const Icon(
                                                      Icons.edit_rounded,
                                                      size: 18,
                                                    ),
                                                    const SizedBox(width: 8),
                                                    Flexible(
                                                      child: Text(
                                                        l10n.renameAccount,
                                                        maxLines: 2,
                                                        overflow: TextOverflow
                                                            .ellipsis,
                                                      ),
                                                    ),
                                                  ],
                                                ),
                                              ),
                                              PopupMenuItem<String>(
                                                value: 'remove',
                                                child: Row(
                                                  mainAxisSize:
                                                      MainAxisSize.min,
                                                  children: [
                                                    Icon(
                                                      Icons
                                                          .delete_outline_rounded,
                                                      size: 18,
                                                      color: cs.error,
                                                    ),
                                                    const SizedBox(width: 8),
                                                    Flexible(
                                                      child: Text(
                                                        l10n.removeAccount,
                                                        maxLines: 2,
                                                        overflow: TextOverflow
                                                            .ellipsis,
                                                        style: TextStyle(
                                                          color: cs.error,
                                                        ),
                                                      ),
                                                    ),
                                                  ],
                                                ),
                                              ),
                                            ],
                                          ),
                                        ],
                                      ),
                                    ),
                                  ),
                                ),
                              );
                            },
                          ),
                        );
                      },
                    ),
                  ),
                  const SizedBox(height: 12),
                  OverflowBar(
                    alignment: MainAxisAlignment.end,
                    overflowAlignment: OverflowBarAlignment.end,
                    spacing: 8,
                    overflowSpacing: 8,
                    children: [
                      if (showSettingsAction)
                        OutlinedButton.icon(
                          key: const ValueKey(
                            'account_switcher_settings_button',
                          ),
                          onPressed: () => Navigator.of(context).pop(
                            _AccountSwitcherResult.openSettings,
                          ),
                          icon: const Icon(Icons.settings_outlined, size: 18),
                          label: Text(l10n.settingsTitle),
                        ),
                      TextButton(
                        onPressed: () => Navigator.of(context).pop(),
                        child: Text(l10n.close),
                      ),
                      FilledButton.tonalIcon(
                        key: const ValueKey('add_account_button'),
                        onPressed: ctrl.busy
                            ? null
                            : () async {
                                await ctrl.startAddAccount();
                                if (context.mounted) {
                                  Navigator.of(context).pop();
                                }
                              },
                        icon: const Icon(
                          Icons.person_add_alt_1_rounded,
                          size: 18,
                        ),
                        label: Text(l10n.addAccount),
                      ),
                    ],
                  ),
                ],
              ),
            ),
          ),
        );
      },
    );
  }
}

class _RenameAccountDialog extends StatefulWidget {
  final String initialLabel;

  const _RenameAccountDialog({required this.initialLabel});

  @override
  State<_RenameAccountDialog> createState() => _RenameAccountDialogState();
}

class _RenameAccountDialogState extends State<_RenameAccountDialog> {
  late final TextEditingController _controller =
      TextEditingController(text: widget.initialLabel);

  @override
  void dispose() {
    _controller.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final l10n = AppLocalizations.of(context)!;
    return Dialog(
      insetPadding: const EdgeInsets.all(20),
      child: ConstrainedBox(
        constraints: const BoxConstraints(maxWidth: 380),
        child: Padding(
          padding: const EdgeInsets.all(24),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              Text(
                l10n.renameAccount,
                style: Theme.of(context).textTheme.titleLarge,
              ),
              const SizedBox(height: 14),
              TextField(
                key: const ValueKey('rename_account_field'),
                controller: _controller,
                autofocus: true,
                decoration: InputDecoration(
                  hintText: l10n.accountAliasPlaceholder,
                ),
                onSubmitted: (value) => Navigator.of(context).pop(value),
              ),
              const SizedBox(height: 20),
              OverflowBar(
                alignment: MainAxisAlignment.end,
                overflowAlignment: OverflowBarAlignment.end,
                spacing: 8,
                overflowSpacing: 8,
                children: [
                  TextButton(
                    onPressed: () => Navigator.of(context).pop(null),
                    child: Text(l10n.cancel),
                  ),
                  FilledButton(
                    key: const ValueKey('confirm_rename_account_button'),
                    onPressed: () => Navigator.of(context).pop(_controller.text),
                    child: Text(l10n.save),
                  ),
                ],
              ),
            ],
          ),
        ),
      ),
    );
  }
}

class _RemoveAccountConfirmDialog extends StatelessWidget {
  final AccountSession account;

  const _RemoveAccountConfirmDialog({required this.account});

  @override
  Widget build(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    final l10n = AppLocalizations.of(context)!;
    return Dialog(
      insetPadding: const EdgeInsets.all(20),
      child: ConstrainedBox(
        constraints: const BoxConstraints(maxWidth: 440),
        child: Padding(
          padding: const EdgeInsets.all(24),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              Row(
                children: [
                  Icon(
                    Icons.warning_amber_rounded,
                    color: cs.error,
                    size: 24,
                  ),
                  const SizedBox(width: 10),
                  Expanded(
                    child: Text(
                      l10n.removeAccountTitle,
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
                l10n.removeAccountBody,
                style: TextStyle(
                  color: cs.onSurfaceVariant,
                  fontSize: 14,
                  height: 1.45,
                ),
              ),
              if (account.isManagementHost) ...[
                const SizedBox(height: 12),
                Material(
                  key: const ValueKey('remove_management_host_warning'),
                  color: cs.secondaryContainer,
                  borderRadius: BorderRadius.circular(12),
                  child: Padding(
                    padding: const EdgeInsets.all(12),
                    child: Text(
                      l10n.removeAccountManagementHostWarning,
                      style: TextStyle(
                        color: cs.onSecondaryContainer,
                        fontSize: 12.5,
                        height: 1.4,
                      ),
                    ),
                  ),
                ),
              ],
              if (account.isSoleActiveDevice) ...[
                const SizedBox(height: 12),
                Material(
                  key: const ValueKey('remove_sole_device_warning'),
                  color: cs.errorContainer,
                  borderRadius: BorderRadius.circular(12),
                  child: Padding(
                    padding: const EdgeInsets.all(12),
                    child: Text(
                      l10n.removeAccountSoleDeviceWarning,
                      style: TextStyle(
                        color: cs.onErrorContainer,
                        fontSize: 12.5,
                        fontWeight: FontWeight.w500,
                        height: 1.4,
                      ),
                    ),
                  ),
                ),
              ],
              const SizedBox(height: 22),
              OverflowBar(
                alignment: MainAxisAlignment.end,
                overflowAlignment: OverflowBarAlignment.end,
                spacing: 8,
                overflowSpacing: 8,
                children: [
                  TextButton(
                    onPressed: () => Navigator.of(context).pop(false),
                    child: Text(l10n.cancel),
                  ),
                  FilledButton(
                    key: const ValueKey('confirm_remove_account_button'),
                    style: FilledButton.styleFrom(
                      backgroundColor: cs.error,
                      foregroundColor: cs.onError,
                    ),
                    onPressed: () => Navigator.of(context).pop(true),
                    child: Text(l10n.removeAccount),
                  ),
                ],
              ),
            ],
          ),
        ),
      ),
    );
  }
}
