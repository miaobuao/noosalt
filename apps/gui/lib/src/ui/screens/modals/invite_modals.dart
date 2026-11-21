import 'dart:async';

import 'package:flutter/material.dart';

import '../../../../l10n/app_localizations.dart';
import '../../../rust/api/dto.dart';
import '../../theme/app_theme.dart';
import '../../utils/clipboard_helper.dart';
import '../../widgets/workspace_primitives.dart';

class TrustedInviteResult {
  final String invitationHex;
  final String domainHex;
  final MemberRoleDto role;
  final bool restricted;

  const TrustedInviteResult({
    required this.invitationHex,
    required this.domainHex,
    required this.role,
    required this.restricted,
  });
}

Future<TrustedInviteResult?> showTrustedInviteModal(
  BuildContext context, {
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
  ) onConfirm,
}) {
  return showDialog<TrustedInviteResult>(
    context: context,
    barrierDismissible: false,
    builder: (ctx) => _TrustedInviteDialog(
      spaceName: spaceName,
      requestedRole: requestedRole,
      expectedUserHex: expectedUserHex,
      maxUses: maxUses,
      expiresAtUnixSecs: expiresAtUnixSecs,
      onConfirm: onConfirm,
    ),
  );
}

class _TrustedInviteDialog extends StatefulWidget {
  final String spaceName;
  final MemberRoleDto requestedRole;
  final String? expectedUserHex;
  final int? maxUses;
  final BigInt? expiresAtUnixSecs;
  final Future<InvitationCreatedDto> Function(
    MemberRoleDto role,
    String? expectedUserHex,
    int? maxUses,
    BigInt? expiresAtUnixSecs,
  ) onConfirm;

  const _TrustedInviteDialog({
    required this.spaceName,
    required this.requestedRole,
    required this.expectedUserHex,
    this.maxUses,
    this.expiresAtUnixSecs,
    required this.onConfirm,
  });

  @override
  State<_TrustedInviteDialog> createState() => _TrustedInviteDialogState();
}

class _TrustedInviteDialogState extends State<_TrustedInviteDialog> {
  bool _submitting = false;
  InvitationCreatedDto? _created;
  bool _copied = false;
  String? _errorMessage;

  String? get _cleanExpected {
    final trimmed = widget.expectedUserHex?.trim();
    return (trimmed == null || trimmed.isEmpty) ? null : trimmed;
  }

  String _formatExpiryTimestamp(BigInt unixSecs) {
    final dt = DateTime.fromMillisecondsSinceEpoch(
      unixSecs.toInt() * 1000,
      isUtc: true,
    ).toLocal();
    String two(int n) => n.toString().padLeft(2, '0');
    return '${dt.year}-${two(dt.month)}-${two(dt.day)} ${two(dt.hour)}:${two(dt.minute)}';
  }

  Future<void> _confirm() async {
    if (_submitting || _created != null) return;
    setState(() {
      _submitting = true;
      _errorMessage = null;
    });
    try {
      final created = await widget.onConfirm(
        widget.requestedRole,
        _cleanExpected,
        _cleanExpected == null ? widget.maxUses : null,
        widget.expiresAtUnixSecs,
      );
      if (!mounted) return;
      setState(() {
        _created = created;
        _submitting = false;
      });
    } on ClientErrorDto catch (e) {
      if (!mounted) return;
      final l10n = AppLocalizations.of(context)!;
      setState(() {
        _submitting = false;
        _errorMessage = localizeClientError(l10n, e.code, e.message);
      });
    } catch (e) {
      if (!mounted) return;
      setState(() {
        _submitting = false;
        _errorMessage = e.toString();
      });
    }
  }

  Future<void> _copyCode(String bundleHex) async {
    final ok = await copyTextToClipboard(bundleHex);
    if (!mounted) return;
    if (ok) {
      setState(() => _copied = true);
    }
  }

  @override
  Widget build(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    final l10n = AppLocalizations.of(context)!;
    final created = _created;
    final expected = _cleanExpected;

    return PopScope(
      canPop: !_submitting && created == null,
      child: Dialog(
        key: const ValueKey('trusted_invite_dialog'),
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
                          created == null
                              ? Icons.verified_user_outlined
                              : Icons.vpn_key_outlined,
                          size: 20,
                          color: cs.onPrimaryContainer,
                        ),
                      ),
                      const SizedBox(width: 12),
                      Expanded(
                        child: Text(
                          l10n.confirmInviteTitle,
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
                    created == null
                        ? l10n.confirmInviteSubtitle
                        : l10n.inviteSecretNotice,
                    style: TextStyle(
                      color: cs.onSurfaceVariant,
                      fontSize: 13.5,
                      height: 1.45,
                    ),
                  ),
                  if (_errorMessage != null && _errorMessage!.isNotEmpty) ...[
                    const SizedBox(height: 14),
                    Material(
                      color: cs.errorContainer,
                      borderRadius: BorderRadius.circular(14),
                      child: Padding(
                        padding: const EdgeInsets.symmetric(
                          horizontal: 12,
                          vertical: 10,
                        ),
                        child: Text(
                          _errorMessage!,
                          style: TextStyle(
                            color: cs.onErrorContainer,
                            fontSize: 12.5,
                          ),
                        ),
                      ),
                    ),
                  ],
                  const SizedBox(height: 16),
                  Container(
                    padding: const EdgeInsets.all(14),
                    decoration: BoxDecoration(
                      color: cs.surfaceContainer,
                      borderRadius: BorderRadius.circular(16),
                    ),
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.stretch,
                      mainAxisSize: MainAxisSize.min,
                      children: [
                        _InviteScopeRow(
                          label: l10n.inviteSpaceLabel,
                          child: Text(
                            widget.spaceName,
                            style: TextStyle(
                              color: cs.onSurface,
                              fontSize: 13.5,
                              fontWeight: FontWeight.w600,
                            ),
                          ),
                        ),
                        const SizedBox(height: 10),
                        _InviteScopeRow(
                          label: l10n.inviteRoleLabel,
                          child: Align(
                            alignment: Alignment.centerLeft,
                            child: StatusPill(
                              label: localizeRole(l10n, widget.requestedRole),
                              color: cs.primary,
                            ),
                          ),
                        ),
                        const SizedBox(height: 10),
                        _InviteScopeRow(
                          label: l10n.inviteRecipientLabel,
                          child: Text(
                            expected == null
                                ? l10n.inviteRecipientAnyone
                                : formatHexGroups(expected),
                            style: TextStyle(
                              color: cs.onSurface,
                              fontSize: 12.5,
                              fontWeight: expected == null
                                  ? FontWeight.w500
                                  : FontWeight.w600,
                              fontFamily: expected == null
                                  ? null
                                  : kMonoFontFallback.first,
                              fontFamilyFallback:
                                  expected == null ? null : kMonoFontFallback,
                            ),
                          ),
                        ),
                        if (expected == null) ...[
                          const SizedBox(height: 10),
                          _InviteScopeRow(
                            label: l10n.inviteMaxUsesLabel,
                            child: Text(
                              widget.maxUses == null
                                  ? l10n.inviteMaxUsesUnlimited
                                  : l10n.inviteMaxUsesCount(widget.maxUses!),
                              style: TextStyle(
                                color: cs.onSurface,
                                fontSize: 13,
                                fontWeight: FontWeight.w500,
                              ),
                            ),
                          ),
                        ],
                        const SizedBox(height: 10),
                        _InviteScopeRow(
                          label: l10n.inviteExpiryLabel,
                          child: Text(
                            widget.expiresAtUnixSecs == null
                                ? l10n.inviteExpiryNever
                                : l10n.inviteExpiryAt(
                                    _formatExpiryTimestamp(
                                      widget.expiresAtUnixSecs!,
                                    ),
                                  ),
                            style: TextStyle(
                              color: cs.onSurface,
                              fontSize: 13,
                              fontWeight: FontWeight.w500,
                            ),
                          ),
                        ),
                        const SizedBox(height: 10),
                        _InviteScopeRow(
                          label: l10n.inviteHistoryLabel,
                          child: Text(
                            l10n.inviteHistoryIncluded,
                            style: TextStyle(
                              color: cs.onSurface,
                              fontSize: 13,
                              fontWeight: FontWeight.w500,
                            ),
                          ),
                        ),
                      ],
                    ),
                  ),
                  if (created != null) ...[
                    const SizedBox(height: 14),
                    CopyableCodeBox(
                      label: l10n.bundleReady,
                      code: created.bundleHex,
                      copyButtonKey: const ValueKey('trusted_invite_copy_code'),
                      copyLabel: _copied ? l10n.copied : l10n.copyCode,
                      onCopy: () => unawaited(_copyCode(created.bundleHex)),
                    ),
                  ],
                  const SizedBox(height: 22),
                  OverflowBar(
                    alignment: MainAxisAlignment.end,
                    overflowAlignment: OverflowBarAlignment.end,
                    spacing: 8,
                    overflowSpacing: 8,
                    children: [
                      if (created == null) ...[
                        TextButton(
                          key: const ValueKey('trusted_invite_cancel'),
                          onPressed: _submitting
                              ? null
                              : () => Navigator.of(context).pop(null),
                          child: Text(l10n.cancel),
                        ),
                        FilledButton(
                          key: const ValueKey('trusted_invite_confirm'),
                          onPressed: _submitting ? null : _confirm,
                          child: Text(l10n.createInvite),
                        ),
                      ] else
                        FilledButton(
                          key: const ValueKey('trusted_invite_done'),
                          onPressed: () => Navigator.of(context).pop(
                            TrustedInviteResult(
                              invitationHex: created.invitationHex,
                              domainHex: created.domainHex,
                              role: widget.requestedRole,
                              restricted: expected != null,
                            ),
                          ),
                          child: Text(l10n.done),
                        ),
                    ],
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

class _InviteScopeRow extends StatelessWidget {
  final String label;
  final Widget child;

  const _InviteScopeRow({required this.label, required this.child});

  @override
  Widget build(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      mainAxisSize: MainAxisSize.min,
      children: [
        Text(
          label,
          style: TextStyle(
            fontSize: 11,
            fontWeight: FontWeight.w600,
            color: cs.onSurfaceVariant,
          ),
        ),
        const SizedBox(height: 3),
        child,
      ],
    );
  }
}
