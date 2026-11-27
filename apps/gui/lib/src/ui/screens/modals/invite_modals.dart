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
  final GrantableRoleDto role;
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
  required GrantableRoleDto requestedRole,
  required GrantAudienceSpecDto audience,
  BigInt? expiresAtUnixSecs,
  required Future<InvitationCreatedDto> Function(
    GrantableRoleDto role,
    GrantAudienceSpecDto audience,
    BigInt? expiresAtUnixSecs,
  ) onConfirm,
}) {
  return showDialog<TrustedInviteResult>(
    context: context,
    barrierDismissible: false,
    builder: (ctx) => _TrustedInviteDialog(
      spaceName: spaceName,
      requestedRole: requestedRole,
      audience: audience,
      expiresAtUnixSecs: expiresAtUnixSecs,
      onConfirm: onConfirm,
    ),
  );
}

sealed class _TrustedInviteState {
  const _TrustedInviteState();
}

final class _InviteConfirming extends _TrustedInviteState {
  final String? errorMessage;

  const _InviteConfirming({this.errorMessage});
}

final class _InviteSubmitting extends _TrustedInviteState {
  const _InviteSubmitting();
}

final class _InviteCreated extends _TrustedInviteState {
  final InvitationCreatedDto created;
  final bool copied;

  const _InviteCreated(this.created, {this.copied = false});
}

class _TrustedInviteDialog extends StatefulWidget {
  final String spaceName;
  final GrantableRoleDto requestedRole;
  final GrantAudienceSpecDto audience;
  final BigInt? expiresAtUnixSecs;
  final Future<InvitationCreatedDto> Function(
    GrantableRoleDto role,
    GrantAudienceSpecDto audience,
    BigInt? expiresAtUnixSecs,
  ) onConfirm;

  const _TrustedInviteDialog({
    required this.spaceName,
    required this.requestedRole,
    required this.audience,
    this.expiresAtUnixSecs,
    required this.onConfirm,
  });

  @override
  State<_TrustedInviteDialog> createState() => _TrustedInviteDialogState();
}

class _TrustedInviteDialogState extends State<_TrustedInviteDialog> {
  _TrustedInviteState _state = const _InviteConfirming();

  String? get _targetUserHex => switch (widget.audience.kind) {
    GrantAudienceDto.targeted => widget.audience.targetUserHex?.trim(),
    GrantAudienceDto.open => null,
  };

  int? get _openMaxUses => switch (widget.audience.kind) {
    GrantAudienceDto.open => widget.audience.maxUses,
    GrantAudienceDto.targeted => null,
  };

  String _formatExpiryTimestamp(BigInt unixSecs) {
    final dt = DateTime.fromMillisecondsSinceEpoch(
      unixSecs.toInt() * 1000,
      isUtc: true,
    ).toLocal();
    String two(int n) => n.toString().padLeft(2, '0');
    return '${dt.year}-${two(dt.month)}-${two(dt.day)} ${two(dt.hour)}:${two(dt.minute)}';
  }

  Future<void> _confirm() async {
    if (_state is! _InviteConfirming) return;
    setState(() {
      _state = const _InviteSubmitting();
    });
    try {
      final created = await widget.onConfirm(
        widget.requestedRole,
        widget.audience,
        widget.expiresAtUnixSecs,
      );
      if (!mounted) return;
      setState(() {
        _state = _InviteCreated(created);
      });
    } on ClientErrorDto catch (e) {
      if (!mounted) return;
      final l10n = AppLocalizations.of(context)!;
      setState(() {
        _state = _InviteConfirming(
          errorMessage: localizeClientError(l10n, e.code, e.message),
        );
      });
    } catch (e) {
      if (!mounted) return;
      final l10n = AppLocalizations.of(context)!;
      setState(() {
        _state = _InviteConfirming(
          errorMessage: localizeClientError(l10n, null, e.toString()),
        );
      });
    }
  }

  Future<void> _copyCode(InvitationCreatedDto created) async {
    final ok = await copyTextToClipboard(created.bundleHex);
    if (!mounted) return;
    if (ok && _state is _InviteCreated) {
      setState(() => _state = _InviteCreated(created, copied: true));
    }
  }

  @override
  Widget build(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    final l10n = AppLocalizations.of(context)!;
    final current = _state;
    final created = current is _InviteCreated ? current.created : null;
    final copied = current is _InviteCreated && current.copied;
    final submitting = current is _InviteSubmitting;
    final errorMessage =
        current is _InviteConfirming ? current.errorMessage : null;
    final expected = _targetUserHex;

    return PopScope(
      canPop: current is _InviteConfirming,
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
                  if (errorMessage != null && errorMessage.isNotEmpty) ...[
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
                          errorMessage,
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
                              label: localizeGrantableRole(
                                l10n,
                                widget.requestedRole,
                              ),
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
                        if (widget.audience.kind == GrantAudienceDto.open) ...[
                          const SizedBox(height: 10),
                          _InviteScopeRow(
                            label: l10n.inviteMaxUsesLabel,
                            child: Text(
                              _openMaxUses == null
                                  ? l10n.inviteMaxUsesUnlimited
                                  : l10n.inviteMaxUsesCount(_openMaxUses!),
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
                      copyLabel: copied ? l10n.copied : l10n.copyCode,
                      onCopy: () => unawaited(_copyCode(created)),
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
                          onPressed: submitting
                              ? null
                              : () => Navigator.of(context).pop(null),
                          child: Text(l10n.cancel),
                        ),
                        FilledButton(
                          key: const ValueKey('trusted_invite_confirm'),
                          onPressed: submitting ? null : _confirm,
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
                              restricted: widget.audience.kind ==
                                  GrantAudienceDto.targeted,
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
