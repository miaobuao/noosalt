import 'dart:math' as math;

import 'package:flutter/foundation.dart' show Uint8List, kIsWeb;
import 'package:flutter/material.dart';

import '../../../l10n/app_localizations.dart';
import '../../rust/api/dto.dart';
import '../../state/workspace_controller.dart';
import '../theme/app_theme.dart';
import '../utils/clipboard_helper.dart';
import '../utils/download_helper.dart';
import '../widgets/workspace_primitives.dart';

Future<bool> showConfirmDialog(
  BuildContext context, {
  required String title,
  required String message,
  required String confirmLabel,
  bool destructive = false,
  IconData? icon,
  String? detailCode,
}) async {
  final result = await showDialog<bool>(
    context: context,
    builder: (ctx) {
      final cs = Theme.of(ctx).colorScheme;
      final l10n = AppLocalizations.of(ctx)!;
      return Dialog(
        insetPadding: const EdgeInsets.all(20),
        child: ConstrainedBox(
          constraints: const BoxConstraints(maxWidth: 400),
          child: Padding(
            padding: const EdgeInsets.all(24),
            child: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                Flexible(
                  child: SingleChildScrollView(
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.stretch,
                      children: [
                        Row(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: [
                            Padding(
                              padding: const EdgeInsets.only(top: 1),
                              child: Icon(
                                icon ??
                                    (destructive
                                        ? Icons.error_outline_rounded
                                        : Icons.info_outline_rounded),
                                size: 24,
                                color: destructive ? cs.error : cs.primary,
                              ),
                            ),
                            const SizedBox(width: 12),
                            Expanded(
                              child: Text(
                                title,
                                style: TextStyle(
                                  color: cs.onSurface,
                                  fontSize: 18,
                                  fontWeight: FontWeight.w600,
                                ),
                              ),
                            ),
                          ],
                        ),
                        const SizedBox(height: 14),
                        Text(
                          message,
                          style: TextStyle(
                            color: cs.onSurfaceVariant,
                            fontSize: 14,
                            height: 1.45,
                          ),
                        ),
                        if (detailCode != null && detailCode.isNotEmpty) ...[
                          const SizedBox(height: 12),
                          Container(
                            padding: const EdgeInsets.symmetric(
                              horizontal: 12,
                              vertical: 8,
                            ),
                            decoration: BoxDecoration(
                              color: cs.surfaceContainer,
                              borderRadius: BorderRadius.circular(12),
                            ),
                            child: SelectableText(
                              detailCode,
                              style: TextStyle(
                                color: cs.onSurfaceVariant,
                                fontSize: 12.5,
                                fontWeight: FontWeight.w600,
                                height: 1.4,
                                fontFamily: kMonoFontFallback.first,
                                fontFamilyFallback: kMonoFontFallback,
                              ),
                            ),
                          ),
                        ],
                      ],
                    ),
                  ),
                ),
                const SizedBox(height: 22),
                OverflowBar(
                  alignment: MainAxisAlignment.end,
                  overflowAlignment: OverflowBarAlignment.end,
                  spacing: 8,
                  overflowSpacing: 8,
                  children: [
                    TextButton(
                      key: const ValueKey('confirm_dialog_cancel_button'),
                      onPressed: () => Navigator.of(ctx).pop(false),
                      child: Text(l10n.cancel),
                    ),
                    FilledButton(
                      key: const ValueKey('confirm_dialog_confirm_button'),
                      style: destructive
                          ? FilledButton.styleFrom(
                              backgroundColor: cs.error,
                              foregroundColor: cs.onError,
                            )
                          : null,
                      onPressed: () => Navigator.of(ctx).pop(true),
                      child: Text(confirmLabel),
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
  return result ?? false;
}

Future<void> showRecoveryCardHandoverDialog(
  BuildContext context,
  WorkspaceController controller,
  PreparedRecoveryCardDto prepared,
) {
  controller.clearError();
  return showDialog<void>(
    context: context,
    barrierDismissible: false,
    builder: (ctx) => _RecoveryCardHandoverModal(
      controller: controller,
      prepared: prepared,
    ),
  );
}

class _RecoveryCardHandoverModal extends StatefulWidget {
  final WorkspaceController controller;
  final PreparedRecoveryCardDto prepared;

  const _RecoveryCardHandoverModal({
    required this.controller,
    required this.prepared,
  });

  @override
  State<_RecoveryCardHandoverModal> createState() =>
      _RecoveryCardHandoverModalState();
}

class _RecoveryCardHandoverModalState
    extends State<_RecoveryCardHandoverModal> {
  bool _savedFile = false;
  bool _copiedHex = false;
  bool _submitting = false;
  String? _localError;

  bool get _hasExported => _savedFile || _copiedHex;

  @override
  void dispose() {
    widget.prepared.cardBytes.fillRange(
      0,
      widget.prepared.cardBytes.length,
      0,
    );
    super.dispose();
  }

  Future<void> _saveFile() async {
    setState(() => _localError = null);
    try {
      if (kIsWeb) {
        final saved = await saveRecoveryCardBytes(
          widget.prepared.cardBytes,
          'noosalt-recovery.card',
        );
        if (!mounted) {
          return;
        }
        if (saved) {
          setState(() => _savedFile = true);
        } else {
          setState(() {
            _localError = AppLocalizations.of(context)!.recoveryCardSaveFailed;
          });
        }
        return;
      }
      final targetPath =
          await pickRecoveryCardSavePath('noosalt-recovery.card');
      if (!mounted || targetPath == null) {
        return;
      }
      await widget.controller.exportRecoveryCardFile(
        targetPath,
        widget.prepared.cardBytes,
      );
      if (!mounted) {
        return;
      }
      setState(() => _savedFile = true);
    } on ClientErrorDto catch (e) {
      if (!mounted) {
        return;
      }
      final l10n = AppLocalizations.of(context)!;
      setState(() {
        _localError = e.code == ClientErrorCodeDto.invalidInput
            ? l10n.recoveryCardSaveInsideDataDir
            : localizeClientError(l10n, e.code, e.message);
      });
    } catch (_) {
      if (!mounted) {
        return;
      }
      setState(() {
        _localError = AppLocalizations.of(context)!.recoveryCardSaveFailed;
      });
    }
  }

  Future<void> _copyHex() async {
    setState(() => _localError = null);
    final hex = widget.prepared.cardBytes
        .map((b) => b.toRadixString(16).padLeft(2, '0'))
        .join();
    final ok = await copyTextToClipboard(hex);
    if (!mounted) {
      return;
    }
    if (ok) {
      setState(() => _copiedHex = true);
    } else {
      setState(() {
        _localError = AppLocalizations.of(context)!.recoveryCardSaveFailed;
      });
    }
  }

  void _cancel() {
    if (_submitting) {
      return;
    }
    widget.controller.clearError();
    Navigator.of(context).pop();
  }

  Future<void> _confirmAndCreate() async {
    if (!_hasExported || _submitting) {
      return;
    }
    setState(() {
      _submitting = true;
      _localError = null;
    });
    final ok = await widget.controller.createIdentityWithConfirmedCard(
      Uint8List.fromList(widget.prepared.cardBytes),
    );
    if (!mounted) {
      return;
    }
    if (ok) {
      Navigator.of(context).pop();
    } else {
      setState(() => _submitting = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    final l10n = AppLocalizations.of(context)!;
    final ctrl = widget.controller;
    return AnimatedBuilder(
      animation: ctrl,
      builder: (context, _) {
        final activeError = _localError ??
            (ctrl.hasError
                ? localizeClientError(l10n, ctrl.errorCode, ctrl.errorDetail)
                : null);
        return PopScope(
          canPop: false,
          child: Dialog(
            insetPadding: const EdgeInsets.all(20),
            child: ConstrainedBox(
              constraints: const BoxConstraints(maxWidth: 440),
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
                              Icons.security_rounded,
                              size: 20,
                              color: cs.onPrimaryContainer,
                            ),
                          ),
                          const SizedBox(width: 12),
                          Expanded(
                            child: Text(
                              l10n.recoveryCardTitle,
                              style: TextStyle(
                                color: cs.onSurface,
                                fontSize: 18,
                                fontWeight: FontWeight.w600,
                              ),
                            ),
                          ),
                        ],
                      ),
                      if (activeError != null && activeError.isNotEmpty) ...[
                        const SizedBox(height: 14),
                        Material(
                          color: cs.errorContainer,
                          borderRadius: BorderRadius.circular(14),
                          child: Padding(
                            padding: const EdgeInsets.symmetric(
                              horizontal: 12,
                              vertical: 10,
                            ),
                            child: Row(
                              children: [
                                Expanded(
                                  child: Text(
                                    activeError,
                                    maxLines: 4,
                                    overflow: TextOverflow.ellipsis,
                                    style: TextStyle(
                                      color: cs.onErrorContainer,
                                      fontSize: 12.5,
                                    ),
                                  ),
                                ),
                                IconButton(
                                  onPressed: () {
                                    setState(() => _localError = null);
                                    ctrl.clearError();
                                  },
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
                      ],
                      const SizedBox(height: 14),
                      Text(
                        l10n.recoveryCardBody,
                        style: TextStyle(
                          color: cs.onSurfaceVariant,
                          fontSize: 14,
                          height: 1.45,
                        ),
                      ),
                      const SizedBox(height: 12),
                      Container(
                        padding: const EdgeInsets.symmetric(
                          horizontal: 12,
                          vertical: 10,
                        ),
                        decoration: BoxDecoration(
                          color: cs.surfaceContainer,
                          borderRadius: BorderRadius.circular(14),
                        ),
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          mainAxisSize: MainAxisSize.min,
                          children: [
                            Text(
                              l10n.recoveryCardUserId,
                              style: TextStyle(
                                color: cs.onSurfaceVariant,
                                fontSize: 11,
                                fontWeight: FontWeight.w600,
                              ),
                            ),
                            const SizedBox(height: 4),
                            SelectableText(
                              formatHexGroups(widget.prepared.userHex),
                              maxLines: 3,
                              style: TextStyle(
                                color: cs.onSurface,
                                fontSize: 12,
                                height: 1.4,
                                fontFamily: kMonoFontFallback.first,
                                fontFamilyFallback: kMonoFontFallback,
                              ),
                            ),
                          ],
                        ),
                      ),
                      const SizedBox(height: 16),
                      Wrap(
                        spacing: 8,
                        runSpacing: 8,
                        children: [
                          if (supportsRecoveryCardFileSave)
                            FilledButton.tonalIcon(
                              key: const ValueKey('save_recovery_file_button'),
                              style: _savedFile
                                  ? FilledButton.styleFrom(
                                      backgroundColor: emeraldAccent(cs)
                                          .withValues(alpha: 0.16),
                                      foregroundColor: emeraldAccent(cs),
                                    )
                                  : null,
                              onPressed: _submitting ? null : _saveFile,
                              icon: Icon(
                                _savedFile
                                    ? Icons.check_rounded
                                    : Icons.download_rounded,
                                size: 18,
                              ),
                              label: Text(
                                _savedFile
                                    ? l10n.recoveryFileSaved
                                    : l10n.saveRecoveryFile,
                              ),
                            ),
                          OutlinedButton.icon(
                            key: const ValueKey('copy_recovery_hex_button'),
                            style: _copiedHex
                                ? OutlinedButton.styleFrom(
                                    foregroundColor: emeraldAccent(cs),
                                    side: BorderSide(
                                      color: emeraldAccent(cs)
                                          .withValues(alpha: 0.55),
                                    ),
                                  )
                                : null,
                            onPressed: _submitting ? null : _copyHex,
                            icon: Icon(
                              _copiedHex
                                  ? Icons.check_rounded
                                  : Icons.copy_rounded,
                              size: 18,
                            ),
                            label: Text(
                              _copiedHex ? l10n.copied : l10n.copyRecoveryHex,
                            ),
                          ),
                        ],
                      ),
                      if (!_hasExported) ...[
                        const SizedBox(height: 12),
                        Text(
                          l10n.recoveryCardExportRequired,
                          style: TextStyle(
                            color: cs.onSurfaceVariant,
                            fontSize: 12.5,
                            height: 1.4,
                          ),
                        ),
                      ],
                      const SizedBox(height: 20),
                      OverflowBar(
                        alignment: MainAxisAlignment.end,
                        overflowAlignment: OverflowBarAlignment.end,
                        spacing: 8,
                        overflowSpacing: 8,
                        children: [
                          TextButton(
                            key: const ValueKey(
                              'cancel_recovery_handover_button',
                            ),
                            onPressed: _submitting ? null : _cancel,
                            child: Text(l10n.cancel),
                          ),
                          FilledButton(
                            key: const ValueKey(
                              'confirm_recovery_saved_button',
                            ),
                            onPressed: (_hasExported && !_submitting)
                                ? _confirmAndCreate
                                : null,
                            child: Text(l10n.recoverySavedConfirm),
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
      },
    );
  }
}

Future<String?> showNamePromptDialog(
  BuildContext context, {
  required String title,
  required String placeholder,
  required String confirmLabel,
  String initialValue = '',
}) {
  return showDialog<String>(
    context: context,
    builder: (ctx) => _NamePromptModal(
      title: title,
      placeholder: placeholder,
      confirmLabel: confirmLabel,
      initialValue: initialValue,
    ),
  );
}

class _NamePromptModal extends StatefulWidget {
  final String title;
  final String placeholder;
  final String confirmLabel;
  final String initialValue;

  const _NamePromptModal({
    required this.title,
    required this.placeholder,
    required this.confirmLabel,
    required this.initialValue,
  });

  @override
  State<_NamePromptModal> createState() => _NamePromptModalState();
}

class _NamePromptModalState extends State<_NamePromptModal> {
  late final TextEditingController _textController;
  bool _canSubmit = false;

  @override
  void initState() {
    super.initState();
    _textController = TextEditingController(text: widget.initialValue);
    _canSubmit = widget.initialValue.trim().isNotEmpty;
    _textController.addListener(_onTextChanged);
  }

  void _onTextChanged() {
    final next = _textController.text.trim().isNotEmpty;
    if (next != _canSubmit) {
      setState(() => _canSubmit = next);
    }
  }

  @override
  void dispose() {
    _textController.removeListener(_onTextChanged);
    _textController.dispose();
    super.dispose();
  }

  void _submit() {
    final value = _textController.text.trim();
    if (value.isEmpty) {
      return;
    }
    Navigator.of(context).pop(value);
  }

  @override
  Widget build(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    final l10n = AppLocalizations.of(context)!;
    return Dialog(
      insetPadding: const EdgeInsets.all(20),
      child: ConstrainedBox(
        constraints: const BoxConstraints(maxWidth: 400),
        child: Padding(
          padding: const EdgeInsets.all(24),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              Text(
                widget.title,
                maxLines: 1,
                overflow: TextOverflow.ellipsis,
                style: TextStyle(
                  color: cs.onSurface,
                  fontSize: 20,
                  fontWeight: FontWeight.w600,
                ),
              ),
              const SizedBox(height: 16),
              TextField(
                key: const ValueKey('prompt_name_field'),
                controller: _textController,
                autofocus: true,
                onSubmitted: (_) => _submit(),
                decoration: InputDecoration(
                  hintText: widget.placeholder,
                ),
                style: TextStyle(color: cs.onSurface, fontSize: 15),
              ),
              const SizedBox(height: 24),
              Row(
                mainAxisAlignment: MainAxisAlignment.end,
                children: [
                  TextButton(
                    onPressed: () => Navigator.of(context).pop(),
                    child: Text(l10n.cancel),
                  ),
                  const SizedBox(width: 8),
                  FilledButton(
                    key: const ValueKey('prompt_confirm_button'),
                    onPressed: _canSubmit ? _submit : null,
                    child: Text(widget.confirmLabel),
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

Future<void> showPairingModal(
  BuildContext context,
  WorkspaceController controller,
) {
  controller.clearError();
  return showDialog<void>(
    context: context,
    builder: (ctx) => _PairingModal(controller: controller),
  );
}

class _PairingModal extends StatefulWidget {
  final WorkspaceController controller;

  const _PairingModal({required this.controller});

  @override
  State<_PairingModal> createState() => _PairingModalState();
}

class _PairingModalState extends State<_PairingModal> {
  PairingOfferDto? _offer;
  bool _copied = false;

  Future<void> _generate() async {
    final offer = await widget.controller.createPairingOffer();
    if (!mounted) {
      return;
    }
    setState(() {
      _offer = offer;
      _copied = false;
    });
  }

  Future<void> _copy(String value) async {
    final ok = await copyTextToClipboard(value);
    if (!mounted) {
      return;
    }
    if (ok) {
      setState(() => _copied = true);
    }
  }

  Future<void> _confirmApprove(String ceremonyHex, String rawId) async {
    final l10n = AppLocalizations.of(context)!;
    final confirmed = await showConfirmDialog(
      context,
      title: l10n.approvePairingTitle,
      message: l10n.approvePairingBody,
      confirmLabel: l10n.approve,
      detailCode: rawId,
    );
    if (confirmed && mounted) {
      await widget.controller.approvePairing(ceremonyHex);
    }
  }

  Future<void> _confirmReject(String ceremonyHex, String rawId) async {
    final l10n = AppLocalizations.of(context)!;
    final confirmed = await showConfirmDialog(
      context,
      title: l10n.rejectPairingTitle,
      message: l10n.rejectPairingBody,
      confirmLabel: l10n.reject,
      destructive: true,
      detailCode: rawId,
    );
    if (confirmed && mounted) {
      await widget.controller.rejectPairing(ceremonyHex);
    }
  }

  Future<void> _confirmDismiss(
    ApproverPairingDto item,
    String rawId,
    bool isActiveOffer,
  ) async {
    final l10n = AppLocalizations.of(context)!;
    final confirmed = await showConfirmDialog(
      context,
      title: isActiveOffer
          ? l10n.deletePairingOfferTitle
          : l10n.deletePairingRecordTitle,
      message: isActiveOffer
          ? l10n.deletePairingOfferBody
          : l10n.deletePairingRecordBody,
      confirmLabel: l10n.delete,
      destructive: true,
      icon: Icons.delete_outline_rounded,
      detailCode: rawId,
    );
    if (!confirmed || !mounted) {
      return;
    }
    await widget.controller.dismissPairing(item.ceremonyHex);
    if (mounted && _offer?.ceremonyHex == item.ceremonyHex) {
      setState(() {
        _offer = null;
        _copied = false;
      });
    }
  }

  @override
  Widget build(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    final l10n = AppLocalizations.of(context)!;
    final textScale = MediaQuery.textScalerOf(context).scale(1.0);
    final maxListHeight = math.min(
      360.0,
      MediaQuery.sizeOf(context).height * 0.42,
    );
    return AnimatedBuilder(
      animation: widget.controller,
      builder: (context, _) {
        final ctrl = widget.controller;
        final showActiveOffer = _offer != null &&
            ctrl.pairings.any(
              (p) =>
                  p.ceremonyHex == _offer!.ceremonyHex &&
                  p.phase != ApproverPairingPhaseDto.approved &&
                  p.phase != ApproverPairingPhaseDto.rejected,
            );
        final estimatedPerRow = 180.0 * textScale;
        final listHeight = ctrl.pairings.isEmpty
            ? 0.0
            : math.min(
                maxListHeight,
                math.max(estimatedPerRow, ctrl.pairings.length * estimatedPerRow),
              );
        return _ModalFrame(
          icon: Icons.devices_rounded,
          title: l10n.pairing,
          errorMessage: ctrl.hasError
              ? localizeClientError(l10n, ctrl.errorCode, ctrl.errorDetail)
              : null,
          onDismissError: ctrl.clearError,
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              FilledButton.icon(
                key: const ValueKey('generate_offer_button'),
                onPressed: ctrl.busy ? null : _generate,
                icon: const Icon(Icons.qr_code_2_rounded, size: 18),
                label: Text(l10n.generateOffer),
              ),
              if (showActiveOffer) ...[
                const SizedBox(height: 12),
                _CopyableCodeBox(
                  label: l10n.offerCode,
                  code: _offer!.bundleHex,
                  copyButtonKey: const ValueKey('copy_offer_code_button'),
                  copyLabel: _copied ? l10n.copied : l10n.copyCode,
                  onCopy: () => _copy(_offer!.bundleHex),
                ),
              ],
              const SizedBox(height: 20),
              Text(
                l10n.pairingHistory,
                style: TextStyle(
                  color: cs.onSurfaceVariant,
                  fontSize: 12,
                  fontWeight: FontWeight.w600,
                ),
              ),
              const SizedBox(height: 8),
              if (ctrl.pairings.isEmpty)
                Container(
                  padding: const EdgeInsets.symmetric(
                    horizontal: 16,
                    vertical: 20,
                  ),
                  decoration: BoxDecoration(
                    color: cs.surfaceContainer,
                    borderRadius: BorderRadius.circular(14),
                  ),
                  child: Row(
                    mainAxisAlignment: MainAxisAlignment.center,
                    children: [
                      Icon(
                        Icons.inbox_outlined,
                        size: 18,
                        color: cs.onSurfaceVariant,
                      ),
                      const SizedBox(width: 8),
                      Flexible(
                        child: Text(
                          l10n.noPendingRequests,
                          style: TextStyle(
                            color: cs.onSurfaceVariant,
                            fontSize: 13,
                          ),
                        ),
                      ),
                    ],
                  ),
                )
              else
                SizedBox(
                  height: listHeight,
                  child: ListView.separated(
                    itemCount: ctrl.pairings.length,
                    separatorBuilder: (_, _) => const SizedBox(height: 8),
                    itemBuilder: (context, index) {
                      final item = ctrl.pairings[index];
                      final isPending =
                          item.phase == ApproverPairingPhaseDto.challenged ||
                              item.phase == ApproverPairingPhaseDto.verified;
                      final canApprove = item.verified &&
                          item.phase == ApproverPairingPhaseDto.verified;
                      final isActiveOffer =
                          item.phase == ApproverPairingPhaseDto.offered ||
                              isPending;
                      final statusLabel = switch (item.phase) {
                        ApproverPairingPhaseDto.approved => l10n.approved,
                        ApproverPairingPhaseDto.rejected => l10n.rejected,
                        ApproverPairingPhaseDto.offered => l10n.offerWaiting,
                        ApproverPairingPhaseDto.challenged ||
                        ApproverPairingPhaseDto.verified =>
                          item.verified ? l10n.verified : l10n.unverified,
                      };
                      final statusColor = switch (item.phase) {
                        ApproverPairingPhaseDto.approved => emeraldAccent(cs),
                        ApproverPairingPhaseDto.rejected => cs.error,
                        ApproverPairingPhaseDto.offered => cs.onSurfaceVariant,
                        ApproverPairingPhaseDto.challenged ||
                        ApproverPairingPhaseDto.verified =>
                          cs.primary,
                      };
                      final detailSummary = buildPairingVerificationSummary(
                        deviceHex: item.candidateDeviceHex,
                        ceremonyHex: item.ceremonyHex,
                        deviceLabel: l10n.deviceIdLabel,
                        ceremonyLabel: l10n.ceremonyIdLabel,
                      );
                      return Container(
                        padding: const EdgeInsets.fromLTRB(14, 10, 8, 12),
                        decoration: BoxDecoration(
                          color: cs.surfaceContainer,
                          borderRadius: BorderRadius.circular(14),
                        ),
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.stretch,
                          mainAxisSize: MainAxisSize.min,
                          children: [
                            Row(
                              children: [
                                Expanded(
                                  child: Align(
                                    alignment: Alignment.centerLeft,
                                    child: StatusPill(
                                      label: statusLabel,
                                      color: statusColor,
                                    ),
                                  ),
                                ),
                                IconButton(
                                  key: ValueKey(
                                    'delete_pairing_${item.ceremonyHex}',
                                  ),
                                  onPressed: ctrl.busy
                                      ? null
                                      : () => _confirmDismiss(
                                            item,
                                            detailSummary,
                                            isActiveOffer,
                                          ),
                                  tooltip: l10n.delete,
                                  icon: Icon(
                                    Icons.delete_outline_rounded,
                                    color: cs.onSurfaceVariant,
                                  ),
                                ),
                              ],
                            ),
                            const SizedBox(height: 6),
                            Padding(
                              padding: const EdgeInsets.only(right: 6),
                              child: VerificationIdBlock(
                                deviceHex: item.candidateDeviceHex,
                                ceremonyHex: item.ceremonyHex,
                                deviceLabel: l10n.deviceIdLabel,
                                ceremonyLabel: l10n.ceremonyIdLabel,
                              ),
                            ),
                            if (isPending) ...[
                              const SizedBox(height: 10),
                              Padding(
                                padding: const EdgeInsets.only(right: 6),
                                child: OverflowBar(
                                  alignment: MainAxisAlignment.end,
                                  overflowAlignment: OverflowBarAlignment.end,
                                  spacing: 8,
                                  overflowSpacing: 8,
                                  children: [
                                    OutlinedButton(
                                      style: OutlinedButton.styleFrom(
                                        minimumSize: const Size(68, 36),
                                        padding: const EdgeInsets.symmetric(
                                          horizontal: 12,
                                          vertical: 6,
                                        ),
                                      ),
                                      onPressed: ctrl.busy
                                          ? null
                                          : () => _confirmReject(
                                                item.ceremonyHex,
                                                detailSummary,
                                              ),
                                      child: Text(l10n.reject),
                                    ),
                                    FilledButton(
                                      style: FilledButton.styleFrom(
                                        minimumSize: const Size(68, 36),
                                        padding: const EdgeInsets.symmetric(
                                          horizontal: 14,
                                          vertical: 6,
                                        ),
                                      ),
                                      onPressed: (ctrl.busy || !canApprove)
                                          ? null
                                          : () => _confirmApprove(
                                                item.ceremonyHex,
                                                detailSummary,
                                              ),
                                      child: Text(l10n.approve),
                                    ),
                                  ],
                                ),
                              ),
                            ],
                          ],
                        ),
                      );
                    },
                  ),
                ),
            ],
          ),
        );
      },
    );
  }
}

Future<bool> showJoinSpaceModal(
  BuildContext context,
  WorkspaceController controller,
) async {
  controller.clearError();
  final result = await showDialog<bool>(
    context: context,
    builder: (ctx) => _JoinSpaceModal(controller: controller),
  );
  return result ?? false;
}

class _JoinSpaceModal extends StatefulWidget {
  final WorkspaceController controller;

  const _JoinSpaceModal({required this.controller});

  @override
  State<_JoinSpaceModal> createState() => _JoinSpaceModalState();
}

class _JoinSpaceModalState extends State<_JoinSpaceModal> {
  final TextEditingController _bundleController = TextEditingController();
  bool _canSubmit = false;

  @override
  void initState() {
    super.initState();
    _bundleController.addListener(_onTextChanged);
  }

  void _onTextChanged() {
    final next = _bundleController.text.trim().isNotEmpty;
    if (next != _canSubmit) {
      setState(() => _canSubmit = next);
    }
  }

  @override
  void dispose() {
    _bundleController.removeListener(_onTextChanged);
    _bundleController.dispose();
    super.dispose();
  }

  Future<void> _submit() async {
    final raw = _bundleController.text.trim();
    if (raw.isEmpty) {
      return;
    }
    await widget.controller.claimInvitation(raw);
    if (mounted && !widget.controller.hasError) {
      Navigator.of(context).pop(true);
    }
  }

  @override
  Widget build(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    final l10n = AppLocalizations.of(context)!;
    final ctrl = widget.controller;
    return AnimatedBuilder(
      animation: ctrl,
      builder: (context, _) {
        return _ModalFrame(
          icon: Icons.group_add_rounded,
          title: l10n.joinSpace,
          errorMessage: ctrl.hasError
              ? localizeClientError(l10n, ctrl.errorCode, ctrl.errorDetail)
              : null,
          onDismissError: ctrl.clearError,
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              TextField(
                key: const ValueKey('claim_invite_bundle_field'),
                controller: _bundleController,
                autofocus: true,
                minLines: 2,
                maxLines: 3,
                decoration: InputDecoration(
                  hintText: l10n.pasteInviteBundle,
                ),
                style: TextStyle(
                  color: cs.onSurface,
                  fontSize: 13,
                  fontFamily: kMonoFontFallback.first,
                  fontFamilyFallback: kMonoFontFallback,
                ),
              ),
              const SizedBox(height: 16),
              FilledButton.icon(
                key: const ValueKey('claim_invite_submit_button'),
                onPressed: (ctrl.busy || !_canSubmit) ? null : _submit,
                icon: const Icon(Icons.login_rounded, size: 18),
                label: Text(l10n.joinSpace),
              ),
            ],
          ),
        );
      },
    );
  }
}

Future<void> showSpaceMembersModal(
  BuildContext context,
  WorkspaceController controller,
) {
  controller.clearError();
  return showDialog<void>(
    context: context,
    builder: (ctx) => _SpaceMembersModal(controller: controller),
  );
}

class _SpaceMembersModal extends StatefulWidget {
  final WorkspaceController controller;

  const _SpaceMembersModal({required this.controller});

  @override
  State<_SpaceMembersModal> createState() => _SpaceMembersModalState();
}

class _SpaceMembersModalState extends State<_SpaceMembersModal> {
  final TextEditingController _expectedUserController = TextEditingController();
  MemberRoleDto _role = MemberRoleDto.editor;
  InvitationCreatedDto? _created;
  bool _copied = false;
  bool _showRecipientRestriction = false;

  @override
  void dispose() {
    _expectedUserController.dispose();
    super.dispose();
  }

  Future<void> _createInvite(MemberRoleDto activeRole) async {
    final expected = _expectedUserController.text.trim();
    final created = await widget.controller.createInvitation(
      activeRole,
      expected.isEmpty ? null : expected,
    );
    if (!mounted) {
      return;
    }
    setState(() {
      _created = created;
      _copied = false;
    });
  }

  Future<void> _copyInvite(String bundleHex) async {
    final ok = await copyTextToClipboard(bundleHex);
    if (!mounted) {
      return;
    }
    if (ok) {
      setState(() => _copied = true);
    }
  }

  @override
  Widget build(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    final l10n = AppLocalizations.of(context)!;
    final ctrl = widget.controller;
    final textScale = MediaQuery.textScalerOf(context).scale(1.0);
    final maxListHeight = math.min(
      320.0,
      MediaQuery.sizeOf(context).height * 0.42,
    );
    return AnimatedBuilder(
      animation: ctrl,
      builder: (context, _) {
        final members = ctrl.members;
        final invitableRoles = ctrl.invitableRolesForSelectedSpace;
        final activeRole = invitableRoles.contains(_role)
            ? _role
            : (invitableRoles.isNotEmpty
                ? invitableRoles.first
                : MemberRoleDto.editor);
        final rowExtent = 58.0 * textScale;
        final listHeight = members.isEmpty
            ? 0.0
            : math.min(
                maxListHeight,
                math.max(rowExtent, members.length * rowExtent),
              );

        return _ModalFrame(
          icon: Icons.group_rounded,
          title: invitableRoles.isNotEmpty
              ? l10n.membersAndInvite
              : l10n.members,
          errorMessage: ctrl.hasError
              ? localizeClientError(l10n, ctrl.errorCode, ctrl.errorDetail)
              : null,
          onDismissError: ctrl.clearError,
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              if (ctrl.selectedSpace != null && invitableRoles.isNotEmpty) ...[
                if (invitableRoles.length > 1) ...[
                  SegmentedButton<MemberRoleDto>(
                    showSelectedIcon: false,
                    segments: [
                      for (final role in invitableRoles)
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
                        setState(() => _role = set.first);
                      }
                    },
                  ),
                  const SizedBox(height: 12),
                ],
                Align(
                  alignment: Alignment.centerLeft,
                  child: InkWell(
                    borderRadius: BorderRadius.circular(10),
                    onTap: () {
                      setState(() {
                        _showRecipientRestriction = !_showRecipientRestriction;
                        if (!_showRecipientRestriction) {
                          _expectedUserController.clear();
                        }
                      });
                    },
                    child: Padding(
                      padding: const EdgeInsets.symmetric(
                        horizontal: 4,
                        vertical: 4,
                      ),
                      child: Row(
                        mainAxisSize: MainAxisSize.min,
                        children: [
                          Icon(
                            _showRecipientRestriction
                                ? Icons.expand_less_rounded
                                : Icons.tune_rounded,
                            size: 16,
                            color: cs.primary,
                          ),
                          const SizedBox(width: 6),
                          Text(
                            l10n.restrictRecipientLabel,
                            style: TextStyle(
                              color: cs.primary,
                              fontSize: 12.5,
                              fontWeight: FontWeight.w600,
                            ),
                          ),
                        ],
                      ),
                    ),
                  ),
                ),
                if (_showRecipientRestriction) ...[
                  const SizedBox(height: 8),
                  TextField(
                    key: const ValueKey('invite_expected_user_field'),
                    controller: _expectedUserController,
                    decoration: InputDecoration(
                      hintText: l10n.optionalUserHexPlaceholder,
                    ),
                    style: TextStyle(
                      color: cs.onSurface,
                      fontSize: 13,
                      fontFamily: kMonoFontFallback.first,
                      fontFamilyFallback: kMonoFontFallback,
                    ),
                  ),
                ],
                const SizedBox(height: 12),
                FilledButton.icon(
                  key: const ValueKey('create_invite_button'),
                  onPressed:
                      ctrl.busy ? null : () => _createInvite(activeRole),
                  icon: const Icon(Icons.link_rounded, size: 18),
                  label: Text(l10n.createInvite),
                ),
                if (_created != null) ...[
                  const SizedBox(height: 12),
                  _CopyableCodeBox(
                    label: l10n.bundleReady,
                    code: _created!.bundleHex,
                    copyButtonKey: const ValueKey('copy_invite_code_button'),
                    copyLabel: _copied ? l10n.copied : l10n.copyCode,
                    onCopy: () => _copyInvite(_created!.bundleHex),
                  ),
                ],
                const SizedBox(height: 18),
                const Divider(),
                const SizedBox(height: 14),
              ],
              Text(
                l10n.members,
                style: TextStyle(
                  color: cs.onSurfaceVariant,
                  fontSize: 12,
                  fontWeight: FontWeight.w600,
                ),
              ),
              const SizedBox(height: 10),
              if (members.isNotEmpty)
                SizedBox(
                  height: listHeight,
                  child: ListView.separated(
                    itemCount: members.length,
                    separatorBuilder: (_, _) => const SizedBox(height: 8),
                    itemBuilder: (context, index) {
                      final m = members[index];
                      final isSelf = m.userHex == ctrl.status?.userHex;
                      return Container(
                        padding: const EdgeInsets.symmetric(
                          horizontal: 12,
                          vertical: 8,
                        ),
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
                            if (isSelf) ...[
                              const SizedBox(width: 6),
                              StatusPill(
                                label: l10n.youLabel,
                                color: cs.onSurfaceVariant,
                              ),
                            ],
                            const SizedBox(width: 6),
                            StatusPill(
                              label: localizeRole(l10n, m.role),
                              color:
                                  m.isOwner ? emeraldAccent(cs) : cs.primary,
                            ),
                          ],
                        ),
                      );
                    },
                  ),
                ),
            ],
          ),
        );
      },
    );
  }
}

class _ModalFrame extends StatelessWidget {
  final IconData icon;
  final String title;
  final String? errorMessage;
  final VoidCallback? onDismissError;
  final Widget child;

  const _ModalFrame({
    required this.icon,
    required this.title,
    this.errorMessage,
    this.onDismissError,
    required this.child,
  });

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
                        icon,
                        size: 19,
                        color: cs.onPrimaryContainer,
                      ),
                    ),
                    const SizedBox(width: 12),
                    Expanded(
                      child: Text(
                        title,
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: TextStyle(
                          color: cs.onSurface,
                          fontSize: 18,
                          fontWeight: FontWeight.w600,
                        ),
                      ),
                    ),
                    TextButton(
                      onPressed: () {
                        onDismissError?.call();
                        Navigator.of(context).pop();
                      },
                      child: Text(l10n.close),
                    ),
                  ],
                ),
                const SizedBox(height: 18),
                if (errorMessage != null && errorMessage!.isNotEmpty) ...[
                  Material(
                    color: cs.errorContainer,
                    borderRadius: BorderRadius.circular(14),
                    child: Padding(
                      padding: const EdgeInsets.symmetric(
                        horizontal: 12,
                        vertical: 10,
                      ),
                      child: Row(
                        children: [
                          Expanded(
                            child: Text(
                              errorMessage!,
                              maxLines: 4,
                              overflow: TextOverflow.ellipsis,
                              style: TextStyle(
                                color: cs.onErrorContainer,
                                fontSize: 12.5,
                              ),
                            ),
                          ),
                          if (onDismissError != null)
                            IconButton(
                              onPressed: onDismissError,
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
                  const SizedBox(height: 14),
                ],
                child,
              ],
            ),
          ),
        ),
      ),
    );
  }
}

class _CopyableCodeBox extends StatelessWidget {
  final String label;
  final String code;
  final Key? copyButtonKey;
  final String copyLabel;
  final VoidCallback onCopy;

  const _CopyableCodeBox({
    required this.label,
    required this.code,
    this.copyButtonKey,
    required this.copyLabel,
    required this.onCopy,
  });

  @override
  Widget build(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    return Container(
      padding: const EdgeInsets.all(12),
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
                Text(
                  label,
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: TextStyle(
                    color: cs.onSurfaceVariant,
                    fontSize: 11,
                    fontWeight: FontWeight.w600,
                  ),
                ),
                const SizedBox(height: 4),
                SelectableText(
                  code,
                  maxLines: 2,
                  style: TextStyle(
                    color: cs.onSurface,
                    fontSize: 12,
                    fontFamily: kMonoFontFallback.first,
                    fontFamilyFallback: kMonoFontFallback,
                  ),
                ),
              ],
            ),
          ),
          const SizedBox(width: 10),
          FilledButton.tonal(
            key: copyButtonKey,
            style: FilledButton.styleFrom(
              minimumSize: const Size(64, 36),
              padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 6),
            ),
            onPressed: onCopy,
            child: Text(copyLabel),
          ),
        ],
      ),
    );
  }
}
