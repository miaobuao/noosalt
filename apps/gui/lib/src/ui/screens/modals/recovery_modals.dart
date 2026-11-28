import 'dart:async';

import 'package:flutter/foundation.dart' show Uint8List;
import 'package:flutter/material.dart';
import 'package:flutter/services.dart' show TextInput;

import '../../../../l10n/app_localizations.dart';
import '../../../rust/api/dto.dart';
import '../../../state/workspace_controller.dart';
import '../../theme/app_theme.dart';
import '../../utils/clipboard_helper.dart';
import '../../utils/download_helper.dart';
import '../../widgets/workspace_primitives.dart';

Future<void> showRecoveryCardHandoverDialog(
  BuildContext context,
  WorkspaceController controller,
) {
  controller.clearError();
  return showDialog<void>(
    context: context,
    barrierDismissible: false,
    builder: (ctx) => _RecoveryCardHandoverModal(
      controller: controller,
    ),
  );
}

class _RecoveryCardHandoverModal extends StatefulWidget {
  final WorkspaceController controller;

  const _RecoveryCardHandoverModal({
    required this.controller,
  });

  @override
  State<_RecoveryCardHandoverModal> createState() =>
      _RecoveryCardHandoverModalState();
}

sealed class _HandoverPhase {
  const _HandoverPhase();
}

final class _SetupPasswordPhase extends _HandoverPhase {
  final bool generating;

  const _SetupPasswordPhase({this.generating = false});
}

final class _ExportPreparedPhase extends _HandoverPhase {
  final PreparedEncryptedRecoveryCardDto prepared;
  final bool savedFile;
  final bool copiedArmor;
  final bool submitting;
  final bool completed;

  const _ExportPreparedPhase(
    this.prepared, {
    this.savedFile = false,
    this.copiedArmor = false,
    this.submitting = false,
    this.completed = false,
  });

  bool get hasExported => savedFile || copiedArmor;

  _ExportPreparedPhase copyWith({
    bool? savedFile,
    bool? copiedArmor,
    bool? submitting,
    bool? completed,
  }) => _ExportPreparedPhase(
    prepared,
    savedFile: savedFile ?? this.savedFile,
    copiedArmor: copiedArmor ?? this.copiedArmor,
    submitting: submitting ?? this.submitting,
    completed: completed ?? this.completed,
  );
}

class _RecoveryCardHandoverModalState
    extends State<_RecoveryCardHandoverModal> {
  final TextEditingController _displayNameController = TextEditingController();
  final TextEditingController _passwordController = TextEditingController();
  final TextEditingController _confirmController = TextEditingController();
  final TextEditingController _hintController = TextEditingController();

  bool _obscurePassword = true;
  bool _obscureConfirm = true;
  _HandoverPhase _phase = const _SetupPasswordPhase();
  String? _localError;

  bool get _canGenerate {
    final phase = _phase;
    if (phase is! _SetupPasswordPhase || phase.generating) return false;
    final pwd = _passwordController.text;
    final confirm = _confirmController.text;
    return pwd.runes.length >= 8 && pwd == confirm;
  }

  @override
  void initState() {
    super.initState();
    final initialLabel = widget.controller.activeAccount?.label?.trim() ?? '';
    if (initialLabel.isNotEmpty) {
      _displayNameController.text = initialLabel;
    }
    _passwordController.addListener(_onFormChanged);
    _confirmController.addListener(_onFormChanged);
  }

  void _onFormChanged() {
    if (mounted) {
      setState(() {});
    }
  }

  @override
  void dispose() {
    if (_phase case _ExportPreparedPhase(:final prepared, completed: false)) {
      unawaited(
        widget.controller.discardPreparedRecoveryCard(prepared.preparationId),
      );
      prepared.cardBytes.fillRange(0, prepared.cardBytes.length, 0);
    }
    _passwordController.removeListener(_onFormChanged);
    _confirmController.removeListener(_onFormChanged);
    _displayNameController.dispose();
    _passwordController.dispose();
    _confirmController.dispose();
    _hintController.dispose();
    super.dispose();
  }

  Future<void> _generateEncryptedCard() async {
    final l10n = AppLocalizations.of(context)!;
    final password = _passwordController.text;
    final confirm = _confirmController.text;
    if (password.runes.length < 8) {
      setState(() => _localError = l10n.recoveryPasswordMinHint);
      return;
    }
    if (password != confirm) {
      setState(() => _localError = l10n.recoveryPasswordMismatch);
      return;
    }
    setState(() {
      _phase = const _SetupPasswordPhase(generating: true);
      _localError = null;
    });
    final displayNameText = _displayNameController.text.trim();
    final hintText = _hintController.text.trim();
    final prepared = await widget.controller.prepareEncryptedRecoveryCard(
      password: password,
      hint: hintText.isEmpty ? null : hintText,
      displayName: displayNameText.isEmpty ? null : displayNameText,
    );
    if (!mounted) {
      if (prepared != null) {
        unawaited(
          widget.controller.discardPreparedRecoveryCard(prepared.preparationId),
        );
        prepared.cardBytes.fillRange(0, prepared.cardBytes.length, 0);
      }
      return;
    }
    setState(() {
      _phase = prepared != null
          ? _ExportPreparedPhase(prepared)
          : const _SetupPasswordPhase();
    });
  }

  Future<void> _saveFile() async {
    final phase = _phase;
    if (phase is! _ExportPreparedPhase || phase.submitting) {
      return;
    }
    final prepared = phase.prepared;
    setState(() => _localError = null);
    final shortUser = prepared.userHex.length >= 8
        ? prepared.userHex.substring(0, 8)
        : prepared.userHex;
    final fileName = 'space-recovery-$shortUser.space-card';
    final l10n = AppLocalizations.of(context)!;
    final bytes = Uint8List.fromList(prepared.cardBytes);
    try {
      final outcome = await saveRecoveryCardFile(
        bytes: bytes,
        fileName: fileName,
        dialogTitle: l10n.saveRecoveryFile,
      );
      if (!mounted) {
        return;
      }
      switch (outcome) {
        case RecoveryCardSaveCancelled():
          return;
        case RecoveryCardSaveFailed():
          setState(() {
            _localError = AppLocalizations.of(context)!.recoveryCardSaveFailed;
          });
          return;
        case RecoveryCardSaved(:final localPath):
          if (localPath != null) {
            await widget.controller.exportRecoveryCardFile(localPath, bytes);
            if (!mounted) {
              return;
            }
          }
          setState(() {
            if (_phase case final _ExportPreparedPhase current) {
              _phase = current.copyWith(savedFile: true);
            }
          });
      }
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

  Future<void> _copyArmor() async {
    final phase = _phase;
    if (phase is! _ExportPreparedPhase || phase.submitting) {
      return;
    }
    setState(() => _localError = null);
    final ok = await copyTextToClipboard(phase.prepared.cardArmor);
    if (!mounted) {
      return;
    }
    if (ok) {
      setState(() {
        if (_phase case final _ExportPreparedPhase current) {
          _phase = current.copyWith(copiedArmor: true);
        }
      });
    } else {
      setState(() {
        _localError = AppLocalizations.of(context)!.recoveryCardSaveFailed;
      });
    }
  }

  void _cancel() {
    switch (_phase) {
      case _SetupPasswordPhase(generating: true):
      case _ExportPreparedPhase(submitting: true):
        return;
      case _SetupPasswordPhase(generating: false):
        break;
      case _ExportPreparedPhase(:final prepared, :final completed):
        if (!completed) {
          unawaited(
            widget.controller.discardPreparedRecoveryCard(
              prepared.preparationId,
            ),
          );
          prepared.cardBytes.fillRange(0, prepared.cardBytes.length, 0);
        }
        _phase = const _SetupPasswordPhase();
    }
    TextInput.finishAutofillContext(shouldSave: false);
    widget.controller.clearError();
    Navigator.of(context).pop();
  }

  Future<void> _confirmAndCreate() async {
    final phase = _phase;
    if (phase is! _ExportPreparedPhase ||
        !phase.hasExported ||
        phase.submitting) {
      return;
    }
    final prepared = phase.prepared;
    setState(() {
      _phase = phase.copyWith(submitting: true);
      _localError = null;
    });
    TextInput.finishAutofillContext();
    final ok = await widget.controller.initializeIdentityFromPrepared(
      prepared.preparationId,
    );
    if (!mounted) {
      return;
    }
    if (ok) {
      _phase = phase.copyWith(submitting: false, completed: true);
      prepared.cardBytes.fillRange(0, prepared.cardBytes.length, 0);
      Navigator.of(context).pop();
    } else {
      setState(() {
        if (_phase case final _ExportPreparedPhase current) {
          _phase = current.copyWith(submitting: false);
        }
      });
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
        final phase = _phase;
        final exportPhase = phase is _ExportPreparedPhase ? phase : null;
        final generating = phase is _SetupPasswordPhase && phase.generating;
        final pwd = _passwordController.text;
        final confirm = _confirmController.text;
        final mismatch = confirm.isNotEmpty && pwd != confirm;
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
                              exportPhase == null
                                  ? Icons.lock_outline_rounded
                                  : Icons.security_rounded,
                              size: 20,
                              color: cs.onPrimaryContainer,
                            ),
                          ),
                          const SizedBox(width: 12),
                          Expanded(
                            child: Text(
                              exportPhase == null
                                  ? l10n.setRecoveryPasswordTitle
                                  : l10n.recoveryCardTitle,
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
                      if (exportPhase == null) ...[
                        Text(
                          l10n.setRecoveryPasswordBody,
                          style: TextStyle(
                            color: cs.onSurfaceVariant,
                            fontSize: 14,
                            height: 1.45,
                          ),
                        ),
                        const SizedBox(height: 16),
                        AutofillGroup(
                          child: Column(
                            mainAxisSize: MainAxisSize.min,
                            crossAxisAlignment: CrossAxisAlignment.stretch,
                            children: [
                              TextField(
                                key: const ValueKey('setup_display_name_field'),
                                controller: _displayNameController,
                                enabled: !generating,
                                maxLength: 64,
                                textInputAction: TextInputAction.next,
                                decoration: InputDecoration(
                                  labelText: l10n.identityDisplayNameLabel,
                                  helperText: l10n.identityDisplayNameHelper,
                                ),
                              ),
                              const SizedBox(height: 12),
                              TextField(
                                key: const ValueKey(
                                  'setup_recovery_password_field',
                                ),
                                controller: _passwordController,
                                obscureText: _obscurePassword,
                                autofillHints: const [
                                  AutofillHints.newPassword,
                                ],
                                enabled: !generating,
                                decoration: InputDecoration(
                                  labelText: l10n.recoveryPasswordLabel,
                                  helperText: l10n.recoveryPasswordMinHint,
                                  suffixIcon: IconButton(
                                    tooltip: _obscurePassword
                                        ? l10n.showPasswordTooltip
                                        : l10n.hidePasswordTooltip,
                                    onPressed: () => setState(
                                      () =>
                                          _obscurePassword = !_obscurePassword,
                                    ),
                                    icon: Icon(
                                      _obscurePassword
                                          ? Icons.visibility_outlined
                                          : Icons.visibility_off_outlined,
                                    ),
                                  ),
                                ),
                              ),
                              const SizedBox(height: 12),
                              TextField(
                                key: const ValueKey(
                                  'setup_recovery_password_confirm_field',
                                ),
                                controller: _confirmController,
                                obscureText: _obscureConfirm,
                                autofillHints: const [
                                  AutofillHints.newPassword,
                                ],
                                enabled: !generating,
                                onSubmitted: (_) {
                                  if (_canGenerate) {
                                    unawaited(_generateEncryptedCard());
                                  }
                                },
                                decoration: InputDecoration(
                                  labelText: l10n.recoveryPasswordConfirmLabel,
                                  errorText: mismatch
                                      ? l10n.recoveryPasswordMismatch
                                      : null,
                                  suffixIcon: IconButton(
                                    tooltip: _obscureConfirm
                                        ? l10n.showPasswordTooltip
                                        : l10n.hidePasswordTooltip,
                                    onPressed: () => setState(
                                      () => _obscureConfirm = !_obscureConfirm,
                                    ),
                                    icon: Icon(
                                      _obscureConfirm
                                          ? Icons.visibility_outlined
                                          : Icons.visibility_off_outlined,
                                    ),
                                  ),
                                ),
                              ),
                              const SizedBox(height: 12),
                              TextField(
                                key: const ValueKey('setup_recovery_hint_field'),
                                controller: _hintController,
                                enabled: !generating,
                                maxLength: 256,
                                onSubmitted: (_) {
                                  if (_canGenerate) {
                                    unawaited(_generateEncryptedCard());
                                  }
                                },
                                decoration: InputDecoration(
                                  labelText: l10n.recoveryHintLabel,
                                  helperText: l10n.recoveryHintHelper,
                                ),
                              ),
                            ],
                          ),
                        ),
                        const SizedBox(height: 18),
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
                              onPressed: generating ? null : _cancel,
                              child: Text(l10n.cancel),
                            ),
                            FilledButton(
                              key: const ValueKey(
                                'generate_encrypted_card_button',
                              ),
                              onPressed: _canGenerate
                                  ? _generateEncryptedCard
                                  : null,
                              child: Text(
                                generating
                                    ? l10n.generatingEncryptedCard
                                    : l10n.generateEncryptedCard,
                              ),
                            ),
                          ],
                        ),
                      ] else ...[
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
                                formatHexGroups(exportPhase.prepared.userHex),
                                maxLines: 3,
                                style: TextStyle(
                                  color: cs.onSurface,
                                  fontSize: 12,
                                  height: 1.4,
                                  fontFamily: kMonoFontFallback.first,
                                  fontFamilyFallback: kMonoFontFallback,
                                ),
                              ),
                              if (exportPhase.prepared.hint != null &&
                                  exportPhase.prepared.hint!.isNotEmpty) ...[
                                const SizedBox(height: 8),
                                Text(
                                  l10n.recoveryHintDisplay(
                                    exportPhase.prepared.hint!,
                                  ),
                                  style: TextStyle(
                                    color: cs.onSurfaceVariant,
                                    fontSize: 12.5,
                                  ),
                                ),
                              ],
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
                                key: const ValueKey(
                                  'save_recovery_file_button',
                                ),
                                style: exportPhase.savedFile
                                    ? FilledButton.styleFrom(
                                        backgroundColor: emeraldAccent(cs)
                                            .withValues(alpha: 0.16),
                                        foregroundColor: emeraldAccent(cs),
                                      )
                                    : null,
                                onPressed: exportPhase.submitting
                                    ? null
                                    : _saveFile,
                                icon: Icon(
                                  exportPhase.savedFile
                                      ? Icons.check_rounded
                                      : Icons.download_rounded,
                                  size: 18,
                                ),
                                label: Text(
                                  exportPhase.savedFile
                                      ? l10n.recoveryFileSaved
                                      : l10n.saveRecoveryFile,
                                ),
                              ),
                            OutlinedButton.icon(
                              key: const ValueKey('copy_recovery_armor_button'),
                              style: exportPhase.copiedArmor
                                  ? OutlinedButton.styleFrom(
                                      foregroundColor: emeraldAccent(cs),
                                      side: BorderSide(
                                        color: emeraldAccent(cs)
                                            .withValues(alpha: 0.55),
                                      ),
                                    )
                                  : null,
                              onPressed: exportPhase.submitting
                                  ? null
                                  : _copyArmor,
                              icon: Icon(
                                exportPhase.copiedArmor
                                    ? Icons.check_rounded
                                    : Icons.copy_rounded,
                                size: 18,
                              ),
                              label: Text(
                                exportPhase.copiedArmor
                                    ? l10n.copied
                                    : l10n.copyRecoveryText,
                              ),
                            ),
                          ],
                        ),
                        if (!exportPhase.hasExported) ...[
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
                              onPressed: exportPhase.submitting
                                  ? null
                                  : _cancel,
                              child: Text(l10n.cancel),
                            ),
                            FilledButton(
                              key: const ValueKey(
                                'confirm_recovery_saved_button',
                              ),
                              onPressed: (exportPhase.hasExported &&
                                      !exportPhase.submitting)
                                  ? _confirmAndCreate
                                  : null,
                              child: Text(l10n.recoverySavedConfirm),
                            ),
                          ],
                        ),
                      ],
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
