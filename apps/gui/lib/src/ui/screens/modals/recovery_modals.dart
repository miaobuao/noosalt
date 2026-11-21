import 'dart:async';

import 'package:flutter/foundation.dart' show Uint8List, kIsWeb;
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

class _RecoveryCardHandoverModalState
    extends State<_RecoveryCardHandoverModal> {
  final TextEditingController _passwordController = TextEditingController();
  final TextEditingController _confirmController = TextEditingController();
  final TextEditingController _hintController = TextEditingController();

  bool _obscurePassword = true;
  bool _obscureConfirm = true;
  bool _generating = false;
  PreparedEncryptedRecoveryCardDto? _prepared;

  bool _savedFile = false;
  bool _copiedArmor = false;
  bool _submitting = false;
  bool _completed = false;
  String? _localError;

  bool get _hasExported => _savedFile || _copiedArmor;

  bool get _canGenerate {
    final pwd = _passwordController.text;
    final confirm = _confirmController.text;
    return pwd.runes.length >= 8 && pwd == confirm && !_generating;
  }

  @override
  void initState() {
    super.initState();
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
    final prep = _prepared;
    if (prep != null && !_completed) {
      unawaited(
        widget.controller.discardPreparedRecoveryCard(prep.preparationId),
      );
      prep.cardBytes.fillRange(0, prep.cardBytes.length, 0);
    }
    _passwordController.removeListener(_onFormChanged);
    _confirmController.removeListener(_onFormChanged);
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
      _generating = true;
      _localError = null;
    });
    final hintText = _hintController.text.trim();
    final prepared = await widget.controller.prepareEncryptedRecoveryCard(
      password: password,
      hint: hintText.isEmpty ? null : hintText,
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
      _generating = false;
      if (prepared != null) {
        _prepared = prepared;
      }
    });
  }

  Future<void> _saveFile() async {
    final prepared = _prepared;
    if (prepared == null) {
      return;
    }
    setState(() => _localError = null);
    final shortUser = prepared.userHex.length >= 8
        ? prepared.userHex.substring(0, 8)
        : prepared.userHex;
    final fileName = 'noosalt-recovery-$shortUser.noosalt-card';
    try {
      if (kIsWeb) {
        final saved = await saveRecoveryCardBytes(
          Uint8List.fromList(prepared.cardBytes),
          fileName,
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
      final targetPath = await pickRecoveryCardSavePath(fileName);
      if (!mounted || targetPath == null) {
        return;
      }
      await widget.controller.exportRecoveryCardFile(
        targetPath,
        Uint8List.fromList(prepared.cardBytes),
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

  Future<void> _copyArmor() async {
    final prepared = _prepared;
    if (prepared == null) {
      return;
    }
    setState(() => _localError = null);
    final ok = await copyTextToClipboard(prepared.cardArmor);
    if (!mounted) {
      return;
    }
    if (ok) {
      setState(() => _copiedArmor = true);
    } else {
      setState(() {
        _localError = AppLocalizations.of(context)!.recoveryCardSaveFailed;
      });
    }
  }

  void _cancel() {
    if (_submitting || _generating) {
      return;
    }
    TextInput.finishAutofillContext(shouldSave: false);
    final prep = _prepared;
    if (prep != null && !_completed) {
      unawaited(
        widget.controller.discardPreparedRecoveryCard(prep.preparationId),
      );
      prep.cardBytes.fillRange(0, prep.cardBytes.length, 0);
      _prepared = null;
    }
    widget.controller.clearError();
    Navigator.of(context).pop();
  }

  Future<void> _confirmAndCreate() async {
    final prepared = _prepared;
    if (prepared == null || !_hasExported || _submitting) {
      return;
    }
    setState(() {
      _submitting = true;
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
      _completed = true;
      prepared.cardBytes.fillRange(0, prepared.cardBytes.length, 0);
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
        final prepared = _prepared;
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
                              prepared == null
                                  ? Icons.lock_outline_rounded
                                  : Icons.security_rounded,
                              size: 20,
                              color: cs.onPrimaryContainer,
                            ),
                          ),
                          const SizedBox(width: 12),
                          Expanded(
                            child: Text(
                              prepared == null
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
                      if (prepared == null) ...[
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
                                key: const ValueKey(
                                  'setup_recovery_password_field',
                                ),
                                controller: _passwordController,
                                obscureText: _obscurePassword,
                                autofillHints: const [
                                  AutofillHints.newPassword,
                                ],
                                enabled: !_generating,
                                decoration: InputDecoration(
                                  labelText: l10n.recoveryPasswordLabel,
                                  helperText: l10n.recoveryPasswordMinHint,
                                  suffixIcon: IconButton(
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
                                enabled: !_generating,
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
                                enabled: !_generating,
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
                              onPressed: _generating ? null : _cancel,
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
                                _generating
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
                                formatHexGroups(prepared.userHex),
                                maxLines: 3,
                                style: TextStyle(
                                  color: cs.onSurface,
                                  fontSize: 12,
                                  height: 1.4,
                                  fontFamily: kMonoFontFallback.first,
                                  fontFamilyFallback: kMonoFontFallback,
                                ),
                              ),
                              if (prepared.hint != null &&
                                  prepared.hint!.isNotEmpty) ...[
                                const SizedBox(height: 8),
                                Text(
                                  l10n.recoveryHintDisplay(prepared.hint!),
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
                              key: const ValueKey('copy_recovery_armor_button'),
                              style: _copiedArmor
                                  ? OutlinedButton.styleFrom(
                                      foregroundColor: emeraldAccent(cs),
                                      side: BorderSide(
                                        color: emeraldAccent(cs)
                                            .withValues(alpha: 0.55),
                                      ),
                                    )
                                  : null,
                              onPressed: _submitting ? null : _copyArmor,
                              icon: Icon(
                                _copiedArmor
                                    ? Icons.check_rounded
                                    : Icons.copy_rounded,
                                size: 18,
                              ),
                              label: Text(
                                _copiedArmor
                                    ? l10n.copied
                                    : l10n.copyRecoveryText,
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
