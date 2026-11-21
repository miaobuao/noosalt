import 'dart:async';
import 'dart:math' as math;

import 'package:flutter/foundation.dart' show Uint8List, kIsWeb;
import 'package:flutter/material.dart';
import 'package:flutter/services.dart' show TextInput;

import '../../../l10n/app_localizations.dart';
import '../../rust/api/dto.dart';
import '../../state/account_session.dart';
import '../../state/workspace_controller.dart';
import '../theme/app_theme.dart';
import '../utils/clipboard_helper.dart';
import '../utils/download_helper.dart';
import '../widgets/workspace_primitives.dart';
import 'settings_screen.dart';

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
                                autofillHints: const [AutofillHints.newPassword],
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
                                autofillHints: const [AutofillHints.newPassword],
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

class _PairingModal extends StatelessWidget {
  final WorkspaceController controller;

  const _PairingModal({required this.controller});

  @override
  Widget build(BuildContext context) {
    final l10n = AppLocalizations.of(context)!;
    return AnimatedBuilder(
      animation: controller,
      builder: (context, _) {
        return _ModalFrame(
          icon: Icons.devices_rounded,
          title: l10n.devicesAndPairing,
          errorMessage: controller.hasError
              ? localizeClientError(
                  l10n,
                  controller.errorCode,
                  controller.errorDetail,
                )
              : null,
          onDismissError: controller.clearError,
          child: PairingAndDevicesPanel(
            controller: controller,
            embedded: false,
          ),
        );
      },
    );
  }
}

class PairingAndDevicesPanel extends StatefulWidget {
  final WorkspaceController controller;
  final bool embedded;

  const PairingAndDevicesPanel({
    super.key,
    required this.controller,
    this.embedded = false,
  });

  @override
  State<PairingAndDevicesPanel> createState() => _PairingAndDevicesPanelState();
}

class _PairingAndDevicesPanelState extends State<PairingAndDevicesPanel>
    with SingleTickerProviderStateMixin {
  late final TabController _tabController =
      TabController(length: 2, vsync: this);
  PairingOfferDto? _offer;
  bool _copied = false;
  String? _assistBundle;
  bool _copiedAssist = false;
  String? _noticeMessage;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (mounted) {
        unawaited(widget.controller.refreshDevices());
      }
    });
  }

  @override
  void dispose() {
    _tabController.dispose();
    super.dispose();
  }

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

  Future<void> _generateAssistBundle() async {
    setState(() => _noticeMessage = null);
    final bundle = await widget.controller.createRecoveryAssistBundle();
    if (!mounted || bundle == null) {
      return;
    }
    final ok = await copyTextToClipboard(bundle);
    if (!mounted) {
      return;
    }
    setState(() {
      _assistBundle = bundle;
      _copiedAssist = ok;
    });
  }

  Future<void> _copyAssistBundle(String bundle) async {
    final ok = await copyTextToClipboard(bundle);
    if (!mounted) {
      return;
    }
    if (ok) {
      setState(() => _copiedAssist = true);
    }
  }

  Future<void> _confirmHandover() async {
    final l10n = AppLocalizations.of(context)!;
    final confirmed = await showConfirmDialog(
      context,
      title: l10n.handoverManagementTitle,
      message: l10n.handoverManagementBody,
      confirmLabel: l10n.handoverManagementAction,
      icon: Icons.admin_panel_settings_outlined,
    );
    if (!confirmed || !mounted) {
      return;
    }
    final res = await widget.controller.requestManagementHandover();
    if (!mounted || res == null) {
      return;
    }
    if (!res.executed) {
      setState(() => _noticeMessage = l10n.handoverQueuedNotice);
    } else {
      setState(() => _noticeMessage = null);
    }
  }

  Future<void> _confirmRetireDevice(DeviceInfoDto device) async {
    final l10n = AppLocalizations.of(context)!;
    final confirmed = await showConfirmDialog(
      context,
      title: l10n.retireDeviceTitle,
      message: l10n.retireDeviceBody,
      confirmLabel: l10n.retireDeviceAction,
      destructive: true,
      icon: Icons.remove_circle_outline_rounded,
      detailCode: formatHexGroups(device.deviceHex),
    );
    if (!confirmed || !mounted) {
      return;
    }
    final res = await widget.controller.retireDevice(device.deviceHex);
    if (!mounted || res == null) {
      return;
    }
    if (!res.executed) {
      setState(() => _noticeMessage = l10n.deviceRetirementQueuedNotice);
    } else {
      setState(() => _noticeMessage = null);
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

  Widget _buildPairingRequestCard(
    BuildContext context,
    WorkspaceController ctrl,
    ApproverPairingDto item,
  ) {
    final cs = Theme.of(context).colorScheme;
    final l10n = AppLocalizations.of(context)!;
    final isPending = item.phase == ApproverPairingPhaseDto.challenged ||
        item.phase == ApproverPairingPhaseDto.verified;
    final canApprove =
        item.verified && item.phase == ApproverPairingPhaseDto.verified;
    final isActiveOffer =
        item.phase == ApproverPairingPhaseDto.offered || isPending;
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
                key: ValueKey('delete_pairing_${item.ceremonyHex}'),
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
  }

  Widget _buildDeviceCard(
    BuildContext context,
    WorkspaceController ctrl,
    DeviceInfoDto device,
  ) {
    final cs = Theme.of(context).colorScheme;
    final l10n = AppLocalizations.of(context)!;
    final canHandover =
        device.isLocal && !device.isManagementHost && !device.isRetired;
    final canRetire = !device.isLocal && !device.isRetired;
    return Container(
      padding: const EdgeInsets.all(12),
      decoration: BoxDecoration(
        color: cs.surfaceContainer,
        borderRadius: BorderRadius.circular(14),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        mainAxisSize: MainAxisSize.min,
        children: [
          if (device.isLocal || device.isManagementHost || device.isRetired) ...[
            Wrap(
              spacing: 6,
              runSpacing: 6,
              children: [
                if (device.isLocal)
                  StatusPill(
                    label: l10n.thisDeviceBadge,
                    color: cs.primary,
                  ),
                if (device.isManagementHost)
                  StatusPill(
                    label: l10n.managementHostBadge,
                    color: emeraldAccent(cs),
                  ),
                if (device.isRetired)
                  StatusPill(
                    label: l10n.retiredBadge,
                    color: cs.error,
                  ),
              ],
            ),
            const SizedBox(height: 8),
          ],
          Semantics(
            container: true,
            child: SelectableText(
              formatHexGroups(device.deviceHex),
              maxLines: 2,
              style: TextStyle(
                color: cs.onSurface,
                fontSize: 12,
                fontWeight: FontWeight.w600,
                fontFamily: kMonoFontFallback.first,
                fontFamilyFallback: kMonoFontFallback,
              ),
            ),
          ),
          if (canHandover || canRetire) ...[
            const SizedBox(height: 10),
            OverflowBar(
              alignment: MainAxisAlignment.end,
              spacing: 8,
              overflowSpacing: 8,
              children: [
                if (canHandover)
                  OutlinedButton(
                    key: const ValueKey('handover_management_button'),
                    onPressed: ctrl.busy ? null : _confirmHandover,
                    child: Text(l10n.handoverManagementAction),
                  ),
                if (canRetire)
                  OutlinedButton(
                    key: ValueKey('retire_device_button_${device.deviceHex}'),
                    style: OutlinedButton.styleFrom(
                      foregroundColor: cs.error,
                      side: BorderSide(color: cs.error.withValues(alpha: 0.45)),
                    ),
                    onPressed:
                        ctrl.busy ? null : () => _confirmRetireDevice(device),
                    child: Text(l10n.retireDeviceAction),
                  ),
              ],
            ),
          ],
        ],
      ),
    );
  }

  Widget _buildPairingTab(
    BuildContext context,
    WorkspaceController ctrl,
    double textScale,
    double maxListHeight,
  ) {
    final cs = Theme.of(context).colorScheme;
    final l10n = AppLocalizations.of(context)!;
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
    final offerButton = FilledButton.icon(
      key: const ValueKey('generate_offer_button'),
      onPressed: ctrl.busy ? null : _generate,
      icon: const Icon(Icons.qr_code_2_rounded, size: 18),
      label: Text(l10n.generateOffer),
    );
    return Column(
      mainAxisSize: MainAxisSize.min,
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        if (widget.embedded)
          Align(alignment: Alignment.centerLeft, child: offerButton)
        else
          offerButton,
        if (showActiveOffer) ...[
          const SizedBox(height: 12),
          CopyableCodeBox(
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
        else if (widget.embedded)
          Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              for (var i = 0; i < ctrl.pairings.length; i++) ...[
                if (i > 0) const SizedBox(height: 8),
                _buildPairingRequestCard(context, ctrl, ctrl.pairings[i]),
              ],
            ],
          )
        else
          SizedBox(
            height: listHeight,
            child: ListView.separated(
              itemCount: ctrl.pairings.length,
              separatorBuilder: (_, _) => const SizedBox(height: 8),
              itemBuilder: (context, index) => _buildPairingRequestCard(
                context,
                ctrl,
                ctrl.pairings[index],
              ),
            ),
          ),
      ],
    );
  }

  Widget _buildDevicesTab(
    BuildContext context,
    WorkspaceController ctrl,
    double textScale,
    double maxListHeight,
  ) {
    final cs = Theme.of(context).colorScheme;
    final l10n = AppLocalizations.of(context)!;
    final estimatedPerRow = 128.0 * textScale;
    final listHeight = ctrl.devices.isEmpty
        ? 0.0
        : math.min(
            maxListHeight,
            math.max(estimatedPerRow, ctrl.devices.length * estimatedPerRow),
          );
    return Column(
      mainAxisSize: MainAxisSize.min,
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Container(
          padding: const EdgeInsets.all(16),
          decoration: BoxDecoration(
            color: widget.embedded ? cs.surfaceContainerLow : cs.surfaceContainer,
            borderRadius: BorderRadius.circular(16),
          ),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            mainAxisSize: MainAxisSize.min,
            children: [
              Text(
                l10n.recoveryAssistSectionTitle,
                style: TextStyle(
                  color: cs.onSurface,
                  fontSize: 13.5,
                  fontWeight: FontWeight.w600,
                ),
              ),
              const SizedBox(height: 4),
              Text(
                l10n.recoveryAssistSectionBody,
                style: TextStyle(
                  color: cs.onSurfaceVariant,
                  fontSize: 12.5,
                  height: 1.4,
                ),
              ),
              const SizedBox(height: 12),
              Align(
                alignment:
                    widget.embedded ? Alignment.centerLeft : Alignment.center,
                child: SizedBox(
                  width: widget.embedded ? null : double.infinity,
                  child: FilledButton.tonalIcon(
                    key: const ValueKey('copy_recovery_assist_button'),
                    onPressed: ctrl.busy ? null : _generateAssistBundle,
                    icon: Icon(
                      _copiedAssist
                          ? Icons.check_rounded
                          : Icons.support_rounded,
                      size: 18,
                    ),
                    label: Text(
                      _copiedAssist ? l10n.copied : l10n.copyRecoveryAssistCode,
                    ),
                  ),
                ),
              ),
            ],
          ),
        ),
        if (_assistBundle != null) ...[
          const SizedBox(height: 10),
          CopyableCodeBox(
            label: l10n.recoveryAssistCodeLabel,
            code: _assistBundle!,
            copyButtonKey: const ValueKey('copy_recovery_assist_code_box_button'),
            copyLabel: _copiedAssist ? l10n.copied : l10n.copyCode,
            onCopy: () => _copyAssistBundle(_assistBundle!),
          ),
        ],
        if (_noticeMessage != null) ...[
          const SizedBox(height: 10),
          Container(
            padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
            decoration: BoxDecoration(
              color: cs.secondaryContainer,
              borderRadius: BorderRadius.circular(12),
            ),
            child: Text(
              _noticeMessage!,
              style: TextStyle(
                color: cs.onSecondaryContainer,
                fontSize: 12.5,
              ),
            ),
          ),
        ],
        const SizedBox(height: 16),
        Text(
          l10n.devicesTab,
          style: TextStyle(
            color: cs.onSurfaceVariant,
            fontSize: 12,
            fontWeight: FontWeight.w600,
          ),
        ),
        const SizedBox(height: 8),
        if (ctrl.devices.isEmpty)
          Container(
            padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 20),
            decoration: BoxDecoration(
              color: cs.surfaceContainer,
              borderRadius: BorderRadius.circular(14),
            ),
            child: Center(
              child: Text(
                l10n.noDevices,
                style: TextStyle(
                  color: cs.onSurfaceVariant,
                  fontSize: 13,
                ),
              ),
            ),
          )
        else if (widget.embedded)
          Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              for (var i = 0; i < ctrl.devices.length; i++) ...[
                if (i > 0) const SizedBox(height: 8),
                _buildDeviceCard(context, ctrl, ctrl.devices[i]),
              ],
            ],
          )
        else
          SizedBox(
            height: listHeight,
            child: ListView.separated(
              itemCount: ctrl.devices.length,
              separatorBuilder: (_, _) => const SizedBox(height: 8),
              itemBuilder: (context, index) => _buildDeviceCard(
                context,
                ctrl,
                ctrl.devices[index],
              ),
            ),
          ),
      ],
    );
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
        return Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Container(
              constraints: const BoxConstraints(minHeight: 42),
              padding: const EdgeInsets.all(4),
              decoration: ShapeDecoration(
                color: cs.surfaceContainerLow,
                shape: const StadiumBorder(),
              ),
              child: TabBar(
                controller: _tabController,
                dividerColor: Colors.transparent,
                indicatorSize: TabBarIndicatorSize.tab,
                indicator: ShapeDecoration(
                  color: cs.secondaryContainer,
                  shape: const StadiumBorder(),
                ),
                splashBorderRadius: BorderRadius.circular(999),
                labelColor: cs.onSecondaryContainer,
                unselectedLabelColor: cs.onSurfaceVariant,
                labelStyle: const TextStyle(
                  fontSize: 13.5,
                  fontWeight: FontWeight.w600,
                ),
                unselectedLabelStyle: const TextStyle(
                  fontSize: 13.5,
                  fontWeight: FontWeight.w500,
                ),
                tabs: [
                  Tab(
                    key: const ValueKey('pairing_tab_button'),
                    text: l10n.pairingTab,
                  ),
                  Tab(
                    key: const ValueKey('devices_tab_button'),
                    text: l10n.devicesTab,
                  ),
                ],
              ),
            ),
            const SizedBox(height: 16),
            AnimatedBuilder(
              animation: _tabController,
              builder: (context, _) {
                if (_tabController.index == 0) {
                  return _buildPairingTab(
                    context,
                    ctrl,
                    textScale,
                    maxListHeight,
                  );
                }
                return _buildDevicesTab(
                  context,
                  ctrl,
                  textScale,
                  maxListHeight,
                );
              },
            ),
          ],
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
                        final isActive = acct.accountId == ctrl.activeAccountId;
                        final userHex = acct.effectiveUserHex;
                        final title = acct.label ??
                            (userHex != null
                                ? shortHex(userHex)
                                : l10n.newAccountSlot);
                        final String? subtitle;
                        if (acct.hasOpenError) {
                          subtitle = localizeClientError(
                            l10n,
                            acct.openErrorCode,
                            acct.openError,
                          );
                        } else if (acct.isEnrolleePairingActive) {
                          subtitle = l10n.pairingInProgress;
                        } else if (acct.label != null && userHex != null) {
                          subtitle = shortHex(userHex);
                        } else {
                          subtitle = null;
                        }
                        final pendingCount = acct.pendingApproverPairingsCount;
                        return Padding(
                          padding: const EdgeInsets.only(bottom: 6),
                          child: Material(
                            key: ValueKey('account_row_${acct.accountId}'),
                            color: isActive
                                ? cs.primaryContainer.withValues(alpha: 0.42)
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
                                                  overflow:
                                                      TextOverflow.ellipsis,
                                                  style: TextStyle(
                                                    color: cs.onSurface,
                                                    fontSize: 14.5,
                                                    fontWeight: FontWeight.w600,
                                                  ),
                                                ),
                                              ),
                                              if (isActive) ...[
                                                const SizedBox(width: 8),
                                                Container(
                                                  padding: const EdgeInsets
                                                      .symmetric(
                                                    horizontal: 7,
                                                    vertical: 2,
                                                  ),
                                                  decoration: BoxDecoration(
                                                    color: cs.primary,
                                                    borderRadius:
                                                        BorderRadius.circular(
                                                      999,
                                                    ),
                                                  ),
                                                  child: Text(
                                                    l10n.activeAccountBadge,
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
                                              overflow: TextOverflow.ellipsis,
                                              style: TextStyle(
                                                color: acct.hasOpenError
                                                    ? cs.error
                                                    : cs.onSurfaceVariant,
                                                fontSize: 12,
                                                fontFamily: (!acct.hasOpenError &&
                                                        !acct
                                                            .isEnrolleePairingActive &&
                                                        acct.label != null &&
                                                        userHex != null)
                                                    ? kMonoFontFallback.first
                                                    : null,
                                                fontFamilyFallback: (!acct
                                                            .hasOpenError &&
                                                        !acct
                                                            .isEnrolleePairingActive &&
                                                        acct.label != null &&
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
                                          unawaited(_rename(context, acct));
                                        } else if (action == 'remove') {
                                          unawaited(_remove(context, acct));
                                        }
                                      },
                                      itemBuilder: (_) => [
                                        PopupMenuItem<String>(
                                          value: 'rename',
                                          child: Row(
                                            mainAxisSize: MainAxisSize.min,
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
                                                  overflow:
                                                      TextOverflow.ellipsis,
                                                ),
                                              ),
                                            ],
                                          ),
                                        ),
                                        PopupMenuItem<String>(
                                          value: 'remove',
                                          child: Row(
                                            mainAxisSize: MainAxisSize.min,
                                            children: [
                                              Icon(
                                                Icons.delete_outline_rounded,
                                                size: 18,
                                                color: cs.error,
                                              ),
                                              const SizedBox(width: 8),
                                              Flexible(
                                                child: Text(
                                                  l10n.removeAccount,
                                                  maxLines: 2,
                                                  overflow:
                                                      TextOverflow.ellipsis,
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
