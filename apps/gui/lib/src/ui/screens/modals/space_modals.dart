import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import '../../../../l10n/app_localizations.dart';
import '../../../state/workspace_controller.dart';
import '../../theme/app_theme.dart';
import '../../widgets/workspace_primitives.dart';
import 'common_modals.dart';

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

  Future<void> _pasteFromClipboard() async {
    final data = await Clipboard.getData(Clipboard.kTextPlain);
    final text = data?.text?.trim();
    if (!mounted || text == null || text.isEmpty) return;
    _bundleController.value = TextEditingValue(
      text: text,
      selection: TextSelection.collapsed(offset: text.length),
    );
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
        return ModalFrame(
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
                textInputAction: TextInputAction.done,
                onSubmitted: (_) {
                  if (!ctrl.busy && _canSubmit) {
                    unawaited(_submit());
                  }
                },
                decoration: InputDecoration(
                  hintText: l10n.pasteInviteBundle,
                  suffixIcon: IconButton(
                    tooltip: l10n.pasteAction,
                    onPressed: ctrl.busy
                        ? null
                        : () => unawaited(_pasteFromClipboard()),
                    icon: const Icon(Icons.content_paste_rounded, size: 18),
                  ),
                ),
                style: TextStyle(
                  color: cs.onSurface,
                  fontSize: 13,
                  fontFamily: kMonoFontFallback.first,
                  fontFamilyFallback: kMonoFontFallback,
                ),
              ),
              const SizedBox(height: 16),
              OverflowBar(
                alignment: MainAxisAlignment.end,
                overflowAlignment: OverflowBarAlignment.end,
                spacing: 8,
                overflowSpacing: 8,
                children: [
                  TextButton(
                    onPressed: () {
                      ctrl.clearError();
                      Navigator.of(context).pop(false);
                    },
                    child: Text(l10n.cancel),
                  ),
                  FilledButton.icon(
                    key: const ValueKey('claim_invite_submit_button'),
                    onPressed: (ctrl.busy || !_canSubmit) ? null : _submit,
                    icon: const Icon(Icons.login_rounded, size: 18),
                    label: Text(l10n.joinSpace),
                  ),
                ],
              ),
            ],
          ),
        );
      },
    );
  }
}
