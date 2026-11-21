import 'package:flutter/material.dart';

import '../../../../l10n/app_localizations.dart';
import '../../../rust/api/dto.dart';
import '../../theme/app_theme.dart';
import '../../widgets/workspace_primitives.dart';

class OpenWithChoiceResult {
  final String appId;
  final BindingScopeDto? saveScope;
  final BindingMatchKindDto? saveMatchKind;

  const OpenWithChoiceResult({
    required this.appId,
    this.saveScope,
    this.saveMatchKind,
  });
}

Future<OpenWithChoiceResult?> showOpenWithChooserModal(
  BuildContext context,
  OpenResolutionDto resolution,
) {
  return showDialog<OpenWithChoiceResult>(
    context: context,
    barrierDismissible: false,
    builder: (ctx) => _OpenWithChooserDialog(resolution: resolution),
  );
}

class _OpenWithChooserDialog extends StatefulWidget {
  final OpenResolutionDto resolution;

  const _OpenWithChooserDialog({required this.resolution});

  @override
  State<_OpenWithChooserDialog> createState() => _OpenWithChooserDialogState();
}

class _OpenWithChooserDialogState extends State<_OpenWithChooserDialog> {
  late String _selectedAppId;
  BindingScopeDto _scope = BindingScopeDto.space;

  @override
  void initState() {
    super.initState();
    final prefApp = widget.resolution.activePrefAppId;
    final hasPref = prefApp != null &&
        widget.resolution.candidates.any((c) => c.appId == prefApp);
    if (hasPref) {
      _selectedAppId = prefApp;
    } else if (widget.resolution.candidates.isNotEmpty) {
      _selectedAppId = widget.resolution.candidates.first.appId;
    } else {
      _selectedAppId = '';
    }
    if (widget.resolution.activePrefScope != null) {
      _scope = widget.resolution.activePrefScope!;
    }
  }

  @override
  Widget build(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    final l10n = AppLocalizations.of(context)!;
    final hasSelection = _selectedAppId.isNotEmpty;

    return Dialog(
      key: const ValueKey('open_with_dialog'),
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
                        Icons.open_in_new_rounded,
                        size: 20,
                        color: cs.onPrimaryContainer,
                      ),
                    ),
                    const SizedBox(width: 12),
                    Expanded(
                      child: Text(
                        l10n.openWithTitle,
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
                Row(
                  children: [
                    Expanded(
                      child: Text(
                        widget.resolution.fileName,
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: TextStyle(
                          fontWeight: FontWeight.w700,
                          fontSize: 15,
                          color: cs.onSurface,
                        ),
                      ),
                    ),
                    const SizedBox(width: 8),
                    Tooltip(
                      message: widget.resolution.mime,
                      child: Chip(
                        visualDensity: VisualDensity.compact,
                        label: Text(
                          () {
                            final ext = widget.resolution.extension_
                                .replaceFirst(RegExp(r'^\.'), '')
                                .trim();
                            if (ext.isNotEmpty) return ext.toUpperCase();
                            final slash = widget.resolution.mime.lastIndexOf('/');
                            final sub = slash == -1
                                ? widget.resolution.mime
                                : widget.resolution.mime.substring(slash + 1);
                            return sub.toUpperCase();
                          }(),
                          style: const TextStyle(
                            fontSize: 11,
                            fontWeight: FontWeight.w700,
                          ),
                        ),
                      ),
                    ),
                  ],
                ),
                const SizedBox(height: 12),
                Container(
                  decoration: BoxDecoration(
                    color: cs.surfaceContainer,
                    borderRadius: BorderRadius.circular(16),
                  ),
                  child: Column(
                    mainAxisSize: MainAxisSize.min,
                    children: [
                      for (final c in widget.resolution.candidates)
                        Semantics(
                          button: true,
                          selected: _selectedAppId == c.appId,
                          child: ListTile(
                            key: ValueKey('open_with_candidate_${c.appId}'),
                            shape: RoundedRectangleBorder(
                              borderRadius: BorderRadius.circular(16),
                            ),
                            selected: _selectedAppId == c.appId,
                            leading: Icon(
                              _selectedAppId == c.appId
                                  ? Icons.radio_button_checked_rounded
                                  : Icons.radio_button_off_rounded,
                              color: _selectedAppId == c.appId
                                  ? cs.primary
                                  : cs.onSurfaceVariant,
                            ),
                            title: Row(
                              children: [
                                AppIconBadge(
                                  appId: c.appId,
                                  iconDataUrl: c.iconDataUrl,
                                  accent: c.accent,
                                  size: 26,
                                ),
                                const SizedBox(width: 10),
                                Expanded(
                                  child: Text(
                                    c.name,
                                    maxLines: 1,
                                    overflow: TextOverflow.ellipsis,
                                    style: const TextStyle(
                                      fontWeight: FontWeight.w600,
                                      fontSize: 14,
                                    ),
                                  ),
                                ),
                                const SizedBox(width: 6),
                                Container(
                                  padding: const EdgeInsets.symmetric(
                                    horizontal: 8,
                                    vertical: 2,
                                  ),
                                  decoration: BoxDecoration(
                                    color: cs.secondaryContainer,
                                    borderRadius: BorderRadius.circular(999),
                                  ),
                                  child: Text(
                                    c.builtIn
                                        ? l10n.installStatusBuiltIn
                                        : l10n.installStatusInstalled,
                                    style: TextStyle(
                                      fontSize: 11,
                                      fontWeight: FontWeight.w600,
                                      color: cs.onSecondaryContainer,
                                    ),
                                  ),
                                ),
                              ],
                            ),
                            onTap: () =>
                                setState(() => _selectedAppId = c.appId),
                          ),
                        ),
                    ],
                  ),
                ),
                const SizedBox(height: 14),
                SegmentedButton<BindingScopeDto>(
                  showSelectedIcon: false,
                  segments: [
                    ButtonSegment<BindingScopeDto>(
                      value: BindingScopeDto.space,
                      label: Text(l10n.openWithScopeSpace),
                    ),
                    ButtonSegment<BindingScopeDto>(
                      value: BindingScopeDto.global,
                      label: Text(l10n.openWithScopeGlobal),
                    ),
                  ],
                  selected: {_scope},
                  onSelectionChanged: (s) =>
                      setState(() => _scope = s.first),
                ),
                const SizedBox(height: 20),
                OverflowBar(
                  alignment: MainAxisAlignment.end,
                  overflowAlignment: OverflowBarAlignment.end,
                  spacing: 8,
                  overflowSpacing: 8,
                  children: [
                    TextButton(
                      key: const ValueKey('open_with_cancel'),
                      onPressed: () => Navigator.of(context).pop(null),
                      child: Text(l10n.cancel),
                    ),
                    OutlinedButton(
                      key: const ValueKey('open_with_once'),
                      onPressed: !hasSelection
                          ? null
                          : () => Navigator.of(context).pop(
                                OpenWithChoiceResult(appId: _selectedAppId),
                              ),
                      child: Text(l10n.openWithJustOnce),
                    ),
                    FilledButton(
                      key: const ValueKey('open_with_always'),
                      onPressed: !hasSelection
                          ? null
                          : () => Navigator.of(context).pop(
                                OpenWithChoiceResult(
                                  appId: _selectedAppId,
                                  saveScope: _scope,
                                  saveMatchKind:
                                      widget.resolution.extension_.isNotEmpty
                                          ? BindingMatchKindDto.extension_
                                          : BindingMatchKindDto.mimeExact,
                                ),
                              ),
                      child: Text(l10n.openWithAlways),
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

class SaveAsResult {
  final String dirSubpath;
  final String fileName;

  const SaveAsResult({
    required this.dirSubpath,
    required this.fileName,
  });
}

Future<SaveAsResult?> showSaveAsModal(
  BuildContext context, {
  required String suggestedName,
}) {
  return showDialog<SaveAsResult>(
    context: context,
    barrierDismissible: false,
    builder: (ctx) => _SaveAsDialog(suggestedName: suggestedName),
  );
}

class _SaveAsDialog extends StatefulWidget {
  final String suggestedName;

  const _SaveAsDialog({required this.suggestedName});

  @override
  State<_SaveAsDialog> createState() => _SaveAsDialogState();
}

class _SaveAsDialogState extends State<_SaveAsDialog> {
  late final TextEditingController _dirController;
  late final TextEditingController _nameController;

  @override
  void initState() {
    super.initState();
    _dirController = TextEditingController(text: '/');
    _nameController = TextEditingController(text: widget.suggestedName);
    _dirController.addListener(() => setState(() {}));
    _nameController.addListener(() => setState(() {}));
  }

  @override
  void dispose() {
    _dirController.dispose();
    _nameController.dispose();
    super.dispose();
  }

  bool _isValidDir(String raw) {
    final trimmed = raw.trim();
    if (!trimmed.startsWith('/') || trimmed.contains('\\')) return false;
    final parts = trimmed.split('/').where((p) => p.isNotEmpty);
    return !parts.any((p) => p == '.' || p == '..');
  }

  bool _isValidFileName(String raw) {
    final trimmed = raw.trim();
    if (trimmed.isEmpty) return false;
    if (trimmed == '.' || trimmed == '..') return false;
    return !trimmed.contains('/') && !trimmed.contains('\\');
  }

  String _normalizeDir(String raw) {
    final trimmed = raw.trim();
    final segs = trimmed.split('/').where((p) => p.isNotEmpty).toList();
    return segs.isEmpty ? '/' : '/${segs.join('/')}';
  }

  @override
  Widget build(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    final l10n = AppLocalizations.of(context)!;
    final canSave = _isValidDir(_dirController.text) &&
        _isValidFileName(_nameController.text);

    return Dialog(
      key: const ValueKey('save_as_dialog'),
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
                        Icons.save_as_outlined,
                        size: 20,
                        color: cs.onPrimaryContainer,
                      ),
                    ),
                    const SizedBox(width: 12),
                    Expanded(
                      child: Text(
                        l10n.saveAsTitle,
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
                const SizedBox(height: 16),
                Text(
                  l10n.saveAsDirectoryLabel,
                  style: TextStyle(
                    color: cs.onSurfaceVariant,
                    fontSize: 12,
                    fontWeight: FontWeight.w600,
                  ),
                ),
                const SizedBox(height: 6),
                TextField(
                  key: const ValueKey('save_as_dir_input'),
                  controller: _dirController,
                  decoration: const InputDecoration(hintText: '/'),
                  style: TextStyle(
                    color: cs.onSurface,
                    fontSize: 13.5,
                    fontFamily: kMonoFontFallback.first,
                    fontFamilyFallback: kMonoFontFallback,
                  ),
                ),
                const SizedBox(height: 14),
                Text(
                  l10n.saveAsFileNameLabel,
                  style: TextStyle(
                    color: cs.onSurfaceVariant,
                    fontSize: 12,
                    fontWeight: FontWeight.w600,
                  ),
                ),
                const SizedBox(height: 6),
                TextField(
                  key: const ValueKey('save_as_name_input'),
                  controller: _nameController,
                  decoration: InputDecoration(
                    hintText: l10n.fileNamePlaceholder,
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
                      key: const ValueKey('save_as_cancel'),
                      onPressed: () => Navigator.of(context).pop(null),
                      child: Text(l10n.cancel),
                    ),
                    FilledButton(
                      key: const ValueKey('save_as_confirm'),
                      onPressed: !canSave
                          ? null
                          : () => Navigator.of(context).pop(
                                SaveAsResult(
                                  dirSubpath: _normalizeDir(
                                    _dirController.text,
                                  ),
                                  fileName: _nameController.text.trim(),
                                ),
                              ),
                      child: Text(l10n.saveAsAction),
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
