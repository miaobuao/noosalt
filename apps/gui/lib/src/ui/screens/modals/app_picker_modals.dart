import 'package:flutter/material.dart';

import '../../../../l10n/app_localizations.dart';
import '../../../rust/api/dto.dart';
import '../../localized_text.dart';
import '../../theme/app_theme.dart';
import '../../widgets/workspace_primitives.dart';

class OpenWithChoiceResult {
  final String appId;
  final String? sourceSpaceHex;
  final SaveBindingSpecDto? saveBinding;

  const OpenWithChoiceResult({
    required this.appId,
    this.sourceSpaceHex,
    this.saveBinding,
  });
}

Future<OpenWithChoiceResult?> showOpenWithChooserModal(
  BuildContext context,
  OpenResolutionDto resolution, {
  String? currentSpaceHex,
  Map<String, String> spaceNames = const {},
}) {
  return showDialog<OpenWithChoiceResult>(
    context: context,
    barrierDismissible: false,
    builder: (ctx) => _OpenWithChooserDialog(
      resolution: resolution,
      currentSpaceHex: currentSpaceHex,
      spaceNames: spaceNames,
    ),
  );
}

class _OpenWithChooserDialog extends StatefulWidget {
  final OpenResolutionDto resolution;
  final String? currentSpaceHex;
  final Map<String, String> spaceNames;

  const _OpenWithChooserDialog({
    required this.resolution,
    this.currentSpaceHex,
    this.spaceNames = const {},
  });

  @override
  State<_OpenWithChooserDialog> createState() => _OpenWithChooserDialogState();
}

class _OpenWithChooserDialogState extends State<_OpenWithChooserDialog> {
  late String _selectedAppId;
  String? _selectedSourceSpaceHex;
  BindingScopeDto _scope = BindingScopeDto.space;

  @override
  void initState() {
    super.initState();
    final activePref = widget.resolution.activePref;
    OpenHandlerCandidateDto? matchedPref;
    if (activePref != null) {
      final prefApp = activePref.target.appId;
      final prefSrc = activePref.target.sourceSpaceHex;
      for (final c in widget.resolution.candidates) {
        if (c.appId == prefApp &&
            (prefSrc == null || c.sourceSpaceHex == prefSrc)) {
          matchedPref = c;
          break;
        }
      }
    }
    if (matchedPref != null) {
      _selectedAppId = matchedPref.appId;
      _selectedSourceSpaceHex = matchedPref.sourceSpaceHex;
    } else if (widget.resolution.candidates.isNotEmpty) {
      _selectedAppId = widget.resolution.candidates.first.appId;
      _selectedSourceSpaceHex =
          widget.resolution.candidates.first.sourceSpaceHex;
    } else {
      _selectedAppId = '';
      _selectedSourceSpaceHex = null;
    }
    if (activePref != null) {
      _scope = activePref.scope;
    }
  }

  bool _isSelectedCandidate(OpenHandlerCandidateDto c) =>
      _selectedAppId == c.appId && _selectedSourceSpaceHex == c.sourceSpaceHex;

  bool _isCrossSpaceCandidate(OpenHandlerCandidateDto c) =>
      c.sourceSpaceHex != null &&
      c.sourceSpaceHex!.isNotEmpty &&
      widget.currentSpaceHex != null &&
      c.sourceSpaceHex != widget.currentSpaceHex;

  String _sourceLabel(AppLocalizations l10n, String sourceHex) {
    final spaceName = widget.spaceNames[sourceHex];
    final label = (spaceName != null && spaceName.isNotEmpty)
        ? spaceName
        : formatShortHex(sourceHex, head: 6, tail: 6);
    return l10n.openWithSourceSpaceBadge(label);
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
                Text(
                  widget.resolution.fileName,
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: TextStyle(
                    fontWeight: FontWeight.w700,
                    fontSize: 15,
                    color: cs.onSurface,
                  ),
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
                          selected: _isSelectedCandidate(c),
                          child: ListTile(
                            key: ValueKey(
                              c.sourceSpaceHex == null
                                  ? 'open_with_candidate_${c.appId}'
                                  : 'open_with_candidate_${c.appId}_${c.sourceSpaceHex}',
                            ),
                            shape: RoundedRectangleBorder(
                              borderRadius: BorderRadius.circular(16),
                            ),
                            selected: _isSelectedCandidate(c),
                            leading: Icon(
                              _isSelectedCandidate(c)
                                  ? Icons.radio_button_checked_rounded
                                  : Icons.radio_button_off_rounded,
                              color: _isSelectedCandidate(c)
                                  ? cs.primary
                                  : cs.onSurfaceVariant,
                            ),
                            title: Row(
                              children: [
                                AppIconBadge(
                                  appId: c.appId,
                                  iconDataUrl: c.iconDataUrl,
                                  size: 26,
                                ),
                                const SizedBox(width: 10),
                                Expanded(
                                  child: Text(
                                    resolveLocalizedText(
                                      c.name,
                                      Localizations.localeOf(context),
                                      fallback: c.appId,
                                    ),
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
                                    color: _isCrossSpaceCandidate(c)
                                        ? cs.tertiaryContainer
                                        : cs.secondaryContainer,
                                    borderRadius: BorderRadius.circular(999),
                                  ),
                                  child: Text(
                                    _isCrossSpaceCandidate(c)
                                        ? _sourceLabel(l10n, c.sourceSpaceHex!)
                                        : (c.builtIn
                                            ? l10n.installStatusBuiltIn
                                            : l10n.installStatusInstalled),
                                    style: TextStyle(
                                      fontSize: 11,
                                      fontWeight: FontWeight.w600,
                                      color: _isCrossSpaceCandidate(c)
                                          ? cs.onTertiaryContainer
                                          : cs.onSecondaryContainer,
                                    ),
                                  ),
                                ),
                              ],
                            ),
                            onTap: () => setState(() {
                              _selectedAppId = c.appId;
                              _selectedSourceSpaceHex = c.sourceSpaceHex;
                            }),
                          ),
                        ),
                    ],
                  ),
                ),
                if (widget.resolution.candidates.any(
                  (c) => _isSelectedCandidate(c) && _isCrossSpaceCandidate(c),
                )) ...[
                  const SizedBox(height: 12),
                  Container(
                    padding: const EdgeInsets.all(10),
                    decoration: BoxDecoration(
                      color: cs.tertiaryContainer.withValues(alpha: 0.45),
                      borderRadius: BorderRadius.circular(12),
                    ),
                    child: Row(
                      children: [
                        Icon(
                          Icons.shield_outlined,
                          size: 16,
                          color: cs.onTertiaryContainer,
                        ),
                        const SizedBox(width: 8),
                        Expanded(
                          child: Text(
                            l10n.openWithCrossSpaceWarning,
                            style: TextStyle(
                              fontSize: 12,
                              color: cs.onTertiaryContainer,
                            ),
                          ),
                        ),
                      ],
                    ),
                  ),
                ],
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
                                OpenWithChoiceResult(
                                  appId: _selectedAppId,
                                  sourceSpaceHex: _selectedSourceSpaceHex,
                                ),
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
                                  sourceSpaceHex: _selectedSourceSpaceHex,
                                  saveBinding: SaveBindingSpecDto(
                                    scope: _scope,
                                    matchKind:
                                        widget.resolution.extension_.isNotEmpty
                                            ? BindingMatchKindDto.extension_
                                            : BindingMatchKindDto.mimeExact,
                                  ),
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
  final String? spaceHex;

  const SaveAsResult({
    required this.dirSubpath,
    required this.fileName,
    this.spaceHex,
  });
}

Future<SaveAsResult?> showSaveAsModal(
  BuildContext context, {
  required String suggestedName,
  List<SpaceSummaryDto> writableSpaces = const [],
  String? initialSpaceHex,
}) {
  return showDialog<SaveAsResult>(
    context: context,
    barrierDismissible: false,
    builder: (ctx) => _SaveAsDialog(
      suggestedName: suggestedName,
      writableSpaces: writableSpaces,
      initialSpaceHex: initialSpaceHex,
    ),
  );
}

class _SaveAsDialog extends StatefulWidget {
  final String suggestedName;
  final List<SpaceSummaryDto> writableSpaces;
  final String? initialSpaceHex;

  const _SaveAsDialog({
    required this.suggestedName,
    this.writableSpaces = const [],
    this.initialSpaceHex,
  });

  @override
  State<_SaveAsDialog> createState() => _SaveAsDialogState();
}

class _SaveAsDialogState extends State<_SaveAsDialog> {
  late final TextEditingController _dirController;
  late final TextEditingController _nameController;
  String? _selectedSpaceHex;

  @override
  void initState() {
    super.initState();
    _dirController = TextEditingController(text: '/');
    _nameController = TextEditingController(text: widget.suggestedName);
    _dirController.addListener(() => setState(() {}));
    _nameController.addListener(() => setState(() {}));
    if (widget.writableSpaces.isNotEmpty) {
      final preferred = widget.initialSpaceHex?.toLowerCase();
      final matched = preferred == null
          ? null
          : widget.writableSpaces
                .where((s) => s.spaceHex.toLowerCase() == preferred)
                .firstOrNull;
      final nonPersonal = widget.writableSpaces
          .where((s) => !s.isPersonal)
          .firstOrNull;
      _selectedSpaceHex =
          (matched ?? nonPersonal ?? widget.writableSpaces.first).spaceHex;
    }
  }

  bool _nameTouched = false;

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

  void _submitSaveAs() {
    Navigator.of(context).pop(
      SaveAsResult(
        dirSubpath: _normalizeDir(_dirController.text),
        fileName: _nameController.text.trim(),
        spaceHex: _selectedSpaceHex,
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    final l10n = AppLocalizations.of(context)!;
    final dirValid = _isValidDir(_dirController.text);
    final nameValid = _isValidFileName(_nameController.text);
    final canSave = dirValid && nameValid;
    final showNameError =
        !nameValid && (_nameTouched || _nameController.text.isNotEmpty);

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
                if (widget.writableSpaces.length > 1) ...[
                  Text(
                    l10n.standaloneSelectSpaceLabel,
                    style: TextStyle(
                      color: cs.onSurfaceVariant,
                      fontSize: 12,
                      fontWeight: FontWeight.w600,
                    ),
                  ),
                  const SizedBox(height: 6),
                  DropdownButtonFormField<String>(
                    key: const ValueKey('save_as_space_select'),
                    initialValue: _selectedSpaceHex,
                    items: [
                      for (final sp in widget.writableSpaces)
                        DropdownMenuItem<String>(
                          value: sp.spaceHex,
                          child: Text(
                            sp.name,
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                          ),
                        ),
                    ],
                    onChanged: (next) {
                      if (next != null) {
                        setState(() => _selectedSpaceHex = next);
                      }
                    },
                  ),
                  const SizedBox(height: 14),
                ],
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
                  textInputAction: TextInputAction.next,
                  decoration: InputDecoration(
                    hintText: '/',
                    errorText: dirValid ? null : l10n.saveAsInvalidDirError,
                  ),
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
                  textInputAction: TextInputAction.done,
                  onChanged: (_) {
                    if (!_nameTouched) {
                      setState(() => _nameTouched = true);
                    }
                  },
                  onSubmitted: (_) {
                    if (canSave) _submitSaveAs();
                  },
                  decoration: InputDecoration(
                    hintText: l10n.fileNamePlaceholder,
                    errorText: showNameError
                        ? l10n.saveAsInvalidFileNameError
                        : null,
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
                      onPressed: !canSave ? null : _submitSaveAs,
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

String _formatHostAssetBytes(BigInt bytes) {
  final n = bytes.toInt();
  if (n < 1024) return '$n B';
  if (n < 1024 * 1024) return '${(n / 1024).toStringAsFixed(1)} KB';
  if (n < 1024 * 1024 * 1024) {
    return '${(n / (1024 * 1024)).toStringAsFixed(1)} MB';
  }
  return '${(n / (1024 * 1024 * 1024)).toStringAsFixed(2)} GB';
}

Future<bool> showSetHostAssetConfirmModal(
  BuildContext context, {
  required String appName,
  required HostAssetSourceInfoDto source,
}) async {
  final confirmed = await showDialog<bool>(
    context: context,
    barrierDismissible: false,
    builder: (ctx) {
      final cs = Theme.of(ctx).colorScheme;
      final l10n = AppLocalizations.of(ctx)!;
      final isVideo = source.kind == HostAssetMediaKindDto.video;
      final kindLabel = isVideo
          ? l10n.setWallpaperKindVideo
          : l10n.setWallpaperKindImage;
      final sizeLabel = _formatHostAssetBytes(source.sizeBytes);
      return AlertDialog(
        key: const ValueKey('set_host_asset_confirm_dialog'),
        icon: Icon(
          isVideo ? Icons.movie_outlined : Icons.image_outlined,
          color: cs.primary,
          size: 28,
        ),
        title: Text(l10n.setHostAssetConfirmTitle),
        content: Text(
          l10n.setHostAssetConfirmBody(
            appName,
            source.fileName,
            kindLabel,
            sizeLabel,
            source.slot,
          ),
        ),
        actions: [
          TextButton(
            key: const ValueKey('set_host_asset_cancel_btn'),
            onPressed: () => Navigator.of(ctx).pop(false),
            child: Text(l10n.cancel),
          ),
          FilledButton(
            key: const ValueKey('set_host_asset_confirm_btn'),
            onPressed: () => Navigator.of(ctx).pop(true),
            child: Text(l10n.setHostAssetConfirmAction),
          ),
        ],
      );
    },
  );
  return confirmed == true;
}
