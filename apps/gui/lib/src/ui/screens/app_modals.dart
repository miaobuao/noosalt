import 'package:flutter/material.dart';

import '../../../l10n/app_localizations.dart';
import '../../rust/api/dto.dart';
import '../theme/app_theme.dart';
import '../widgets/workspace_primitives.dart';

String localizePackageInstallStatus(
  AppLocalizations l10n,
  PackageInstallStatusDto status,
) {
  return switch (status) {
    PackageInstallStatusDto.builtIn => l10n.installStatusBuiltIn,
    PackageInstallStatusDto.notInstalled => l10n.installStatusNotInstalled,
    PackageInstallStatusDto.installed => l10n.installStatusInstalled,
    PackageInstallStatusDto.updateAvailable => l10n.installStatusUpdateAvailable,
  };
}

class PackageApprovalResult {
  final List<AppMountSpecDto> mounts;
  final List<String> capabilities;
  final bool useBuiltInFallback;

  const PackageApprovalResult({
    this.mounts = const [],
    this.capabilities = const [],
    this.useBuiltInFallback = false,
  });
}

String localizeAppCapability(AppLocalizations l10n, String capability) {
  return switch (capability) {
    'proc.manage' => l10n.capProcManage,
    'pkg.read' => l10n.capPkgRead,
    'pkg.manage' => l10n.capPkgManage,
    'sys.open' => l10n.capSysOpen,
    'sys.save_as' => l10n.capSysSaveAs,
    'prefs.manage' => l10n.capPrefsManage,
    'host.pick_files' => l10n.capHostPickFiles,
    'shell.exec' => l10n.capShellExec,
    'service.background' => l10n.capServiceBackground,
    _ => capability,
  };
}

Future<PackageApprovalResult?> showPackageApprovalModal(
  BuildContext context,
  PackageSummaryDto summary, {
  bool isUpdate = false,
  bool allowBuiltInFallback = false,
}) {
  return showDialog<PackageApprovalResult>(
    context: context,
    barrierDismissible: false,
    builder: (ctx) => _PackageApprovalDialog(
      summary: summary,
      isUpdate: isUpdate ||
          summary.installStatus == PackageInstallStatusDto.updateAvailable,
      allowBuiltInFallback: allowBuiltInFallback,
    ),
  );
}

class _PackageApprovalDialog extends StatefulWidget {
  final PackageSummaryDto summary;
  final bool isUpdate;
  final bool allowBuiltInFallback;

  const _PackageApprovalDialog({
    required this.summary,
    required this.isUpdate,
    required this.allowBuiltInFallback,
  });

  @override
  State<_PackageApprovalDialog> createState() => _PackageApprovalDialogState();
}

class _PackageApprovalDialogState extends State<_PackageApprovalDialog> {
  late final List<bool> _selectedMounts;
  late final List<bool> _selectedCapabilities;

  @override
  void initState() {
    super.initState();
    _selectedMounts = List<bool>.filled(
      widget.summary.requestedMounts.length,
      true,
    );
    _selectedCapabilities = List<bool>.filled(
      widget.summary.requestedCapabilities.length,
      true,
    );
  }

  String _formatHandlerSummary(FileHandlerDto h) {
    final targets = <String>[...h.extensions, ...h.mimeTypes];
    final targetStr = targets.isEmpty ? '*' : targets.join(', ');
    return '${h.id}: $targetStr';
  }

  String _formatServiceSummary(ServiceSpecDto s) {
    final trigStr = s.triggers.isEmpty ? 'manual' : s.triggers.join(', ');
    return '${s.id} ($trigStr)';
  }

  @override
  Widget build(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    final l10n = AppLocalizations.of(context)!;
    final isUpdate = widget.isUpdate;

    return Dialog(
      key: const ValueKey('pkg_approval_dialog'),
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
                        color: isUpdate
                            ? cs.tertiaryContainer
                            : cs.primaryContainer,
                        borderRadius: BorderRadius.circular(11),
                      ),
                      alignment: Alignment.center,
                      child: Icon(
                        isUpdate
                            ? Icons.system_update_alt_rounded
                            : Icons.verified_user_outlined,
                        size: 20,
                        color: isUpdate
                            ? cs.onTertiaryContainer
                            : cs.onPrimaryContainer,
                      ),
                    ),
                    const SizedBox(width: 12),
                    Expanded(
                      child: Text(
                        isUpdate
                            ? l10n.updatePackageTitle
                            : l10n.installPackageTitle,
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
                  widget.summary.name,
                  style: TextStyle(
                    fontWeight: FontWeight.w700,
                    fontSize: 16,
                    color: cs.onSurface,
                  ),
                ),
                const SizedBox(height: 4),
                Text(
                  isUpdate
                      ? l10n.updatePackageSubtitle
                      : l10n.installPackageSubtitle,
                  style: TextStyle(
                    color: cs.onSurfaceVariant,
                    fontSize: 13.5,
                    height: 1.45,
                  ),
                ),
                if (widget.summary.overridesBuiltIn) ...[
                  const SizedBox(height: 10),
                  Container(
                    padding: const EdgeInsets.symmetric(
                      horizontal: 12,
                      vertical: 10,
                    ),
                    decoration: BoxDecoration(
                      color: cs.tertiaryContainer,
                      borderRadius: BorderRadius.circular(14),
                    ),
                    child: Text(
                      l10n.overridesBuiltInNotice,
                      style: TextStyle(
                        color: cs.onTertiaryContainer,
                        fontSize: 12.5,
                        fontWeight: FontWeight.w500,
                      ),
                    ),
                  ),
                ],
                if (widget.summary.requestedMounts.isNotEmpty) ...[
                  const SizedBox(height: 16),
                  Text(
                    l10n.requestedMountsLabel,
                    style: TextStyle(
                      fontSize: 12,
                      fontWeight: FontWeight.w600,
                      color: cs.onSurfaceVariant,
                    ),
                  ),
                  const SizedBox(height: 8),
                  Container(
                    decoration: BoxDecoration(
                      color: cs.surfaceContainer,
                      borderRadius: BorderRadius.circular(16),
                    ),
                    child: Column(
                      mainAxisSize: MainAxisSize.min,
                      children: [
                        for (int i = 0;
                            i < widget.summary.requestedMounts.length;
                            i++)
                          CheckboxListTile(
                            dense: true,
                            shape: RoundedRectangleBorder(
                              borderRadius: BorderRadius.circular(16),
                            ),
                            contentPadding: const EdgeInsets.symmetric(
                              horizontal: 12,
                              vertical: 2,
                            ),
                            value: _selectedMounts[i],
                            onChanged: (v) =>
                                setState(() => _selectedMounts[i] = v ?? false),
                            title: Text(
                              '${widget.summary.requestedMounts[i].mountPoint} ← ${widget.summary.requestedMounts[i].spaceSubpath}',
                              style: TextStyle(
                                fontSize: 13,
                                fontWeight: FontWeight.w600,
                                color: cs.onSurface,
                                fontFamily: kMonoFontFallback.first,
                                fontFamilyFallback: kMonoFontFallback,
                              ),
                            ),
                            subtitle: Text(
                              widget.summary.requestedMounts[i].writable
                                  ? l10n.writableMount
                                  : l10n.readOnlyMount,
                              style: TextStyle(
                                fontSize: 12,
                                color: cs.onSurfaceVariant,
                              ),
                            ),
                          ),
                      ],
                    ),
                  ),
                ],
                if (widget.summary.requestedCapabilities.isNotEmpty) ...[
                  const SizedBox(height: 16),
                  Text(
                    l10n.requestedCapabilitiesLabel,
                    style: TextStyle(
                      fontSize: 12,
                      fontWeight: FontWeight.w600,
                      color: cs.onSurfaceVariant,
                    ),
                  ),
                  const SizedBox(height: 8),
                  Container(
                    decoration: BoxDecoration(
                      color: cs.surfaceContainer,
                      borderRadius: BorderRadius.circular(16),
                    ),
                    child: Column(
                      mainAxisSize: MainAxisSize.min,
                      children: [
                        for (int i = 0;
                            i < widget.summary.requestedCapabilities.length;
                            i++)
                          CheckboxListTile(
                            dense: true,
                            shape: RoundedRectangleBorder(
                              borderRadius: BorderRadius.circular(16),
                            ),
                            contentPadding: const EdgeInsets.symmetric(
                              horizontal: 12,
                              vertical: 2,
                            ),
                            value: _selectedCapabilities[i],
                            onChanged: (v) => setState(
                              () => _selectedCapabilities[i] = v ?? false,
                            ),
                            title: Text(
                              localizeAppCapability(
                                l10n,
                                widget.summary.requestedCapabilities[i],
                              ),
                              style: TextStyle(
                                fontSize: 13.5,
                                fontWeight: FontWeight.w600,
                                color: cs.onSurface,
                              ),
                            ),
                            subtitle: Text(
                              widget.summary.requestedCapabilities[i],
                              style: TextStyle(
                                fontSize: 11.5,
                                color: cs.onSurfaceVariant,
                                fontFamily: kMonoFontFallback.first,
                                fontFamilyFallback: kMonoFontFallback,
                              ),
                            ),
                          ),
                      ],
                    ),
                  ),
                ],
                if (widget.summary.fileHandlers.isNotEmpty) ...[
                  const SizedBox(height: 14),
                  Text(
                    l10n.declaredFileHandlersLabel,
                    style: TextStyle(
                      fontSize: 12,
                      fontWeight: FontWeight.w600,
                      color: cs.onSurfaceVariant,
                    ),
                  ),
                  const SizedBox(height: 6),
                  Wrap(
                    spacing: 6,
                    runSpacing: 6,
                    children: [
                      for (final h in widget.summary.fileHandlers)
                        Chip(
                          visualDensity: VisualDensity.compact,
                          label: Text(
                            _formatHandlerSummary(h),
                            style: TextStyle(
                              fontSize: 11.5,
                              fontFamily: kMonoFontFallback.first,
                              fontFamilyFallback: kMonoFontFallback,
                            ),
                          ),
                        ),
                    ],
                  ),
                ],
                if (widget.summary.services.isNotEmpty) ...[
                  const SizedBox(height: 14),
                  Text(
                    l10n.declaredServicesLabel,
                    style: TextStyle(
                      fontSize: 12,
                      fontWeight: FontWeight.w600,
                      color: cs.onSurfaceVariant,
                    ),
                  ),
                  const SizedBox(height: 6),
                  Wrap(
                    spacing: 6,
                    runSpacing: 6,
                    children: [
                      for (final s in widget.summary.services)
                        Chip(
                          visualDensity: VisualDensity.compact,
                          label: Text(
                            _formatServiceSummary(s),
                            style: TextStyle(
                              fontSize: 11.5,
                              fontFamily: kMonoFontFallback.first,
                              fontFamilyFallback: kMonoFontFallback,
                            ),
                          ),
                        ),
                    ],
                  ),
                ],
                const SizedBox(height: 14),
                _HashBox(
                  label: l10n.sourceHashLabel,
                  hashHex: widget.summary.sourceHashHex,
                ),
                if (isUpdate && widget.summary.installedHashHex != null) ...[
                  const SizedBox(height: 8),
                  _HashBox(
                    label: l10n.installedHashLabel,
                    hashHex: widget.summary.installedHashHex!,
                  ),
                ],
                const SizedBox(height: 22),
                OverflowBar(
                  alignment: MainAxisAlignment.end,
                  overflowAlignment: OverflowBarAlignment.end,
                  spacing: 8,
                  overflowSpacing: 8,
                  children: [
                    if (widget.allowBuiltInFallback)
                      TextButton(
                        key: const ValueKey('pkg_approval_fallback'),
                        onPressed: () => Navigator.of(context).pop(
                          const PackageApprovalResult(useBuiltInFallback: true),
                        ),
                        child: Text(l10n.useBuiltInDesktop),
                      )
                    else
                      TextButton(
                        key: const ValueKey('pkg_approval_cancel'),
                        onPressed: () => Navigator.of(context).pop(null),
                        child: Text(l10n.cancel),
                      ),
                    FilledButton(
                      key: const ValueKey('pkg_approval_confirm'),
                      onPressed: () {
                        final grantedMounts = <AppMountSpecDto>[];
                        for (int i = 0;
                            i < widget.summary.requestedMounts.length;
                            i++) {
                          if (_selectedMounts[i]) {
                            grantedMounts.add(widget.summary.requestedMounts[i]);
                          }
                        }
                        final grantedCaps = <String>[];
                        for (int i = 0;
                            i < widget.summary.requestedCapabilities.length;
                            i++) {
                          if (_selectedCapabilities[i]) {
                            grantedCaps.add(
                              widget.summary.requestedCapabilities[i],
                            );
                          }
                        }
                        Navigator.of(context).pop(
                          PackageApprovalResult(
                            mounts: grantedMounts,
                            capabilities: grantedCaps,
                          ),
                        );
                      },
                      child: Text(
                        isUpdate
                            ? l10n.updatePackageAction
                            : l10n.installPackageAction,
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
  }
}

class OpenWithChoiceResult {
  final String appId;
  final OpenPrefScopeDto? saveScope;
  final OpenPrefMatchKindDto? saveMatchKind;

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
  OpenPrefScopeDto _scope = OpenPrefScopeDto.space;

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
                    Chip(
                      visualDensity: VisualDensity.compact,
                      label: Text(
                        widget.resolution.mime,
                        style: TextStyle(
                          fontSize: 11,
                          fontFamily: kMonoFontFallback.first,
                          fontFamilyFallback: kMonoFontFallback,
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
                            subtitle: Text(
                              c.matchReason,
                              style: TextStyle(
                                fontSize: 12,
                                color: cs.onSurfaceVariant,
                                fontFamily: kMonoFontFallback.first,
                                fontFamilyFallback: kMonoFontFallback,
                              ),
                            ),
                            onTap: () =>
                                setState(() => _selectedAppId = c.appId),
                          ),
                        ),
                    ],
                  ),
                ),
                const SizedBox(height: 14),
                SegmentedButton<OpenPrefScopeDto>(
                  showSelectedIcon: false,
                  segments: [
                    ButtonSegment<OpenPrefScopeDto>(
                      value: OpenPrefScopeDto.space,
                      label: Text(l10n.openWithScopeSpace),
                    ),
                    ButtonSegment<OpenPrefScopeDto>(
                      value: OpenPrefScopeDto.global,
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
                                          ? OpenPrefMatchKindDto.extension_
                                          : OpenPrefMatchKindDto.mimeExact,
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

class _HashBox extends StatelessWidget {
  final String label;
  final String hashHex;

  const _HashBox({required this.label, required this.hashHex});

  @override
  Widget build(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
      decoration: BoxDecoration(
        color: cs.surfaceContainer,
        borderRadius: BorderRadius.circular(14),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text(
            label,
            style: TextStyle(
              fontSize: 11,
              fontWeight: FontWeight.w600,
              color: cs.onSurfaceVariant,
            ),
          ),
          const SizedBox(height: 4),
          Tooltip(
            message: hashHex,
            child: SelectableText(
              formatShortHex(hashHex, head: 12, tail: 12),
              style: TextStyle(
                fontSize: 12,
                color: cs.onSurface,
                fontFamily: kMonoFontFallback.first,
                fontFamilyFallback: kMonoFontFallback,
              ),
            ),
          ),
        ],
      ),
    );
  }
}

Future<AppMountSpecDto?> showDynamicMountGrantModal(
  BuildContext context, {
  required String appName,
  required String mountPoint,
  required String spaceSubpath,
  required bool writable,
}) {
  return showDialog<AppMountSpecDto>(
    context: context,
    barrierDismissible: false,
    builder: (ctx) => _DynamicMountGrantDialog(
      appName: appName,
      mountPoint: mountPoint,
      spaceSubpath: spaceSubpath,
      writable: writable,
    ),
  );
}

class _DynamicMountGrantDialog extends StatefulWidget {
  final String appName;
  final String mountPoint;
  final String spaceSubpath;
  final bool writable;

  const _DynamicMountGrantDialog({
    required this.appName,
    required this.mountPoint,
    required this.spaceSubpath,
    required this.writable,
  });

  @override
  State<_DynamicMountGrantDialog> createState() =>
      _DynamicMountGrantDialogState();
}

class _DynamicMountGrantDialogState extends State<_DynamicMountGrantDialog> {
  late final TextEditingController _mountController;
  late final TextEditingController _subpathController;
  late bool _writable;

  @override
  void initState() {
    super.initState();
    _mountController = TextEditingController(text: widget.mountPoint);
    _subpathController = TextEditingController(text: widget.spaceSubpath);
    _writable = widget.writable;
  }

  @override
  void dispose() {
    _mountController.dispose();
    _subpathController.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    final l10n = AppLocalizations.of(context)!;
    return Dialog(
      key: const ValueKey('mount_grant_dialog'),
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
                        Icons.folder_shared_outlined,
                        size: 20,
                        color: cs.onPrimaryContainer,
                      ),
                    ),
                    const SizedBox(width: 12),
                    Expanded(
                      child: Text(
                        l10n.grantMountTitle,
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
                const SizedBox(height: 14),
                Text(
                  '${widget.appName} — ${l10n.grantMountBody}',
                  style: TextStyle(
                    color: cs.onSurfaceVariant,
                    fontSize: 13.5,
                    height: 1.45,
                  ),
                ),
                const SizedBox(height: 14),
                Text(
                  l10n.spaceSubpathLabel,
                  style: TextStyle(
                    color: cs.onSurfaceVariant,
                    fontSize: 12,
                    fontWeight: FontWeight.w600,
                  ),
                ),
                const SizedBox(height: 6),
                TextField(
                  controller: _subpathController,
                  decoration: const InputDecoration(
                    hintText: '/',
                  ),
                  style: TextStyle(
                    color: cs.onSurface,
                    fontSize: 13.5,
                    fontFamily: kMonoFontFallback.first,
                    fontFamilyFallback: kMonoFontFallback,
                  ),
                ),
                const SizedBox(height: 12),
                Text(
                  l10n.mountPointLabel,
                  style: TextStyle(
                    color: cs.onSurfaceVariant,
                    fontSize: 12,
                    fontWeight: FontWeight.w600,
                  ),
                ),
                const SizedBox(height: 6),
                TextField(
                  controller: _mountController,
                  decoration: const InputDecoration(
                    hintText: '/space/shared',
                  ),
                  style: TextStyle(
                    color: cs.onSurface,
                    fontSize: 13.5,
                    fontFamily: kMonoFontFallback.first,
                    fontFamilyFallback: kMonoFontFallback,
                  ),
                ),
                const SizedBox(height: 10),
                SwitchListTile(
                  contentPadding: EdgeInsets.zero,
                  value: _writable,
                  onChanged: (v) => setState(() => _writable = v),
                  title: Text(
                    l10n.allowWriteLabel,
                    style: TextStyle(
                      color: cs.onSurface,
                      fontSize: 14,
                    ),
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
                      key: const ValueKey('mount_grant_cancel'),
                      onPressed: () => Navigator.of(context).pop(null),
                      child: Text(l10n.cancel),
                    ),
                    FilledButton(
                      key: const ValueKey('mount_grant_confirm'),
                      onPressed: () => Navigator.of(context).pop(
                        AppMountSpecDto(
                          mountPoint: _mountController.text.trim(),
                          spaceSubpath: _subpathController.text.trim(),
                          writable: _writable,
                        ),
                      ),
                      child: Text(l10n.grantAccess),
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
