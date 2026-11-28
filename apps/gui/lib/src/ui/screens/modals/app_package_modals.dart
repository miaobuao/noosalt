import 'package:flutter/material.dart';

import '../../../../l10n/app_localizations.dart';
import '../../../rust/api/dto.dart';
import '../../localized_text.dart';
import '../../theme/app_theme.dart';
import '../../widgets/workspace_primitives.dart';

String localizePackageInstallStatus(
  AppLocalizations l10n,
  PackageInstallStatusDto status,
) {
  return switch (status) {
    PackageInstallStatusDto.builtIn => l10n.installStatusBuiltIn,
    PackageInstallStatusDto.notInstalled => l10n.installStatusNotInstalled,
    PackageInstallStatusDto.installed => l10n.installStatusInstalled,
    PackageInstallStatusDto.updateAvailable =>
      l10n.installStatusUpdateAvailable,
  };
}

sealed class PackageApprovalResult {
  const PackageApprovalResult();
}

final class PackageApproved extends PackageApprovalResult {
  final List<AppMountSpecDto> mounts;
  final List<String> capabilities;
  final PackageAvailabilityDto availability;

  const PackageApproved({
    this.mounts = const [],
    this.capabilities = const [],
    this.availability = PackageAvailabilityDto.spaceScoped,
  });
}

final class PackageUseBuiltInFallback extends PackageApprovalResult {
  const PackageUseBuiltInFallback();
}

String localizeAppCapability(AppLocalizations l10n, String capability) {
  if (capability.startsWith('intent:set_host_asset:')) {
    return l10n.capSysSetHostAsset;
  }
  return switch (capability) {
    'sys:wm' => l10n.capProcManage,
    'sys:pkg:read' => l10n.capPkgRead,
    'sys:pkg:manage' => l10n.capPkgManage,
    'sys:spaces:read' => l10n.capSpacesRead,
    'sys:service:background' => l10n.capServiceBackground,
    'sys:host:prefs_read' => l10n.capHostPreferencesRead,
    'sys:host:prefs_write' => l10n.capHostPreferencesWrite,
    'sys:host:asset_read' => l10n.capHostAssetRead,
    'sys:host:asset_write' => l10n.capHostAssetWrite,
    'sys:host:node_read' => l10n.capHostNodeRead,
    'sys:host:storage_manage' => l10n.capHostStorageManage,
    'actions:invoke' => l10n.capActionsInvoke,
    'intent:open' => l10n.capSysOpen,
    'intent:save_as' => l10n.capSysSaveAs,
    'intent:pick_files' => l10n.capHostPickFiles,
    'intent:security:space_lifecycle' => l10n.capHostSecuritySpaceLifecycle,
    'intent:security:account_and_device' =>
      l10n.capHostSecurityAccountAndDevice,
    'io:shell' => l10n.capShellExec,
    'io:http' => l10n.capNetHttp,
    'io:media:microphone' => l10n.capMediaMicrophone,
    'domain:read:app_children' || 'domain:read:current_space' =>
      l10n.capDomainsRead,
    'domain:read:all_spaces' => l10n.capDomainsReadAll,
    'domain:manage:app_children' => l10n.capDomainsManage,
    'domain:manage:space_governance' => l10n.capDomainsManageGovernance,
    'pubsub:watch' => l10n.capPubsubWatch,
    'pubsub:ephemeral' => l10n.capPubsubEphemeral,
    'vfs:mount:current_space:own_data:ro' ||
    'vfs:mount:current_space:own_data:rw' => l10n.capVfsMountOwnDataCurrent,
    'vfs:mount:all_spaces:own_data:ro' || 'vfs:mount:all_spaces:own_data:rw' =>
      l10n.capVfsMountOwnDataAll,
    'vfs:mount:current_space:files:ro' || 'vfs:mount:current_space:files:rw' =>
      l10n.capVfsMountFilesCurrent,
    'vfs:mount:all_spaces:files:ro' || 'vfs:mount:all_spaces:files:rw' =>
      l10n.capVfsMountFilesAll,
    'vfs:mount:all_spaces:apps:ro' || 'vfs:mount:all_spaces:apps:rw' =>
      l10n.capVfsMountAppsAll,
    'vfs:mount:current_space:etc_members:ro' ||
    'vfs:mount:home_space:etc_members:ro' ||
    'vfs:mount:all_spaces:etc_members:ro' => l10n.capVfsMountMembersRead,
    'vfs:mount:home_space:etc_members:rw' ||
    'vfs:mount:all_spaces:etc_members:rw' => l10n.capVfsMountMembersWrite,
    'vfs:mount:home_space:etc_member_aliases:ro' => l10n.capVfsMountAliasesRead,
    'vfs:mount:home_space:etc_member_aliases:rw' =>
      l10n.capVfsMountAliasesWrite,
    _ => capability,
  };
}

class HttpHostApprovalResult {
  final bool persist;

  const HttpHostApprovalResult({required this.persist});
}

Future<HttpHostApprovalResult?> showHttpHostApprovalModal(
  BuildContext context, {
  required String appName,
  required String scheme,
  required String host,
  required int port,
}) {
  return showDialog<HttpHostApprovalResult>(
    context: context,
    barrierDismissible: false,
    builder: (ctx) {
      final l10n = AppLocalizations.of(ctx)!;
      final endpoint = '$scheme://$host:$port';
      return AlertDialog(
        key: const ValueKey('http_host_approval_dialog'),
        title: Text(l10n.httpHostApprovalTitle),
        content: Text(l10n.httpHostApprovalSubtitle(appName, endpoint)),
        actions: [
          TextButton(
            key: const ValueKey('http_host_approval_deny'),
            onPressed: () => Navigator.of(ctx).pop(null),
            child: Text(l10n.httpHostApprovalDeny),
          ),
          OutlinedButton(
            key: const ValueKey('http_host_approval_once'),
            onPressed: () => Navigator.of(
              ctx,
            ).pop(const HttpHostApprovalResult(persist: false)),
            child: Text(l10n.httpHostApprovalAllowOnce),
          ),
          FilledButton(
            key: const ValueKey('http_host_approval_always'),
            onPressed: () => Navigator.of(
              ctx,
            ).pop(const HttpHostApprovalResult(persist: true)),
            child: Text(l10n.httpHostApprovalAlwaysAllow),
          ),
        ],
      );
    },
  );
}

Future<PackageApprovalResult?> showPackageApprovalModal(
  BuildContext context,
  PackageSummaryDto summary, {
  bool isUpdate = false,
  bool allowBuiltInFallback = false,
  String? currentSpaceHex,
  Map<String, String> spaceNames = const {},
}) {
  return showDialog<PackageApprovalResult>(
    context: context,
    barrierDismissible: false,
    builder: (ctx) => _PackageApprovalDialog(
      summary: summary,
      isUpdate: isUpdate ||
          summary.installStatus == PackageInstallStatusDto.updateAvailable,
      allowBuiltInFallback: allowBuiltInFallback,
      currentSpaceHex: currentSpaceHex,
      spaceNames: spaceNames,
    ),
  );
}

class _PackageApprovalDialog extends StatefulWidget {
  final PackageSummaryDto summary;
  final bool isUpdate;
  final bool allowBuiltInFallback;
  final String? currentSpaceHex;
  final Map<String, String> spaceNames;

  const _PackageApprovalDialog({
    required this.summary,
    required this.isUpdate,
    required this.allowBuiltInFallback,
    this.currentSpaceHex,
    this.spaceNames = const {},
  });

  @override
  State<_PackageApprovalDialog> createState() => _PackageApprovalDialogState();
}

class _PackageApprovalDialogState extends State<_PackageApprovalDialog> {
  late final List<bool> _selectedMounts;
  late final List<bool> _selectedCapabilities;
  late PackageAvailabilityDto _availability;
  bool _showTechnicalDetails = false;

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
    _availability = widget.summary.availability;
  }

  String _friendlyFolderLabel(AppLocalizations l10n, String spaceSubpath) {
    final trimmed = spaceSubpath.trim();
    if (trimmed.isEmpty || trimmed == '/') {
      return l10n.allSpaceFiles;
    }
    return l10n.spaceFolderPath(trimmed);
  }

  String _formatHandlerSummary(FileHandlerDto h) {
    final targets = <String>[...h.extensions, ...h.mimeTypes];
    final targetStr = targets.isEmpty ? '*' : targets.join(', ');
    return '${h.id}: $targetStr';
  }

  String _formatServiceSummary(AppLocalizations l10n, ServiceSpecDto s) {
    final trigStr =
        s.triggers.isEmpty ? l10n.serviceTriggerManual : s.triggers.join(', ');
    return '${s.id} ($trigStr)';
  }

  @override
  Widget build(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    final l10n = AppLocalizations.of(context)!;
    final locale = Localizations.localeOf(context);
    final isUpdate = widget.isUpdate;
    final resolvedPkgName = resolveLocalizedText(
      widget.summary.name,
      locale,
      fallback: widget.summary.appId,
    );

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
                Row(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    AppIconBadge(
                      appId: widget.summary.appId,
                      iconDataUrl: widget.summary.iconDataUrl,
                      size: 42,
                    ),
                    const SizedBox(width: 12),
                    Expanded(
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Text(
                            resolvedPkgName,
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
                          if (widget.summary.sourceSpaceHex != null &&
                              widget.summary.sourceSpaceHex!.isNotEmpty &&
                              widget.currentSpaceHex != null &&
                              widget.summary.sourceSpaceHex !=
                                  widget.currentSpaceHex) ...[
                            const SizedBox(height: 8),
                            Chip(
                              visualDensity: VisualDensity.compact,
                              label: Text(
                                l10n.openWithSourceSpaceBadge(
                                  widget.spaceNames[
                                          widget.summary.sourceSpaceHex!] ??
                                      formatShortHex(
                                        widget.summary.sourceSpaceHex!,
                                        head: 6,
                                        tail: 6,
                                      ),
                                ),
                                style: const TextStyle(
                                  fontSize: 11.5,
                                  fontWeight: FontWeight.w600,
                                ),
                              ),
                            ),
                          ],
                        ],
                      ),
                    ),
                  ],
                ),
                if (!widget.summary.builtIn &&
                    !widget.allowBuiltInFallback) ...[
                  const SizedBox(height: 16),
                  Text(
                    l10n.packageAvailabilityLabel,
                    style: TextStyle(
                      fontSize: 12,
                      fontWeight: FontWeight.w600,
                      color: cs.onSurfaceVariant,
                    ),
                  ),
                  const SizedBox(height: 8),
                  SegmentedButton<PackageAvailabilityDto>(
                    key: const ValueKey('pkg_availability_selector'),
                    showSelectedIcon: false,
                    segments: [
                      ButtonSegment<PackageAvailabilityDto>(
                        value: PackageAvailabilityDto.spaceScoped,
                        label: Text(l10n.packageAvailabilitySpaceScoped),
                      ),
                      ButtonSegment<PackageAvailabilityDto>(
                        value: PackageAvailabilityDto.global,
                        label: Text(l10n.packageAvailabilityGlobal),
                      ),
                    ],
                    selected: {_availability},
                    onSelectionChanged: (s) =>
                        setState(() => _availability = s.first),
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
                              _friendlyFolderLabel(
                                l10n,
                                widget.summary.requestedMounts[i].spaceSubpath,
                              ),
                              style: TextStyle(
                                fontSize: 13.5,
                                fontWeight: FontWeight.w600,
                                color: cs.onSurface,
                              ),
                            ),
                            subtitle: Builder(
                              builder: (_) {
                                final m = widget.summary.requestedMounts[i];
                                final accessLabel = m.writable
                                    ? l10n.writableMount
                                    : l10n.readOnlyMount;
                                final reasonText = resolveLocalizedText(
                                  widget.summary.mountReasons[m.mountPoint],
                                  locale,
                                );
                                return Text(
                                  reasonText.isNotEmpty
                                      ? '$accessLabel · $reasonText'
                                      : accessLabel,
                                  style: TextStyle(
                                    fontSize: 12,
                                    color: cs.onSurfaceVariant,
                                  ),
                                );
                              },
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
                            subtitle: () {
                              final capId =
                                  widget.summary.requestedCapabilities[i];
                              final reasonText = resolveLocalizedText(
                                widget.summary.capabilityReasons[capId],
                                locale,
                              );
                              if (reasonText.isEmpty) return null;
                              return Text(
                                reasonText,
                                style: TextStyle(
                                  fontSize: 12,
                                  color: cs.onSurfaceVariant,
                                ),
                              );
                            }(),
                          ),
                      ],
                    ),
                  ),
                ],
                const SizedBox(height: 14),
                InkWell(
                  borderRadius: BorderRadius.circular(12),
                  onTap: () => setState(
                    () => _showTechnicalDetails = !_showTechnicalDetails,
                  ),
                  child: Padding(
                    padding: const EdgeInsets.symmetric(
                      horizontal: 4,
                      vertical: 6,
                    ),
                    child: Row(
                      children: [
                        Icon(
                          _showTechnicalDetails
                              ? Icons.expand_less_rounded
                              : Icons.expand_more_rounded,
                          size: 18,
                          color: cs.onSurfaceVariant,
                        ),
                        const SizedBox(width: 6),
                        Text(
                          l10n.technicalDetails,
                          style: TextStyle(
                            fontSize: 12.5,
                            fontWeight: FontWeight.w600,
                            color: cs.onSurfaceVariant,
                          ),
                        ),
                      ],
                    ),
                  ),
                ),
                if (_showTechnicalDetails) ...[
                  const SizedBox(height: 8),
                  if (widget.summary.requestedMounts.isNotEmpty) ...[
                    Text(
                      widget.summary.requestedMounts
                          .map((m) => '${m.mountPoint} ← ${m.spaceSubpath}')
                          .join('\n'),
                      style: TextStyle(
                        fontSize: 11.5,
                        color: cs.onSurfaceVariant,
                        fontFamily: kMonoFontFallback.first,
                        fontFamilyFallback: kMonoFontFallback,
                      ),
                    ),
                    const SizedBox(height: 8),
                  ],
                  if (widget.summary.requestedCapabilities.isNotEmpty) ...[
                    Text(
                      widget.summary.requestedCapabilities.join(', '),
                      style: TextStyle(
                        fontSize: 11.5,
                        color: cs.onSurfaceVariant,
                        fontFamily: kMonoFontFallback.first,
                        fontFamilyFallback: kMonoFontFallback,
                      ),
                    ),
                    const SizedBox(height: 8),
                  ],
                  if (widget.summary.fileHandlers.isNotEmpty) ...[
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
                    const SizedBox(height: 10),
                  ],
                  if (widget.summary.services.isNotEmpty) ...[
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
                              _formatServiceSummary(l10n, s),
                              style: TextStyle(
                                fontSize: 11.5,
                                fontFamily: kMonoFontFallback.first,
                                fontFamilyFallback: kMonoFontFallback,
                              ),
                            ),
                          ),
                      ],
                    ),
                    const SizedBox(height: 10),
                  ],
                  if (widget.summary.sourceHashHex != null &&
                      widget.summary.sourceHashHex!.isNotEmpty)
                    _HashBox(
                      label: l10n.sourceHashLabel,
                      hashHex: widget.summary.sourceHashHex!,
                    ),
                  if (isUpdate && widget.summary.installedHashHex != null) ...[
                    const SizedBox(height: 8),
                    _HashBox(
                      label: l10n.installedHashLabel,
                      hashHex: widget.summary.installedHashHex!,
                    ),
                  ],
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
                          const PackageUseBuiltInFallback(),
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
                            grantedMounts
                                .add(widget.summary.requestedMounts[i]);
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
                          PackageApproved(
                            mounts: grantedMounts,
                            capabilities: grantedCaps,
                            availability: _availability,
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
