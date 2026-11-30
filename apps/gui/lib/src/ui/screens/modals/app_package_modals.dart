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

String localizeAppCapability(AppLocalizations l10n, String capability) {
  if (capability.startsWith('io:http:')) {
    return l10n.capNetHttp;
  }
  if (capability.startsWith('vfs:mount:current_space:files:')) {
    return l10n.capVfsMountFilesCurrent;
  }
  return switch (capability) {
    'srv:connect:kernel.wm@1' => l10n.capProcManage,
    'srv:connect:kernel.pkg.read@1' => l10n.capPkgRead,
    'srv:connect:kernel.pkg.manage@1' => l10n.capPkgManage,
    'srv:connect:kernel.spaces.read@1' => l10n.capSpacesRead,
    'srv:connect:kernel.host.prefs.read@1' => l10n.capHostPreferencesRead,
    'srv:connect:kernel.host.prefs.write@1' => l10n.capHostPreferencesWrite,
    'srv:connect:kernel.host.assets.read@1' => l10n.capHostAssetRead,
    'srv:connect:kernel.host.assets.write@1' => l10n.capHostAssetWrite,
    'srv:connect:kernel.host.node@1' => l10n.capHostNodeRead,
    'srv:connect:kernel.host.storage@1' => l10n.capHostStorageManage,
    'srv:connect:kernel.portal.open@1' => l10n.capSysOpen,
    'srv:connect:kernel.portal.save_as@1' => l10n.capSysSaveAs,
    'srv:connect:kernel.portal.pick@1' => l10n.capHostPickFiles,
    'srv:connect:kernel.portal.security.space@1' =>
      l10n.capHostSecuritySpaceLifecycle,
    'srv:connect:kernel.portal.security.account@1' =>
      l10n.capHostSecurityAccountAndDevice,
    'srv:connect:kernel.domains.children.read@1' ||
    'srv:connect:kernel.domains.read@1' => l10n.capDomainsRead,
    'srv:connect:kernel.domains.all.read@1' => l10n.capDomainsReadAll,
    'srv:connect:kernel.domains.children.manage@1' => l10n.capDomainsManage,
    'srv:connect:kernel.domains.governance@1' =>
      l10n.capDomainsManageGovernance,
    'srv:connect:kernel.pubsub.watch@1' => l10n.capPubsubWatch,
    'srv:connect:kernel.pubsub.ephemeral@1' => l10n.capPubsubEphemeral,
    'io:shell' => l10n.capShellExec,
    'io:media:microphone' => l10n.capMediaMicrophone,
    'vfs:local' => l10n.capVfsMountLocalRootRo,
    'vfs:mount:current_space:own_data:ro' ||
    'vfs:mount:current_space:own_data:rw' => l10n.capVfsMountOwnDataCurrent,
    'vfs:mount:all_spaces:own_data:ro' || 'vfs:mount:all_spaces:own_data:rw' =>
      l10n.capVfsMountOwnDataAll,
    'vfs:mount:all_spaces:files:ro' || 'vfs:mount:all_spaces:files:rw' =>
      l10n.capVfsMountFilesAll,
    'vfs:mount:current_space:root:ro' || 'vfs:mount:current_space:root:rw' =>
      l10n.capVfsMountDomainRootCurrent,
    'vfs:mount:all_spaces:root:ro' || 'vfs:mount:all_spaces:root:rw' =>
      l10n.capVfsMountDomainRootAll,
    'vfs:mount:all_spaces:apps:ro' || 'vfs:mount:all_spaces:apps:rw' =>
      l10n.capVfsMountAppsAll,
    'vfs:mount:current_space:members:ro' ||
    'vfs:mount:all_spaces:members:ro' => l10n.capVfsMountMembersRead,
    'vfs:mount:current_space:members:rw' ||
    'vfs:mount:all_spaces:members:rw' => l10n.capVfsMountMembersWrite,
    'srv:connect:*' => l10n.capSrvConnectAny,
    _ when capability.startsWith('srv:connect:') => l10n.capSrvConnectContract(
      capability.substring('srv:connect:'.length),
    ),
    _ => capability,
  };
}

String localizePermissionTarget(
  AppLocalizations l10n,
  PermissionTargetDto target, {
  PickedHandleDto? handle,
}) {
  return switch (target.kind) {
    PermissionTargetKindDto.capability => localizeAppCapability(
      l10n,
      target.key ?? '',
    ),
    PermissionTargetKindDto.httpEndpoint => l10n.permissionTargetHttpEndpoint(
      '${target.scheme == HttpSchemeDto.http ? 'http' : 'https'}://${target.host ?? ''}:${target.port ?? 443}',
    ),
    PermissionTargetKindDto.handle => () {
      final name = (handle?.displayName.isNotEmpty == true)
          ? handle!.displayName
          : (target.handleId ?? '');
      return (handle?.writable == true)
          ? l10n.permissionTargetHandleWritable(name)
          : l10n.permissionTargetHandle(name);
    }(),
  };
}

class CapabilityProviderCandidate {
  final String id;
  final String label;

  const CapabilityProviderCandidate({required this.id, required this.label});
}

class CapabilityGrantResult {
  final PermissionDecisionDto decision;
  final String? selectedProviderId;

  const CapabilityGrantResult({
    required this.decision,
    this.selectedProviderId,
  });
}

Future<CapabilityGrantResult?> showCapabilityGrantSheet(
  BuildContext context, {
  required String appName,
  required PermissionTargetDto target,
  PickedHandleDto? handle,
  String? reason,
  List<CapabilityProviderCandidate> providerCandidates = const [],
}) {
  return showDialog<CapabilityGrantResult>(
    context: context,
    barrierDismissible: false,
    builder: (ctx) => _CapabilityGrantDialog(
      appName: appName,
      target: target,
      handle: handle,
      reason: reason,
      providerCandidates: providerCandidates,
    ),
  );
}

class _CapabilityGrantDialog extends StatefulWidget {
  final String appName;
  final PermissionTargetDto target;
  final PickedHandleDto? handle;
  final String? reason;
  final List<CapabilityProviderCandidate> providerCandidates;

  const _CapabilityGrantDialog({
    required this.appName,
    required this.target,
    this.handle,
    this.reason,
    this.providerCandidates = const [],
  });

  @override
  State<_CapabilityGrantDialog> createState() => _CapabilityGrantDialogState();
}

class _CapabilityGrantDialogState extends State<_CapabilityGrantDialog> {
  String? _selectedProviderId;

  @override
  void initState() {
    super.initState();
    if (widget.providerCandidates.isNotEmpty) {
      _selectedProviderId = widget.providerCandidates.first.id;
    }
  }

  IconData _targetIcon() => switch (widget.target.kind) {
    PermissionTargetKindDto.capability => Icons.verified_user_outlined,
    PermissionTargetKindDto.httpEndpoint => Icons.public_rounded,
    PermissionTargetKindDto.handle =>
      widget.handle?.kind == HandleResourceKindDto.directory
          ? Icons.folder_shared_outlined
          : Icons.insert_drive_file_outlined,
  };

  @override
  Widget build(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    final l10n = AppLocalizations.of(context)!;
    final targetLabel = localizePermissionTarget(
      l10n,
      widget.target,
      handle: widget.handle,
    );
    final hasProviders = widget.providerCandidates.length > 1;
    final trimmedReason = widget.reason?.trim();

    return Dialog(
      key: const ValueKey('capability_grant_dialog'),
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
                        _targetIcon(),
                        size: 20,
                        color: cs.onPrimaryContainer,
                      ),
                    ),
                    const SizedBox(width: 12),
                    Expanded(
                      child: Text(
                        l10n.permissionSheetTitle,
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
                  l10n.permissionSheetSubtitle(widget.appName),
                  style: TextStyle(
                    color: cs.onSurfaceVariant,
                    fontSize: 13.5,
                    height: 1.45,
                  ),
                ),
                const SizedBox(height: 12),
                Container(
                  padding: const EdgeInsets.symmetric(
                    horizontal: 14,
                    vertical: 12,
                  ),
                  decoration: BoxDecoration(
                    color: cs.surfaceContainer,
                    borderRadius: BorderRadius.circular(14),
                    border: Border.all(
                      color: cs.outlineVariant.withValues(alpha: 0.6),
                    ),
                  ),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(
                        targetLabel,
                        style: TextStyle(
                          color: cs.onSurface,
                          fontSize: 14,
                          fontWeight: FontWeight.w600,
                        ),
                      ),
                      if (trimmedReason != null && trimmedReason.isNotEmpty) ...[
                        const SizedBox(height: 6),
                        Text(
                          trimmedReason,
                          style: TextStyle(
                            color: cs.onSurfaceVariant,
                            fontSize: 12.5,
                            height: 1.4,
                          ),
                        ),
                      ],
                    ],
                  ),
                ),
                if (hasProviders) ...[
                  const SizedBox(height: 14),
                  Text(
                    l10n.permissionSheetProviderLabel,
                    style: TextStyle(
                      color: cs.onSurfaceVariant,
                      fontSize: 12,
                      fontWeight: FontWeight.w600,
                    ),
                  ),
                  const SizedBox(height: 6),
                  DropdownButtonFormField<String>(
                    key: const ValueKey('capability_grant_provider_select'),
                    initialValue: _selectedProviderId,
                    items: [
                      for (final c in widget.providerCandidates)
                        DropdownMenuItem<String>(
                          value: c.id,
                          child: Text(
                            c.label,
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                          ),
                        ),
                    ],
                    onChanged: (next) {
                      if (next != null) {
                        setState(() => _selectedProviderId = next);
                      }
                    },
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
                      key: const ValueKey('capability_grant_deny'),
                      onPressed: () => Navigator.of(context).pop(
                        CapabilityGrantResult(
                          decision: PermissionDecisionDto.deny,
                          selectedProviderId: _selectedProviderId,
                        ),
                      ),
                      child: Text(l10n.permissionSheetDeny),
                    ),
                    OutlinedButton(
                      key: const ValueKey('capability_grant_session'),
                      onPressed: () => Navigator.of(context).pop(
                        CapabilityGrantResult(
                          decision: PermissionDecisionDto.grantSession,
                          selectedProviderId: _selectedProviderId,
                        ),
                      ),
                      child: Text(l10n.permissionSheetAllowSession),
                    ),
                    FilledButton(
                      key: const ValueKey('capability_grant_persistent'),
                      onPressed: () => Navigator.of(context).pop(
                        CapabilityGrantResult(
                          decision: PermissionDecisionDto.grantPersistent,
                          selectedProviderId: _selectedProviderId,
                        ),
                      ),
                      child: Text(l10n.permissionSheetAllowAlways),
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

Future<bool> showHostPermissionChangeConfirmModal(
  BuildContext context, {
  required String appName,
  required PermissionTargetDto target,
  PickedHandleDto? handle,
  required PermissionDecisionDto decision,
}) async {
  final confirmed = await showDialog<bool>(
    context: context,
    barrierDismissible: false,
    builder: (ctx) {
      final cs = Theme.of(ctx).colorScheme;
      final l10n = AppLocalizations.of(ctx)!;
      final permLabel = localizePermissionTarget(l10n, target, handle: handle);
      final decisionLabel = switch (decision) {
        PermissionDecisionDto.grantPersistent =>
          l10n.permissionDecisionAllowAlways,
        PermissionDecisionDto.grantSession =>
          l10n.permissionSheetAllowSession,
        PermissionDecisionDto.prompt => l10n.permissionDecisionAsk,
        PermissionDecisionDto.deny => l10n.permissionDecisionDeny,
      };
      return AlertDialog(
        key: const ValueKey('host_permission_confirm_dialog'),
        icon: Icon(Icons.admin_panel_settings_outlined, color: cs.primary),
        title: Text(l10n.permissionHostConfirmTitle),
        content: Text(
          l10n.permissionHostConfirmBody(permLabel, appName, decisionLabel),
        ),
        actions: [
          TextButton(
            key: const ValueKey('host_permission_confirm_cancel'),
            onPressed: () => Navigator.of(ctx).pop(false),
            child: Text(l10n.cancel),
          ),
          FilledButton(
            key: const ValueKey('host_permission_confirm_apply'),
            onPressed: () => Navigator.of(ctx).pop(true),
            child: Text(l10n.permissionHostConfirmAction),
          ),
        ],
      );
    },
  );
  return confirmed == true;
}

Future<PackageApprovalResult?> showPackageApprovalModal(
  BuildContext context,
  PackageSummaryDto summary, {
  bool isUpdate = false,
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
      currentSpaceHex: currentSpaceHex,
      spaceNames: spaceNames,
    ),
  );
}

class _PackageApprovalDialog extends StatefulWidget {
  final PackageSummaryDto summary;
  final bool isUpdate;
  final String? currentSpaceHex;
  final Map<String, String> spaceNames;

  const _PackageApprovalDialog({
    required this.summary,
    required this.isUpdate,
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
