import 'package:flutter/material.dart';

import '../../../../l10n/app_localizations.dart';
import '../../../bridge/package_summary_model.dart';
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

final class SpaceMountBindingSelection {
  final String capabilityKey;
  final SpaceBindingDto binding;

  const SpaceMountBindingSelection({
    required this.capabilityKey,
    required this.binding,
  });
}

final class PackageApproved extends PackageApprovalResult {
  final List<String> capabilities;
  final List<SpaceMountBindingSelection> spaceBindings;

  const PackageApproved({
    this.capabilities = const [],
    this.spaceBindings = const [],
  });
}

({String mode, String path})? parseVfsMountCapability(String capability) {
  if (capability.startsWith('vfs:mount:ro:')) {
    return (mode: 'ro', path: capability.substring('vfs:mount:ro:'.length));
  }
  if (capability.startsWith('vfs:mount:rw:')) {
    return (mode: 'rw', path: capability.substring('vfs:mount:rw:'.length));
  }
  return null;
}

SpaceBindingDto defaultSpaceBindingForMount(
  String capabilityKey, {
  String? personalSpaceHex,
}) {
  final parsed = parseVfsMountCapability(capabilityKey);
  if (parsed != null &&
      parsed.path.startsWith('/data/.config/') &&
      personalSpaceHex != null &&
      personalSpaceHex.isNotEmpty) {
    return SpaceBindingDto(
      kind: SpaceBindingKindDto.selected,
      spaceHexes: <String>[personalSpaceHex],
    );
  }
  return const SpaceBindingDto(
    kind: SpaceBindingKindDto.all,
    spaceHexes: <String>[],
  );
}

String localizeSpaceBindingSummary(
  AppLocalizations l10n,
  SpaceBindingDto binding,
) {
  return switch (binding.kind) {
    SpaceBindingKindDto.all => l10n.spaceBindingAll,
    SpaceBindingKindDto.selected =>
      l10n.spaceBindingSummarySelected(binding.spaceHexes.length),
  };
}

String localizeAppCapability(AppLocalizations l10n, String capability) {
  if (capability.startsWith('io:http:')) {
    return l10n.capNetHttp;
  }
  final vfsMount = parseVfsMountCapability(capability);
  if (vfsMount != null) {
    final isRw = vfsMount.mode == 'rw';
    return switch (vfsMount.path) {
      '/' => isRw ? l10n.capVfsMountSpaceRootRw : l10n.capVfsMountSpaceRootRo,
      '/data' =>
        isRw ? l10n.capVfsMountSpaceDataRw : l10n.capVfsMountSpaceDataRo,
      '/.meta' =>
        isRw ? l10n.capVfsMountSpaceMetaRw : l10n.capVfsMountSpaceMetaRo,
      '/.meta/members' =>
        isRw ? l10n.capVfsMountMembersWrite : l10n.capVfsMountMembersRead,
      '/data/apps' => l10n.capVfsMountAppsAll,
      _ =>
        isRw
            ? l10n.capVfsMountPathRw(vfsMount.path)
            : l10n.capVfsMountPathRo(vfsMount.path),
    };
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
  final SpaceBindingDto? spaceBinding;

  const CapabilityGrantResult({
    required this.decision,
    this.selectedProviderId,
    this.spaceBinding,
  });
}

Future<CapabilityGrantResult?> showCapabilityGrantSheet(
  BuildContext context, {
  required String appName,
  required PermissionTargetDto target,
  PickedHandleDto? handle,
  String? reason,
  List<CapabilityProviderCandidate> providerCandidates = const [],
  List<SpaceSummaryDto> availableSpaces = const [],
  String? personalSpaceHex,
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
      availableSpaces: availableSpaces,
      personalSpaceHex: personalSpaceHex,
    ),
  );
}

class _CapabilityGrantDialog extends StatefulWidget {
  final String appName;
  final PermissionTargetDto target;
  final PickedHandleDto? handle;
  final String? reason;
  final List<CapabilityProviderCandidate> providerCandidates;
  final List<SpaceSummaryDto> availableSpaces;
  final String? personalSpaceHex;

  const _CapabilityGrantDialog({
    required this.appName,
    required this.target,
    this.handle,
    this.reason,
    this.providerCandidates = const [],
    this.availableSpaces = const [],
    this.personalSpaceHex,
  });

  @override
  State<_CapabilityGrantDialog> createState() => _CapabilityGrantDialogState();
}

class _CapabilityGrantDialogState extends State<_CapabilityGrantDialog> {
  String? _selectedProviderId;
  SpaceBindingDto? _spaceBinding;

  bool get _isVfsMountTarget =>
      widget.target.kind == PermissionTargetKindDto.capability &&
      parseVfsMountCapability(widget.target.key ?? '') != null;

  @override
  void initState() {
    super.initState();
    if (widget.providerCandidates.isNotEmpty) {
      _selectedProviderId = widget.providerCandidates.first.id;
    }
    if (_isVfsMountTarget) {
      _spaceBinding = defaultSpaceBindingForMount(
        widget.target.key!,
        personalSpaceHex: widget.personalSpaceHex,
      );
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
                if (_isVfsMountTarget &&
                    _spaceBinding != null &&
                    widget.availableSpaces.isNotEmpty) ...[
                  const SizedBox(height: 14),
                  _SpaceBindingSelector(
                    value: _spaceBinding!,
                    spaces: widget.availableSpaces,
                    personalSpaceHex: widget.personalSpaceHex,
                    onChanged: (next) => setState(() => _spaceBinding = next),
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
                          spaceBinding: _spaceBinding,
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
                          spaceBinding: _spaceBinding,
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
  SpaceBindingDto? spaceBinding,
}) async {
  final confirmed = await showDialog<bool>(
    context: context,
    barrierDismissible: false,
    builder: (ctx) {
      final cs = Theme.of(ctx).colorScheme;
      final l10n = AppLocalizations.of(ctx)!;
      final permLabel = localizePermissionTarget(l10n, target, handle: handle);
      final baseDecisionLabel = switch (decision) {
        PermissionDecisionDto.grantPersistent =>
          l10n.permissionDecisionAllowAlways,
        PermissionDecisionDto.grantSession =>
          l10n.permissionSheetAllowSession,
        PermissionDecisionDto.prompt => l10n.permissionDecisionAsk,
        PermissionDecisionDto.deny => l10n.permissionDecisionDeny,
      };
      final decisionLabel = spaceBinding != null
          ? '$baseDecisionLabel (${localizeSpaceBindingSummary(l10n, spaceBinding)})'
          : baseDecisionLabel;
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
  List<SpaceSummaryDto> availableSpaces = const [],
  String? personalSpaceHex,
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
      availableSpaces: availableSpaces,
      personalSpaceHex: personalSpaceHex,
    ),
  );
}

class _PackageApprovalDialog extends StatefulWidget {
  final PackageSummaryDto summary;
  final bool isUpdate;
  final String? currentSpaceHex;
  final Map<String, String> spaceNames;
  final List<SpaceSummaryDto> availableSpaces;
  final String? personalSpaceHex;

  const _PackageApprovalDialog({
    required this.summary,
    required this.isUpdate,
    this.currentSpaceHex,
    this.spaceNames = const {},
    this.availableSpaces = const [],
    this.personalSpaceHex,
  });

  @override
  State<_PackageApprovalDialog> createState() => _PackageApprovalDialogState();
}

class _PackageApprovalDialogState extends State<_PackageApprovalDialog> {
  late final List<bool> _selectedCapabilities;
  late final Map<String, SpaceBindingDto> _mountBindings;
  bool _showTechnicalDetails = false;

  @override
  void initState() {
    super.initState();
    _selectedCapabilities = List<bool>.filled(
      widget.summary.requestedCapabilities.length,
      true,
    );
    _mountBindings = <String, SpaceBindingDto>{
      for (final cap in widget.summary.requestedCapabilities)
        if (parseVfsMountCapability(cap) != null)
          cap: defaultSpaceBindingForMount(
            cap,
            personalSpaceHex: widget.personalSpaceHex,
          ),
    };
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
                            i++) ...[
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
                          if (_selectedCapabilities[i] &&
                              _mountBindings.containsKey(
                                widget.summary.requestedCapabilities[i],
                              ) &&
                              widget.availableSpaces.isNotEmpty)
                            Padding(
                              padding: const EdgeInsets.fromLTRB(
                                16,
                                0,
                                16,
                                12,
                              ),
                              child: _SpaceBindingSelector(
                                value: _mountBindings[
                                    widget.summary.requestedCapabilities[i]]!,
                                spaces: widget.availableSpaces,
                                personalSpaceHex: widget.personalSpaceHex,
                                onChanged: (next) => setState(
                                  () => _mountBindings[
                                      widget.summary.requestedCapabilities[i]] =
                                      next,
                                ),
                              ),
                            ),
                        ],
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
                        final grantedCaps = <String>[];
                        final grantedBindings = <SpaceMountBindingSelection>[];
                        for (int i = 0;
                            i < widget.summary.requestedCapabilities.length;
                            i++) {
                          if (_selectedCapabilities[i]) {
                            final cap =
                                widget.summary.requestedCapabilities[i];
                            grantedCaps.add(cap);
                            final binding = _mountBindings[cap];
                            if (binding != null) {
                              grantedBindings.add(
                                SpaceMountBindingSelection(
                                  capabilityKey: cap,
                                  binding: binding,
                                ),
                              );
                            }
                          }
                        }
                        Navigator.of(context).pop(
                          PackageApproved(
                            capabilities: grantedCaps,
                            spaceBindings: grantedBindings,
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

class _SpaceBindingSelector extends StatelessWidget {
  final SpaceBindingDto value;
  final List<SpaceSummaryDto> spaces;
  final String? personalSpaceHex;
  final ValueChanged<SpaceBindingDto> onChanged;

  const _SpaceBindingSelector({
    required this.value,
    required this.spaces,
    required this.personalSpaceHex,
    required this.onChanged,
  });

  @override
  Widget build(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    final l10n = AppLocalizations.of(context)!;
    final selectedSet = value.spaceHexes.map((s) => s.toLowerCase()).toSet();

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Text(
          l10n.spaceBindingLabel,
          style: TextStyle(
            fontSize: 11.5,
            fontWeight: FontWeight.w600,
            color: cs.onSurfaceVariant,
          ),
        ),
        const SizedBox(height: 6),
        SegmentedButton<SpaceBindingKindDto>(
          showSelectedIcon: false,
          style: const ButtonStyle(
            visualDensity: VisualDensity.compact,
            tapTargetSize: MaterialTapTargetSize.shrinkWrap,
          ),
          segments: [
            ButtonSegment<SpaceBindingKindDto>(
              value: SpaceBindingKindDto.all,
              label: Text(l10n.spaceBindingAll),
            ),
            ButtonSegment<SpaceBindingKindDto>(
              value: SpaceBindingKindDto.selected,
              label: Text(l10n.spaceBindingSelected),
            ),
          ],
          selected: {value.kind},
          onSelectionChanged: (sel) {
            final nextKind = sel.first;
            if (nextKind == SpaceBindingKindDto.all) {
              onChanged(
                const SpaceBindingDto(
                  kind: SpaceBindingKindDto.all,
                  spaceHexes: <String>[],
                ),
              );
            } else {
              final initial = value.spaceHexes.isNotEmpty
                  ? value.spaceHexes
                  : (personalSpaceHex != null && personalSpaceHex!.isNotEmpty
                        ? <String>[personalSpaceHex!]
                        : (spaces.isNotEmpty
                              ? <String>[spaces.first.spaceHex]
                              : const <String>[]));
              onChanged(
                SpaceBindingDto(
                  kind: SpaceBindingKindDto.selected,
                  spaceHexes: initial,
                ),
              );
            }
          },
        ),
        if (value.kind == SpaceBindingKindDto.selected) ...[
          const SizedBox(height: 8),
          Wrap(
            spacing: 6,
            runSpacing: 6,
            children: [
              for (final space in spaces)
                FilterChip(
                  visualDensity: VisualDensity.compact,
                  selected: selectedSet.contains(space.spaceHex.toLowerCase()),
                  label: Text(
                    space.isPersonal
                        ? '${space.name} (${l10n.spaceBindingPersonalTag})'
                        : space.name,
                    style: const TextStyle(fontSize: 12),
                  ),
                  onSelected: (checked) {
                    final next = List<String>.of(value.spaceHexes);
                    final lower = space.spaceHex.toLowerCase();
                    if (checked) {
                      if (!next.any((s) => s.toLowerCase() == lower)) {
                        next.add(space.spaceHex);
                      }
                    } else {
                      next.removeWhere((s) => s.toLowerCase() == lower);
                    }
                    onChanged(
                      SpaceBindingDto(
                        kind: SpaceBindingKindDto.selected,
                        spaceHexes: next,
                      ),
                    );
                  },
                ),
            ],
          ),
        ],
      ],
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
