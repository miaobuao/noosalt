import 'dart:async';

import 'package:file_picker/file_picker.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import '../../../l10n/app_localizations.dart';
import '../compositor/compositor_controller.dart';
import '../compositor/compositor_stage.dart';
import '../host/host_gateway_impl.dart';
import '../host/host_trusted_overlay.dart';
import '../runtime/app_web_surface_driver.dart';
import '../runtime/host_rpc_dispatcher.dart';
import '../rust/api/dto.dart';
import '../state/workspace_controller.dart';
import '../ui/screens/app_modals.dart';
import '../ui/screens/file_import.dart';
import '../ui/screens/modals.dart';
import '../ui/theme/design_tokens.dart';

/// Thin composition root wiring `HostGatewayImpl` + `HostTrustedOverlay`
/// with `CompositorStage` in a strict acyclic DAG (`host <- compositor <- app_root`).
class SessionRoot extends StatefulWidget {
  final WorkspaceController controller;
  final FileImportHandler? onImportFiles;
  final AppWebSurfaceDriver? driver;
  final bool initialSafeMode;

  const SessionRoot({
    super.key,
    required this.controller,
    this.onImportFiles,
    this.driver,
    this.initialSafeMode = false,
  });

  @override
  State<SessionRoot> createState() => SessionRootState();
}

class SessionRootState extends State<SessionRoot> implements HostUiDelegate {
  static const Duration _resizeSyncDelay = Duration(milliseconds: 60);

  HostGatewayImpl? _gateway;
  CompositorController? _compositor;
  bool _safeMode = false;
  BigInt? _boundNodeId;
  Size? _lastViewportSize;
  Brightness? _lastBrightness;
  Locale? _lastLocale;
  Timer? _resizeSyncDebounce;

  @visibleForTesting
  HostGatewayImpl? get hostGateway => _gateway;

  @visibleForTesting
  CompositorController? get compositor => _compositor;

  @visibleForTesting
  bool get safeMode => _safeMode;

  @visibleForTesting
  void setSafeMode(bool value) {
    if (mounted && _safeMode != value) {
      setState(() => _safeMode = value);
    }
  }

  @override
  void initState() {
    super.initState();
    _safeMode = widget.initialSafeMode;
    widget.controller.addListener(_onControllerChanged);
    _bindGatewayIfReady();
  }

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    final viewportSize = MediaQuery.sizeOf(context);
    final brightness = Theme.of(context).brightness;
    final locale = Localizations.maybeLocaleOf(context);
    final isPureResize =
        _lastViewportSize != null &&
        _lastViewportSize != viewportSize &&
        _lastBrightness == brightness &&
        _lastLocale == locale;
    _lastViewportSize = viewportSize;
    _lastBrightness = brightness;
    _lastLocale = locale;
    if (isPureResize) {
      _scheduleResizeDesignSync();
    } else {
      _resizeSyncDebounce?.cancel();
      _resizeSyncDebounce = null;
      _syncDesignState();
    }
  }

  @override
  void didUpdateWidget(covariant SessionRoot oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.controller != widget.controller) {
      oldWidget.controller.removeListener(_onControllerChanged);
      widget.controller.addListener(_onControllerChanged);
    }
    if (widget.controller.nodeId != _boundNodeId) {
      unawaited(_gateway?.dispose());
      _gateway = null;
      _bindGatewayIfReady();
    }
    _resizeSyncDebounce?.cancel();
    _resizeSyncDebounce = null;
    _syncDesignState();
  }

  @override
  void dispose() {
    _resizeSyncDebounce?.cancel();
    _resizeSyncDebounce = null;
    widget.controller.removeListener(_onControllerChanged);
    final gw = _gateway;
    _gateway = null;
    super.dispose();
    if (gw != null) {
      unawaited(gw.dispose());
    }
  }

  void _scheduleResizeDesignSync() {
    _resizeSyncDebounce?.cancel();
    _resizeSyncDebounce = Timer(_resizeSyncDelay, () {
      _resizeSyncDebounce = null;
      if (mounted) {
        _syncDesignState();
      }
    });
  }

  void _onControllerChanged() {
    if (!mounted) return;
    _resizeSyncDebounce?.cancel();
    _resizeSyncDebounce = null;
    _syncDesignState();
  }

  void _bindGatewayIfReady() {
    final nodeId = widget.controller.nodeId;
    if (nodeId == null) return;
    _boundNodeId = nodeId;
    _gateway = HostGatewayImpl(
      controller: widget.controller,
      nodeId: nodeId,
      uiDelegate: this,
      useWebShell: kCompositorUsesWebShell,
    );
  }

  void _syncDesignState() {
    final gw = _gateway;
    if (gw == null || !mounted) return;
    final theme = Theme.of(context);
    final viewportSize = MediaQuery.sizeOf(context);
    final uiScaleMode = widget.controller.uiScaleMode;
    final uiScalePct = widget.controller.uiScalePct;
    final surfacePrefs = widget.controller.surfacePrefs;
    final hostAssets = widget.controller.hostAssets;
    final effectiveUiScale = resolveEffectiveUiScale(
      mode: uiScaleMode,
      manualPct: uiScalePct,
      viewportSize: viewportSize,
    );
    final tokens = buildDesignTokens(
      context,
      uiScale: effectiveUiScale,
    );
    final space = widget.controller.selectedSpace ??
        (widget.controller.spaces.isNotEmpty
            ? widget.controller.spaces.first
            : null);
    final env = buildStandaloneAppEnv(
      context,
      activeSpace: space,
      availableSpaces: widget.controller.spaces,
      userHex: widget.controller.status?.userHex,
      uiScaleMode: uiScaleMode,
      uiScalePct: uiScalePct,
      effectiveUiScale: effectiveUiScale,
      surfacePrefs: surfacePrefs,
      hostAssets: hostAssets,
    );
    gw.updateDesignState(
      tokens: tokens,
      env: env,
      isDark: theme.brightness == Brightness.dark,
    );
  }

  Future<T?> _runHostModal<T>(Future<T?> Function() fn) async {
    if (widget.controller.rootModalDepth.value > 0) {
      return null;
    }
    _gateway?.notifyHostModalActive(true);
    widget.controller.rootModalDepth.value++;
    try {
      return await fn();
    } finally {
      final depth = widget.controller.rootModalDepth.value;
      widget.controller.rootModalDepth.value = depth > 0 ? depth - 1 : 0;
      _gateway?.notifyHostModalActive(widget.controller.rootModalDepth.value > 0);
    }
  }

  @override
  Future<void> openSecurityAction(String action, {String? spaceHex}) =>
      _handleSecurityAction(action, spaceHex: spaceHex);

  Future<void> _handleSecurityAction(String action, {String? spaceHex}) async {
    if (!mounted) return;
    final l10n = AppLocalizations.of(context)!;
    switch (action) {
      case 'create_space':
        final name = await _runHostModal(
          () => showNamePromptDialog(
            context,
            title: l10n.newSpace,
            placeholder: l10n.namePlaceholder,
            confirmLabel: l10n.create,
          ),
        );
        if (name != null && mounted) {
          await widget.controller.createSpace(name);
        }
      case 'join_space':
        await _runHostModal(
          () => showJoinSpaceModal(context, widget.controller),
        );
      case 'remove_space':
        final normalizedHex = spaceHex?.trim().toLowerCase() ?? '';
        if (normalizedHex.isEmpty) return;
        SpaceSummaryDto? target;
        for (final sp in widget.controller.spaces) {
          if (sp.spaceHex.toLowerCase() == normalizedHex) {
            target = sp;
            break;
          }
        }
        if (target == null || target.isPersonal) return;
        final confirmed = await _runHostModal(
          () => showConfirmDialog(
            context,
            title: l10n.removeSpaceConfirmTitle(target!.name),
            message: l10n.removeSpaceConfirmBody,
            confirmLabel: l10n.removeSpaceAction,
            destructive: true,
            icon: Icons.eject_rounded,
          ),
        );
        if (confirmed == true && mounted) {
          await widget.controller.removeSpace(target.spaceHex);
        }
      case 'accounts':
        await _runHostModal(
          () => showAccountSwitcherModal(context, widget.controller),
        );
      case 'devices_pairing':
        await _runHostModal(
          () => showPairingModal(context, widget.controller),
        );
      case 'rename_account':
        final active = widget.controller.activeAccount;
        if (active != null) {
          final next = await _runHostModal(
            () => showRenameAccountDialog(
              context,
              initialLabel: active.label ?? '',
            ),
          );
          if (next != null && mounted) {
            await widget.controller.renameAccount(
              active.accountId,
              next.trim().isEmpty ? null : next,
            );
          }
        }
      case 'remove_account':
        final active = widget.controller.activeAccount;
        if (active != null) {
          final confirmed = await _runHostModal(
            () => showRemoveAccountConfirmDialog(context, account: active),
          );
          if (confirmed == true && mounted) {
            await widget.controller.removeAccount(active.accountId);
          }
        }
      case 'lock':
        widget.controller.clearActiveSelfAvatar();
        _gateway?.notifySessionLocked();
    }
  }

  String? _personalSpaceHex() {
    for (final s in widget.controller.spaces) {
      if (s.isPersonal) return s.spaceHex;
    }
    return null;
  }

  @override
  Future<PackageApprovalResult?> showPackageApproval(
    PackageSummaryDto summary, {
    required bool isUpdate,
  }) => _runHostModal(
    () => showPackageApprovalModal(
      context,
      summary,
      isUpdate: isUpdate,
      currentSpaceHex: widget.controller.selectedSpace?.spaceHex,
      spaceNames: {
        for (final s in widget.controller.spaces) s.spaceHex: s.name,
      },
      availableSpaces: widget.controller.spaces,
      personalSpaceHex: _personalSpaceHex(),
    ),
  );

  @override
  Future<OpenWithChoiceResult?> showOpenWithChooser(
    OpenResolutionDto resolution,
  ) => _runHostModal(() => showOpenWithChooserModal(context, resolution));

  @override
  Future<SaveAsResult?> showSaveAs({String? suggestedName}) {
    final writableSpaces = widget.controller.spaces
        .where((s) => s.role != null && s.role != MemberRoleDto.viewer)
        .toList();
    return _runHostModal(
      () => showSaveAsModal(
        context,
        suggestedName: suggestedName ?? 'untitled.txt',
        writableSpaces: writableSpaces,
        initialSpaceHex: widget.controller.selectedSpace?.spaceHex,
      ),
    );
  }

  Future<List<ImportedFilePayload>> _pickDeviceFilesRaw() async {
    final custom = widget.onImportFiles;
    if (custom != null) {
      return custom();
    }
    final files = await FilePicker.pickFiles();
    if (files.isEmpty) return const [];
    final out = <ImportedFilePayload>[];
    for (final f in files) {
      out.add(ImportedFilePayload(name: f.name, bytes: await f.readAsBytes()));
    }
    return out;
  }

  @override
  Future<CapabilityGrantResult?> showCapabilityGrant({
    required String appName,
    required PermissionTargetDto target,
    PickedHandleDto? handle,
    String? reason,
    List<CapabilityProviderCandidate> providerCandidates = const [],
  }) => _runHostModal(
    () => showCapabilityGrantSheet(
      context,
      appName: appName,
      target: target,
      handle: handle,
      reason: reason,
      providerCandidates: providerCandidates,
      availableSpaces: widget.controller.spaces,
      personalSpaceHex: _personalSpaceHex(),
    ),
  );

  @override
  Future<bool> confirmHostPermissionChange({
    required String appName,
    required PermissionTargetDto target,
    PickedHandleDto? handle,
    required PermissionDecisionDto decision,
    SpaceBindingDto? spaceBinding,
  }) async {
    final confirmed = await _runHostModal(
      () => showHostPermissionChangeConfirmModal(
        context,
        appName: appName,
        target: target,
        handle: handle,
        decision: decision,
        spaceBinding: spaceBinding,
      ),
    );
    return confirmed == true;
  }

  @override
  Future<PortalPickResult?> pickPortalHandles({
    required String appName,
    required String kind,
    required bool writable,
    required bool persistent,
    required bool multiple,
    String? source,
    String? initialSpaceHex,
  }) async {
    if (kind == 'file' && source == 'device') {
      final files = await _runHostModal(_pickDeviceFilesRaw);
      if (files == null || files.isEmpty) return null;
      return PortalPickedDeviceFiles(files: files);
    }
    final spaces = widget.controller.spaces
        .where((s) => s.role != null)
        .toList();
    return _runHostModal(
      () => showPortalPickerModal(
        context,
        appName: appName,
        kind: kind,
        initialWritable: writable,
        initialPersistent: persistent,
        allowDeviceSource: kind == 'file' && source != 'space',
        spaces: spaces,
        initialSpaceHex:
            initialSpaceHex ?? widget.controller.selectedSpace?.spaceHex,
        listSpaceEntries: (spaceHex, subpath) => widget.controller
            .portalListSpacePickerEntries(spaceHex: spaceHex, subpath: subpath),
        pickDeviceFiles: kind == 'file' && source != 'space'
            ? _pickDeviceFilesRaw
            : null,
      ),
    );
  }

  @override
  Future<TrustedInviteResult?> showTrustedInvite({
    required String spaceName,
    required GrantableRoleDto requestedRole,
    required InviteAudienceSpec audience,
    BigInt? expiresAtUnixSecs,
    required Future<CreatedInvitation> Function(
      GrantableRoleDto role,
      InviteAudienceSpec audience,
      BigInt? expiresAtUnixSecs,
    )
    onConfirm,
  }) => _runHostModal(
    () => showTrustedInviteModal(
      context,
      spaceName: spaceName,
      requestedRole: requestedRole,
      audience: audience,
      expiresAtUnixSecs: expiresAtUnixSecs,
      onConfirm: onConfirm,
    ),
  );

  @override
  Future<bool> confirmRevokeGrant({
    required String spaceName,
    required String grantIdHex,
  }) async {
    final result = await _runHostModal(
      () => showConfirmRevokeGrantModal(
        context,
        spaceName: spaceName,
        grantIdHex: grantIdHex,
      ),
    );
    return result == true;
  }

  @override
  Future<bool> confirmSetMemberRole({
    required String spaceName,
    required String memberLabel,
    required GrantableRoleDto role,
  }) async {
    final result = await _runHostModal(
      () => showConfirmSetMemberRoleModal(
        context,
        spaceName: spaceName,
        memberLabel: memberLabel,
        role: role,
      ),
    );
    return result == true;
  }

  @override
  Future<bool> confirmRemoveMember({
    required String spaceName,
    required String memberLabel,
  }) async {
    final result = await _runHostModal(
      () => showConfirmRemoveMemberModal(
        context,
        spaceName: spaceName,
        memberLabel: memberLabel,
      ),
    );
    return result == true;
  }

  @override
  Future<bool> confirmTransferOwnership({
    required String spaceName,
    required String memberLabel,
  }) async {
    final result = await _runHostModal(
      () => showConfirmTransferOwnershipModal(
        context,
        spaceName: spaceName,
        memberLabel: memberLabel,
      ),
    );
    return result == true;
  }

  @override
  Widget build(BuildContext context) {
    final gw = _gateway;
    if (gw == null) {
      return const Scaffold(
        body: Center(child: CircularProgressIndicator()),
      );
    }
    final theme = Theme.of(context);
    final isDark = theme.brightness == Brightness.dark;
    final overlayStyle = (isDark
            ? SystemUiOverlayStyle.light
            : SystemUiOverlayStyle.dark)
        .copyWith(
          statusBarColor: Colors.transparent,
          systemNavigationBarColor: Colors.transparent,
        );
    return AnnotatedRegion<SystemUiOverlayStyle>(
      value: overlayStyle,
      child: PopScope(
        canPop: false,
        onPopInvokedWithResult: (didPop, _) {
          if (didPop) return;
          _compositor?.handleSystemBack();
        },
        child: Scaffold(
          backgroundColor: theme.colorScheme.surface,
          body: Stack(
            fit: StackFit.expand,
            children: [
              SafeArea(
                child: CompositorStage(
                  key: ValueKey<BigInt?>(_boundNodeId),
                  gateway: gw,
                  safeMode: _safeMode,
                  driver: widget.driver,
                  onControllerReady: (ctrl) => _compositor = ctrl,
                  onSafeModeChanged: (next) {
                    if (mounted && _safeMode != next) {
                      setState(() => _safeMode = next);
                    }
                  },
                ),
              ),
              HostTrustedOverlay(
                safeMode: _safeMode,
                onExitSafeMode: () => setState(() => _safeMode = false),
              ),
            ],
          ),
        ),
      ),
    );
  }
}
