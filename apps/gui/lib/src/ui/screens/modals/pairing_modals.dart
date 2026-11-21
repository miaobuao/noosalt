import 'dart:async';
import 'dart:math' as math;

import 'package:flutter/material.dart';

import '../../../../l10n/app_localizations.dart';
import '../../../rust/api/dto.dart';
import '../../../state/workspace_controller.dart';
import '../../theme/app_theme.dart';
import '../../utils/clipboard_helper.dart';
import '../../widgets/workspace_primitives.dart';
import 'common_modals.dart';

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
        return ModalFrame(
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
            color:
                widget.embedded ? cs.surfaceContainerLow : cs.surfaceContainer,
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
            copyButtonKey:
                const ValueKey('copy_recovery_assist_code_box_button'),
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
