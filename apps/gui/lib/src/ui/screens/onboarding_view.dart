import 'package:flutter/material.dart';

import '../../../l10n/app_localizations.dart';
import '../../rust/api/dto.dart';
import '../../state/workspace_controller.dart';
import '../theme/app_theme.dart';
import '../widgets/workspace_primitives.dart';
import 'modals.dart';

class OnboardingView extends StatefulWidget {
  final WorkspaceController controller;

  const OnboardingView({
    super.key,
    required this.controller,
  });

  @override
  State<OnboardingView> createState() => _OnboardingViewState();
}

class _OnboardingViewState extends State<OnboardingView>
    with SingleTickerProviderStateMixin {
  late final TabController _tabController =
      TabController(length: 2, vsync: this);
  final TextEditingController _bundleController = TextEditingController();
  bool _hasBundleInput = false;

  @override
  void initState() {
    super.initState();
    _bundleController.addListener(_onBundleChanged);
  }

  void _onBundleChanged() {
    final next = _bundleController.text.trim().isNotEmpty;
    if (next != _hasBundleInput) {
      setState(() => _hasBundleInput = next);
    }
  }

  @override
  void dispose() {
    _tabController.dispose();
    _bundleController.removeListener(_onBundleChanged);
    _bundleController.dispose();
    super.dispose();
  }

  Future<void> _beginCreateIdentity() async {
    final prepared = await widget.controller.prepareRecoveryCard();
    if (!mounted || prepared == null) {
      return;
    }
    await showRecoveryCardHandoverDialog(
      context,
      widget.controller,
      prepared,
    );
  }

  Future<void> _submitPair() async {
    final raw = _bundleController.text.trim();
    if (raw.isEmpty) {
      return;
    }
    await widget.controller.pairAsEnrollee(raw);
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final cs = theme.colorScheme;
    final l10n = AppLocalizations.of(context)!;
    final ctrl = widget.controller;
    final pairing = ctrl.enrolleePairing;
    final isRejected = pairing?.phase == EnrolleePairingPhaseDto.rejected;
    final isConnecting = pairing?.phase == EnrolleePairingPhaseDto.initialized;

    return Scaffold(
      backgroundColor: cs.surfaceContainer,
      body: Stack(
        children: [
          Positioned(
            top: -120,
            left: -80,
            child: IgnorePointer(
              child: Container(
                width: 360,
                height: 360,
                decoration: BoxDecoration(
                  shape: BoxShape.circle,
                  gradient: RadialGradient(
                    colors: [
                      cs.primaryContainer.withValues(alpha: 0.45),
                      cs.surfaceContainer.withValues(alpha: 0),
                    ],
                  ),
                ),
              ),
            ),
          ),
          Positioned(
            bottom: -140,
            right: -60,
            child: IgnorePointer(
              child: Container(
                width: 420,
                height: 420,
                decoration: BoxDecoration(
                  shape: BoxShape.circle,
                  gradient: RadialGradient(
                    colors: [
                      cs.tertiaryContainer.withValues(alpha: 0.35),
                      cs.surfaceContainer.withValues(alpha: 0),
                    ],
                  ),
                ),
              ),
            ),
          ),
          SafeArea(
            child: Column(
              children: [
                Padding(
                  padding: const EdgeInsets.symmetric(
                    horizontal: 24,
                    vertical: 16,
                  ),
                  child: SizedBox(
                    height: 26,
                    child: Row(
                      mainAxisAlignment: MainAxisAlignment.end,
                      children: [
                        if (pairing != null) ...[
                          SyncBreathDot(
                            active: ctrl.busy || ctrl.syncingPulse,
                            online: ctrl.nodeId != null,
                            tooltip: (ctrl.busy || ctrl.syncingPulse)
                                ? l10n.syncingStatus
                                : (ctrl.nodeId != null
                                    ? l10n.onlineStatus
                                    : l10n.offlineStatus),
                          ),
                          const SizedBox(width: 8),
                          StatusPill(
                            label: isRejected
                                ? l10n.rejected
                                : isConnecting
                                    ? l10n.pairingConnecting
                                    : l10n.awaitingApproval,
                            color: isRejected ? cs.error : cs.primary,
                          ),
                        ],
                      ],
                    ),
                  ),
                ),
                Expanded(
                  child: Center(
                    child: SingleChildScrollView(
                      padding: const EdgeInsets.fromLTRB(20, 0, 20, 32),
                      child: ConstrainedBox(
                        constraints: const BoxConstraints(maxWidth: 420),
                        child: Column(
                          mainAxisSize: MainAxisSize.min,
                          crossAxisAlignment: CrossAxisAlignment.stretch,
                          children: [
                            if (ctrl.hasError) ...[
                              Material(
                                color: cs.errorContainer,
                                borderRadius: BorderRadius.circular(16),
                                child: Padding(
                                  padding: const EdgeInsets.symmetric(
                                    horizontal: 14,
                                    vertical: 10,
                                  ),
                                  child: Row(
                                    children: [
                                      Expanded(
                                        child: Text(
                                          localizeClientError(
                                            l10n,
                                            ctrl.errorCode,
                                            ctrl.errorDetail,
                                          ),
                                          maxLines: 3,
                                          overflow: TextOverflow.ellipsis,
                                          style: TextStyle(
                                            color: cs.onErrorContainer,
                                            fontSize: 13,
                                          ),
                                        ),
                                      ),
                                      IconButton(
                                        onPressed: ctrl.clearError,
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
                              const SizedBox(height: 12),
                            ],
                            Material(
                              color: cs.surface,
                              borderRadius: BorderRadius.circular(28),
                              elevation: 1,
                              shadowColor: cs.shadow.withValues(alpha: 0.12),
                              child: Padding(
                                padding: const EdgeInsets.all(28),
                                child: Column(
                                  mainAxisSize: MainAxisSize.min,
                                  crossAxisAlignment:
                                      CrossAxisAlignment.stretch,
                                  children: [
                                    const Center(
                                      child: BrandLogo(
                                        key: ValueKey('onboarding_brand_logo'),
                                        size: 56,
                                      ),
                                    ),
                                    const SizedBox(height: 14),
                                    Text(
                                      l10n.appTitle,
                                      textAlign: TextAlign.center,
                                      style: theme.textTheme.headlineMedium
                                          ?.copyWith(
                                        color: cs.onSurface,
                                        fontWeight: FontWeight.w700,
                                        letterSpacing: -0.5,
                                      ),
                                    ),
                                    const SizedBox(height: 20),
                                    if (pairing != null) ...[
                                      Container(
                                        padding: const EdgeInsets.symmetric(
                                          horizontal: 14,
                                          vertical: 12,
                                        ),
                                        decoration: BoxDecoration(
                                          color: isRejected
                                              ? cs.errorContainer
                                              : cs.secondaryContainer,
                                          borderRadius:
                                              BorderRadius.circular(14),
                                        ),
                                        child: Row(
                                          children: [
                                            if (isRejected)
                                              Icon(
                                                Icons.block_rounded,
                                                size: 18,
                                                color: cs.onErrorContainer,
                                              )
                                            else
                                              const SyncBreathDot(
                                                active: true,
                                                online: true,
                                              ),
                                            const SizedBox(width: 10),
                                            Expanded(
                                              child: Text(
                                                isRejected
                                                    ? l10n.pairingRejectedStatus
                                                    : isConnecting
                                                        ? l10n.pairingConnecting
                                                        : l10n.awaitingApproval,
                                                style: TextStyle(
                                                  color: isRejected
                                                      ? cs.onErrorContainer
                                                      : cs.onSecondaryContainer,
                                                  fontSize: 13.5,
                                                  fontWeight: FontWeight.w600,
                                                ),
                                              ),
                                            ),
                                          ],
                                        ),
                                      ),
                                      if (!isRejected) ...[
                                        const SizedBox(height: 10),
                                        Container(
                                          padding: const EdgeInsets.all(12),
                                          decoration: BoxDecoration(
                                            color: cs.surfaceContainer,
                                            borderRadius:
                                                BorderRadius.circular(14),
                                          ),
                                          child: VerificationIdBlock(
                                            deviceHex: pairing.deviceHex,
                                            ceremonyHex: pairing.ceremonyHex,
                                            deviceLabel: l10n.deviceIdLabel,
                                            ceremonyLabel: l10n.ceremonyIdLabel,
                                          ),
                                        ),
                                      ],
                                      const SizedBox(height: 14),
                                      Row(
                                        children: [
                                          if (!isRejected) ...[
                                            Expanded(
                                              child: FilledButton.tonalIcon(
                                                style: FilledButton.styleFrom(
                                                  minimumSize:
                                                      const Size.fromHeight(
                                                    48,
                                                  ),
                                                  shape: const StadiumBorder(),
                                                ),
                                                onPressed: ctrl.busy
                                                    ? null
                                                    : ctrl.triggerSync,
                                                icon: const Icon(
                                                  Icons.sync_rounded,
                                                  size: 20,
                                                ),
                                                label: Text(l10n.syncNow),
                                              ),
                                            ),
                                            const SizedBox(width: 10),
                                          ],
                                          Expanded(
                                            child: OutlinedButton.icon(
                                              key: const ValueKey(
                                                'reset_pairing_button',
                                              ),
                                              style: OutlinedButton.styleFrom(
                                                minimumSize:
                                                    const Size.fromHeight(48),
                                                shape: const StadiumBorder(),
                                              ),
                                              onPressed: ctrl.busy
                                                  ? null
                                                  : ctrl.resetEnrolleePairing,
                                              icon: const Icon(
                                                Icons.restart_alt_rounded,
                                                size: 20,
                                              ),
                                              label: Text(l10n.resetPairing),
                                            ),
                                          ),
                                        ],
                                      ),
                                    ] else ...[
                                      Container(
                                        constraints: const BoxConstraints(
                                          minHeight: 44,
                                        ),
                                        padding: const EdgeInsets.all(4),
                                        decoration: ShapeDecoration(
                                          color: cs.surfaceContainerLow,
                                          shape: const StadiumBorder(),
                                        ),
                                        child: TabBar(
                                          key: const ValueKey(
                                            'onboarding_tab_bar',
                                          ),
                                          controller: _tabController,
                                          dividerColor: Colors.transparent,
                                          indicatorSize:
                                              TabBarIndicatorSize.tab,
                                          indicator: ShapeDecoration(
                                            color: cs.secondaryContainer,
                                            shape: const StadiumBorder(),
                                          ),
                                          splashBorderRadius:
                                              BorderRadius.circular(999),
                                          labelColor: cs.onSecondaryContainer,
                                          unselectedLabelColor:
                                              cs.onSurfaceVariant,
                                          labelStyle: const TextStyle(
                                            fontSize: 14,
                                            fontWeight: FontWeight.w600,
                                          ),
                                          unselectedLabelStyle:
                                              const TextStyle(
                                            fontSize: 14,
                                            fontWeight: FontWeight.w500,
                                          ),
                                          tabs: [
                                            Tab(
                                              key: const ValueKey(
                                                'tab_create_identity',
                                              ),
                                              text: l10n.createIdentity,
                                            ),
                                            Tab(
                                              key: const ValueKey(
                                                'tab_pair_device',
                                              ),
                                              text: l10n.pairDevice,
                                            ),
                                          ],
                                        ),
                                      ),
                                      const SizedBox(height: 16),
                                      AnimatedSize(
                                        duration:
                                            const Duration(milliseconds: 240),
                                        curve: Easing.standard,
                                        alignment: Alignment.topCenter,
                                        child: KeyedSubtree(
                                          key: const ValueKey(
                                            'onboarding_tab_view',
                                          ),
                                          child: AnimatedBuilder(
                                            animation: _tabController,
                                            builder: (context, _) {
                                              if (_tabController.index == 0) {
                                                return Padding(
                                                  padding:
                                                      const EdgeInsets.only(
                                                    top: 2,
                                                  ),
                                                  child: FilledButton.icon(
                                                    key: const ValueKey(
                                                      'create_identity_button',
                                                    ),
                                                    style:
                                                        FilledButton.styleFrom(
                                                      minimumSize: const Size
                                                          .fromHeight(48),
                                                      shape:
                                                          const StadiumBorder(),
                                                    ),
                                                    onPressed: ctrl.busy
                                                        ? null
                                                        : _beginCreateIdentity,
                                                    icon: const Icon(
                                                      Icons.key_rounded,
                                                      size: 20,
                                                    ),
                                                    label: Text(
                                                      l10n.createIdentity,
                                                    ),
                                                  ),
                                                );
                                              }
                                              return Padding(
                                                padding: const EdgeInsets.only(
                                                  top: 2,
                                                ),
                                                child: Column(
                                                  mainAxisSize:
                                                      MainAxisSize.min,
                                                  crossAxisAlignment:
                                                      CrossAxisAlignment
                                                          .stretch,
                                                  children: [
                                                    TextField(
                                                      key: const ValueKey(
                                                        'enrollee_bundle_field',
                                                      ),
                                                      controller:
                                                          _bundleController,
                                                      minLines: 2,
                                                      maxLines: 3,
                                                      decoration:
                                                          InputDecoration(
                                                        hintText: l10n
                                                            .pastePairingBundle,
                                                      ),
                                                      style: TextStyle(
                                                        color: cs.onSurface,
                                                        fontSize: 13,
                                                        fontFamily:
                                                            kMonoFontFallback
                                                                .first,
                                                        fontFamilyFallback:
                                                            kMonoFontFallback,
                                                      ),
                                                    ),
                                                    const SizedBox(height: 12),
                                                    FilledButton.icon(
                                                      key: const ValueKey(
                                                        'submit_pair_button',
                                                      ),
                                                      style: FilledButton
                                                          .styleFrom(
                                                        minimumSize:
                                                            const Size
                                                                .fromHeight(48),
                                                        shape:
                                                            const StadiumBorder(),
                                                      ),
                                                      onPressed: (ctrl.busy || !_hasBundleInput)
                                                          ? null
                                                          : _submitPair,
                                                      icon: const Icon(
                                                        Icons.link_rounded,
                                                        size: 20,
                                                      ),
                                                      label: Text(
                                                        l10n.joinOffer,
                                                      ),
                                                    ),
                                                  ],
                                                ),
                                              );
                                            },
                                          ),
                                        ),
                                      ),
                                    ],
                                  ],
                                ),
                              ),
                            ),
                          ],
                        ),
                      ),
                    ),
                  ),
                ),
              ],
            ),
          ),
        ],
      ),
    );
  }
}
