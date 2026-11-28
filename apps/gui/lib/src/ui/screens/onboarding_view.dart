import 'dart:async' show unawaited;
import 'dart:convert' show utf8;
import 'dart:typed_data';

import 'package:file_picker/file_picker.dart';
import 'package:flutter/foundation.dart'
    show TargetPlatform, defaultTargetPlatform, kIsWeb;
import 'package:flutter/material.dart';
import 'package:flutter/services.dart' show TextInput;

import '../../../l10n/app_localizations.dart';
import '../../rust/api/dto.dart';
import '../../state/account_session.dart';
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

sealed class _CardInspectState {
  const _CardInspectState();
}

final class _CardInspectIdle extends _CardInspectState {
  const _CardInspectIdle();
}

final class _CardInspectReady extends _CardInspectState {
  final RecoveryCardPreviewDto preview;

  const _CardInspectReady(this.preview);
}

final class _CardInspectFailed extends _CardInspectState {
  final ClientErrorDto error;

  const _CardInspectFailed(this.error);
}

sealed class _AssistInspectState {
  const _AssistInspectState();
}

final class _AssistInspectIdle extends _AssistInspectState {
  const _AssistInspectIdle();
}

final class _AssistInspectValid extends _AssistInspectState {
  const _AssistInspectValid();
}

final class _AssistInspectFailed extends _AssistInspectState {
  final ClientErrorDto error;

  const _AssistInspectFailed(this.error);
}

class _OnboardingViewState extends State<OnboardingView>
    with SingleTickerProviderStateMixin {
  late final TabController _tabController =
      TabController(length: 3, vsync: this);
  final TextEditingController _bundleController = TextEditingController();
  final TextEditingController _recoveryArmorController =
      TextEditingController();
  final TextEditingController _recoveryPasswordController =
      TextEditingController();
  final TextEditingController _recoveryAssistController =
      TextEditingController();

  bool _hasBundleInput = false;
  String? _pairingPreviewUserHex;
  ({Uint8List bytes, String name})? _pickedCardFile;
  bool _ignoreArmorChange = false;
  bool _obscureRecoveryPassword = true;
  _CardInspectState _cardInspect = const _CardInspectIdle();
  _AssistInspectState _assistInspect = const _AssistInspectIdle();
  int _pairingInspectGen = 0;
  int _cardInspectGen = 0;
  int _assistInspectGen = 0;

  @override
  void initState() {
    super.initState();
    _bundleController.addListener(_onBundleChanged);
    _recoveryArmorController.addListener(_onRecoveryArmorChanged);
    _recoveryPasswordController.addListener(_onRecoverFormChanged);
    _recoveryAssistController.addListener(_onRecoveryAssistChanged);
  }

  void _onBundleChanged() {
    final trimmed = _bundleController.text.trim();
    final nextHas = trimmed.isNotEmpty;
    final gen = ++_pairingInspectGen;
    if (!nextHas) {
      if (_hasBundleInput || _pairingPreviewUserHex != null) {
        setState(() {
          _hasBundleInput = false;
          _pairingPreviewUserHex = null;
        });
      }
      return;
    }
    if (!_hasBundleInput || _pairingPreviewUserHex != null) {
      setState(() {
        _hasBundleInput = true;
        _pairingPreviewUserHex = null;
      });
    }
    unawaited(_inspectPairingBundle(trimmed, gen));
  }

  Future<void> _inspectPairingBundle(String trimmed, int gen) async {
    String? nextUserHex;
    try {
      final preview = await widget.controller.inspectPairingBundle(trimmed);
      nextUserHex = preview.userHex;
    } catch (_) {
      nextUserHex = null;
    }
    if (!mounted || gen != _pairingInspectGen) {
      return;
    }
    if (nextUserHex != _pairingPreviewUserHex) {
      setState(() {
        _pairingPreviewUserHex = nextUserHex;
      });
    }
  }

  void _onRecoverFormChanged() {
    if (mounted) {
      setState(() {});
    }
  }

  void _onRecoveryArmorChanged() {
    if (_ignoreArmorChange) {
      return;
    }
    _pickedCardFile = null;
    final trimmed = _recoveryArmorController.text.trim();
    if (trimmed.isEmpty) {
      ++_cardInspectGen;
      setState(() {
        _cardInspect = const _CardInspectIdle();
      });
      return;
    }
    if (_cardInspect is! _CardInspectIdle) {
      setState(() {
        _cardInspect = const _CardInspectIdle();
      });
    }
    unawaited(_runInspectCard(utf8.encode(trimmed)));
  }

  Future<void> _runInspectCard(List<int> bytes) async {
    final gen = ++_cardInspectGen;
    try {
      final preview = await widget.controller.inspectRecoveryCard(bytes);
      if (!mounted || gen != _cardInspectGen) {
        return;
      }
      setState(() {
        _cardInspect = _CardInspectReady(preview);
      });
    } on ClientErrorDto catch (e) {
      if (!mounted || gen != _cardInspectGen) {
        return;
      }
      setState(() {
        _cardInspect = _CardInspectFailed(e);
      });
    } catch (e) {
      if (!mounted || gen != _cardInspectGen) {
        return;
      }
      setState(() {
        _cardInspect = _CardInspectFailed(
          ClientErrorDto(
            code: ClientErrorCodeDto.invalidInput,
            message: e.toString(),
          ),
        );
      });
    }
  }

  void _onRecoveryAssistChanged() {
    final trimmed = _recoveryAssistController.text.trim();
    final gen = ++_assistInspectGen;
    if (trimmed.isEmpty) {
      setState(() {
        _assistInspect = const _AssistInspectIdle();
      });
      return;
    }
    if (_assistInspect is! _AssistInspectIdle) {
      setState(() {
        _assistInspect = const _AssistInspectIdle();
      });
    }
    unawaited(_inspectRecoveryAssistBundle(trimmed, gen));
  }

  Future<void> _inspectRecoveryAssistBundle(String trimmed, int gen) async {
    try {
      await widget.controller.inspectRecoveryAssistBundle(trimmed);
      if (!mounted || gen != _assistInspectGen) {
        return;
      }
      setState(() {
        _assistInspect = const _AssistInspectValid();
      });
    } on ClientErrorDto catch (e) {
      if (!mounted || gen != _assistInspectGen) {
        return;
      }
      setState(() {
        _assistInspect = _AssistInspectFailed(e);
      });
    } catch (e) {
      if (!mounted || gen != _assistInspectGen) {
        return;
      }
      setState(() {
        _assistInspect = _AssistInspectFailed(
          ClientErrorDto(
            code: ClientErrorCodeDto.invalidInput,
            message: e.toString(),
          ),
        );
      });
    }
  }

  List<int>? get _activeCardInput {
    final picked = _pickedCardFile;
    if (picked != null && picked.bytes.isNotEmpty) {
      return picked.bytes;
    }
    final trimmed = _recoveryArmorController.text.trim();
    if (trimmed.isNotEmpty) {
      return utf8.encode(trimmed);
    }
    return null;
  }

  Future<void> _pickRecoveryCardFile() async {
    final l10n = AppLocalizations.of(context)!;
    final isMobileNative = !kIsWeb &&
        (defaultTargetPlatform == TargetPlatform.android ||
            defaultTargetPlatform == TargetPlatform.iOS);
    final file = await FilePicker.pickFile(
      dialogTitle: l10n.recoveryCardFileTypeLabel,
      type: isMobileNative ? FileType.any : FileType.custom,
      allowedExtensions: isMobileNative ? null : const ['space-card', 'card'],
    );
    if (!mounted || file == null) {
      return;
    }
    final bytes = await file.readAsBytes();
    if (!mounted) {
      return;
    }
    _ignoreArmorChange = true;
    _recoveryArmorController.clear();
    _ignoreArmorChange = false;
    setState(() {
      _pickedCardFile = (bytes: bytes, name: file.name);
      _cardInspect = const _CardInspectIdle();
    });
    unawaited(_runInspectCard(bytes));
  }

  void _clearPickedCardFile() {
    ++_cardInspectGen;
    setState(() {
      _pickedCardFile = null;
      _cardInspect = const _CardInspectIdle();
    });
  }

  @override
  void dispose() {
    _tabController.dispose();
    _bundleController.removeListener(_onBundleChanged);
    _recoveryArmorController.removeListener(_onRecoveryArmorChanged);
    _recoveryPasswordController.removeListener(_onRecoverFormChanged);
    _recoveryAssistController.removeListener(_onRecoveryAssistChanged);
    _bundleController.dispose();
    _recoveryArmorController.dispose();
    _recoveryPasswordController.dispose();
    _recoveryAssistController.dispose();
    super.dispose();
  }

  Future<void> _beginCreateIdentity() async {
    await showRecoveryCardHandoverDialog(
      context,
      widget.controller,
    );
  }

  Future<void> _submitPair() async {
    final raw = _bundleController.text.trim();
    if (raw.isEmpty) {
      return;
    }
    await widget.controller.pairAsEnrollee(raw);
  }

  Future<void> _submitRecover() async {
    final cardInput = _activeCardInput;
    final password = _recoveryPasswordController.text;
    final assist = _recoveryAssistController.text.trim();
    if (cardInput == null ||
        _cardInspect is! _CardInspectReady ||
        password.isEmpty ||
        _assistInspect is! _AssistInspectValid) {
      return;
    }
    final ok = await widget.controller.recoverIdentity(
      cardInput: cardInput,
      password: password,
      assistBundleHex: assist,
    );
    if (!mounted) {
      return;
    }
    if (ok) {
      TextInput.finishAutofillContext();
    }
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final cs = theme.colorScheme;
    final l10n = AppLocalizations.of(context)!;
    final ctrl = widget.controller;
    final pairing = ctrl.enrolleePairing;
    final isRejected = pairing?.phase == EnrolleePairingPhaseDto.rejected;
    final uiScale = MediaQuery.textScalerOf(context).scale(1.0).clamp(1.0, 1.6);
    final isCompactWidth = MediaQuery.sizeOf(context).width < 460;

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
                  child: Center(
                    child: ConstrainedBox(
                      constraints: BoxConstraints(
                        maxWidth: 720 * uiScale,
                        minHeight: 36 * uiScale,
                      ),
                      child: Row(
                        children: [
                          if (ctrl.hasOtherAccounts)
                            FilledButton.tonalIcon(
                              key: const ValueKey(
                                'onboarding_switch_account_button',
                              ),
                              style: FilledButton.styleFrom(
                                minimumSize: const Size(0, 36),
                                padding: const EdgeInsets.symmetric(
                                  horizontal: 14,
                                ),
                              ),
                              onPressed: () => unawaited(
                                showAccountSwitcherModal(context, ctrl),
                              ),
                              icon: const Icon(
                                Icons.switch_account_rounded,
                                size: 18,
                              ),
                              label: Text(l10n.switchAccount),
                            ),
                          const Spacer(),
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
                                  : l10n.awaitingApproval,
                              color: isRejected ? cs.error : cs.primary,
                            ),
                          ],
                        ],
                      ),
                    ),
                  ),
                ),
                Expanded(
                  child: Center(
                    child: SingleChildScrollView(
                      padding: const EdgeInsets.fromLTRB(20, 0, 20, 32),
                      child: ConstrainedBox(
                        constraints: BoxConstraints(maxWidth: 480 * uiScale),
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
                                padding: EdgeInsets.symmetric(
                                  horizontal: isCompactWidth ? 20 : 28,
                                  vertical: 28,
                                ),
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
                                          labelStyle: TextStyle(
                                            fontSize: isCompactWidth ? 13 : 14,
                                            fontWeight: FontWeight.w600,
                                          ),
                                          unselectedLabelStyle:
                                              TextStyle(
                                            fontSize: isCompactWidth ? 13 : 14,
                                            fontWeight: FontWeight.w500,
                                          ),
                                          labelPadding:
                                              const EdgeInsets.symmetric(
                                            horizontal: 4,
                                          ),
                                          tabs: [
                                            Tab(
                                              key: const ValueKey(
                                                'tab_create_identity',
                                              ),
                                              child: FittedBox(
                                                fit: BoxFit.scaleDown,
                                                child: Text(
                                                  l10n.createIdentity,
                                                  maxLines: 1,
                                                ),
                                              ),
                                            ),
                                            Tab(
                                              key: const ValueKey(
                                                'tab_pair_device',
                                              ),
                                              child: FittedBox(
                                                fit: BoxFit.scaleDown,
                                                child: Text(
                                                  l10n.pairDevice,
                                                  maxLines: 1,
                                                ),
                                              ),
                                            ),
                                            Tab(
                                              key: const ValueKey(
                                                'tab_recover_identity',
                                              ),
                                              child: FittedBox(
                                                fit: BoxFit.scaleDown,
                                                child: Text(
                                                  l10n.recoverIdentity,
                                                  maxLines: 1,
                                                ),
                                              ),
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
                                                    top: 4,
                                                  ),
                                                  child: Column(
                                                    mainAxisSize:
                                                        MainAxisSize.min,
                                                    crossAxisAlignment:
                                                        CrossAxisAlignment
                                                            .stretch,
                                                    children: [
                                                      Text(
                                                        l10n.onboardingCreateIdentityHint,
                                                        textAlign:
                                                            TextAlign.center,
                                                        style: TextStyle(
                                                          color: cs
                                                              .onSurfaceVariant,
                                                          fontSize: 13,
                                                          height: 1.45,
                                                        ),
                                                      ),
                                                      const SizedBox(
                                                        height: 14,
                                                      ),
                                                      FilledButton.icon(
                                                        key: const ValueKey(
                                                          'create_identity_button',
                                                        ),
                                                        style: FilledButton
                                                            .styleFrom(
                                                          minimumSize:
                                                              const Size
                                                                  .fromHeight(
                                                            48,
                                                          ),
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
                                                    ],
                                                  ),
                                                );
                                              }
                                              if (_tabController.index == 1) {
                                                final pairDup =
                                                    _pairingPreviewUserHex !=
                                                            null
                                                        ? ctrl
                                                            .findOtherAccountByUserHex(
                                                            _pairingPreviewUserHex!,
                                                          )
                                                        : null;
                                                return Padding(
                                                  padding:
                                                      const EdgeInsets.only(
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
                                                      if (pairDup != null) ...[
                                                        const SizedBox(
                                                          height: 10,
                                                        ),
                                                        _buildDuplicateNotice(
                                                          context,
                                                          ctrl,
                                                          pairDup,
                                                          const ValueKey(
                                                            'duplicate_pairing_notice',
                                                          ),
                                                        ),
                                                      ],
                                                      const SizedBox(
                                                        height: 12,
                                                      ),
                                                      FilledButton.icon(
                                                        key: const ValueKey(
                                                          'submit_pair_button',
                                                        ),
                                                        style: FilledButton
                                                            .styleFrom(
                                                          minimumSize:
                                                              const Size
                                                                  .fromHeight(
                                                            48,
                                                          ),
                                                          shape:
                                                              const StadiumBorder(),
                                                        ),
                                                        onPressed: (ctrl.busy ||
                                                                !_hasBundleInput ||
                                                                pairDup != null)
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
                                              }
                                              final cardPreview =
                                                  switch (_cardInspect) {
                                                    _CardInspectReady(
                                                      :final preview,
                                                    ) =>
                                                      preview,
                                                    _ => null,
                                                  };
                                              final recoverDup = cardPreview !=
                                                      null
                                                  ? ctrl
                                                      .findOtherAccountByUserHex(
                                                      cardPreview.userHex,
                                                    )
                                                  : null;
                                              final canRecover = !ctrl.busy &&
                                                  cardPreview != null &&
                                                  recoverDup == null &&
                                                  _activeCardInput != null &&
                                                  _recoveryPasswordController
                                                      .text.isNotEmpty &&
                                                  _assistInspect
                                                      is _AssistInspectValid;
                                              final cardErrorText =
                                                  switch (_cardInspect) {
                                                    _CardInspectFailed(
                                                      :final error,
                                                    ) =>
                                                      localizeClientError(
                                                        l10n,
                                                        error.code,
                                                        error.message,
                                                      ),
                                                    _ => null,
                                                  };
                                              final assistErrorText =
                                                  switch (_assistInspect) {
                                                    _AssistInspectFailed(
                                                      :final error,
                                                    ) =>
                                                      localizeClientError(
                                                        l10n,
                                                        error.code,
                                                        error.message,
                                                      ),
                                                    _ => null,
                                                  };
                                              final pickedCard =
                                                  _pickedCardFile;
                                              return Padding(
                                                padding: const EdgeInsets.only(
                                                  top: 2,
                                                ),
                                                child: AutofillGroup(
                                                  child: Column(
                                                    mainAxisSize:
                                                        MainAxisSize.min,
                                                    crossAxisAlignment:
                                                        CrossAxisAlignment
                                                            .stretch,
                                                    children: [
                                                      Wrap(
                                                        spacing: 8,
                                                        runSpacing: 8,
                                                        crossAxisAlignment:
                                                            WrapCrossAlignment
                                                                .center,
                                                        children: [
                                                          OutlinedButton.icon(
                                                            key: const ValueKey(
                                                              'pick_recovery_card_file_button',
                                                            ),
                                                            onPressed: ctrl.busy
                                                                ? null
                                                                : _pickRecoveryCardFile,
                                                            icon: const Icon(
                                                              Icons
                                                                  .upload_file_rounded,
                                                              size: 18,
                                                            ),
                                                            label: Text(
                                                              l10n.chooseRecoveryCardFile,
                                                            ),
                                                          ),
                                                          if (pickedCard !=
                                                              null)
                                                            InputChip(
                                                              label: Text(
                                                                l10n.recoveryCardLoaded(
                                                                  pickedCard
                                                                      .name,
                                                                ),
                                                              ),
                                                              onDeleted:
                                                                  ctrl.busy
                                                                      ? null
                                                                      : _clearPickedCardFile,
                                                            ),
                                                        ],
                                                      ),
                                                      const SizedBox(
                                                        height: 10,
                                                      ),
                                                      TextField(
                                                        key: const ValueKey(
                                                          'recovery_card_armor_field',
                                                        ),
                                                        controller:
                                                            _recoveryArmorController,
                                                        enabled: !ctrl.busy,
                                                        minLines: 1,
                                                        maxLines: 3,
                                                        decoration:
                                                            InputDecoration(
                                                          labelText: l10n
                                                              .pasteRecoveryCardText,
                                                          errorText:
                                                              cardErrorText,
                                                          contentPadding:
                                                              const EdgeInsets
                                                                  .symmetric(
                                                            horizontal: 16,
                                                            vertical: 14,
                                                          ),
                                                        ),
                                                        style: TextStyle(
                                                          color: cs.onSurface,
                                                          fontSize: 14,
                                                          height: 1.35,
                                                          fontFamily:
                                                              kMonoFontFallback
                                                                  .first,
                                                          fontFamilyFallback:
                                                              kMonoFontFallback,
                                                        ),
                                                      ),
                                                      if (cardPreview !=
                                                          null) ...[
                                                        const SizedBox(
                                                          height: 10,
                                                        ),
                                                        Container(
                                                          padding:
                                                              const EdgeInsets
                                                                  .symmetric(
                                                            horizontal: 12,
                                                            vertical: 10,
                                                          ),
                                                          decoration:
                                                              BoxDecoration(
                                                            color: cs
                                                                .surfaceContainer,
                                                            borderRadius:
                                                                BorderRadius
                                                                    .circular(
                                                              12,
                                                            ),
                                                          ),
                                                          child: Column(
                                                            crossAxisAlignment:
                                                                CrossAxisAlignment
                                                                    .start,
                                                            mainAxisSize:
                                                                MainAxisSize
                                                                    .min,
                                                            children: [
                                                              Text(
                                                                l10n.recoveryCardUserId,
                                                                style:
                                                                    TextStyle(
                                                                  color: cs
                                                                      .onSurfaceVariant,
                                                                  fontSize: 11,
                                                                  fontWeight:
                                                                      FontWeight
                                                                          .w600,
                                                                ),
                                                              ),
                                                              const SizedBox(
                                                                height: 2,
                                                              ),
                                                              SelectableText(
                                                                formatShortHex(
                                                                  cardPreview
                                                                      .userHex,
                                                                  head: 8,
                                                                  tail: 8,
                                                                ),
                                                                style:
                                                                    TextStyle(
                                                                  color: cs
                                                                      .onSurface,
                                                                  fontSize: 12,
                                                                  fontWeight:
                                                                      FontWeight
                                                                          .w600,
                                                                  fontFamily:
                                                                      kMonoFontFallback
                                                                          .first,
                                                                  fontFamilyFallback:
                                                                      kMonoFontFallback,
                                                                ),
                                                              ),
                                                              if (cardPreview
                                                                          .hint !=
                                                                      null &&
                                                                  cardPreview
                                                                      .hint!
                                                                      .isNotEmpty) ...[
                                                                const SizedBox(
                                                                  height: 4,
                                                                ),
                                                                Text(
                                                                  l10n.recoveryHintDisplay(
                                                                    cardPreview
                                                                        .hint!,
                                                                  ),
                                                                  style:
                                                                      TextStyle(
                                                                    color: cs
                                                                        .onSurfaceVariant,
                                                                    fontSize:
                                                                        12.5,
                                                                  ),
                                                                ),
                                                              ],
                                                            ],
                                                          ),
                                                        ),
                                                      ],
                                                      const SizedBox(
                                                        height: 12,
                                                      ),
                                                      TextField(
                                                        key: const ValueKey(
                                                          'recovery_password_field',
                                                        ),
                                                        controller:
                                                            _recoveryPasswordController,
                                                        enabled: !ctrl.busy,
                                                        obscureText:
                                                            _obscureRecoveryPassword,
                                                        autofillHints: const [
                                                          AutofillHints
                                                              .password,
                                                        ],
                                                        style: TextStyle(
                                                          color: cs.onSurface,
                                                          fontSize: 14,
                                                          height: 1.35,
                                                        ),
                                                        decoration:
                                                            InputDecoration(
                                                          labelText: l10n
                                                              .recoveryPasswordLabel,
                                                          contentPadding:
                                                              const EdgeInsets
                                                                  .symmetric(
                                                            horizontal: 16,
                                                            vertical: 14,
                                                          ),
                                                          suffixIconConstraints:
                                                              const BoxConstraints(
                                                            minWidth: 44,
                                                            maxHeight: 40,
                                                          ),
                                                          suffixIcon:
                                                              IconButton(
                                                            tooltip:
                                                                _obscureRecoveryPassword
                                                                    ? l10n.showPasswordTooltip
                                                                    : l10n.hidePasswordTooltip,
                                                            onPressed: () =>
                                                                setState(
                                                              () => _obscureRecoveryPassword =
                                                                  !_obscureRecoveryPassword,
                                                            ),
                                                            icon: Icon(
                                                              _obscureRecoveryPassword
                                                                  ? Icons
                                                                      .visibility_outlined
                                                                  : Icons
                                                                      .visibility_off_outlined,
                                                            ),
                                                          ),
                                                        ),
                                                      ),
                                                      const SizedBox(
                                                        height: 12,
                                                      ),
                                                      TextField(
                                                        key: const ValueKey(
                                                          'recovery_assist_bundle_field',
                                                        ),
                                                        controller:
                                                            _recoveryAssistController,
                                                        enabled: !ctrl.busy,
                                                        minLines: 1,
                                                        maxLines: 3,
                                                        decoration:
                                                            InputDecoration(
                                                          labelText: l10n
                                                              .recoveryAssistCodeLabel,
                                                          hintText: l10n
                                                              .pasteRecoveryAssistBundle,
                                                          hintMaxLines: 1,
                                                          contentPadding:
                                                              const EdgeInsets
                                                                  .symmetric(
                                                            horizontal: 16,
                                                            vertical: 14,
                                                          ),
                                                          helperText:
                                                              assistErrorText ==
                                                                      null
                                                                  ? l10n
                                                                      .recoveryAssistHint
                                                                  : null,
                                                          errorText:
                                                              assistErrorText,
                                                        ),
                                                        style: TextStyle(
                                                          color: cs.onSurface,
                                                          fontSize: 14,
                                                          height: 1.35,
                                                          fontFamily:
                                                              kMonoFontFallback
                                                                  .first,
                                                          fontFamilyFallback:
                                                              kMonoFontFallback,
                                                        ),
                                                      ),
                                                      const SizedBox(
                                                        height: 14,
                                                      ),
                                                      if (recoverDup != null) ...[
                                                        _buildDuplicateNotice(
                                                          context,
                                                          ctrl,
                                                          recoverDup,
                                                          const ValueKey(
                                                            'duplicate_recovery_notice',
                                                          ),
                                                        ),
                                                        const SizedBox(
                                                          height: 12,
                                                        ),
                                                      ],
                                                      FilledButton.icon(
                                                        key: const ValueKey(
                                                          'submit_recovery_button',
                                                        ),
                                                        style: FilledButton
                                                            .styleFrom(
                                                          minimumSize:
                                                              const Size
                                                                  .fromHeight(
                                                            48,
                                                          ),
                                                          shape:
                                                              const StadiumBorder(),
                                                        ),
                                                        onPressed: canRecover
                                                            ? _submitRecover
                                                            : null,
                                                        icon: const Icon(
                                                          Icons
                                                              .restore_rounded,
                                                          size: 20,
                                                        ),
                                                        label: Text(
                                                          ctrl.busy
                                                              ? l10n
                                                                  .recoveringIdentity
                                                              : l10n
                                                                  .recoverIdentityAction,
                                                        ),
                                                      ),
                                                    ],
                                                  ),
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

  Widget _buildDuplicateNotice(
    BuildContext context,
    WorkspaceController ctrl,
    AccountSession dup,
    Key key,
  ) {
    final cs = Theme.of(context).colorScheme;
    final l10n = AppLocalizations.of(context)!;
    final accountLabel = dup.label ??
        (dup.effectiveUserHex != null
            ? shortHex(dup.effectiveUserHex!)
            : dup.accountId);
    return Material(
      key: key,
      color: cs.errorContainer,
      borderRadius: BorderRadius.circular(14),
      child: Padding(
        padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          mainAxisSize: MainAxisSize.min,
          children: [
            Row(
              children: [
                Icon(
                  Icons.info_outline_rounded,
                  size: 18,
                  color: cs.onErrorContainer,
                ),
                const SizedBox(width: 8),
                Expanded(
                  child: Text(
                    '${l10n.duplicateIdentityNotice} ($accountLabel)',
                    style: TextStyle(
                      color: cs.onErrorContainer,
                      fontSize: 12.5,
                      fontWeight: FontWeight.w600,
                    ),
                  ),
                ),
              ],
            ),
            const SizedBox(height: 8),
            Align(
              alignment: Alignment.centerRight,
              child: FilledButton.tonal(
                key: const ValueKey('switch_duplicate_account_button'),
                onPressed: ctrl.busy
                    ? null
                    : () => unawaited(ctrl.switchAccount(dup.accountId)),
                child: Text(l10n.switchToExistingAccount),
              ),
            ),
          ],
        ),
      ),
    );
  }
}
