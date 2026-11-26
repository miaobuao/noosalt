import 'dart:async';
import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_svg/flutter_svg.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:gui/l10n/app_localizations.dart';
import 'package:gui/main.dart';
import 'package:gui/src/bridge/gateway.dart';
import 'package:gui/src/rust/api/dto.dart';
import 'package:gui/src/state/workspace_controller.dart';
import 'package:gui/src/ui/screens/desktop_surface.dart';
import 'package:gui/src/ui/widgets/workspace_primitives.dart';

class _AccountFixture {
  final String accountId;
  final BigInt nodeId;
  String? label;
  String? userHex;
  String? deviceHex;
  List<SpaceSummaryDto> spaces;
  List<ApproverPairingDto> pairings;
  List<DeviceInfoDto> devices;
  final StreamController<WatchBatchDto> _watchController =
      StreamController<WatchBatchDto>.broadcast();

  Stream<WatchBatchDto> get watchStream => _watchController.stream;

  void emitWatch(WatchBatchDto batch) {
    if (!_watchController.isClosed) {
      _watchController.add(batch);
    }
  }

  Future<void> dispose() async {
    if (!_watchController.isClosed) {
      await _watchController.close();
    }
  }

  _AccountFixture({
    required this.accountId,
    required this.nodeId,
    this.label,
    this.userHex,
    this.deviceHex,
    this.spaces = const [],
    this.pairings = const [],
    this.devices = const [],
  });

  AccountSessionDto toDto() => AccountSessionDto(
        accountId: accountId,
        label: label,
        identity: (userHex != null && deviceHex != null)
            ? AccountIdentityDto(userHex: userHex!, deviceHex: deviceHex!)
            : null,
        nodeState: AccountNodeStateKindDto.open,
        nodeId: nodeId,
        createdAtMs: BigInt.one,
      );
}

class _MultiAccountFakeGateway implements ClientGateway {
  final List<_AccountFixture> accounts;
  String activeAccountId;
  int _nextSlotSeq = 3;
  BigInt _nextPid = BigInt.from(100);
  int triggerSyncCount = 0;
  final List<(BigInt nodeId, BigInt pid)> killedProcs = [];
  final List<(String accountId, String? label)> renameCalls = [];
  final List<(String spaceHex, String fileName, List<int> bytes)>
      setSpaceIconCalls = [];
  final List<String> clearSpaceIconCalls = [];
  ClientPreferencesDto preferences = const ClientPreferencesDto(
    themeMode: ClientThemeModeDto.system,
    locale: ClientLocaleDto.system,
  );
  final List<ClientPreferencesDto> preferenceUpdates = [];
  final Map<String, String> pairingBundleUserMap;
  final Map<String, String> recoveryCardUserMap;

  _MultiAccountFakeGateway({
    required this.accounts,
    required this.activeAccountId,
    this.pairingBundleUserMap = const {},
    this.recoveryCardUserMap = const {},
  });

  _AccountFixture _byAccountId(String id) =>
      accounts.firstWhere((a) => a.accountId == id);

  _AccountFixture _byNodeId(BigInt nodeId) =>
      accounts.firstWhere((a) => a.nodeId == nodeId);

  @override
  Future<AccountsWorkspaceDto> openAccountsWorkspace({
    required String rootDir,
    String? keyFile,
    String? bindAddr,
    required bool noRelay,
  }) async {
    return AccountsWorkspaceDto(
      rootDir: rootDir,
      activeAccountId: activeAccountId,
      accounts: [for (final a in accounts) a.toDto()],
      preferences: preferences,
    );
  }

  @override
  Future<AccountSessionDto> createAccountSlot({
    required String rootDir,
    String? keyFile,
    String? bindAddr,
    required bool noRelay,
    String? label,
  }) async {
    final idx = _nextSlotSeq++;
    final hexTail = idx.toRadixString(16).padLeft(2, '0');
    final acct = _AccountFixture(
      accountId: '000000000000000000000000000000$hexTail',
      nodeId: BigInt.from(idx),
      label: label,
    );
    accounts.add(acct);
    return acct.toDto();
  }

  @override
  Future<AccountSessionDto> reopenAccount({
    required String rootDir,
    required String accountId,
    String? keyFile,
    String? bindAddr,
    required bool noRelay,
  }) async =>
      _byAccountId(accountId).toDto();

  @override
  Future<String> setActiveAccount({
    required String rootDir,
    required String accountId,
  }) async {
    activeAccountId = accountId;
    return accountId;
  }

  @override
  Future<String?> renameAccount({
    required String rootDir,
    required String accountId,
    String? label,
  }) async {
    final normalized =
        (label == null || label.trim().isEmpty) ? null : label.trim();
    renameCalls.add((accountId, normalized));
    _byAccountId(accountId).label = normalized;
    return normalized;
  }

  @override
  Future<AccountsWorkspaceDto> removeAccount({
    required String rootDir,
    required String accountId,
    String? keyFile,
    String? bindAddr,
    required bool noRelay,
  }) async {
    final idx = accounts.indexWhere((a) => a.accountId == accountId);
    if (idx != -1) {
      final removed = accounts.removeAt(idx);
      unawaited(removed.dispose());
    }
    if (accounts.isEmpty) {
      final idx = _nextSlotSeq++;
      final hexTail = idx.toRadixString(16).padLeft(2, '0');
      accounts.add(
        _AccountFixture(
          accountId: '000000000000000000000000000000$hexTail',
          nodeId: BigInt.from(idx),
        ),
      );
      activeAccountId = accounts.first.accountId;
    } else if (activeAccountId == accountId) {
      activeAccountId = accounts.first.accountId;
    }
    return AccountsWorkspaceDto(
      rootDir: rootDir,
      activeAccountId: activeAccountId,
      accounts: [for (final a in accounts) a.toDto()],
      preferences: preferences,
    );
  }

  @override
  Future<void> closeAccountsWorkspace({required String rootDir}) async {
    for (final acct in accounts) {
      await acct.dispose();
    }
  }

  @override
  Future<ClientPreferencesDto> updateClientPreferences({
    required String rootDir,
    required ClientPreferencesDto preferences,
  }) async {
    this.preferences = preferences;
    preferenceUpdates.add(preferences);
    return preferences;
  }

  @override
  Future<BundlePreviewDto> inspectPairingBundle({
    required String bundleHex,
  }) async {
    final u = pairingBundleUserMap[bundleHex];
    if (u == null) {
      throw const ClientErrorDto(
        code: ClientErrorCodeDto.invalidInput,
        message: 'unknown bundle',
      );
    }
    return BundlePreviewDto(
      kind: BundleKindDto.pairing,
      idHex: 'ceremony_preview',
      userHex: u,
      addrs: const ['127.0.0.1:4433'],
    );
  }

  @override
  Future<RecoveryCardPreviewDto> inspectRecoveryCard({
    required List<int> cardInput,
  }) async {
    final text = utf8.decode(cardInput).trim();
    final u = recoveryCardUserMap[text];
    if (u == null) {
      throw const ClientErrorDto(
        code: ClientErrorCodeDto.invalidInput,
        message: 'unknown card',
      );
    }
    return RecoveryCardPreviewDto(
      cardType: 'password-v1',
      userHex: u,
      hint: 'hint',
    );
  }

  @override
  Future<BundlePreviewDto> inspectRecoveryAssistBundle({
    required String bundleHex,
  }) async =>
      const BundlePreviewDto(
        kind: BundleKindDto.recoveryAssist,
        idHex: 'ep_assist',
        userHex: null,
        addrs: ['127.0.0.1:4433'],
      );

  @override
  Future<NodeStatusDto> nodeStatus({required BigInt nodeId}) async {
    final a = _byNodeId(nodeId);
    return NodeStatusDto(
      nodeId: nodeId,
      storeHex: 'store_${nodeId.toInt()}',
      identityState: a.userHex != null
          ? NodeIdentityStateDto.unlocked
          : NodeIdentityStateDto.uninitialized,
      userHex: a.userHex,
      deviceHex: a.deviceHex,
      endpointHex: 'ep_${nodeId.toInt()}',
      addrs: const ['127.0.0.1:4433'],
    );
  }

  @override
  Future<EnrolleePairingDto?> enrolleePairingStatus({
    required BigInt nodeId,
  }) async =>
      null;

  @override
  Future<List<SpaceSummaryDto>> listSpaces({required BigInt nodeId}) async =>
      List<SpaceSummaryDto>.of(_byNodeId(nodeId).spaces);

  @override
  Future<List<ApproverPairingDto>> listPairings({
    required BigInt nodeId,
  }) async =>
      List<ApproverPairingDto>.of(_byNodeId(nodeId).pairings);

  @override
  Future<List<DeviceInfoDto>> listDevices({required BigInt nodeId}) async =>
      List<DeviceInfoDto>.of(_byNodeId(nodeId).devices);

  @override
  Future<List<PendingInvitationDto>> listPendingInvitations({
    required BigInt nodeId,
  }) async =>
      const [];

  @override
  Future<List<DomainSyncProgressDto>> listDomainSyncProgress({
    required BigInt nodeId,
  }) async =>
      const [];

  @override
  Future<BigInt> latestCursor({required BigInt nodeId}) async => BigInt.zero;

  @override
  Stream<WatchBatchDto> watchEvents({
    required BigInt nodeId,
    required BigInt cursor,
  }) =>
      _byNodeId(nodeId).watchStream;

  @override
  Future<LaunchedProcessDto> procSpawnDesktop({
    required BigInt nodeId,
    required String spaceHex,
    required TargetKindDto target,
  }) async {
    final pid = _nextPid;
    _nextPid = _nextPid + BigInt.one;
    return LaunchedProcessDto(
      pid: pid,
      ppid: null,
      kind: ProcessKindDto.gui,
      appId: 'com.noosalt.desktop',
      name: 'Desktop',
      scope: DomainKindDto.space,
      uiKit: true,
      launchType: LaunchTypeDto.singleton,
      builtIn: true,
      treeHashHex: 'tree_1',
      entryPath: '/sys/apps/com.noosalt.desktop/index.html',
      entryHtml: '',
      appFiles: const [],
      mounts: const [],
      capabilities: const ['com.noosalt.wm@1'],
      httpHosts: const [],
    );
  }

  @override
  Future<List<BigInt>> procKill({
    required BigInt nodeId,
    required BigInt pid,
  }) async {
    killedProcs.add((nodeId, pid));
    return [pid];
  }

  @override
  Future<List<PackageSummaryDto>> pkgListInstalled({
    required BigInt nodeId,
    required BigInt pid,
  }) async =>
      const [];

  @override
  Future<List<ProcessSummaryDto>> procList({
    required BigInt nodeId,
    required BigInt pid,
  }) async =>
      const [];

  @override
  Future<List<VfsDirEntryDto>> vfsReaddir({
    required BigInt nodeId,
    required BigInt pid,
    required String path,
    bool shellScoped = false,
  }) async =>
      const [];

  @override
  Future<List<PackageSummaryDto>> pkgListCatalog({
    required BigInt nodeId,
    required BigInt pid,
  }) async =>
      const [];

  @override
  Future<List<BindingEntryDto>> bindingsList({
    required BigInt nodeId,
    required BigInt pid,
  }) async =>
      const [];

  @override
  Future<Uint8List> readSysAsset({required String path}) async => Uint8List(0);

  @override
  Future<void> triggerSync({required BigInt nodeId}) async {
    triggerSyncCount++;
  }

  @override
  Future<SpaceSummaryDto> setSpaceIcon({
    required BigInt nodeId,
    required String spaceHex,
    required String fileName,
    required List<int> bytes,
  }) async {
    setSpaceIconCalls.add((spaceHex, fileName, List<int>.of(bytes)));
    final acct = _byNodeId(nodeId);
    final idx = acct.spaces.indexWhere((s) => s.spaceHex == spaceHex);
    if (idx == -1) {
      throw const ClientErrorDto(
        code: ClientErrorCodeDto.notFound,
        message: 'space not found',
      );
    }
    final cur = acct.spaces[idx];
    if (cur.role != MemberRoleDto.owner && cur.role != MemberRoleDto.manager) {
      throw const ClientErrorDto(
        code: ClientErrorCodeDto.permissionDenied,
        message: 'requires Owner or Manager',
      );
    }
    final mime = fileName.toLowerCase().endsWith('.svg')
        ? 'image/svg+xml'
        : 'image/png';
    final updated = SpaceSummaryDto(
      spaceHex: cur.spaceHex,
      domainHex: cur.domainHex,
      rootResourceHex: cur.rootResourceHex,
      name: cur.name,
      ownerHex: cur.ownerHex,
      role: cur.role,
      memberCount: cur.memberCount,
      cryptoReady: cur.cryptoReady,
      isPersonal: cur.isPersonal,
      iconDataUrl: 'data:$mime;base64,${base64Encode(bytes)}',
    );
    acct.spaces = [
      for (var i = 0; i < acct.spaces.length; i++)
        if (i == idx) updated else acct.spaces[i],
    ];
    return updated;
  }

  @override
  Future<SpaceSummaryDto> clearSpaceIcon({
    required BigInt nodeId,
    required String spaceHex,
  }) async {
    clearSpaceIconCalls.add(spaceHex);
    final acct = _byNodeId(nodeId);
    final idx = acct.spaces.indexWhere((s) => s.spaceHex == spaceHex);
    final cur = acct.spaces[idx];
    final updated = SpaceSummaryDto(
      spaceHex: cur.spaceHex,
      domainHex: cur.domainHex,
      rootResourceHex: cur.rootResourceHex,
      name: cur.name,
      ownerHex: cur.ownerHex,
      role: cur.role,
      memberCount: cur.memberCount,
      cryptoReady: cur.cryptoReady,
      isPersonal: cur.isPersonal,
      iconDataUrl: null,
    );
    acct.spaces = [
      for (var i = 0; i < acct.spaces.length; i++)
        if (i == idx) updated else acct.spaces[i],
    ];
    return updated;
  }

  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}

void main() {
  const userAHex =
      'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
  const userBHex =
      'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb';
  const sharedSpaceHex = 'space_shared_001';

  _AccountFixture makeAccountA({List<ApproverPairingDto> pairings = const []}) =>
      _AccountFixture(
        accountId: '01010101010101010101010101010101',
        nodeId: BigInt.one,
        label: 'Work',
        userHex: userAHex,
        deviceHex: 'dev_a',
        spaces: [
          SpaceSummaryDto(
            spaceHex: sharedSpaceHex,
            domainHex: 'dom_a',
            rootResourceHex: 'root_a',
            name: 'Space A',
            ownerHex: userAHex,
            role: MemberRoleDto.owner,
            memberCount: BigInt.one,
            cryptoReady: true,
            isPersonal: false,
          ),
        ],
        pairings: pairings,
        devices: const [
          DeviceInfoDto(
            deviceHex: 'dev_a',
            endpointHex: 'ep_a',
            isLocal: true,
            status: DeviceStatusDto.managementHost,
          ),
        ],
      );

  _AccountFixture makeAccountB({List<ApproverPairingDto> pairings = const []}) =>
      _AccountFixture(
        accountId: '02020202020202020202020202020202',
        nodeId: BigInt.two,
        label: 'Personal',
        userHex: userBHex,
        deviceHex: 'dev_b',
        spaces: [
          SpaceSummaryDto(
            spaceHex: sharedSpaceHex,
            domainHex: 'dom_b',
            rootResourceHex: 'root_b',
            name: 'Space B',
            ownerHex: userBHex,
            role: MemberRoleDto.owner,
            memberCount: BigInt.one,
            cryptoReady: true,
            isPersonal: false,
          ),
        ],
        pairings: pairings,
        devices: const [
          DeviceInfoDto(
            deviceHex: 'dev_b',
            endpointHex: 'ep_b',
            isLocal: true,
            status: DeviceStatusDto.active,
          ),
          DeviceInfoDto(
            deviceHex: 'dev_b2',
            endpointHex: 'ep_b2',
            isLocal: false,
            status: DeviceStatusDto.managementHost,
          ),
        ],
      );

  testWidgets(
    'switches accounts, shows background pairing badge, warns on duplicate identity, renames, removes with warnings & resets last slot',
    (tester) async {
      tester.view.physicalSize = const Size(1280, 800);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      String? clipboardText;
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(SystemChannels.platform, (call) async {
        if (call.method == 'Clipboard.setData') {
          clipboardText = (call.arguments as Map)['text'] as String?;
        }
        return null;
      });
      addTearDown(() {
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockMethodCallHandler(SystemChannels.platform, null);
      });

      final acctA = makeAccountA();
      final acctB = makeAccountB();
      final gateway = _MultiAccountFakeGateway(
        accounts: [acctA, acctB],
        activeAccountId: acctA.accountId,
        pairingBundleUserMap: const {'bundle_dup_a': userAHex},
        recoveryCardUserMap: const {'card_dup_b': userBHex},
      );
      final controller = WorkspaceController(
        gateway: gateway,
        dataDir: '/tmp/noosalt-multi-ui-test',
        localeOverride: const Locale('en'),
      );
      addTearDown(controller.dispose);
      await controller.bootstrap();

      await tester.pumpWidget(ClientGuiApp(controller: controller));
      await tester.pumpAndSettle();

      // Initially Account A active -> Space A visible, desktop proc spawned on node 1.
      expect(controller.activeAccountId, acctA.accountId);
      expect(controller.spaces.single.name, 'Space A');
      expect(controller.otherAccountsPendingPairingsCount, 0);

      // Collapsed desktop rail puts the account switcher in the top-left header
      // instead of the BrandLogo and renders SpaceAvatar without standalone key chip.
      expect(find.byKey(const ValueKey('sidebar_brand_logo')), findsNothing);
      expect(
        find.byKey(const ValueKey('desktop_identity_key_chip')),
        findsNothing,
      );
      expect(find.byType(SpaceAvatar), findsWidgets);
      final railSwitcherFinder = find.byKey(
        const ValueKey('account_switcher_rail_button'),
      );
      expect(railSwitcherFinder, findsOneWidget);
      expect(tester.getTopLeft(railSwitcherFinder).dy, lessThan(100));

      // Expanding the sidebar keeps the profile switcher in the top-left header
      // with alias + short identity hex underneath and no standalone bottom key chip.
      await tester.tap(find.byKey(const ValueKey('desktop_sidebar_toggle')));
      await tester.pumpAndSettle();
      expect(find.byKey(const ValueKey('sidebar_brand_logo')), findsNothing);
      expect(
        find.byKey(const ValueKey('desktop_identity_key_chip')),
        findsNothing,
      );
      final expandedSwitcherFinder = find.byKey(
        const ValueKey('account_switcher_button'),
      );
      expect(expandedSwitcherFinder, findsOneWidget);
      expect(tester.getTopLeft(expandedSwitcherFinder).dy, lessThan(100));
      expect(
        find.descendant(
          of: expandedSwitcherFinder,
          matching: find.text('Work'),
        ),
        findsOneWidget,
      );
      expect(
        find.descendant(
          of: expandedSwitcherFinder,
          matching: find.text('aaaaaa…aaaaaa'),
        ),
        findsOneWidget,
      );
      await tester.tap(find.byKey(const ValueKey('desktop_sidebar_toggle')));
      await tester.pumpAndSettle();

      // Background Account B receives a pairing update event while A is active.
      acctB.pairings = const [
        ApproverPairingDto(
          ceremonyHex: 'cer_bg_1',
          phase: ApproverPairingPhaseDto.verified,
          candidate: PairingCandidateDto(
            userHex: userBHex,
            deviceHex: 'dev_new',
          ),
        ),
      ];
      acctB.emitWatch(
        WatchBatchDto(
          events: [
            WatchEventDto(
              cursor: BigInt.one,
              kind: WatchEventKindDto.pairingUpdated,
              detail: 'pairing verified',
            ),
          ],
          serviceEvents: const [],
          nextCursor: BigInt.one,
          lagged: false,
        ),
      );
      await tester.pumpAndSettle();
      expect(controller.otherAccountsPendingPairingsCount, 1);

      // Open Account Switcher from desktop collapsed rail, test 1-tap copy on row, then switch to Account B.
      await tester.tap(
        find.byKey(const ValueKey('account_switcher_rail_button')),
      );
      await tester.pumpAndSettle();
      expect(
        find.byKey(ValueKey('account_row_${acctA.accountId}')),
        findsOneWidget,
      );
      expect(
        find.byKey(ValueKey('account_row_${acctB.accountId}')),
        findsOneWidget,
      );
      final copyAccountBBtn = find.byKey(
        ValueKey('copy_account_id_${acctB.accountId}'),
      );
      expect(copyAccountBBtn, findsOneWidget);
      await tester.tap(copyAccountBBtn);
      await tester.pump();
      expect(clipboardText, userBHex);
      expect(
        find.descendant(
          of: copyAccountBBtn,
          matching: find.byIcon(Icons.check_rounded),
        ),
        findsOneWidget,
      );
      await tester.pump(const Duration(milliseconds: 1250));
      expect(find.text('Accounts'), findsOneWidget);
      await tester.tap(find.byKey(ValueKey('account_row_${acctB.accountId}')));
      await tester.pumpAndSettle();

      // Switched to B -> Space B visible & previous DesktopSurface procKill hit node 1 (NOT node 2).
      expect(controller.activeAccountId, acctB.accountId);
      expect(controller.spaces.single.name, 'Space B');
      expect(
        gateway.killedProcs.any((call) => call.$1 == BigInt.one),
        isTrue,
      );
      expect(
        gateway.killedProcs.any((call) => call.$1 == BigInt.two),
        isFalse,
      );

      // Add Account -> OnboardingView shows Switch Account pill and duplicate UserId guards.
      await tester.tap(
        find.byKey(const ValueKey('account_switcher_rail_button')),
      );
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const ValueKey('add_account_button')));
      await tester.pumpAndSettle();

      expect(
        find.byKey(const ValueKey('onboarding_switch_account_button')),
        findsOneWidget,
      );

      // Pair Device duplicate UserId check -> shows inline notice + disables button -> one-click switch.
      await tester.tap(find.text('Pair Device'));
      await tester.pumpAndSettle();
      await tester.enterText(
        find.byKey(const ValueKey('enrollee_bundle_field')),
        'bundle_dup_a',
      );
      await tester.pumpAndSettle();
      expect(
        find.byKey(const ValueKey('duplicate_pairing_notice')),
        findsOneWidget,
      );
      final pairBtn = tester.widget<FilledButton>(
        find.byKey(const ValueKey('submit_pair_button')),
      );
      expect(pairBtn.onPressed, isNull);

      // Switch to Recover tab and confirm duplicate recovery detection too.
      await tester.tap(find.text('Recover'));
      await tester.pumpAndSettle();
      await tester.enterText(
        find.byKey(const ValueKey('recovery_card_armor_field')),
        'card_dup_b',
      );
      await tester.pumpAndSettle();
      expect(
        find.byKey(const ValueKey('duplicate_recovery_notice')),
        findsOneWidget,
      );

      // Click one-click switch on duplicate notice -> lands on Account B and removes blank unused slot.
      await tester.tap(
        find.byKey(const ValueKey('switch_duplicate_account_button')),
      );
      await tester.pumpAndSettle();
      expect(controller.activeAccountId, acctB.accountId);
      expect(controller.accounts.length, 2);

      // Rename Account B -> '工作室' then clear back to null.
      await tester.tap(
        find.byKey(const ValueKey('account_switcher_rail_button')),
      );
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(ValueKey('account_menu_${acctB.accountId}')));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Rename account'));
      await tester.pumpAndSettle();
      await tester.enterText(
        find.byKey(const ValueKey('rename_account_field')),
        '工作室',
      );
      await tester.tap(
        find.byKey(const ValueKey('confirm_rename_account_button')),
      );
      await tester.pumpAndSettle();
      expect(find.text('工作室'), findsOneWidget);

      await tester.tap(find.byKey(ValueKey('account_menu_${acctB.accountId}')));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Rename account'));
      await tester.pumpAndSettle();
      await tester.enterText(
        find.byKey(const ValueKey('rename_account_field')),
        '',
      );
      await tester.tap(
        find.byKey(const ValueKey('confirm_rename_account_button')),
      );
      await tester.pumpAndSettle();
      expect(gateway.renameCalls.last, (acctB.accountId, null));

      // Remove Account A -> confirmation shows management host + sole device warnings.
      await tester.tap(find.byKey(ValueKey('account_menu_${acctA.accountId}')));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Remove local account'));
      await tester.pumpAndSettle();
      expect(
        find.byKey(const ValueKey('remove_management_host_warning')),
        findsOneWidget,
      );
      expect(
        find.byKey(const ValueKey('remove_sole_device_warning')),
        findsOneWidget,
      );
      await tester.tap(
        find.byKey(const ValueKey('confirm_remove_account_button')),
      );
      await tester.pumpAndSettle();
      expect(controller.accounts.length, 1);

      // Remove the last remaining account B -> modal closes & resets to OnboardingView on a new slot.
      await tester.tap(find.byKey(ValueKey('account_menu_${acctB.accountId}')));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Remove local account'));
      await tester.pumpAndSettle();
      await tester.tap(
        find.byKey(const ValueKey('confirm_remove_account_button')),
      );
      await tester.pumpAndSettle();

      expect(controller.accounts.length, 1);
      expect(controller.isOnboarded, isFalse);
      expect(find.byKey(const ValueKey('create_identity_button')), findsOneWidget);
    },
  );

  testWidgets(
    'DesktopSurface teardown procKill uses captured nodeId on unmount',
    (tester) async {
      final acctA = makeAccountA();
      final gateway = _MultiAccountFakeGateway(
        accounts: [acctA],
        activeAccountId: acctA.accountId,
      );
      final controller = WorkspaceController(
        gateway: gateway,
        dataDir: '/tmp/noosalt-surface-teardown',
      );
      addTearDown(controller.dispose);
      await controller.bootstrap();

      await tester.pumpWidget(
        MaterialApp(
          locale: const Locale('en'),
          localizationsDelegates: AppLocalizations.localizationsDelegates,
          supportedLocales: AppLocalizations.supportedLocales,
          home: Scaffold(
            body: DesktopSurface(
              controller: controller,
              nodeId: BigInt.from(77),
              space: acctA.spaces.single,
            ),
          ),
        ),
      );
      await tester.pump();
      // Unmount DesktopSurface after spawning desktop on node 77.
      await tester.pumpWidget(const SizedBox.shrink());
      await tester.pump();

      expect(
        gateway.killedProcs.any((call) => call.$1 == BigInt.from(77)),
        isTrue,
      );
    },
  );

  testWidgets(
    'compact layout shows top-left profile switcher, clean top-right status and pairing header, pull-to-refresh sync, switcher copy button, and SpaceAvatar without folder icon',
    (tester) async {
      tester.view.physicalSize = const Size(420, 800);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      String? clipboardText;
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(SystemChannels.platform, (call) async {
        if (call.method == 'Clipboard.setData') {
          clipboardText = (call.arguments as Map)['text'] as String?;
        }
        return null;
      });
      addTearDown(() {
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockMethodCallHandler(SystemChannels.platform, null);
      });

      final unnamedA = makeAccountA();
      unnamedA.label = null;
      final gateway = _MultiAccountFakeGateway(
        accounts: [unnamedA, makeAccountB()],
        activeAccountId: unnamedA.accountId,
      );
      final controller = WorkspaceController(
        gateway: gateway,
        dataDir: '/tmp/noosalt-mobile-profile-test',
        localeOverride: const Locale('en'),
      );
      addTearDown(controller.dispose);
      await controller.bootstrap();

      await tester.pumpWidget(ClientGuiApp(controller: controller));
      await tester.pumpAndSettle();

      expect(find.byKey(const ValueKey('mobile_brand_logo')), findsNothing);
      expect(
        find.byKey(const ValueKey('mobile_identity_key_chip')),
        findsNothing,
      );
      expect(find.byKey(const ValueKey('mobile_sync_button')), findsNothing);
      expect(
        find.byKey(const ValueKey('mobile_copy_identity_button')),
        findsNothing,
      );
      expect(find.byIcon(Icons.folder_rounded), findsNothing);
      expect(find.byType(SpaceAvatar), findsOneWidget);

      final mobileSwitcherFinder = find.byKey(
        const ValueKey('account_switcher_mobile_button'),
      );
      expect(mobileSwitcherFinder, findsOneWidget);
      final topLeft = tester.getTopLeft(mobileSwitcherFinder);
      expect(topLeft.dx, lessThan(100));
      expect(topLeft.dy, lessThan(100));

      expect(
        find.descendant(
          of: mobileSwitcherFinder,
          matching: find.text('AA'),
        ),
        findsOneWidget,
      );
      expect(
        find.descendant(
          of: mobileSwitcherFinder,
          matching: find.text('aaaaaa…aaaaaa'),
        ),
        findsOneWidget,
      );

      expect(
        find.byKey(const ValueKey('mobile_spaces_refresh_indicator')),
        findsOneWidget,
      );
      await tester.fling(
        find.byType(ListView).first,
        const Offset(0, 300),
        1000,
      );
      await tester.pumpAndSettle();
      expect(gateway.triggerSyncCount, 1);

      await tester.tap(mobileSwitcherFinder);
      await tester.pumpAndSettle();
      expect(find.text('Accounts'), findsOneWidget);
      final copyUnnamedBtn = find.byKey(
        ValueKey('copy_account_id_${unnamedA.accountId}'),
      );
      expect(copyUnnamedBtn, findsOneWidget);
      await tester.tap(copyUnnamedBtn);
      await tester.pump();
      expect(clipboardText, userAHex);
      await tester.pump(const Duration(milliseconds: 1250));
    },
  );

  testWidgets(
    'Space context menu lets Owner set and reset custom SVG Space icon, and hides icon actions from Viewer',
    (tester) async {
      tester.view.physicalSize = const Size(1280, 800);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      final acctA = makeAccountA();
      final acctB = makeAccountB();
      acctB.spaces = [
        SpaceSummaryDto(
          spaceHex: 'space_viewer',
          domainHex: 'dom_viewer',
          rootResourceHex: 'root_viewer',
          name: 'Viewer Space',
          ownerHex: userAHex,
          role: MemberRoleDto.viewer,
          memberCount: BigInt.two,
          cryptoReady: true,
          isPersonal: false,
        ),
      ];
      final gateway = _MultiAccountFakeGateway(
        accounts: [acctA, acctB],
        activeAccountId: acctA.accountId,
      );
      final controller = WorkspaceController(
        gateway: gateway,
        dataDir: '/tmp/noosalt-space-icon-ui-test',
        localeOverride: const Locale('en'),
      );
      addTearDown(controller.dispose);
      await controller.bootstrap();

      const customSvg =
          '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><circle cx="12" cy="12" r="10" fill="#10B981"/></svg>';
      await tester.pumpWidget(
        ClientGuiApp(
          controller: controller,
          onPickSpaceIcon: () async => (
            name: 'distro.svg',
            bytes: Uint8List.fromList(utf8.encode(customSvg)),
          ),
        ),
      );
      await tester.pumpAndSettle();

      // Owner menu has Set Space icon, does not have Reset before custom icon is set.
      await tester.longPress(
        find.byKey(const ValueKey('space_nav_item_$sharedSpaceHex')),
      );
      await tester.pumpAndSettle();
      expect(
        find.byKey(const ValueKey('space_set_icon_menu_$sharedSpaceHex')),
        findsOneWidget,
      );
      expect(
        find.byKey(const ValueKey('space_reset_icon_menu_$sharedSpaceHex')),
        findsNothing,
      );

      await tester.tap(
        find.byKey(const ValueKey('space_set_icon_menu_$sharedSpaceHex')),
      );
      await tester.pumpAndSettle();

      expect(gateway.setSpaceIconCalls, hasLength(1));
      expect(gateway.setSpaceIconCalls.single.$1, sharedSpaceHex);
      expect(gateway.setSpaceIconCalls.single.$2, 'distro.svg');
      expect(
        find.descendant(
          of: find.byType(SpaceAvatar),
          matching: find.byType(SvgPicture),
        ),
        findsAtLeastNWidgets(1),
      );

      // Reopen Owner menu -> Reset to default icon is now visible and clears the logo.
      await tester.longPress(
        find.byKey(const ValueKey('space_nav_item_$sharedSpaceHex')),
      );
      await tester.pumpAndSettle();
      expect(
        find.byKey(const ValueKey('space_reset_icon_menu_$sharedSpaceHex')),
        findsOneWidget,
      );
      await tester.tap(
        find.byKey(const ValueKey('space_reset_icon_menu_$sharedSpaceHex')),
      );
      await tester.pumpAndSettle();

      expect(gateway.clearSpaceIconCalls, [sharedSpaceHex]);
      expect(
        find.descendant(
          of: find.byType(SpaceAvatar),
          matching: find.byType(SvgPicture),
        ),
        findsNothing,
      );

      // Switch to Viewer account -> Set / Reset icon menu actions must be hidden.
      await controller.switchAccount(acctB.accountId);
      await tester.pumpAndSettle();
      await tester.longPress(
        find.byKey(const ValueKey('space_nav_item_space_viewer')),
      );
      await tester.pumpAndSettle();
      expect(
        find.byKey(const ValueKey('space_set_icon_menu_space_viewer')),
        findsNothing,
      );
      expect(
        find.byKey(const ValueKey('space_reset_icon_menu_space_viewer')),
        findsNothing,
      );
      expect(
        find.byKey(const ValueKey('space_safe_mode_menu_space_viewer')),
        findsOneWidget,
      );
    },
  );

  testWidgets(
    'top-left profile pill centers trailing chevron outside text column and Client Settings manages account, theme, language, and danger zone on desktop & mobile',
    (tester) async {
      tester.view.physicalSize = const Size(1280, 800);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      String? clipboardText;
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(SystemChannels.platform, (call) async {
        if (call.method == 'Clipboard.setData') {
          clipboardText = (call.arguments as Map)['text'] as String?;
        }
        return null;
      });
      addTearDown(() {
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockMethodCallHandler(SystemChannels.platform, null);
      });

      final acctA = makeAccountA();
      final acctB = makeAccountB();
      final gateway = _MultiAccountFakeGateway(
        accounts: [acctA, acctB],
        activeAccountId: acctA.accountId,
      );
      final controller = WorkspaceController(
        gateway: gateway,
        dataDir: '/tmp/noosalt-client-settings-test',
        localeOverride: const Locale('en'),
      );
      addTearDown(controller.dispose);
      await controller.bootstrap();

      await tester.pumpWidget(ClientGuiApp(controller: controller));
      await tester.pumpAndSettle();

      // Expand desktop sidebar and check trailing chevron placement, presence badge on avatar, & uniform 36px footer.
      await tester.tap(find.byKey(const ValueKey('desktop_sidebar_toggle')));
      await tester.pumpAndSettle();

      expect(
        find.descendant(
          of: find.byKey(const ValueKey('account_switcher_button')),
          matching: find.byKey(const ValueKey('avatar_presence_badge')),
        ),
        findsOneWidget,
      );
      expect(find.byType(SyncBreathDot), findsOneWidget);

      final desktopColumn = find.byKey(
        const ValueKey('account_pill_text_column_desktop'),
      );
      final desktopChevron = find.byKey(
        const ValueKey('account_pill_chevron_desktop'),
      );
      expect(desktopColumn, findsOneWidget);
      expect(desktopChevron, findsOneWidget);
      expect(
        find.descendant(of: desktopColumn, matching: desktopChevron),
        findsNothing,
      );
      final colRect = tester.getRect(desktopColumn);
      final chevRect = tester.getRect(desktopChevron);
      expect(chevRect.left, greaterThanOrEqualTo(colRect.right));
      expect((chevRect.center.dy - colRect.center.dy).abs(), lessThan(4.0));

      // Verify desktop expanded footer toolbar buttons have identical 36px height.
      final pairingH = tester
          .getRect(find.byKey(const ValueKey('desktop_pairing_button')))
          .height;
      final syncH = tester
          .getRect(find.byKey(const ValueKey('desktop_sync_button')))
          .height;
      final settingsH = tester
          .getRect(find.byKey(const ValueKey('desktop_settings_button')))
          .height;
      expect(pairingH, closeTo(36.0, 0.5));
      expect(syncH, closeTo(36.0, 0.5));
      expect(settingsH, closeTo(36.0, 0.5));

      // Open Client Settings from Account Switcher footer button.
      await tester.tap(find.byKey(const ValueKey('account_switcher_button')));
      await tester.pumpAndSettle();
      await tester.tap(
        find.byKey(const ValueKey('account_switcher_settings_button')),
      );
      await tester.pumpAndSettle();
      expect(
        find.byKey(const ValueKey('client_settings_dialog')),
        findsOneWidget,
      );
      // Verify Devices & Pairing tab in Client Settings hosts Generate Offer cleanly.
      await tester.tap(find.byKey(const ValueKey('settings_nav_devices')));
      await tester.pumpAndSettle();
      expect(
        find.byKey(const ValueKey('generate_offer_button')),
        findsOneWidget,
      );
      await tester.tap(find.byKey(const ValueKey('settings_nav_account')));
      await tester.pumpAndSettle();

      // Copy Identity ID & rename account inside Account Settings.
      await tester.tap(
        find.byKey(const ValueKey('settings_copy_identity_button')),
      );
      await tester.pump();
      expect(clipboardText, userAHex);
      await tester.pump(const Duration(milliseconds: 1250));

      await tester.tap(
        find.byKey(const ValueKey('settings_rename_account_button')),
      );
      await tester.pumpAndSettle();
      await tester.enterText(
        find.byKey(const ValueKey('rename_account_field')),
        'Studio',
      );
      await tester.tap(
        find.byKey(const ValueKey('confirm_rename_account_button')),
      );
      await tester.pumpAndSettle();
      expect(gateway.renameCalls.last, (acctA.accountId, 'Studio'));
      expect(controller.activeAccount?.label, 'Studio');

      // Switch to Appearance & Language -> toggle Dark theme & Chinese locale live.
      await tester.tap(find.byKey(const ValueKey('settings_nav_appearance')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const ValueKey('theme_option_dark')));
      await tester.pumpAndSettle();
      expect(
        gateway.preferenceUpdates.last,
        const ClientPreferencesDto(
          themeMode: ClientThemeModeDto.dark,
          locale: ClientLocaleDto.system,
        ),
      );
      expect(
        Theme.of(
          tester.element(find.byKey(const ValueKey('client_settings_dialog'))),
        ).brightness,
        Brightness.dark,
      );

      await tester.tap(find.byKey(const ValueKey('language_option_zh')));
      await tester.pumpAndSettle();
      expect(find.text('设置'), findsOneWidget);
      expect(find.text('外观与语言'), findsAtLeastNWidgets(1));

      // Switch back to English and inspect Storage & About section.
      await tester.tap(find.byKey(const ValueKey('language_option_en')));
      await tester.pumpAndSettle();
      expect(find.text('Settings'), findsOneWidget);

      await tester.tap(find.byKey(const ValueKey('settings_nav_storage')));
      await tester.pumpAndSettle();
      expect(find.text('/tmp/noosalt-client-settings-test'), findsOneWidget);

      await tester.tap(find.byKey(const ValueKey('settings_close_button')));
      await tester.pumpAndSettle();
      expect(
        find.byKey(const ValueKey('client_settings_dialog')),
        findsNothing,
      );

      // Verify updated label rendered in sidebar pill.
      expect(
        find.descendant(
          of: find.byKey(const ValueKey('account_switcher_button')),
          matching: find.text('Studio'),
        ),
        findsOneWidget,
      );

      // Reopen via desktop_settings_button and verify Danger Zone removal works.
      await tester.tap(find.byKey(const ValueKey('desktop_settings_button')));
      await tester.pumpAndSettle();
      final removeBtn = find.byKey(
        const ValueKey('settings_remove_account_button'),
      );
      await tester.ensureVisible(removeBtn);
      await tester.pumpAndSettle();
      await tester.tap(removeBtn);
      await tester.pumpAndSettle();
      await tester.tap(
        find.byKey(const ValueKey('confirm_remove_account_button')),
      );
      await tester.pumpAndSettle();
      expect(controller.accounts.length, 1);
      expect(controller.activeAccountId, acctB.accountId);
      await tester.tap(find.byKey(const ValueKey('settings_close_button')));
      await tester.pumpAndSettle();

      // Verify compact mobile pill chevron centering & full-screen mobile Settings route.
      tester.view.physicalSize = const Size(390, 844);
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const ValueKey('compact_back_to_spaces')));
      await tester.pumpAndSettle();

      final mobileColumn = find.byKey(
        const ValueKey('account_pill_text_column_mobile'),
      );
      final mobileChevron = find.byKey(
        const ValueKey('account_pill_chevron_mobile'),
      );
      expect(mobileColumn, findsOneWidget);
      expect(mobileChevron, findsOneWidget);
      expect(
        find.descendant(of: mobileColumn, matching: mobileChevron),
        findsNothing,
      );
      final mColRect = tester.getRect(mobileColumn);
      final mChevRect = tester.getRect(mobileChevron);
      expect(mChevRect.left, greaterThanOrEqualTo(mColRect.right));
      expect((mChevRect.center.dy - mColRect.center.dy).abs(), lessThan(4.0));

      final mPairH = tester
          .getRect(find.byKey(const ValueKey('mobile_pairing_button')))
          .height;
      final mSettingsH = tester
          .getRect(find.byKey(const ValueKey('mobile_settings_button')))
          .height;
      expect((mPairH - mSettingsH).abs(), lessThan(0.5));

      await tester.tap(find.byKey(const ValueKey('mobile_settings_button')));
      await tester.pumpAndSettle();
      expect(
        find.byKey(const ValueKey('mobile_settings_scaffold')),
        findsOneWidget,
      );
      expect(
        find.byKey(const ValueKey('settings_mobile_devices_tile')),
        findsOneWidget,
      );
      // On mobile Settings, remove account must sit at the very bottom (below language selector).
      final mobileRemoveBtn = find.byKey(
        const ValueKey('settings_remove_account_button'),
      );
      await tester.scrollUntilVisible(
        mobileRemoveBtn,
        240,
        scrollable: find.descendant(
          of: find.byKey(const ValueKey('mobile_settings_scaffold')),
          matching: find.byType(Scrollable),
        ).first,
      );
      await tester.pumpAndSettle();
      final langBottom = tester
          .getRect(find.byKey(const ValueKey('settings_language_selector')))
          .bottom;
      expect(tester.getRect(mobileRemoveBtn).top, greaterThan(langBottom));

      await tester.tap(find.byKey(const ValueKey('settings_back_button')));
      await tester.pumpAndSettle();
      expect(
        find.byKey(const ValueKey('mobile_settings_scaffold')),
        findsNothing,
      );
    },
  );
}
