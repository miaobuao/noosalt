import 'dart:async';
import 'dart:typed_data';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:gui/l10n/app_localizations.dart';
import 'package:gui/src/bridge/gateway.dart';
import 'package:gui/src/rust/api/dto.dart';
import 'package:gui/src/state/workspace_controller.dart';
import 'package:gui/src/ui/screens/workspace_shell.dart';

class _FakeClientGateway implements ClientGateway {
  final Stream<WatchBatchDto> _watchStream;

  _FakeClientGateway(this._watchStream);

  InvitationPhaseDto nextClaimPhase = InvitationPhaseDto.pendingHost;
  String? nextHintSpaceName = 'Collab Hint';
  List<SpaceSummaryDto> currentSpaces = const [];
  List<PendingInvitationDto> currentPending = const [];
  List<DomainSyncProgressDto> currentProgress = const [];
  final List<String> cancelledInvitations = [];
  int listSpacesCount = 0;

  @override
  Future<BigInt> openNode({
    required String dataDir,
    String? keyFile,
    String? bindAddr,
    required bool noRelay,
  }) async => BigInt.one;

  @override
  Future<void> closeNode({required BigInt nodeId}) async {}

  @override
  Future<AccountsWorkspaceDto> openAccountsWorkspace({
    required String rootDir,
    String? keyFile,
    String? bindAddr,
    required bool noRelay,
  }) async =>
      AccountsWorkspaceDto(
        rootDir: rootDir,
        activeAccountId: '0123456789abcdef0123456789abcdef',
        accounts: [
          AccountSessionDto(
            accountId: '0123456789abcdef0123456789abcdef',
            userHex: 'user_1',
            deviceHex: 'dev_1',
            nodeId: BigInt.one,
            createdAtMs: BigInt.one,
          ),
        ],
        preferences: const ClientPreferencesDto(
          themeMode: ClientThemeModeDto.system,
          locale: ClientLocaleDto.system,
        ),
      );

  @override
  Future<AccountSessionDto> createAccountSlot({
    required String rootDir,
    String? keyFile,
    String? bindAddr,
    required bool noRelay,
    String? label,
  }) async =>
      throw UnimplementedError();

  @override
  Future<AccountSessionDto> reopenAccount({
    required String rootDir,
    required String accountId,
    String? keyFile,
    String? bindAddr,
    required bool noRelay,
  }) async =>
      throw UnimplementedError();

  @override
  Future<String> setActiveAccount({
    required String rootDir,
    required String accountId,
  }) async =>
      accountId;

  @override
  Future<String?> renameAccount({
    required String rootDir,
    required String accountId,
    String? label,
  }) async =>
      label;

  @override
  Future<AccountsWorkspaceDto> removeAccount({
    required String rootDir,
    required String accountId,
    String? keyFile,
    String? bindAddr,
    required bool noRelay,
  }) async =>
      throw UnimplementedError();

  @override
  Future<void> closeAccountsWorkspace({required String rootDir}) async {}

  @override
  Future<ClientPreferencesDto> updateClientPreferences({
    required String rootDir,
    required ClientPreferencesDto preferences,
  }) async =>
      preferences;

  @override
  Future<BundlePreviewDto> inspectPairingBundle({
    required String bundleHex,
  }) async =>
      const BundlePreviewDto(
        kind: BundleKindDto.pairing,
        idHex: 'ceremony_1',
        userHex: 'user_1',
        addrs: [],
      );

  @override
  Future<NodeStatusDto> nodeStatus({required BigInt nodeId}) async =>
      NodeStatusDto(
        nodeId: BigInt.one,
        storeHex: 'store_1',
        lockState: LockStateDto.unlocked,
        userHex: 'user_1',
        deviceHex: 'dev_1',
        endpointHex: 'ep_1',
        addrs: const [],
      );

  @override
  Future<List<SpaceSummaryDto>> listSpaces({required BigInt nodeId}) async {
    listSpacesCount++;
    return List<SpaceSummaryDto>.of(currentSpaces);
  }

  @override
  Future<List<PendingInvitationDto>> listPendingInvitations({
    required BigInt nodeId,
  }) async => List<PendingInvitationDto>.of(currentPending);

  @override
  Future<void> cancelPendingInvitation({
    required BigInt nodeId,
    required String invitationHex,
  }) async {
    cancelledInvitations.add(invitationHex);
    currentPending = currentPending
        .where((p) => p.invitationHex != invitationHex)
        .toList(growable: false);
  }

  @override
  Future<List<DomainSyncProgressDto>> listDomainSyncProgress({
    required BigInt nodeId,
  }) async => List<DomainSyncProgressDto>.of(currentProgress);

  @override
  Future<List<SpaceGrantDto>> listSpaceGrants({
    required BigInt nodeId,
    required String spaceHex,
  }) async => const [];

  @override
  Future<ManagementActionResultDto> revokeSpaceGrant({
    required BigInt nodeId,
    required String spaceHex,
    required String grantIdHex,
  }) async =>
      const ManagementActionResultDto(executed: true);

  @override
  Future<List<SpaceGrantDto>> membersListGrants({
    required BigInt nodeId,
    required BigInt pid,
  }) async => const [];

  @override
  Future<ManagementActionResultDto> membersRevokeGrant({
    required BigInt nodeId,
    required BigInt pid,
    required String grantIdHex,
  }) async =>
      const ManagementActionResultDto(executed: true);

  @override
  Future<List<ApproverPairingDto>> listPairings({
    required BigInt nodeId,
  }) async => const [];

  @override
  Future<List<DeviceInfoDto>> listDevices({required BigInt nodeId}) async =>
      const [];

  @override
  Future<List<MemberDto>> domainMembers({
    required BigInt nodeId,
    required String domainHex,
  }) async => const [
    MemberDto(
      userHex: 'user_1',
      role: MemberRoleDto.editor,
      isOwner: false,
    ),
  ];

  @override
  Future<InvitationClaimedDto> claimInvitation({
    required BigInt nodeId,
    required String bundleHex,
  }) async {
    if (nextClaimPhase != InvitationPhaseDto.rejected) {
      currentPending = [
        PendingInvitationDto(
          invitationHex: 'inv_1',
          domainHex: 'dom_pending',
          hintSpaceName: nextHintSpaceName,
          role: MemberRoleDto.editor,
          includeHistory: true,
          phase: nextClaimPhase,
          inviterHex: 'inviter_1',
        ),
      ];
    }
    return InvitationClaimedDto(
      invitationHex: 'inv_1',
      domainHex: 'dom_pending',
      phase: nextClaimPhase,
      hintSpaceName: nextHintSpaceName,
    );
  }

  @override
  Future<BigInt> latestCursor({required BigInt nodeId}) async => BigInt.zero;

  @override
  Stream<WatchBatchDto> watchEvents({
    required BigInt nodeId,
    required BigInt cursor,
  }) => _watchStream;

  @override
  Future<LaunchedProcessDto> procSpawnDesktop({
    required BigInt nodeId,
    required String spaceHex,
    required TargetKindDto target,
  }) async => LaunchedProcessDto(
    pid: BigInt.two,
    kind: ProcessKindDto.gui,
    appId: 'com.noosalt.desktop',
    name: 'Desktop',
    uiKit: true,
    launchMode: LaunchModeDto.singleInstance,
    builtIn: true,
    treeHashHex: '00',
    entryPath: '/index.html',
    entryHtml: '<html></html>',
    appFiles: const [],
    mounts: const [],
    capabilities: const [],
  );

  @override
  Future<List<PackageSummaryDto>> pkgListInstalled({
    required BigInt nodeId,
    required BigInt pid,
  }) async => const [];

  @override
  Future<List<BigInt>> procKill({
    required BigInt nodeId,
    required BigInt pid,
  }) async => const [];

  @override
  Future<Uint8List> readSysAsset({required String path}) async => Uint8List(0);

  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}

void main() {
  testWidgets(
    'desktop sidebar renders pending invitation in space list with hint name, cancel, and clears + auto-selects on sync',
    (tester) async {
      tester.view.physicalSize = const Size(1280, 800);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      final watchController = StreamController<WatchBatchDto>.broadcast();
      addTearDown(watchController.close);
      final gateway = _FakeClientGateway(watchController.stream);
      final controller = WorkspaceController(
        gateway: gateway,
        dataDir: '/tmp/noosalt-gui-test',
      );
      await controller.bootstrap();

      await tester.pumpWidget(
        MaterialApp(
          locale: const Locale('en'),
          localizationsDelegates: AppLocalizations.localizationsDelegates,
          supportedLocales: AppLocalizations.supportedLocales,
          home: ListenableBuilder(
            listenable: controller,
            builder: (context, _) => WorkspaceShell(controller: controller),
          ),
        ),
      );
      await tester.pump();

      final joined = await controller.claimInvitation('deadbeef');
      expect(joined, isNull);
      expect(controller.pendingInvitations, hasLength(1));
      expect(controller.pendingInvitations.single.domainHex, 'dom_pending');
      expect(
        controller.pendingInvitations.single.phase,
        InvitationPhaseDto.pendingHost,
      );

      await tester.pump();
      expect(
        find.byKey(const ValueKey('pending_space_rail_inv_1')),
        findsOneWidget,
      );
      await tester.tap(find.byKey(const ValueKey('pending_space_rail_inv_1')));
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 250));

      expect(
        find.byKey(const ValueKey('pending_space_nav_inv_1')),
        findsOneWidget,
      );
      expect(find.text('Collab Hint'), findsOneWidget);
      expect(find.text('Waiting for host approval…'), findsOneWidget);

      gateway.currentSpaces = [
        SpaceSummaryDto(
          spaceHex: 'space_joined',
          domainHex: 'dom_pending',
          rootResourceHex: 'root_1',
          name: 'Joined Collab',
          ownerHex: 'owner_1',
          role: MemberRoleDto.editor,
          memberCount: BigInt.two,
          cryptoReady: true,
        ),
      ];
      gateway.currentPending = const [];
      watchController.add(
        WatchBatchDto(
          events: [
            WatchEventDto(
              cursor: BigInt.one,
              kind: WatchEventKindDto.spaceChanged,
              domainHex: 'dom_pending',
              spaceHex: 'space_joined',
              detail: 'SpaceChanged',
            ),
          ],
          nextCursor: BigInt.one,
          lagged: false,
        ),
      );
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 50));

      expect(controller.pendingInvitations, isEmpty);
      expect(controller.selectedSpace?.spaceHex, 'space_joined');
      expect(
        find.byKey(const ValueKey('pending_space_nav_inv_1')),
        findsNothing,
      );
      expect(find.text('Joined Collab'), findsWidgets);

      controller.dispose();
      await tester.pumpWidget(const SizedBox.shrink());
    },
  );

  testWidgets(
    'desktop sidebar persisted Imported invitation shows Applying and cancels cleanly',
    (tester) async {
      tester.view.physicalSize = const Size(1280, 800);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      final watchController = StreamController<WatchBatchDto>.broadcast();
      addTearDown(watchController.close);
      final gateway = _FakeClientGateway(watchController.stream)
        ..currentPending = [
          const PendingInvitationDto(
            invitationHex: 'inv_offline',
            domainHex: 'dom_offline',
            hintSpaceName: 'Offline Space',
            role: MemberRoleDto.editor,
            includeHistory: true,
            phase: InvitationPhaseDto.imported,
            inviterHex: 'inviter_1',
          ),
        ];
      final controller = WorkspaceController(
        gateway: gateway,
        dataDir: '/tmp/noosalt-gui-test-offline',
      );
      await controller.bootstrap();

      await tester.pumpWidget(
        MaterialApp(
          locale: const Locale('en'),
          localizationsDelegates: AppLocalizations.localizationsDelegates,
          supportedLocales: AppLocalizations.supportedLocales,
          home: ListenableBuilder(
            listenable: controller,
            builder: (context, _) => WorkspaceShell(controller: controller),
          ),
        ),
      );
      await tester.pump();

      await tester.tap(
        find.byKey(const ValueKey('pending_space_rail_inv_offline')),
      );
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 250));

      expect(
        find.byKey(const ValueKey('pending_space_nav_inv_offline')),
        findsOneWidget,
      );
      expect(find.text('Offline Space'), findsOneWidget);
      expect(find.text('Applying…'), findsOneWidget);

      await tester.tap(
        find.byKey(const ValueKey('cancel_pending_invitation_inv_offline')),
      );
      await tester.pumpAndSettle();

      expect(gateway.cancelledInvitations, ['inv_offline']);
      expect(controller.pendingInvitations, isEmpty);
      expect(
        find.byKey(const ValueKey('pending_space_nav_inv_offline')),
        findsNothing,
      );

      controller.dispose();
      await tester.pumpWidget(const SizedBox.shrink());
    },
  );

  testWidgets(
    'mobile layout renders localized pending card while syncing space root',
    (tester) async {
      tester.view.physicalSize = const Size(390, 844);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      final watchController = StreamController<WatchBatchDto>.broadcast();
      addTearDown(watchController.close);
      final gateway = _FakeClientGateway(watchController.stream)
        ..nextClaimPhase = InvitationPhaseDto.admitted;
      final controller = WorkspaceController(
        gateway: gateway,
        dataDir: '/tmp/noosalt-gui-test-zh',
      );
      await controller.bootstrap();

      await tester.pumpWidget(
        MaterialApp(
          locale: const Locale('zh'),
          localizationsDelegates: AppLocalizations.localizationsDelegates,
          supportedLocales: AppLocalizations.supportedLocales,
          home: ListenableBuilder(
            listenable: controller,
            builder: (context, _) => WorkspaceShell(controller: controller),
          ),
        ),
      );
      await tester.pump();

      await controller.claimInvitation('cafebabe');
      expect(controller.pendingInvitations, hasLength(1));
      await tester.pump();

      expect(
        find.byKey(const ValueKey('pending_mobile_space_card_inv_1')),
        findsOneWidget,
      );
      expect(find.text('Collab Hint'), findsOneWidget);
      expect(find.text('正在同步空间数据…'), findsOneWidget);

      gateway.currentSpaces = [
        SpaceSummaryDto(
          spaceHex: 'space_joined',
          domainHex: 'dom_pending',
          rootResourceHex: 'root_1',
          name: 'Joined Collab',
          ownerHex: 'owner_1',
          role: MemberRoleDto.editor,
          memberCount: BigInt.two,
          cryptoReady: true,
        ),
      ];
      gateway.currentPending = const [];
      watchController.add(
        WatchBatchDto(
          events: [
            WatchEventDto(
              cursor: BigInt.one,
              kind: WatchEventKindDto.spaceChanged,
              domainHex: 'dom_pending',
              spaceHex: 'space_joined',
              detail: 'SpaceChanged',
            ),
          ],
          nextCursor: BigInt.one,
          lagged: false,
        ),
      );
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 50));

      expect(controller.pendingInvitations, isEmpty);
      expect(controller.selectedSpace?.spaceHex, 'space_joined');
      expect(
        find.byKey(const ValueKey('pending_mobile_space_card_inv_1')),
        findsNothing,
      );

      controller.dispose();
      await tester.pumpWidget(const SizedBox.shrink());
    },
  );

  testWidgets(
    'domainSyncProgress events update space progress bar without polling listSpaces and settle on idle',
    (tester) async {
      tester.view.physicalSize = const Size(1280, 800);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      final watchController = StreamController<WatchBatchDto>.broadcast();
      addTearDown(watchController.close);
      final gateway = _FakeClientGateway(watchController.stream)
        ..currentSpaces = [
          SpaceSummaryDto(
            spaceHex: 'space_alpha',
            domainHex: 'dom_alpha',
            rootResourceHex: 'root_alpha',
            name: 'Alpha Space',
            ownerHex: 'owner_1',
            role: MemberRoleDto.owner,
            memberCount: BigInt.one,
            cryptoReady: true,
          ),
        ];
      final controller = WorkspaceController(
        gateway: gateway,
        dataDir: '/tmp/noosalt-gui-test-progress',
      );
      await controller.bootstrap();

      await tester.pumpWidget(
        MaterialApp(
          locale: const Locale('en'),
          localizationsDelegates: AppLocalizations.localizationsDelegates,
          supportedLocales: AppLocalizations.supportedLocales,
          home: ListenableBuilder(
            listenable: controller,
            builder: (context, _) => WorkspaceShell(controller: controller),
          ),
        ),
      );
      await tester.pumpAndSettle();

      expect(
        find.byKey(const ValueKey('space_rail_progress_space_alpha')),
        findsNothing,
      );

      final spacesCallsBefore = gateway.listSpacesCount;
      gateway.currentProgress = [
        DomainSyncProgressDto(
          domainHex: 'dom_alpha',
          phase: DomainSyncPhaseDto.syncingBodies,
          metaDone: BigInt.two,
          metaTotal: BigInt.two,
          filesDone: BigInt.one,
          filesTotal: BigInt.two,
          bytesDone: BigInt.from(512),
          bytesTotal: BigInt.from(1024),
        ),
      ];
      watchController.add(
        WatchBatchDto(
          events: [
            WatchEventDto(
              cursor: BigInt.one,
              kind: WatchEventKindDto.domainSyncProgress,
              domainHex: 'dom_alpha',
              detail: 'DomainSyncProgress',
            ),
          ],
          nextCursor: BigInt.one,
          lagged: false,
        ),
      );
      await tester.pumpAndSettle();

      expect(gateway.listSpacesCount, spacesCallsBefore);
      final progressFinder =
          find.byKey(const ValueKey('space_rail_progress_space_alpha'));
      expect(progressFinder, findsOneWidget);
      final indicator = tester.widget<LinearProgressIndicator>(progressFinder);
      expect(indicator.value, 0.5);

      gateway.currentProgress = [
        DomainSyncProgressDto(
          domainHex: 'dom_alpha',
          phase: DomainSyncPhaseDto.idle,
          metaDone: BigInt.two,
          metaTotal: BigInt.two,
          filesDone: BigInt.two,
          filesTotal: BigInt.two,
          bytesDone: BigInt.from(1024),
          bytesTotal: BigInt.from(1024),
        ),
      ];
      watchController.add(
        WatchBatchDto(
          events: [
            WatchEventDto(
              cursor: BigInt.two,
              kind: WatchEventKindDto.domainSyncProgress,
              domainHex: 'dom_alpha',
              detail: 'DomainSyncProgress',
            ),
          ],
          nextCursor: BigInt.two,
          lagged: false,
        ),
      );
      await tester.pumpAndSettle();

      expect(
        find.byKey(const ValueKey('space_rail_progress_space_alpha')),
        findsNothing,
      );

      controller.dispose();
      await tester.pumpWidget(const SizedBox.shrink());
    },
  );
}
