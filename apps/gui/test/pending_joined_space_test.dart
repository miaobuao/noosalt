import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:gui/l10n/app_localizations.dart';
import 'package:gui/src/app_root/session_root.dart';
import 'package:gui/src/bridge/gateway.dart';
import 'package:gui/src/runtime/app_web_surface_driver.dart';
import 'package:gui/src/rust/api/dto.dart';
import 'package:gui/src/state/workspace_controller.dart';

class _NoopWebSurfaceDriver implements AppWebSurfaceDriver {
  @override
  Future<bool> create({
    required String viewId,
    required Rect bounds,
    required bool visible,
    String? initialUrl,
  }) async => true;

  @override
  Future<void> setBounds({required String viewId, required Rect bounds}) async {}

  @override
  Future<void> setVisible({
    required String viewId,
    required bool visible,
  }) async {}

  @override
  Future<void> loadUrl({required String viewId, required String url}) async {}

  @override
  Future<void> setAllowedLoopbackPorts({
    required String viewId,
    required int stagePort,
    required List<int> childPorts,
  }) async {}

  @override
  Future<void> setInterceptedKeys({
    required String viewId,
    required List<Map<String, Object?>> keys,
  }) async {}

  @override
  Future<void> clearOriginData({
    required String viewId,
    required String origin,
    bool allowHostWideWipe = false,
  }) async {}

  @override
  void setNativeKeyHandler(
    void Function(String viewId, Map<String, dynamic> event)? handler,
  ) {}

  @override
  Future<Uint8List?> snapshot({required String viewId}) async => null;

  @override
  Future<void> dispose({required String viewId}) async {}
}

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
  Future<AccountsWorkspaceDto> openAccountsWorkspace({
    required String rootDir,
    String? keyFile,
    String? bindAddr,
    required bool noRelay,
  }) async => AccountsWorkspaceDto(
    rootDir: rootDir,
    activeAccountId: '0123456789abcdef0123456789abcdef',
    accounts: [
      AccountSessionDto(
        accountId: '0123456789abcdef0123456789abcdef',
        identity: const AccountIdentityDto(
          userHex: 'user_1',
          deviceHex: 'dev_1',
        ),
        nodeState: AccountNodeStateKindDto.open,
        nodeId: BigInt.one,
        createdAtMs: BigInt.one,
      ),
    ],
    preferences: const ClientPreferencesDto(
      themeMode: ClientThemeModeDto.system,
      locale: ClientLocaleDto.system,
      uiScaleMode: ClientUiScaleModeDto.auto,
      uiScalePct: 100,
      surfacePrefs: <String, String>{},
    ),
  );

  @override
  Future<AccountSessionDto> createAccountSlot({
    required String rootDir,
    String? keyFile,
    String? bindAddr,
    required bool noRelay,
    String? label,
  }) async => throw UnimplementedError();

  @override
  Future<AccountSessionDto> reopenAccount({
    required String rootDir,
    required String accountId,
    String? keyFile,
    String? bindAddr,
    required bool noRelay,
  }) async => throw UnimplementedError();

  @override
  Future<String> setActiveAccount({
    required String rootDir,
    required String accountId,
  }) async => accountId;

  @override
  Future<String?> renameAccount({
    required String rootDir,
    required String accountId,
    String? label,
  }) async => label;

  @override
  Future<AccountsWorkspaceDto> removeAccount({
    required String rootDir,
    required String accountId,
    String? keyFile,
    String? bindAddr,
    required bool noRelay,
  }) async => throw UnimplementedError();

  @override
  Future<void> closeAccountsWorkspace({required String rootDir}) async {}

  @override
  Future<ClientPreferencesDto> updateClientPreferences({
    required String rootDir,
    required ClientPreferencesDto preferences,
  }) async => preferences;

  @override
  Future<BundlePreviewDto> inspectPairingBundle({
    required String bundleHex,
  }) async => const BundlePreviewDto(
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
        identityState: NodeIdentityStateDto.unlocked,
        userHex: 'user_1',
        deviceHex: 'dev_1',
        endpointHex: 'ep_1',
        addrs: const [],
      );

  @override
  Future<StorageOverviewDto> storageOverview({required BigInt nodeId}) async =>
      StorageOverviewDto(
        totalUsedBytes: BigInt.zero,
        physicalBlobBytes: BigInt.zero,
        filesBytes: BigInt.zero,
        appDataBytes: BigInt.zero,
        historyBytes: BigInt.zero,
        reclaimableBytes: BigInt.zero,
        otherBytes: BigInt.zero,
        reclaimableChunkCount: BigInt.zero,
        reclaimBlockedPendingSync: false,
        truncated: false,
        largeFileThresholdBytes: BigInt.from(50 * 1024 * 1024),
        spaces: const [],
        largestFiles: const [],
      );

  @override
  Future<StorageOverviewDto> setStorageQuota({
    required BigInt nodeId,
    BigInt? quotaBytes,
  }) async => storageOverview(nodeId: nodeId);

  @override
  Future<StorageReclaimResultDto> reclaimStorage({
    required BigInt nodeId,
  }) async => StorageReclaimResultDto(
    freedBytes: BigInt.zero,
    freedChunks: BigInt.zero,
    remainingPhysicalBytes: BigInt.zero,
    abortedPendingDeps: false,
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
  Future<List<ApproverPairingDto>> listPairings({
    required BigInt nodeId,
  }) async => const [];

  @override
  Future<List<DeviceInfoDto>> listDevices({required BigInt nodeId}) async =>
      const [];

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
          role: GrantableRoleDto.editor,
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
  Future<LaunchedProcessDto> procSpawnWorkbench({
    required BigInt nodeId,
    required TargetKindDto target,
  }) async => LaunchedProcessDto(
    pid: BigInt.two,
    kind: ProcessKindDto.gui,
    appId: 'sys.workbench',
    personalSpaceHex: '1111111111111111111111111111111111111111111111111111111111111111',
    name: {'en': 'Workbench'},
    uiKit: true,
    launchType: LaunchTypeDto.singleton,
    treeHashHex: '00',
    entryPath: '/index.html',
    entryHtml: '<!doctype html><html><head></head><body>Workbench</body></html>',
    appFiles: const [],
    mounts: const [],
    capabilities: const [
      'srv:connect:kernel.wm@1',
      'srv:connect:kernel.spaces.read@1',
    ],
    httpHosts: const [],
  );

  @override
  Future<String> procSessionSnapshotJson({
    required BigInt nodeId,
    required BigInt workbenchPid,
  }) async => '{"wm_seq":0,"instances":[]}';

  final Map<String, String> _srvByConn = <String, String>{};
  int _srvSeq = 1;

  @override
  Future<ServiceConnectionInfoDto> srvConnect({
    required BigInt nodeId,
    required BigInt pid,
    required String serviceId,
    String? versionRange,
  }) async {
    final connId = 'pending_srv_${_srvSeq++}';
    _srvByConn[connId] = serviceId;
    return ServiceConnectionInfoDto(
      connectionId: connId,
      serviceId: serviceId,
      endpointKind: ServiceEndpointKindDto.kernel,
    );
  }

  @override
  Future<ServiceCallResponseDto> srvCall({
    required BigInt nodeId,
    required BigInt pid,
    required String connectionId,
    required String method,
    required String paramsJson,
    Uint8List? binaryPayload,
    List<ServiceHandleAttachmentDto>? handles,
    String? hostApprovalId,
  }) async {
    final serviceId = _srvByConn[connectionId] ?? '';
    if (serviceId == 'kernel.spaces.read@1' && method == 'list') {
      return ServiceCallResponseDto(
        resultJson: jsonEncode([
          for (final s in currentSpaces)
            <String, Object?>{
              'spaceHex': s.spaceHex,
              'domainHex': s.domainHex,
              'rootResourceHex': s.rootResourceHex,
              'name': s.name,
              'ownerHex': s.ownerHex,
              'role': switch (s.role) {
                MemberRoleDto.owner => 'Owner',
                MemberRoleDto.manager => 'Manager',
                MemberRoleDto.editor => 'Editor',
                MemberRoleDto.viewer || null => 'Viewer',
              },
              'canWrite': s.role != null && s.role != MemberRoleDto.viewer,
              'isPersonal': s.isPersonal,
              'cryptoReady': s.cryptoReady,
              'memberCount': s.memberCount.toInt(),
            },
        ]),
      );
    }
    return const ServiceCallResponseDto(resultJson: 'null');
  }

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
    'pending invitation tracks PendingHost phase, clears on space convergence, and publishes updated spaces to SessionRoot',
    (tester) async {
      AppWebSurfaceDriver.testFactoryOverride = () => _NoopWebSurfaceDriver();
      addTearDown(() => AppWebSurfaceDriver.testFactoryOverride = null);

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
            builder: (context, _) => SessionRoot(controller: controller),
          ),
        ),
      );
      await tester.pump();
      await tester.runAsync(
        () => Future<void>.delayed(const Duration(milliseconds: 30)),
      );

      final rootState = tester.state<SessionRootState>(
        find.byType(SessionRoot),
      );
      final publishedSpaces = <List<String>>[];
      final sub = rootState.hostGateway!.spacesUpdates.listen((spaces) {
        publishedSpaces.add([for (final s in spaces) s.spaceHex]);
      });
      addTearDown(sub.cancel);

      final joined = await controller.claimInvitation('deadbeef');
      expect(joined, isNull);
      expect(controller.pendingInvitations, hasLength(1));
      expect(controller.pendingInvitations.single.domainHex, 'dom_pending');
      expect(controller.pendingInvitations.single.hintSpaceName, 'Collab Hint');
      expect(
        controller.pendingInvitations.single.phase,
        InvitationPhaseDto.pendingHost,
      );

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
          isPersonal: false,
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
          serviceEvents: const [],
          serviceDirectives: const [],
          nextCursor: BigInt.one,
          lagged: false,
        ),
      );
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 50));

      expect(controller.pendingInvitations, isEmpty);
      expect(controller.selectedSpace?.spaceHex, 'space_joined');
      expect(publishedSpaces.last, ['space_joined']);

      await tester.runAsync(() async => controller.dispose());
      await tester.pumpWidget(const SizedBox.shrink());
    },
  );

  testWidgets(
    'persisted PendingHost invitation loads on bootstrap and cancels cleanly',
    (tester) async {
      final watchController = StreamController<WatchBatchDto>.broadcast();
      addTearDown(watchController.close);
      final gateway = _FakeClientGateway(watchController.stream)
        ..currentPending = [
          const PendingInvitationDto(
            invitationHex: 'inv_offline',
            domainHex: 'dom_offline',
            hintSpaceName: 'Offline Space',
            role: GrantableRoleDto.editor,
            includeHistory: true,
            phase: InvitationPhaseDto.pendingHost,
            inviterHex: 'inviter_1',
          ),
        ];
      final controller = WorkspaceController(
        gateway: gateway,
        dataDir: '/tmp/noosalt-gui-test-offline',
      );
      await controller.bootstrap();

      expect(controller.pendingInvitations, hasLength(1));
      expect(
        controller.pendingInvitations.single.hintSpaceName,
        'Offline Space',
      );

      await controller.cancelPendingInvitation('inv_offline');
      expect(gateway.cancelledInvitations, ['inv_offline']);
      expect(controller.pendingInvitations, isEmpty);

      controller.dispose();
    },
  );

  testWidgets(
    'watch events update space domain sync progress and settle on idle',
    (tester) async {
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
            isPersonal: false,
          ),
        ];
      final controller = WorkspaceController(
        gateway: gateway,
        dataDir: '/tmp/noosalt-gui-test-progress',
      );
      await controller.bootstrap();

      expect(controller.domainSyncProgress['dom_alpha'], isNull);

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
              kind: WatchEventKindDto.outboxUpdated,
              domainHex: 'dom_alpha',
              detail: 'OutboxUpdated',
            ),
          ],
          serviceEvents: const [],
          serviceDirectives: const [],
          nextCursor: BigInt.one,
          lagged: false,
        ),
      );
      await tester.pumpAndSettle();

      final activeProgress = controller.domainSyncProgress['dom_alpha'];
      expect(activeProgress, isNotNull);
      expect(activeProgress!.phase, DomainSyncPhaseDto.syncingBodies);
      expect(activeProgress.bytesDone, BigInt.from(512));
      expect(activeProgress.bytesTotal, BigInt.from(1024));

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
              kind: WatchEventKindDto.domainConverged,
              domainHex: 'dom_alpha',
              detail: 'DomainConverged',
            ),
          ],
          serviceEvents: const [],
          serviceDirectives: const [],
          nextCursor: BigInt.two,
          lagged: false,
        ),
      );
      await tester.pumpAndSettle();

      final settledProgress = controller.domainSyncProgress['dom_alpha'];
      expect(settledProgress?.phase, DomainSyncPhaseDto.idle);

      controller.dispose();
    },
  );
}
