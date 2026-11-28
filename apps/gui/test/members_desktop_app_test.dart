import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:gui/main.dart';
import 'package:gui/src/app_root/session_root.dart';
import 'package:gui/src/bridge/gateway.dart';
import 'package:gui/src/runtime/app_web_surface_driver.dart';
import 'package:gui/src/rust/api/dto.dart';
import 'package:gui/src/state/workspace_controller.dart';

class _RecordingWebSurfaceDriver implements AppWebSurfaceDriver {
  final List<String> createdViewIds = [];
  final List<String> loadedUrls = [];
  final List<bool> visibilityHistory = [];
  final List<Rect> boundsHistory = [];
  final List<String> disposedViewIds = [];
  int snapshotCalls = 0;

  @override
  Future<bool> create({
    required String viewId,
    required Rect bounds,
    required bool visible,
    String? initialUrl,
  }) async {
    createdViewIds.add(viewId);
    boundsHistory.add(bounds);
    visibilityHistory.add(visible);
    if (initialUrl != null) loadedUrls.add(initialUrl);
    return true;
  }

  @override
  Future<void> setBounds({
    required String viewId,
    required Rect bounds,
  }) async {
    boundsHistory.add(bounds);
  }

  @override
  Future<void> setVisible({
    required String viewId,
    required bool visible,
  }) async {
    visibilityHistory.add(visible);
  }

  @override
  Future<void> loadUrl({
    required String viewId,
    required String url,
  }) async {
    loadedUrls.add(url);
  }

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
  }) async {}

  @override
  void setNativeKeyHandler(
    void Function(String viewId, Map<String, dynamic> event)? handler,
  ) {}

  @override
  Future<Uint8List?> snapshot({required String viewId}) async {
    snapshotCalls++;
    return null;
  }

  @override
  Future<void> dispose({required String viewId}) async {
    disposedViewIds.add(viewId);
  }
}

class _RecordingClientGateway implements ClientGateway {
  final Stream<WatchBatchDto> _watchStream;

  _RecordingClientGateway(this._watchStream);

  final List<TargetKindDto> spawnWorkbenchTargetCalls = [];
  final List<bool> spawnWorkbenchRescueCalls = [];
  final List<
    ({
      BigInt pid,
      GrantableRoleDto role,
      GrantAudienceSpecDto audience,
      BigInt? expiresAtUnixSecs,
    })
  >
  inviteCalls = [];
  final List<String> revokedGrantIds = [];
  final List<({String userHex, GrantableRoleDto role})> setRoleCalls = [];
  final List<String> removedMemberHexes = [];
  final List<String> transferredOwnerHexes = [];
  final List<
    ({BigInt pid, String mountPoint, String spaceSubpath, bool writable})
  >
  grantMountCalls = [];
  List<SpaceGrantDto> grants = [
    const SpaceGrantDto(
      grantIdHex: 'deadbeef11223344deadbeef11223344',
      domainHex: 'dom_alpha',
      spaceHex: 'space_alpha',
      issuerHex: _ownerHex,
      role: GrantableRoleDto.editor,
      includeHistory: true,
      audienceKind: GrantAudienceDto.open,
      maxUses: 3,
      uses: 1,
      lifecycle: GrantLifecycleDto.active,
    ),
  ];
  BigInt _nextPid = BigInt.from(10);

  static const String _ownerHex =
      'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
  static const String _editorHex =
      'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb';
  static const String _secretBundleHex =
      'cafebabecafebabecafebabecafebabecafebabecafebabecafebabecafebabe';
  static const String _invitationHex =
      '1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef';

  final SpaceSummaryDto _space = SpaceSummaryDto(
    spaceHex: 'space_alpha',
    domainHex: 'dom_alpha',
    rootResourceHex: 'root_alpha',
    name: 'Alpha Space',
    ownerHex: _ownerHex,
    role: MemberRoleDto.owner,
    memberCount: BigInt.two,
    cryptoReady: true,
    isPersonal: false,
  );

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
          userHex: _ownerHex,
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
    userHex: _ownerHex,
    addrs: [],
  );

  @override
  Future<NodeStatusDto> nodeStatus({required BigInt nodeId}) async =>
      NodeStatusDto(
        nodeId: BigInt.one,
        storeHex: 'store_1',
        identityState: NodeIdentityStateDto.unlocked,
        userHex: _ownerHex,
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
        chatMediaBytes: BigInt.zero,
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
  Future<List<SpaceSummaryDto>> listSpaces({required BigInt nodeId}) async => [
    _space,
  ];

  @override
  Future<List<PendingInvitationDto>> listPendingInvitations({
    required BigInt nodeId,
  }) async => const [];

  @override
  Future<void> cancelPendingInvitation({
    required BigInt nodeId,
    required String invitationHex,
  }) async {}

  @override
  Future<List<DomainSyncProgressDto>> listDomainSyncProgress({
    required BigInt nodeId,
  }) async => const [];

  @override
  Future<List<SpaceGrantDto>> membersListGrants({
    required BigInt nodeId,
    required BigInt pid,
    String? spaceHex,
  }) async => List<SpaceGrantDto>.of(grants);

  @override
  Future<ManagementActionResultDto> membersRevokeGrant({
    required BigInt nodeId,
    required BigInt pid,
    required String grantIdHex,
    String? spaceHex,
  }) async {
    revokedGrantIds.add(grantIdHex);
    grants = grants
        .map(
          (g) => g.grantIdHex == grantIdHex
              ? SpaceGrantDto(
                  grantIdHex: g.grantIdHex,
                  domainHex: g.domainHex,
                  spaceHex: g.spaceHex,
                  issuerHex: g.issuerHex,
                  role: g.role,
                  includeHistory: g.includeHistory,
                  audienceKind: g.audienceKind,
                  targetUserHex: g.targetUserHex,
                  maxUses: g.maxUses,
                  expiresAtUnixSecs: g.expiresAtUnixSecs,
                  uses: g.uses,
                  lifecycle: GrantLifecycleDto.revoked,
                )
              : g,
        )
        .toList(growable: false);
    return const ManagementActionResultDto(controlHex: 'ctrl_revoke_1');
  }

  @override
  Future<ManagementActionResultDto> membersSetRole({
    required BigInt nodeId,
    required BigInt pid,
    required String userHex,
    required GrantableRoleDto role,
    String? spaceHex,
  }) async {
    setRoleCalls.add((userHex: userHex, role: role));
    return const ManagementActionResultDto(controlHex: 'ctrl_role_1');
  }

  @override
  Future<ManagementActionResultDto> membersRemoveMember({
    required BigInt nodeId,
    required BigInt pid,
    required String userHex,
    String? spaceHex,
  }) async {
    removedMemberHexes.add(userHex);
    return const ManagementActionResultDto(controlHex: 'ctrl_remove_1');
  }

  @override
  Future<ManagementActionResultDto> membersTransferOwnership({
    required BigInt nodeId,
    required BigInt pid,
    required String newOwnerHex,
    String? spaceHex,
  }) async {
    transferredOwnerHexes.add(newOwnerHex);
    return const ManagementActionResultDto(controlHex: 'ctrl_transfer_1');
  }

  @override
  Future<SafeRasterImageDto?> getSelfAvatarBytes({required BigInt nodeId}) async =>
      null;

  @override
  Future<HostAssetInfoDto?> hostGetAssetMeta({
    required BigInt nodeId,
    required BigInt callerPid,
    required String slot,
  }) async => null;

  @override
  Future<List<ApproverPairingDto>> listPairings({
    required BigInt nodeId,
  }) async => const [];

  @override
  Future<List<DeviceInfoDto>> listDevices({required BigInt nodeId}) async =>
      const [];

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
  }) async {
    spawnWorkbenchTargetCalls.add(target);
    spawnWorkbenchRescueCalls.add(target == TargetKindDto.sessionRescue);
    final pid = _nextPid;
    _nextPid += BigInt.one;
    return LaunchedProcessDto(
      pid: pid,
      kind: ProcessKindDto.gui,
      appId: 'sys.workbench',
      name: {'en': 'Workbench'},
      scope: DomainKindDto.home,
      uiKit: true,
      launchType: LaunchTypeDto.singleton,
      builtIn: true,
      treeHashHex: '00',
      entryPath: '/app/index.html',
      entryHtml:
          '<!doctype html><html><head></head><body>Workbench</body></html>',
      appFiles: const [],
      mounts: const [],
      capabilities: const [
        'sys:wm',
        'sys:spaces:read',
        'sys:pkg:read',
        'intent:open',
      ],
      httpHosts: const [],
    );
  }

  @override
  Future<String> procSessionSnapshotJson({
    required BigInt nodeId,
    required BigInt workbenchPid,
  }) async => '{"wm_seq":0,"instances":[]}';

  @override
  Future<List<SpaceSummaryDto>> procListSpacesForPid({
    required BigInt nodeId,
    required BigInt pid,
  }) async => [_space];

  LaunchedProcessDto makeChildProc(BigInt desktopPid, String appId) {
    final pid = _nextPid;
    _nextPid += BigInt.one;
    return LaunchedProcessDto(
      pid: pid,
      ppid: desktopPid,
      kind: ProcessKindDto.gui,
      appId: appId,
      name: {'en': appId == 'sys.members' ? 'Members' : 'Files'},
      scope: DomainKindDto.space,
      uiKit: true,
      launchType: LaunchTypeDto.singleton,
      builtIn: true,
      treeHashHex: '11',
      entryPath: '/app/index.html',
      entryHtml:
          '<!doctype html><html><head></head><body>SECRET_CHILD_HTML</body></html>',
      appFiles: const [],
      mounts: const [],
      capabilities: appId == 'sys.members'
          ? const [
              'domain:read:current_space',
              'domain:manage:space_governance',
              'vfs:mount:current_space:etc_members:ro',
            ]
          : const [
              'intent:pick_files',
              'intent:open',
            ],
      httpHosts: const [],
    );
  }

  @override
  Future<List<VfsMountDto>> procGrantMount({
    required BigInt nodeId,
    required BigInt pid,
    required String mountPoint,
    required String spaceSubpath,
    required bool writable,
  }) async {
    grantMountCalls.add((
      pid: pid,
      mountPoint: mountPoint,
      spaceSubpath: spaceSubpath,
      writable: writable,
    ));
    return [
      VfsMountDto(
        mountPoint: mountPoint,
        readonly: !writable,
        source: 'space:$spaceSubpath',
      ),
    ];
  }

  @override
  Future<List<PackageSummaryDto>> pkgListInstalled({
    required BigInt nodeId,
    required BigInt pid,
  }) async => const [];

  @override
  Future<List<BigInt>> procKill({
    required BigInt nodeId,
    required BigInt pid,
  }) async => [pid];

  @override
  Future<List<MemberDto>> membersList({
    required BigInt nodeId,
    required BigInt pid,
    String? spaceHex,
  }) async => const [
    MemberDto(
      userHex: _ownerHex,
      role: MemberRoleDto.owner,
      displayName: 'Alice Owner',
      profileName: 'Alice Owner',
      hasSpaceNameOverride: false,
      hasSpaceAvatarOverride: false,
    ),
    MemberDto(
      userHex: _editorHex,
      role: MemberRoleDto.editor,
      displayName: 'Bob Editor',
      profileName: 'Bob Editor',
      hasSpaceNameOverride: false,
      hasSpaceAvatarOverride: false,
    ),
  ];

  @override
  Future<InvitationCreatedDto> membersCreateInvitation({
    required BigInt nodeId,
    required BigInt pid,
    required GrantableRoleDto role,
    required GrantAudienceSpecDto audience,
    BigInt? expiresAtUnixSecs,
    String? spaceHex,
  }) async {
    inviteCalls.add((
      pid: pid,
      role: role,
      audience: audience,
      expiresAtUnixSecs: expiresAtUnixSecs,
    ));
    return const InvitationCreatedDto(
      invitationHex: _invitationHex,
      domainHex: 'dom_alpha',
      bundleHex: _secretBundleHex,
    );
  }

  @override
  Future<Uint8List> readSysAsset({required String path}) async => Uint8List(0);

  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}

void main() {
  testWidgets(
    'SessionRoot boots flat Stage WebView, isolates invite secret in trusted modal, occludes on modals, and supports Safe Mode',
    (tester) async {
      tester.view.physicalSize = const Size(1280, 840);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      final fakeDriver = _RecordingWebSurfaceDriver();
      AppWebSurfaceDriver.testFactoryOverride = () => fakeDriver;
      addTearDown(() {
        AppWebSurfaceDriver.testFactoryOverride = null;
      });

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

      final watchController = StreamController<WatchBatchDto>.broadcast();
      addTearDown(watchController.close);
      final gateway = _RecordingClientGateway(watchController.stream);
      final controller = WorkspaceController(
        gateway: gateway,
        dataDir: '/tmp/noosalt-members-test',
        localeOverride: const Locale('en'),
      );
      await controller.bootstrap();

      await tester.pumpWidget(ClientGuiApp(controller: controller));
      await tester.pumpAndSettle();
      await tester.runAsync(
        () => Future<void>.delayed(const Duration(milliseconds: 60)),
      );
      await tester.pump();

      // 1. No Flutter outer Space chrome; single native WebView loaded Stage origin URL.
      expect(
        find.byKey(const ValueKey('desktop_space_members_button')),
        findsNothing,
      );
      expect(find.widgetWithText(FilledButton, 'Members'), findsNothing);
      expect(gateway.spawnWorkbenchRescueCalls, [false]);
      expect(fakeDriver.createdViewIds, hasLength(1));
      expect(fakeDriver.loadedUrls, hasLength(1));
      expect(
        fakeDriver.loadedUrls.single,
        matches(RegExp(r'^http://localhost:\d+/stage/[0-9a-f]+/index\.html$')),
      );

      final rootState = tester.state<SessionRootState>(
        find.byType(SessionRoot),
      );
      final dispatcher = rootState.hostGateway!.rpcDispatcher;
      final workbenchPid = dispatcher.desktopProc!.pid;

      // 2. Register Members child process via HostRpcDispatcher.
      final membersProc = gateway.makeChildProc(workbenchPid, 'sys.members');
      dispatcher.registerChildProcess(membersProc);
      dispatcher.syncFocusedPid(membersProc.pid);
      final membersPid = membersProc.pid;

      final members = await dispatcher.dispatch(membersPid, 'members.list', {});
      expect(members, hasLength(2));

      // 3. Members requests invitation -> Trusted modal opens and native WebView hides!
      final inviteFuture = dispatcher.dispatch(
        membersPid,
        'members.createInvite',
        {
          'role': 'Editor',
          'audience': {'kind': 'open', 'maxUses': 1},
        },
      );
      await tester.pumpAndSettle();

      expect(find.byKey(const ValueKey('trusted_invite_dialog')), findsOneWidget);
      expect(find.text('Confirm Space Invitation'), findsOneWidget);
      expect(find.text('Include existing files & history'), findsOneWidget);
      expect(fakeDriver.visibilityHistory.last, isFalse);

      await tester.tap(find.byKey(const ValueKey('trusted_invite_confirm')));
      await tester.pumpAndSettle();

      expect(gateway.inviteCalls, hasLength(1));
      expect(gateway.inviteCalls.single.pid, membersPid);
      expect(gateway.inviteCalls.single.role, GrantableRoleDto.editor);
      expect(gateway.inviteCalls.single.audience.kind, GrantAudienceDto.open);
      expect(gateway.inviteCalls.single.audience.maxUses, 1);
      expect(gateway.inviteCalls.single.expiresAtUnixSecs, isNull);

      await tester.tap(find.byKey(const ValueKey('trusted_invite_copy_code')));
      await tester.pump();
      expect(clipboardText, _RecordingClientGateway._secretBundleHex);

      await tester.tap(find.byKey(const ValueKey('trusted_invite_done')));
      await tester.pumpAndSettle();

      final inviteReply = (await inviteFuture)! as Map<String, Object?>;
      expect(inviteReply['status'], 'created');
      expect(
        inviteReply['invitationHex'],
        _RecordingClientGateway._invitationHex,
      );
      expect(inviteReply.toString(), isNot(contains('cafebabe')));
      expect(fakeDriver.visibilityHistory.last, isTrue);

      // 4. Entering Safe Mode spawns SessionRescue workbench & shows HostTrustedOverlay banner.
      rootState.setSafeMode(true);
      await tester.pumpAndSettle();
      await tester.runAsync(
        () => Future<void>.delayed(const Duration(milliseconds: 50)),
      );
      await tester.pump();

      expect(gateway.spawnWorkbenchRescueCalls, [false, true]);
      expect(
        find.byKey(const ValueKey('session_safe_mode_banner')),
        findsOneWidget,
      );

      await tester.tap(
        find.byKey(const ValueKey('exit_session_safe_mode_button')),
      );
      await tester.pumpAndSettle();
      for (var i = 0; i < 4 && gateway.spawnWorkbenchRescueCalls.length < 3; i++) {
        await tester.runAsync(
          () => Future<void>.delayed(const Duration(milliseconds: 25)),
        );
        await tester.pump();
      }
      expect(gateway.spawnWorkbenchRescueCalls, [false, true, false]);
      expect(
        find.byKey(const ValueKey('session_safe_mode_banner')),
        findsNothing,
      );

      await tester.runAsync(() async {
        controller.dispose();
      });
      await tester.pumpWidget(const SizedBox.shrink());
      for (var i = 0; i < 4 && fakeDriver.disposedViewIds.isEmpty; i++) {
        await tester.runAsync(
          () => Future<void>.delayed(const Duration(milliseconds: 25)),
        );
        await tester.pump();
      }
      expect(fakeDriver.disposedViewIds, isNotEmpty);
    },
  );

  testWidgets(
    'Members RPC forwards Open maxUses & expiry, revokes grants, and wm.grantMount confirms via trusted modal',
    (tester) async {
      tester.view.physicalSize = const Size(1280, 900);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      final fakeDriver = _RecordingWebSurfaceDriver();
      AppWebSurfaceDriver.testFactoryOverride = () => fakeDriver;
      addTearDown(() {
        AppWebSurfaceDriver.testFactoryOverride = null;
      });

      final watchController = StreamController<WatchBatchDto>.broadcast();
      addTearDown(watchController.close);
      final gateway = _RecordingClientGateway(watchController.stream);
      final controller = WorkspaceController(
        gateway: gateway,
        dataDir: '/tmp/noosalt-members-grants-test',
        localeOverride: const Locale('en'),
      );
      await controller.bootstrap();

      await tester.pumpWidget(ClientGuiApp(controller: controller));
      await tester.pumpAndSettle();
      await tester.runAsync(
        () => Future<void>.delayed(const Duration(milliseconds: 60)),
      );

      final rootState = tester.state<SessionRootState>(
        find.byType(SessionRoot),
      );
      final dispatcher = rootState.hostGateway!.rpcDispatcher;
      final workbenchPid = dispatcher.desktopProc!.pid;

      final membersProc = gateway.makeChildProc(workbenchPid, 'sys.members');
      dispatcher.registerChildProcess(membersProc);
      dispatcher.syncFocusedPid(membersProc.pid);
      final membersPid = membersProc.pid;

      final expirySecs =
          DateTime.now().add(const Duration(hours: 24)).millisecondsSinceEpoch ~/
          1000;
      final inviteFuture = dispatcher.dispatch(
        membersPid,
        'members.createInvite',
        {
          'role': 'Editor',
          'audience': {'kind': 'open', 'maxUses': null},
          'expiresAtUnixSecs': expirySecs,
        },
      );
      await tester.pumpAndSettle();

      expect(find.byKey(const ValueKey('trusted_invite_dialog')), findsOneWidget);
      expect(find.text('Unlimited'), findsWidgets);
      expect(find.textContaining('Until '), findsOneWidget);

      await tester.tap(find.byKey(const ValueKey('trusted_invite_confirm')));
      await tester.pumpAndSettle();
      expect(gateway.inviteCalls, hasLength(1));
      expect(gateway.inviteCalls.single.audience.kind, GrantAudienceDto.open);
      expect(gateway.inviteCalls.single.audience.maxUses, isNull);
      expect(
        gateway.inviteCalls.single.expiresAtUnixSecs,
        BigInt.from(expirySecs),
      );

      await tester.tap(find.byKey(const ValueKey('trusted_invite_done')));
      await tester.pumpAndSettle();
      await inviteFuture;

      // Focus Members window before subsequent foreground governance modals.
      dispatcher.syncFocusedPid(membersPid);

      // Cancelling revoke confirmation modal leaves grant untouched.
      final revokeCancelFuture = dispatcher.dispatch(
        membersPid,
        'members.revokeGrant',
        {'grantIdHex': 'deadbeef11223344deadbeef11223344'},
      );
      await tester.pumpAndSettle();
      expect(
        find.byKey(const ValueKey('confirm_revoke_grant_dialog')),
        findsOneWidget,
      );
      await tester.tap(find.byKey(const ValueKey('confirm_revoke_grant_cancel')));
      await tester.pumpAndSettle();
      final revokeCancelRes = (await revokeCancelFuture)! as Map<String, Object?>;
      expect(revokeCancelRes['status'], 'cancelled');
      expect(gateway.revokedGrantIds, isEmpty);

      // Confirming revoke confirmation modal executes revocation.
      dispatcher.syncFocusedPid(membersPid);
      final revokeConfirmFuture = dispatcher.dispatch(
        membersPid,
        'members.revokeGrant',
        {'grantIdHex': 'deadbeef11223344deadbeef11223344'},
      );
      await tester.pumpAndSettle();
      expect(
        find.byKey(const ValueKey('confirm_revoke_grant_dialog')),
        findsOneWidget,
      );
      await tester.tap(find.byKey(const ValueKey('confirm_revoke_grant_confirm')));
      await tester.pumpAndSettle();
      final revokeRes = (await revokeConfirmFuture)! as Map<String, Object?>;
      expect(revokeRes['status'], 'revoked');
      expect(revokeRes['controlHex'], 'ctrl_revoke_1');
      expect(gateway.revokedGrantIds, ['deadbeef11223344deadbeef11223344']);

      final updatedGrants =
          (await dispatcher.dispatch(membersPid, 'members.listGrants', {}))!
              as List;
      expect((updatedGrants.single as Map)['lifecycle'], 'revoked');

      // Root Space governance host confirmation modals: setRole, removeMember, transferOwnership.
      dispatcher.syncFocusedPid(membersPid);
      final setRoleFuture = dispatcher.dispatch(membersPid, 'members.setRole', {
        'userHex': _RecordingClientGateway._editorHex,
        'role': 'Manager',
      });
      await tester.pumpAndSettle();
      expect(
        find.byKey(const ValueKey('confirm_set_member_role_dialog')),
        findsOneWidget,
      );
      await tester.tap(
        find.byKey(const ValueKey('confirm_set_member_role_confirm')),
      );
      await tester.pumpAndSettle();
      final setRoleRes = (await setRoleFuture)! as Map<String, Object?>;
      expect(setRoleRes['status'], 'updated');
      expect(setRoleRes['controlHex'], 'ctrl_role_1');
      expect(gateway.setRoleCalls.single.role, GrantableRoleDto.manager);

      dispatcher.syncFocusedPid(membersPid);
      final removeCancelFuture = dispatcher.dispatch(
        membersPid,
        'members.removeMember',
        {'userHex': _RecordingClientGateway._editorHex},
      );
      await tester.pumpAndSettle();
      await tester.tap(
        find.byKey(const ValueKey('confirm_remove_member_cancel')),
      );
      await tester.pumpAndSettle();
      expect(((await removeCancelFuture)! as Map)['status'], 'cancelled');
      expect(gateway.removedMemberHexes, isEmpty);

      dispatcher.syncFocusedPid(membersPid);
      final removeConfirmFuture = dispatcher.dispatch(
        membersPid,
        'members.removeMember',
        {'userHex': _RecordingClientGateway._editorHex},
      );
      await tester.pumpAndSettle();
      await tester.tap(
        find.byKey(const ValueKey('confirm_remove_member_confirm')),
      );
      await tester.pumpAndSettle();
      expect(((await removeConfirmFuture)! as Map)['status'], 'removed');
      expect(gateway.removedMemberHexes, [_RecordingClientGateway._editorHex]);

      dispatcher.syncFocusedPid(membersPid);
      final transferFuture = dispatcher.dispatch(
        membersPid,
        'members.transferOwnership',
        {'newOwnerHex': _RecordingClientGateway._editorHex},
      );
      await tester.pumpAndSettle();
      expect(
        find.byKey(const ValueKey('confirm_transfer_ownership_dialog')),
        findsOneWidget,
      );
      await tester.tap(
        find.byKey(const ValueKey('confirm_transfer_ownership_confirm')),
      );
      await tester.pumpAndSettle();
      expect(((await transferFuture)! as Map)['status'], 'transferred');
      expect(gateway.transferredOwnerHexes, [_RecordingClientGateway._editorHex]);

      dispatcher.syncFocusedPid(membersPid);
      final mountFuture = dispatcher.dispatch(membersPid, 'sys.requestMount', {
        'mountPoint': '/space/shared',
        'spaceSubpath': '/docs',
        'writable': true,
      });
      await tester.pumpAndSettle();
      expect(find.byKey(const ValueKey('mount_grant_confirm')), findsOneWidget);
      await tester.tap(find.byKey(const ValueKey('mount_grant_confirm')));
      await tester.pumpAndSettle();

      final mounts = (await mountFuture)! as List;
      expect(mounts, hasLength(1));
      expect((mounts.single as Map)['mountPoint'], '/space/shared');
      expect(gateway.grantMountCalls, hasLength(1));
      expect(gateway.grantMountCalls.single.pid, membersPid);
      expect(gateway.grantMountCalls.single.spaceSubpath, '/docs');

      await tester.runAsync(() async {
        controller.dispose();
      });
      await tester.pumpWidget(const SizedBox.shrink());
      await tester.runAsync(
        () => Future<void>.delayed(const Duration(milliseconds: 40)),
      );
    },
  );
}
