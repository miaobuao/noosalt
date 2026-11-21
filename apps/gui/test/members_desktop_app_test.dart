import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:gui/main.dart';
import 'package:gui/src/bridge/gateway.dart';
import 'package:gui/src/runtime/app_web_surface_driver.dart';
import 'package:gui/src/rust/api/dto.dart';
import 'package:gui/src/state/workspace_controller.dart';
import 'package:gui/src/ui/screens/desktop_surface.dart';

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

  final List<TargetKindDto> spawnDesktopTargetCalls = [];
  final List<bool> spawnDesktopForceBuiltinCalls = [];
  final List<
    ({
      BigInt pid,
      MemberRoleDto role,
      String? expectedUserHex,
      int? maxUses,
      BigInt? expiresAtUnixSecs,
    })
  >
  inviteCalls = [];
  final List<String> revokedGrantIds = [];
  final List<({BigInt pid, String mountPoint, String spaceSubpath, bool writable})>
  grantMountCalls = [];
  List<SpaceGrantDto> grants = [
    const SpaceGrantDto(
      grantIdHex: 'deadbeef11223344deadbeef11223344',
      domainHex: 'dom_alpha',
      spaceHex: 'space_alpha',
      issuerHex: _ownerHex,
      role: MemberRoleDto.editor,
      includeHistory: true,
      audienceKind: GrantAudienceDto.open,
      maxUses: 3,
      uses: 1,
      revoked: false,
      expired: false,
      exhausted: false,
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
  );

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
  }) async => AccountsWorkspaceDto(
    rootDir: rootDir,
    activeAccountId: '0123456789abcdef0123456789abcdef',
    accounts: [
      AccountSessionDto(
        accountId: '0123456789abcdef0123456789abcdef',
        userHex: _ownerHex,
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
        lockState: LockStateDto.unlocked,
        userHex: _ownerHex,
        deviceHex: 'dev_1',
        endpointHex: 'ep_1',
        addrs: const [],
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
  Future<List<SpaceGrantDto>> listSpaceGrants({
    required BigInt nodeId,
    required String spaceHex,
  }) async => List<SpaceGrantDto>.of(grants);

  @override
  Future<ManagementActionResultDto> revokeSpaceGrant({
    required BigInt nodeId,
    required String spaceHex,
    required String grantIdHex,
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
                  revoked: true,
                  expired: g.expired,
                  exhausted: g.exhausted,
                )
              : g,
        )
        .toList(growable: false);
    return const ManagementActionResultDto(executed: true);
  }

  @override
  Future<List<SpaceGrantDto>> membersListGrants({
    required BigInt nodeId,
    required BigInt pid,
  }) async => List<SpaceGrantDto>.of(grants);

  @override
  Future<ManagementActionResultDto> membersRevokeGrant({
    required BigInt nodeId,
    required BigInt pid,
    required String grantIdHex,
  }) => revokeSpaceGrant(
    nodeId: nodeId,
    spaceHex: _space.spaceHex,
    grantIdHex: grantIdHex,
  );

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
  Future<LaunchedProcessDto> procSpawnDesktop({
    required BigInt nodeId,
    required String spaceHex,
    required TargetKindDto target,
  }) async {
    spawnDesktopTargetCalls.add(target);
    final forceBuiltin = target == TargetKindDto.spaceRescue;
    spawnDesktopForceBuiltinCalls.add(forceBuiltin);
    final pid = _nextPid;
    _nextPid += BigInt.one;
    return LaunchedProcessDto(
      pid: pid,
      kind: ProcessKindDto.gui,
      appId: 'com.noosalt.desktop',
      name: 'Desktop',
      uiKit: true,
      launchMode: LaunchModeDto.singleInstance,
      builtIn: true,
      treeHashHex: '00',
      entryPath: '/app/index.html',
      entryHtml: '<!doctype html><html><head></head><body>Desktop</body></html>',
      appFiles: const [],
      mounts: const [],
      capabilities: const [
        'com.noosalt.wm@1',
        'com.noosalt.pkg@1:read',
        'com.noosalt.intent@1:open',
        'com.noosalt.bindings@1',
      ],
    );
  }

  @override
  Future<LaunchedProcessDto> procSpawnApp({
    required BigInt nodeId,
    required BigInt desktopPid,
    required String appId,
  }) async {
    final pid = _nextPid;
    _nextPid += BigInt.one;
    return LaunchedProcessDto(
      pid: pid,
      ppid: desktopPid,
      kind: ProcessKindDto.gui,
      appId: appId,
      name: appId == 'com.noosalt.members' ? 'Members' : 'Files',
      uiKit: true,
      launchMode: LaunchModeDto.singleInstance,
      builtIn: true,
      treeHashHex: '11',
      entryPath: '/app/index.html',
      entryHtml: '<!doctype html><html><head></head><body>SECRET_CHILD_HTML</body></html>',
      appFiles: const [],
      mounts: const [],
      capabilities: appId == 'com.noosalt.members'
          ? const ['com.noosalt.members@1:read', 'com.noosalt.members@1:manage']
          : const [
              'com.noosalt.intent@1:pick_files',
              'com.noosalt.intent@1:open',
            ],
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
  }) async => const [
    MemberDto(userHex: _ownerHex, role: MemberRoleDto.owner, isOwner: true),
    MemberDto(userHex: _editorHex, role: MemberRoleDto.editor, isOwner: false),
  ];

  @override
  Future<InvitationCreatedDto> membersCreateInvitation({
    required BigInt nodeId,
    required BigInt pid,
    required MemberRoleDto role,
    String? expectedUserHex,
    int? maxUses,
    BigInt? expiresAtUnixSecs,
  }) async {
    inviteCalls.add((
      pid: pid,
      role: role,
      expectedUserHex: expectedUserHex,
      maxUses: maxUses,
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
    'unified AppWebSurface boots per-pid origin, isolates invite secret in trusted modal, occludes on modals/menus, and supports Safe Mode',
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
        () => Future<void>.delayed(const Duration(milliseconds: 40)),
      );
      await tester.pump();

      // 1. Outer Space top bar & outer Members button must be gone; native WebView loaded loopback URL.
      expect(
        find.byKey(const ValueKey('desktop_space_members_button')),
        findsNothing,
      );
      expect(find.widgetWithText(FilledButton, 'Members'), findsNothing);
      expect(gateway.spawnDesktopForceBuiltinCalls, [false]);
      expect(fakeDriver.createdViewIds, isNotEmpty);
      expect(fakeDriver.loadedUrls, hasLength(1));
      expect(
        fakeDriver.loadedUrls.single,
        matches(RegExp(r'^http://localhost:\d+/s/[0-9a-f]{64}/index\.html$')),
      );

      final surfaceState = tester.state<DesktopSurfaceState>(
        find.byType(DesktopSurface),
      );
      final dispatcher = surfaceState.dispatcher!;
      final desktopPid = dispatcher.desktopProc!.pid;

      // 2. Desktop spawns Members via HostRpcDispatcher -> opaque launchUrl ONLY (zero entryHtml/appFiles).
      final spawned = await tester.runAsync(
        () => dispatcher.dispatch(desktopPid, 'proc.spawn', {
          'appId': 'com.noosalt.members',
        }),
      );
      final spawnedMap = spawned! as Map<String, Object?>;
      expect(spawnedMap.containsKey('entryHtml'), isFalse);
      expect(spawnedMap.containsKey('appFiles'), isFalse);
      expect(
        spawnedMap['launchUrl'],
        matches(RegExp(r'^http://localhost:\d+/s/[0-9a-f]{64}/index\.html$')),
      );
      expect(spawnedMap['launchUrl'], isNot(fakeDriver.loadedUrls.single));
      final membersPid = BigInt.from(spawnedMap['pid']! as int);

      // Members lists space members directly via its own authenticated pid.
      final members = await dispatcher.dispatch(membersPid, 'members.list', {});
      expect(members, hasLength(2));

      // 3. Members requests invitation -> Trusted modal opens and native WebView hides!
      final inviteFuture = dispatcher.dispatch(
        membersPid,
        'members.createInvite',
        {'role': 'Editor', 'maxUses': 1},
      );
      await tester.pumpAndSettle();

      expect(find.byKey(const ValueKey('trusted_invite_dialog')), findsOneWidget);
      expect(find.text('Confirm Space Invitation'), findsOneWidget);
      expect(find.text('Include existing files & history'), findsOneWidget);
      expect(surfaceState.isCovered, isTrue);
      expect(fakeDriver.visibilityHistory.last, isFalse);

      await tester.tap(find.byKey(const ValueKey('trusted_invite_confirm')));
      await tester.pumpAndSettle();

      expect(gateway.inviteCalls, hasLength(1));
      expect(gateway.inviteCalls.single.pid, membersPid);
      expect(gateway.inviteCalls.single.role, MemberRoleDto.editor);
      expect(gateway.inviteCalls.single.maxUses, 1);
      expect(gateway.inviteCalls.single.expiresAtUnixSecs, isNull);

      await tester.tap(find.byKey(const ValueKey('trusted_invite_copy_code')));
      await tester.pump();
      expect(clipboardText, _RecordingClientGateway._secretBundleHex);

      await tester.tap(find.byKey(const ValueKey('trusted_invite_done')));
      await tester.pumpAndSettle();

      final inviteReply = (await inviteFuture)! as Map<String, Object?>;
      expect(inviteReply['created'], isTrue);
      expect(inviteReply['invitationHex'], _RecordingClientGateway._invitationHex);
      expect(inviteReply.toString(), isNot(contains('cafebabe')));
      expect(surfaceState.isCovered, isFalse);
      expect(fakeDriver.visibilityHistory.last, isTrue);

      // 4. Long-press Space item opens showMenu -> bumps rootModalDepth -> occludes WebView -> Safe Mode toggle.
      await tester.longPress(
        find.byKey(const ValueKey('space_nav_item_space_alpha')),
      );
      await tester.pumpAndSettle();
      expect(controller.rootModalDepth.value, greaterThan(0));
      expect(surfaceState.isCovered, isTrue);
      expect(fakeDriver.visibilityHistory.last, isFalse);

      await tester.tap(
        find.byKey(const ValueKey('space_safe_mode_menu_space_alpha')),
      );
      await tester.pumpAndSettle();
      await tester.runAsync(
        () => Future<void>.delayed(const Duration(milliseconds: 40)),
      );
      await tester.pump();

      expect(controller.rootModalDepth.value, 0);
      expect(gateway.spawnDesktopForceBuiltinCalls, [false, true]);
      expect(
        find.byKey(const ValueKey('safe_mode_banner_space_alpha')),
        findsOneWidget,
      );

      await tester.tap(
        find.byKey(const ValueKey('exit_safe_mode_button_space_alpha')),
      );
      await tester.pumpAndSettle();
      await tester.runAsync(
        () => Future<void>.delayed(const Duration(milliseconds: 40)),
      );
      expect(gateway.spawnDesktopForceBuiltinCalls, [false, true, false]);
      expect(
        find.byKey(const ValueKey('safe_mode_banner_space_alpha')),
        findsNothing,
      );

      await tester.runAsync(() async {
        controller.dispose();
      });
      await tester.pumpWidget(const SizedBox.shrink());
      await tester.runAsync(
        () => Future<void>.delayed(const Duration(milliseconds: 30)),
      );
      expect(fakeDriver.disposedViewIds, isNotEmpty);
    },
  );

  testWidgets(
    'Members RPC forwards Open maxUses & expiry, revokes grants, and desktop wm.grantMount confirms via trusted modal',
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
        () => Future<void>.delayed(const Duration(milliseconds: 40)),
      );

      final surfaceState = tester.state<DesktopSurfaceState>(
        find.byType(DesktopSurface),
      );
      final dispatcher = surfaceState.dispatcher!;
      final desktopPid = dispatcher.desktopProc!.pid;

      final spawned = (await tester.runAsync(
        () => dispatcher.dispatch(desktopPid, 'proc.spawn', {
          'appId': 'com.noosalt.members',
        }),
      ))! as Map<String, Object?>;
      final membersPid = BigInt.from(spawned['pid']! as int);

      final expirySecs =
          DateTime.now().add(const Duration(hours: 24)).millisecondsSinceEpoch ~/
          1000;
      final inviteFuture = dispatcher.dispatch(
        membersPid,
        'members.createInvite',
        {
          'role': 'Editor',
          'maxUses': null,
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
      expect(gateway.inviteCalls.single.maxUses, isNull);
      expect(gateway.inviteCalls.single.expiresAtUnixSecs, BigInt.from(expirySecs));

      await tester.tap(find.byKey(const ValueKey('trusted_invite_done')));
      await tester.pumpAndSettle();
      await inviteFuture;

      // Revoke grant via Members RPC.
      final revokeRes = (await dispatcher.dispatch(
        membersPid,
        'members.revokeGrant',
        {'grantIdHex': 'deadbeef11223344deadbeef11223344'},
      ))! as Map<String, Object?>;
      expect(revokeRes['executed'], isTrue);
      expect(gateway.revokedGrantIds, ['deadbeef11223344deadbeef11223344']);

      final updatedGrants =
          (await dispatcher.dispatch(membersPid, 'members.listGrants', {}))!
              as List;
      expect((updatedGrants.single as Map)['revoked'], isTrue);

      // Desktop triggers wm.grantMount -> trusted modal confirms -> mount granted.
      final mountFuture = dispatcher.dispatch(desktopPid, 'wm.grantMount', {
        'targetPid': membersPid.toInt(),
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
        () => Future<void>.delayed(const Duration(milliseconds: 30)),
      );
    },
  );
}
