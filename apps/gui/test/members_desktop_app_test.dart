import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:gui/main.dart';
import 'package:gui/src/bridge/gateway.dart';
import 'package:gui/src/rust/api/dto.dart';
import 'package:gui/src/state/workspace_controller.dart';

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
  > inviteCalls = [];
  final List<String> revokedGrantIds = [];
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
  }) async =>
      BigInt.one;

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
  }) async =>
      const [];

  @override
  Future<void> cancelPendingInvitation({
    required BigInt nodeId,
    required String invitationHex,
  }) async {}

  @override
  Future<List<DomainSyncProgressDto>> listDomainSyncProgress({
    required BigInt nodeId,
  }) async =>
      const [];

  @override
  Future<List<SpaceGrantDto>> listSpaceGrants({
    required BigInt nodeId,
    required String spaceHex,
  }) async =>
      List<SpaceGrantDto>.of(grants);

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
    return const ManagementActionResultDto(
      executed: true,
    );
  }

  @override
  Future<List<SpaceGrantDto>> membersListGrants({
    required BigInt nodeId,
    required BigInt pid,
  }) async =>
      List<SpaceGrantDto>.of(grants);

  @override
  Future<ManagementActionResultDto> membersRevokeGrant({
    required BigInt nodeId,
    required BigInt pid,
    required String grantIdHex,
  }) =>
      revokeSpaceGrant(
        nodeId: nodeId,
        spaceHex: _space.spaceHex,
        grantIdHex: grantIdHex,
      );

  @override
  Future<List<ApproverPairingDto>> listPairings({
    required BigInt nodeId,
  }) async =>
      const [];

  @override
  Future<List<DeviceInfoDto>> listDevices({required BigInt nodeId}) async =>
      const [];

  @override
  Future<BigInt> latestCursor({required BigInt nodeId}) async => BigInt.zero;

  @override
  Stream<WatchBatchDto> watchEvents({
    required BigInt nodeId,
    required BigInt cursor,
  }) =>
      _watchStream;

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
      entryHtml: '<html></html>',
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
      entryHtml: '<html></html>',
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
  Future<List<PackageSummaryDto>> pkgListInstalled({
    required BigInt nodeId,
    required BigInt pid,
  }) async =>
      [
        const PackageSummaryDto(
          appId: 'com.noosalt.files',
          name: 'Files',
          version: '1',
          entry: 'index.html',
          uiKit: true,
          launchMode: LaunchModeDto.singleInstance,
          builtIn: true,
          sourcePath: '/sys/apps/com.noosalt.files',
          installStatus: PackageInstallStatusDto.builtIn,
          sourceHashHex: '01',
          requestedMounts: [],
          approvedMounts: [],
          requestedCapabilities: [
            'com.noosalt.intent@1:pick_files',
            'com.noosalt.intent@1:open',
          ],
          approvedCapabilities: [
            'com.noosalt.intent@1:pick_files',
            'com.noosalt.intent@1:open',
          ],
          fileHandlers: [],
          services: [],
          provides: [],
          units: [],
        ),
        const PackageSummaryDto(
          appId: 'com.noosalt.members',
          name: 'Members',
          version: '1',
          entry: 'index.html',
          uiKit: true,
          launchMode: LaunchModeDto.singleInstance,
          builtIn: true,
          sourcePath: '/sys/apps/com.noosalt.members',
          installStatus: PackageInstallStatusDto.builtIn,
          sourceHashHex: '02',
          requestedMounts: [],
          approvedMounts: [],
          requestedCapabilities: [
            'com.noosalt.members@1:read',
            'com.noosalt.members@1:manage',
          ],
          approvedCapabilities: [
            'com.noosalt.members@1:read',
            'com.noosalt.members@1:manage',
          ],
          fileHandlers: [],
          services: [],
          provides: [],
          units: [],
        ),
      ];

  @override
  Future<List<VfsDirEntryDto>> vfsReaddir({
    required BigInt nodeId,
    required BigInt pid,
    required String path,
  }) async =>
      const [];

  @override
  Future<List<BigInt>> procKill({
    required BigInt nodeId,
    required BigInt pid,
  }) async =>
      [pid];

  @override
  Future<List<MemberDto>> membersList({
    required BigInt nodeId,
    required BigInt pid,
  }) async =>
      const [
        MemberDto(
          userHex: _ownerHex,
          role: MemberRoleDto.owner,
          isOwner: true,
        ),
        MemberDto(
          userHex: _editorHex,
          role: MemberRoleDto.editor,
          isOwner: false,
        ),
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
    'self-hosted Members desktop app replaces outer top bar, isolates invite bundle in trusted modal, and supports Safe Mode',
    (tester) async {
      tester.view.physicalSize = const Size(1280, 840);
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

      // 1. Outer Space top bar & outer Members button must be gone.
      expect(
        find.byKey(const ValueKey('desktop_space_members_button')),
        findsNothing,
      );
      expect(find.widgetWithText(FilledButton, 'Members'), findsNothing);
      expect(gateway.spawnDesktopForceBuiltinCalls, [false]);

      // 2. Open Members from Dock inside DesktopSurface.
      await tester.tap(find.text('Members').first);
      await tester.pumpAndSettle();

      expect(find.text('aaaaaa…aaaaaa'), findsOneWidget);
      expect(find.text('bbbbbb…bbbbbb'), findsOneWidget);

      // Search filter isolates matching member (owner chip stays collapsed inside Space Rail).
      await tester.enterText(
        find.byKey(const ValueKey('native_members_search_field')),
        'bbbb',
      );
      await tester.pump();
      expect(find.text('aaaaaa…aaaaaa'), findsNothing);
      expect(find.text('bbbbbb…bbbbbb'), findsOneWidget);

      // Expanding the Space Rail reveals the owner identity ID in the top-left profile header.
      await tester.tap(find.byKey(const ValueKey('desktop_sidebar_toggle')));
      await tester.pumpAndSettle();
      expect(find.text('aaaaaa…aaaaaa'), findsOneWidget);
      await tester.tap(find.byKey(const ValueKey('desktop_sidebar_toggle')));
      await tester.pumpAndSettle();

      // 3. Request invitation -> Trusted modal review -> Confirm -> Copy secret -> Done.
      await tester.tap(
        find.byKey(const ValueKey('native_members_create_invite_button')),
      );
      await tester.pumpAndSettle();

      expect(find.byKey(const ValueKey('trusted_invite_dialog')), findsOneWidget);
      expect(find.text('Confirm Space Invitation'), findsOneWidget);
      expect(find.text('Include existing files & history'), findsOneWidget);

      await tester.tap(find.byKey(const ValueKey('trusted_invite_confirm')));
      await tester.pumpAndSettle();

      expect(gateway.inviteCalls, hasLength(1));
      expect(gateway.inviteCalls.single.role, MemberRoleDto.editor);
      expect(gateway.inviteCalls.single.maxUses, 1);
      expect(gateway.inviteCalls.single.expiresAtUnixSecs, isNull);

      expect(
        find.byKey(const ValueKey('trusted_invite_copy_code')),
        findsOneWidget,
      );
      await tester.tap(find.byKey(const ValueKey('trusted_invite_copy_code')));
      await tester.pump();
      expect(clipboardText, _RecordingClientGateway._secretBundleHex);

      await tester.tap(find.byKey(const ValueKey('trusted_invite_done')));
      await tester.pumpAndSettle();

      // Secret bundle must NEVER remain visible inside _NativeMembersApp.
      expect(find.textContaining('cafebabe'), findsNothing);
      expect(find.textContaining('#12345678'), findsOneWidget);

      // 4. Long-press Space item to enter Safe Mode (forceBuiltin: true) and exit cleanly.
      await tester.longPress(
        find.byKey(const ValueKey('space_nav_item_space_alpha')),
      );
      await tester.pumpAndSettle();
      await tester.tap(
        find.byKey(const ValueKey('space_safe_mode_menu_space_alpha')),
      );
      await tester.pumpAndSettle();

      expect(gateway.spawnDesktopForceBuiltinCalls, [false, true]);
      expect(
        find.byKey(const ValueKey('safe_mode_banner_space_alpha')),
        findsOneWidget,
      );

      await tester.tap(
        find.byKey(const ValueKey('exit_safe_mode_button_space_alpha')),
      );
      await tester.pumpAndSettle();
      expect(gateway.spawnDesktopForceBuiltinCalls, [false, true, false]);
      expect(
        find.byKey(const ValueKey('safe_mode_banner_space_alpha')),
        findsNothing,
      );

      controller.dispose();
      await tester.pumpWidget(const SizedBox.shrink());
    },
  );

  testWidgets(
    'Members composer forwards Open maxUses & expiry and revokes issued grants',
    (tester) async {
      tester.view.physicalSize = const Size(1280, 900);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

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

      await tester.tap(find.text('Members').first);
      await tester.pumpAndSettle();

      await tester.tap(
        find.byKey(const ValueKey('native_members_max_uses_unlimited')),
      );
      await tester.pump();
      await tester.tap(find.byKey(const ValueKey('native_members_expiry_24h')));
      await tester.pump();

      await tester.tap(
        find.byKey(const ValueKey('native_members_create_invite_button')),
      );
      await tester.pumpAndSettle();

      expect(find.byKey(const ValueKey('trusted_invite_dialog')), findsOneWidget);
      expect(find.text('Unlimited'), findsWidgets);
      expect(find.textContaining('Until '), findsOneWidget);

      await tester.tap(find.byKey(const ValueKey('trusted_invite_confirm')));
      await tester.pumpAndSettle();

      expect(gateway.inviteCalls, hasLength(1));
      expect(gateway.inviteCalls.single.maxUses, isNull);
      expect(gateway.inviteCalls.single.expiresAtUnixSecs, isNotNull);

      await tester.tap(find.byKey(const ValueKey('trusted_invite_done')));
      await tester.pumpAndSettle();

      final revokeFinder = find.byKey(
        const ValueKey('revoke_grant_deadbeef11223344deadbeef11223344'),
      );
      await tester.ensureVisible(revokeFinder);
      await tester.tap(revokeFinder);
      await tester.pumpAndSettle();

      expect(
        gateway.revokedGrantIds,
        ['deadbeef11223344deadbeef11223344'],
      );
      expect(find.text('Revoked'), findsOneWidget);
      expect(revokeFinder, findsNothing);

      controller.dispose();
      await tester.pumpWidget(const SizedBox.shrink());
    },
  );
}
