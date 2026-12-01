import 'dart:async';
import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:gui/main.dart';
import 'package:gui/src/app_root/session_root.dart';
import 'package:gui/src/bridge/gateway.dart';
import 'package:gui/src/runtime/app_web_surface_driver.dart';
import 'package:gui/src/rust/api/dto.dart';
import 'package:gui/src/state/workspace_controller.dart';
import 'package:gui/src/ui/screens/app_modals.dart';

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
    bool allowHostWideWipe = false,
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
      InviteAudienceSpec audience,
      BigInt? expiresAtUnixSecs,
    })
  >
  inviteCalls = [];
  final List<String> revokedGrantIds = [];
  final List<({String userHex, GrantableRoleDto role})> setRoleCalls = [];
  final List<String> removedMemberHexes = [];
  final List<String> transferredOwnerHexes = [];
  final List<
    ({
      BigInt pid,
      String spaceHex,
      String subpath,
      HandleResourceKindDto kind,
      bool writable,
      bool persistent,
    })
  >
  portalGrantCalls = [];
  final List<({BigInt pid, String approvalId, PermissionDecisionDto decision})>
  permissionCommitCalls = [];
  List<Map<String, Object?>> grants = [
    <String, Object?>{
      'grantIdHex': 'deadbeef11223344deadbeef11223344',
      'domainHex': 'dom_alpha',
      'spaceHex': 'space_alpha',
      'issuerHex': _ownerHex,
      'role': 'Editor',
      'includeHistory': true,
      'audience': <String, Object?>{'kind': 'open', 'maxUses': 3},
      'expiresAtUnixSecs': null,
      'uses': 1,
      'lifecycle': 'active',
    },
  ];
  final Map<String, String> _srvServiceByConn = {};
  final Set<String> _pendingApprovals = {};
  int _srvSeq = 1;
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
  Future<ServiceConnectionInfoDto> srvConnectTarget({
    required BigInt nodeId,
    required BigInt pid,
    required ServiceTargetInputDto target,
    String? versionRange,
  }) => srvConnect(
    nodeId: nodeId,
    pid: pid,
    serviceId: target.contract,
    versionRange: versionRange,
  );

  @override
  Future<ServiceConnectionInfoDto> srvConnect({
    required BigInt nodeId,
    required BigInt pid,
    required String serviceId,
    String? versionRange,
  }) async {
    final connId = 'members_srv_${_srvSeq++}';
    _srvServiceByConn[connId] = serviceId;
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
    final serviceId = _srvServiceByConn[connectionId] ?? '';
    final params = Map<String, dynamic>.from(jsonDecode(paramsJson) as Map);
    if (serviceId == 'kernel.host.assets.read@1' && method == 'getMeta') {
      return const ServiceCallResponseDto(resultJson: '{"asset":null}');
    }
    if (serviceId == 'kernel.pkg.read@1' && method == 'listInstalled') {
      return const ServiceCallResponseDto(resultJson: '[]');
    }
    if (serviceId == 'kernel.spaces.read@1' && method == 'list') {
      return ServiceCallResponseDto(
        resultJson: jsonEncode([
          <String, Object?>{
            'spaceHex': _space.spaceHex,
            'domainHex': _space.domainHex,
            'rootResourceHex': _space.rootResourceHex,
            'name': _space.name,
            'ownerHex': _space.ownerHex,
            'role': switch (_space.role) {
              MemberRoleDto.owner => 'Owner',
              MemberRoleDto.manager => 'Manager',
              MemberRoleDto.editor => 'Editor',
              MemberRoleDto.viewer || null => 'Viewer',
            },
            'canWrite':
                _space.role != null && _space.role != MemberRoleDto.viewer,
            'isPersonal': _space.isPersonal,
            'cryptoReady': _space.cryptoReady,
            'memberCount': _space.memberCount.toInt(),
          },
        ]),
      );
    }
    if (serviceId == 'kernel.domains.governance@1') {
      if (method == 'listGrants') {
        return ServiceCallResponseDto(resultJson: jsonEncode(grants));
      }
      if (hostApprovalId == null) {
        final apprId = 'appr_gov_${_srvSeq++}';
        _pendingApprovals.add(apprId);
        return ServiceCallResponseDto(
          resultJson: 'null',
          pendingApproval: PendingHostApprovalPromptDto(
            approvalId: apprId,
            contract: serviceId,
            operation: method,
            detailsJson: '{}',
          ),
        );
      }
      if (!_pendingApprovals.remove(hostApprovalId)) {
        throw const ClientErrorDto(
          code: ClientErrorCodeDto.permissionDenied,
          message: 'invalid or replayed approval token',
        );
      }
      if (method == 'createInvitation') {
        final roleStr = params['role']?.toString() ?? 'Editor';
        final role = switch (roleStr) {
          'Manager' => GrantableRoleDto.manager,
          'Viewer' => GrantableRoleDto.viewer,
          _ => GrantableRoleDto.editor,
        };
        final audMap = Map<String, dynamic>.from(params['audience'] as Map);
        final aud = audMap['kind'] == 'targeted'
            ? InviteAudienceSpec(
                kind: InviteAudienceKind.targeted,
                targetUserHex: audMap['targetUserHex']?.toString(),
              )
            : InviteAudienceSpec(
                kind: InviteAudienceKind.open,
                maxUses: (audMap['maxUses'] as num?)?.toInt(),
              );
        final expRaw = params['expiresAtUnixSecs'] as num?;
        inviteCalls.add((
          pid: pid,
          role: role,
          audience: aud,
          expiresAtUnixSecs: expRaw == null ? null : BigInt.from(expRaw.toInt()),
        ));
        return ServiceCallResponseDto(
          resultJson: jsonEncode(<String, Object?>{
            'invitationHex': _invitationHex,
            'domainHex': 'dom_alpha',
            'bundleHex': _secretBundleHex,
          }),
        );
      }
      if (method == 'revokeGrant') {
        final grantIdHex = params['grantIdHex']?.toString() ?? '';
        revokedGrantIds.add(grantIdHex);
        grants = grants
            .map(
              (g) => g['grantIdHex'] == grantIdHex
                  ? <String, Object?>{...g, 'lifecycle': 'revoked'}
                  : g,
            )
            .toList(growable: false);
        return const ServiceCallResponseDto(
          resultJson: '{"status":"revoked","controlHex":"ctrl_revoke_1"}',
        );
      }
      if (method == 'setRole') {
        final userHex = params['userHex']?.toString() ?? '';
        final role = switch (params['role']?.toString()) {
          'Manager' => GrantableRoleDto.manager,
          'Viewer' => GrantableRoleDto.viewer,
          _ => GrantableRoleDto.editor,
        };
        setRoleCalls.add((userHex: userHex, role: role));
        return const ServiceCallResponseDto(
          resultJson: '{"status":"updated","controlHex":"ctrl_role_1"}',
        );
      }
      if (method == 'removeMember') {
        removedMemberHexes.add(params['userHex']?.toString() ?? '');
        return const ServiceCallResponseDto(
          resultJson: '{"status":"removed","controlHex":"ctrl_remove_1"}',
        );
      }
      if (method == 'transferOwnership') {
        transferredOwnerHexes.add(params['newOwnerHex']?.toString() ?? '');
        return const ServiceCallResponseDto(
          resultJson: '{"status":"transferred","controlHex":"ctrl_transfer_1"}',
        );
      }
    }
    return const ServiceCallResponseDto(resultJson: 'null');
  }

  @override
  Future<SafeRasterImageDto?> getSelfAvatarBytes({required BigInt nodeId}) async =>
      null;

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
      personalSpaceHex: '11' * 32,
      name: {'en': 'Workbench'},
      uiKit: true,
      launchType: LaunchTypeDto.singleton,
      treeHashHex: '00',
      entryPath: '/app/index.html',
      entryHtml:
          '<!doctype html><html><head></head><body>Workbench</body></html>',
      appFiles: const [],
      mounts: const [],
      capabilities: const [
        'srv:connect:kernel.wm@1',
        'srv:connect:kernel.spaces.read@1',
        'srv:connect:kernel.pkg.read@1',
        'srv:connect:kernel.portal.open@1',
      ],
      httpHosts: const [],
    );
  }

  @override
  Future<String> procSessionSnapshotJson({
    required BigInt nodeId,
    required BigInt workbenchPid,
  }) async => '{"wm_seq":0,"instances":[]}';

  LaunchedProcessDto makeChildProc(BigInt desktopPid, String appId) {
    final pid = _nextPid;
    _nextPid += BigInt.one;
    return LaunchedProcessDto(
      pid: pid,
      ppid: desktopPid,
      kind: ProcessKindDto.gui,
      appId: appId,
      personalSpaceHex: '11' * 32,
      name: {'en': appId == 'sys.members' ? 'Members' : 'Files'},
      uiKit: true,
      launchType: LaunchTypeDto.singleton,
      treeHashHex: '11',
      entryPath: '/app/index.html',
      entryHtml:
          '<!doctype html><html><head></head><body>SECRET_CHILD_HTML</body></html>',
      appFiles: const [],
      mounts: const [],
      capabilities: appId == 'sys.members'
          ? const [
              'srv:connect:kernel.domains.read@1',
              'srv:connect:kernel.domains.governance@1',
              'srv:connect:kernel.portal.pick@1',
              'vfs:mount:ro:/.meta/members',
            ]
          : const [
              'srv:connect:kernel.portal.pick@1',
              'srv:connect:kernel.portal.open@1',
            ],
      httpHosts: const [],
    );
  }

  @override
  Future<List<SpacePickerEntryDto>> portalListSpacePickerEntries({
    required BigInt nodeId,
    required String spaceHex,
    required String subpath,
  }) async {
    if (subpath == '/') {
      return [
        SpacePickerEntryDto(
          name: 'docs',
          path: '/docs',
          isDir: true,
          size: BigInt.zero,
        ),
      ];
    }
    return const [];
  }

  @override
  Future<PickedHandleOutcomeDto> portalGrantPickedSpaceHandle({
    required BigInt nodeId,
    required BigInt pid,
    required String spaceHex,
    required String subpath,
    required HandleResourceKindDto kind,
    required bool writable,
    required bool persistent,
    String? displayNameOverride,
  }) async {
    portalGrantCalls.add((
      pid: pid,
      spaceHex: spaceHex,
      subpath: subpath,
      kind: kind,
      writable: writable,
      persistent: persistent,
    ));
    return PickedHandleOutcomeDto(
      handle: PickedHandleDto(
        handleId: 'hs_docs',
        kind: kind,
        path: '/open/hs_docs',
        displayName: displayNameOverride ?? 'docs',
        writable: writable,
        persistent: persistent,
        spaceHex: spaceHex,
      ),
      mounts: [
        VfsMountDto(
          mountPoint: '/open/hs_docs',
          readonly: !writable,
          source: 'space:$spaceHex:$subpath',
        ),
      ],
    );
  }

  @override
  Future<PermissionRequestOutcomeDto> permissionsPrepareRequest({
    required BigInt nodeId,
    required BigInt pid,
    required PermissionTargetDto target,
  }) async => const PermissionRequestOutcomeDto(
    state: PermissionStateDto.prompt,
    approvalId: 'appr_1',
    reason: 'Needs access for test',
  );

  @override
  Future<PermissionCommitDto> permissionsCommitApproval({
    required BigInt nodeId,
    required BigInt pid,
    required String approvalId,
    required PermissionDecisionDto decision,
    SpaceBindingDto? spaceBinding,
  }) async {
    permissionCommitCalls.add((
      pid: pid,
      approvalId: approvalId,
      decision: decision,
    ));
    final granted = decision == PermissionDecisionDto.grantPersistent ||
        decision == PermissionDecisionDto.grantSession;
    return PermissionCommitDto(
      state: granted ? PermissionStateDto.granted : PermissionStateDto.denied,
      persistence: decision == PermissionDecisionDto.grantPersistent
          ? PermissionPersistenceDto.persistent
          : (decision == PermissionDecisionDto.grantSession
                ? PermissionPersistenceDto.session
                : null),
      updates: const [],
    );
  }

  @override
  Future<List<BigInt>> procKill({
    required BigInt nodeId,
    required BigInt pid,
  }) async => [pid];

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
      expect(gateway.inviteCalls.single.audience.kind, InviteAudienceKind.open);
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
      expect(gateway.inviteCalls.single.audience.kind, InviteAudienceKind.open);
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
      final pickFuture = dispatcher.dispatch(membersPid, 'portal.pick', {
        'kind': 'directory',
        'writable': true,
        'persistent': true,
      });
      await tester.pumpAndSettle();
      expect(find.byKey(const ValueKey('portal_picker_dialog')), findsOneWidget);
      await tester.tap(find.byKey(const ValueKey('portal_entry_/docs')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const ValueKey('portal_picker_confirm')));
      await tester.pumpAndSettle();

      final handles = (await pickFuture)! as List;
      expect(handles, hasLength(1));
      expect((handles.single as Map)['path'], '/open/hs_docs');
      expect(gateway.portalGrantCalls, hasLength(1));
      expect(gateway.portalGrantCalls.single.pid, membersPid);
      expect(gateway.portalGrantCalls.single.subpath, '/docs');
      expect(gateway.portalGrantCalls.single.writable, isTrue);
      expect(gateway.portalGrantCalls.single.persistent, isTrue);

      // Unified L5 Capability Grant Sheet flow via permissions.request.
      dispatcher.syncFocusedPid(membersPid);
      final permFuture = dispatcher.dispatch(
        membersPid,
        'permissions.request',
        {
          'kind': 'httpEndpoint',
          'scheme': 'https',
          'host': 'api.example.com',
          'port': 443,
        },
      );
      await tester.pumpAndSettle();
      expect(
        find.byKey(const ValueKey('capability_grant_dialog')),
        findsOneWidget,
      );
      await tester.tap(
        find.byKey(const ValueKey('capability_grant_persistent')),
      );
      await tester.pumpAndSettle();
      final permResult = (await permFuture)! as Map<String, Object?>;
      expect(permResult['state'], 'granted');
      expect(permResult['persistence'], 'persistent');
      expect(gateway.permissionCommitCalls, hasLength(1));
      expect(
        gateway.permissionCommitCalls.single.decision,
        PermissionDecisionDto.grantPersistent,
      );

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
