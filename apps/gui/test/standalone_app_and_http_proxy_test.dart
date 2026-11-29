import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:gui/src/bridge/gateway.dart';
import 'package:gui/src/runtime/host_http_proxy.dart';
import 'package:gui/src/runtime/host_rpc_dispatcher.dart';
import 'package:gui/src/runtime/local_origin_server_io.dart';
import 'package:gui/src/rust/api/dto.dart';
import 'package:gui/src/state/workspace_controller.dart';
import 'package:gui/src/ui/screens/app_modals.dart';

const String kPkgAgent = 'sys.agent';

class _DirectHttpOverrides extends HttpOverrides {}

class _RecordingTransport implements HostProcessTransportDelegate {
  final List<({BigInt pid, String event, Map<String, Object?> payload})> events =
      [];

  @override
  Future<LaunchDescriptor> onChildSpawned(
    LaunchedProcessDto launched, {
    OpenTargetDto? initialTarget,
    BigInt? callerPid,
  }) async => const LaunchNone();

  @override
  Future<void> onProcessKilled(BigInt pid) async {}

  @override
  void pushEvent(BigInt pid, String eventName, Map<String, Object?> payload) {
    events.add((pid: pid, event: eventName, payload: payload));
  }
}

class _NoopUiDelegate implements HostUiDelegate {
  PortalPickResult? portalPickResult;
  CapabilityGrantResult? capabilityGrantResult;
  bool confirmHostChangeResult = true;

  @override
  Future<CapabilityGrantResult?> showCapabilityGrant({
    required String appName,
    required PermissionTargetDto target,
    PickedHandleDto? handle,
    String? reason,
    List<CapabilityProviderCandidate> providerCandidates = const [],
  }) async => capabilityGrantResult;

  @override
  Future<bool> confirmHostPermissionChange({
    required String appName,
    required PermissionTargetDto target,
    PickedHandleDto? handle,
    required PermissionDecisionDto decision,
  }) async => confirmHostChangeResult;

  @override
  Future<PortalPickResult?> pickPortalHandles({
    required String appName,
    required String kind,
    required bool writable,
    required bool persistent,
    required bool multiple,
    String? source,
    String? initialSpaceHex,
  }) async => portalPickResult;

  @override
  Future<OpenWithChoiceResult?> showOpenWithChooser(
    OpenResolutionDto resolution,
  ) async => null;

  @override
  Future<PackageApprovalResult?> showPackageApproval(
    PackageSummaryDto summary, {
    required bool isUpdate,
  }) async => null;

  @override
  Future<SaveAsResult?> showSaveAs({String? suggestedName}) async => null;

  @override
  Future<TrustedInviteResult?> showTrustedInvite({
    required String spaceName,
    required GrantableRoleDto requestedRole,
    required InviteAudienceSpec audience,
    BigInt? expiresAtUnixSecs,
    required Future<CreatedInvitation> Function(
      GrantableRoleDto role,
      InviteAudienceSpec audience,
      BigInt? expiresAtUnixSecs,
    )
    onConfirm,
  }) async => null;

  final List<String> openedSecurityActions = [];

  @override
  Future<bool> showSetHostAssetConfirm({
    required String appName,
    required HostAssetSourceInfoDto source,
  }) async => false;

  @override
  Future<bool> confirmRevokeGrant({
    required String spaceName,
    required String grantIdHex,
  }) async => false;

  @override
  Future<bool> confirmSetMemberRole({
    required String spaceName,
    required String memberLabel,
    required GrantableRoleDto role,
  }) async => false;

  @override
  Future<bool> confirmRemoveMember({
    required String spaceName,
    required String memberLabel,
  }) async => false;

  @override
  Future<bool> confirmTransferOwnership({
    required String spaceName,
    required String memberLabel,
  }) async => false;

  @override
  Future<void> openSecurityAction(String action, {String? spaceHex}) async {
    openedSecurityActions.add(action);
  }
}

class _StandaloneTestGateway implements ClientGateway {
  static const String ownerHex =
      'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';

  final List<SpaceSummaryDto> spaces = [
    SpaceSummaryDto(
      spaceHex: 'space_personal',
      domainHex: 'dom_personal',
      rootResourceHex: 'root_personal',
      name: 'Personal',
      ownerHex: ownerHex,
      role: MemberRoleDto.owner,
      memberCount: BigInt.one,
      cryptoReady: true,
      isPersonal: true,
    ),
    SpaceSummaryDto(
      spaceHex: 'space_alpha',
      domainHex: 'dom_alpha',
      rootResourceHex: 'root_alpha',
      name: 'Alpha Docs',
      ownerHex: ownerHex,
      role: MemberRoleDto.owner,
      memberCount: BigInt.two,
      cryptoReady: true,
      isPersonal: false,
    ),
    SpaceSummaryDto(
      spaceHex: 'space_beta',
      domainHex: 'dom_beta',
      rootResourceHex: 'root_beta',
      name: 'Beta Notes',
      ownerHex: ownerHex,
      role: MemberRoleDto.viewer,
      memberCount: BigInt.two,
      cryptoReady: true,
      isPersonal: false,
    ),
  ];

  final Map<BigInt, List<VfsMountDto>> mountsByPid = {};
  final Map<String, Uint8List> versionContents = {};
  final StreamController<WatchBatchDto> _watchController =
      StreamController<WatchBatchDto>.broadcast();
  int spawnCount = 0;
  int shellResetCount = 0;
  BigInt _nextPid = BigInt.from(200);

  Future<void> dispose() async {
    if (!_watchController.isClosed) {
      await _watchController.close();
    }
  }

  final Map<BigInt, List<String>> processCapsByPid = {};
  final Map<String, String> _srvServiceByConn = {};
  int _srvSeq = 1;

  @override
  Future<SafeRasterImageDto?> getSelfAvatarBytes({required BigInt nodeId}) async =>
      null;

  @override
  Future<ServiceConnectionInfoDto> srvConnect({
    required BigInt nodeId,
    required BigInt pid,
    required String serviceId,
    String? versionRange,
  }) async {
    if (serviceId == 'kernel.portal.security.space@1' ||
        serviceId == 'kernel.portal.security.account@1') {
      final caps = processCapsByPid[pid] ?? const <String>[];
      final needed = 'srv:connect:$serviceId';
      if (!caps.contains(needed)) {
        throw const ClientErrorDto(
          code: ClientErrorCodeDto.permissionDenied,
          message: 'missing security action capability',
        );
      }
    }
    final connId = 'standalone_srv_${_srvSeq++}';
    _srvServiceByConn[connId] = serviceId;
    return ServiceConnectionInfoDto(
      connectionId: connId,
      serviceId: serviceId,
      endpointKind: ServiceEndpointKindDto.kernel,
    );
  }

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
    if (serviceId == 'kernel.host.assets.read@1' && method == 'getMeta') {
      return const ServiceCallResponseDto(resultJson: '{"asset":null}');
    }
    if ((serviceId == 'kernel.portal.security.space@1' ||
            serviceId == 'kernel.portal.security.account@1') &&
        method == 'check') {
      final caps = processCapsByPid[pid] ?? const <String>[];
      final needed = 'srv:connect:$serviceId';
      if (!caps.contains(needed)) {
        throw const ClientErrorDto(
          code: ClientErrorCodeDto.permissionDenied,
          message: 'missing security action capability',
        );
      }
      return const ServiceCallResponseDto(resultJson: '{"authorized":true}');
    }
    return const ServiceCallResponseDto(resultJson: 'null');
  }

  @override
  Future<AccountsWorkspaceDto> openAccountsWorkspace({
    required String rootDir,
    String? keyFile,
    String? bindAddr,
    required bool noRelay,
  }) async => AccountsWorkspaceDto(
    rootDir: rootDir,
    activeAccountId: 'acct_agent',
    accounts: [
      AccountSessionDto(
        accountId: 'acct_agent',
        label: 'Alice',
        identity: const AccountIdentityDto(
          userHex: ownerHex,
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
  Future<void> closeAccountsWorkspace({required String rootDir}) async {}

  @override
  Future<NodeStatusDto> nodeStatus({required BigInt nodeId}) async =>
      NodeStatusDto(
        nodeId: nodeId,
        storeHex: 'store_1',
        identityState: NodeIdentityStateDto.unlocked,
        userHex: ownerHex,
        deviceHex: 'dev_1',
        endpointHex: 'ep_1',
        addrs: const [],
      );

  BigInt? lastSetQuotaBytes;
  int reclaimStorageCalls = 0;

  @override
  Future<StorageOverviewDto> storageOverview({required BigInt nodeId}) async =>
      StorageOverviewDto(
        totalUsedBytes: BigInt.from(4096),
        physicalBlobBytes: BigInt.from(4096),
        quotaBytes: lastSetQuotaBytes,
        availableDiskBytes: BigInt.from(1024 * 1024 * 1024),
        filesBytes: BigInt.from(3072),
        appDataBytes: BigInt.zero,
        historyBytes: BigInt.zero,
        reclaimableBytes: BigInt.from(1024),
        otherBytes: BigInt.zero,
        reclaimableChunkCount: BigInt.one,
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
  }) async {
    lastSetQuotaBytes = quotaBytes;
    return storageOverview(nodeId: nodeId);
  }

  @override
  Future<StorageReclaimResultDto> reclaimStorage({
    required BigInt nodeId,
  }) async {
    reclaimStorageCalls++;
    return StorageReclaimResultDto(
      freedBytes: BigInt.from(1024),
      freedChunks: BigInt.one,
      remainingPhysicalBytes: BigInt.from(3072),
      abortedPendingDeps: false,
    );
  }

  @override
  Future<List<SpaceSummaryDto>> listSpaces({required BigInt nodeId}) async =>
      List<SpaceSummaryDto>.of(spaces);

  @override
  Future<List<ApproverPairingDto>> listPairings({
    required BigInt nodeId,
  }) async => const [];

  @override
  Future<ClientPreferencesDto> updateClientPreferences({
    required String rootDir,
    required ClientPreferencesDto preferences,
  }) async => preferences;

  @override
  Future<List<DeviceInfoDto>> listDevices({required BigInt nodeId}) async =>
      const [];

  @override
  Future<List<PendingInvitationDto>> listPendingInvitations({
    required BigInt nodeId,
  }) async => const [];

  @override
  Future<List<DomainSyncProgressDto>> listDomainSyncProgress({
    required BigInt nodeId,
  }) async => const [];

  @override
  Future<BigInt> latestCursor({required BigInt nodeId}) async => BigInt.zero;

  @override
  Stream<WatchBatchDto> watchEvents({
    required BigInt nodeId,
    required BigInt cursor,
  }) => _watchController.stream;

  Future<LaunchedProcessDto> makeAgentProcess() async {
    spawnCount++;
    final pid = _nextPid;
    _nextPid += BigInt.one;
    final initialMounts = <VfsMountDto>[
      const VfsMountDto(mountPoint: '/app', readonly: true, source: 'sys:agent'),
      const VfsMountDto(
        mountPoint: '/data',
        readonly: false,
        source: 'personal:/data/builtin:sys.agent',
      ),
      const VfsMountDto(mountPoint: '/var', readonly: false, source: 'local:var'),
    ];
    mountsByPid[pid] = initialMounts;
    return LaunchedProcessDto(
      pid: pid,
      kind: ProcessKindDto.gui,
      appId: 'sys.agent',
      name: {'en': 'Agent'},
      scope: DomainKindDto.home,
      uiKit: true,
      launchType: LaunchTypeDto.singleton,
      treeHashHex: 'aa',
      entryPath: '/app/index.html',
      entryHtml: '<!doctype html><html><head></head><body>Agent</body></html>',
      appFiles: const [],
      mounts: initialMounts,
      capabilities: const [capNetHttpAny, capShellExec, capIntentPickFiles],
      httpHosts: const ['*'],
    );
  }

  int _handleSeq = 0;

  @override
  Future<PickedHandleOutcomeDto> portalGrantPickedSpaceHandle({
    required BigInt nodeId,
    required BigInt pid,
    required String spaceHex,
    required String subpath,
    required String kind,
    required bool writable,
    required bool persistent,
    String? displayNameOverride,
  }) async {
    _handleSeq++;
    final handleId = 'hs_$_handleSeq';
    final mountPoint = '/open/$handleId';
    final list = mountsByPid.putIfAbsent(pid, () => <VfsMountDto>[]);
    list.removeWhere((m) => m.mountPoint == mountPoint);
    list.add(
      VfsMountDto(
        mountPoint: mountPoint,
        readonly: !writable,
        source: 'space:$spaceHex:$subpath',
      ),
    );
    return PickedHandleOutcomeDto(
      handle: PickedHandleDto(
        handleId: handleId,
        kind: kind,
        path: mountPoint,
        displayName: displayNameOverride ?? 'Alpha',
        writable: writable,
        persistent: persistent,
        spaceHex: spaceHex,
      ),
      mounts: List<VfsMountDto>.of(list),
    );
  }

  @override
  Future<PermissionCommitDto> permissionsRevokeSelf({
    required BigInt nodeId,
    required BigInt pid,
    required PermissionTargetDto target,
  }) async {
    final list = mountsByPid.putIfAbsent(pid, () => <VfsMountDto>[]);
    if (target.kind == PermissionTargetKindDto.handle &&
        target.handleId != null) {
      list.removeWhere((m) => m.mountPoint == '/open/${target.handleId}');
    }
    return PermissionCommitDto(
      state: PermissionStateDto.prompt,
      updates: [
        PermissionProcessUpdateDto(
          pid: pid,
          mounts: List<VfsMountDto>.of(list),
          capabilities: const [capNetHttpAny, capShellExec, capIntentPickFiles],
        ),
      ],
    );
  }

  @override
  Future<Uint8List> vfsReadVersion({
    required BigInt nodeId,
    required BigInt pid,
    required String path,
    required String versionHex,
  }) async =>
      versionContents['$path@$versionHex'] ??
      Uint8List.fromList(utf8.encode('version-body:$versionHex'));

  @override
  Future<void> shellReset({
    required BigInt nodeId,
    required BigInt pid,
  }) async {
    shellResetCount++;
  }

  @override
  Future<List<BigInt>> procKill({
    required BigInt nodeId,
    required BigInt pid,
  }) async => [pid];

  @override
  Future<Uint8List> readSysAsset({required String path}) async =>
      Uint8List.fromList(utf8.encode('/* asset */'));

  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}

void main() {
  group('Capability-gated HTTP proxy & standalone Plan 9 RPCs', () {
    test(
      'LocalOriginServer /_spacekernel/http/proxy enforces io:http, rejects invalid schemes, and streams SSE',
      () async {
        await HttpOverrides.runZoned(() async {
          String? seenAuthHeader;
          String? seenPath;
          final upstream = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
          addTearDown(() => upstream.close(force: true));
          upstream.listen((req) async {
            seenAuthHeader = req.headers.value('authorization');
            seenPath = req.uri.path;
            req.response.statusCode = HttpStatus.ok;
            req.response.headers.set(
              HttpHeaders.contentTypeHeader,
              'text/event-stream; charset=utf-8',
            );
            req.response.write('data: {"delta":"hello"}\n\n');
            await req.response.flush();
            req.response.write('data: [DONE]\n\n');
            await req.response.close();
          });

          final appProc = LaunchedProcessDto(
            pid: BigInt.from(77),
            kind: ProcessKindDto.gui,
            appId: kPkgAgent,
            name: {'en': 'Agent'},
            scope: DomainKindDto.home,
            uiKit: true,
            launchType: LaunchTypeDto.singleton,
            treeHashHex: '11',
            entryPath: '/app/index.html',
            entryHtml: '<!doctype html><html><head></head><body>Agent</body></html>',
            appFiles: const [],
            mounts: const [],
            capabilities: const [capNetHttpAny],
            httpHosts: const ['*'],
          );

          final server = await LocalOriginServer.start(
            process: appProc,
            role: const ChildOriginRole(),
            sdkJsBytes: Uint8List.fromList(utf8.encode('/* sdk */')),
            tokens: const {},
            isDark: false,
            sessionMetaBuilder: () => const {'abiVersion': 1},
            onRpc: (_, _, _, {connectionId}) async => null,
            encodeError: (e) => (errorCode: 'Internal', errorMessage: '$e'),
            httpTargetPolicy: (uri, {bool isRedirect = false}) async =>
                const HostHttpTargetDecision.allow(allowExplicitLoopback: true),
          );
          addTearDown(server.close);

          final client = HttpClient();
          addTearDown(() => client.close(force: true));

          // 1. Valid streaming request forwards headers & streams SSE.
          final req = await client.postUrl(
            Uri.parse('${server.origin}/_spacekernel/http/proxy'),
          );
          req.headers.set('Origin', server.origin);
          req.headers.set('X-SpaceKernel-Token', server.rpcToken);
          req.headers.set(HttpHeaders.contentTypeHeader, 'application/json');
          req.write(
            jsonEncode({
              'url': 'http://127.0.0.1:${upstream.port}/v1/chat/completions',
              'method': 'POST',
              'headers': {
                'Authorization': 'Bearer sk-agent-token',
                'Content-Type': 'application/json',
              },
              'body': {'model': 'gpt-4o-mini', 'stream': true},
            }),
          );
          final res = await req.close();
          final bodyText = await utf8.decodeStream(res);
          expect(res.statusCode, HttpStatus.ok);
          expect(seenPath, '/v1/chat/completions');
          expect(seenAuthHeader, 'Bearer sk-agent-token');
          expect(bodyText, contains('data: {"delta":"hello"}'));
          expect(bodyText, contains('data: [DONE]'));

          // 2. Non-HTTP(S) scheme must be rejected.
          final badReq = await client.postUrl(
            Uri.parse('${server.origin}/_spacekernel/http/proxy'),
          );
          badReq.headers.set('Origin', server.origin);
          badReq.headers.set('X-SpaceKernel-Token', server.rpcToken);
          badReq.headers.set(HttpHeaders.contentTypeHeader, 'application/json');
          badReq.write(
            jsonEncode({
              'url': 'file:///etc/passwd',
              'method': 'GET',
            }),
          );
          final badRes = await badReq.close();
          expect(badRes.statusCode, HttpStatus.badRequest);

          // 3. Process WITHOUT io:http must receive 403 Forbidden.
          final unprivProc = LaunchedProcessDto(
            pid: BigInt.from(78),
            kind: ProcessKindDto.gui,
            appId: 'sys.files',
            name: {'en': 'Files'},
            scope: DomainKindDto.space,
            uiKit: true,
            launchType: LaunchTypeDto.singleton,
            treeHashHex: '22',
            entryPath: '/app/index.html',
            entryHtml: '<!doctype html><html><head></head><body>Files</body></html>',
            appFiles: const [],
            mounts: const [],
            capabilities: const [],
            httpHosts: const [],
          );
          final unprivServer = await LocalOriginServer.start(
            process: unprivProc,
            role: const ChildOriginRole(),
            sdkJsBytes: Uint8List.fromList(utf8.encode('/* sdk */')),
            tokens: const {},
            isDark: false,
            sessionMetaBuilder: () => const {'abiVersion': 1},
            onRpc: (_, _, _, {connectionId}) async => null,
            encodeError: (e) => (errorCode: 'Internal', errorMessage: '$e'),
          );
          addTearDown(unprivServer.close);

          final forbiddenReq = await client.postUrl(
            Uri.parse('${unprivServer.origin}/_spacekernel/http/proxy'),
          );
          forbiddenReq.headers.set('Origin', unprivServer.origin);
          forbiddenReq.headers.set('X-SpaceKernel-Token', unprivServer.rpcToken);
          forbiddenReq.headers.set(
            HttpHeaders.contentTypeHeader,
            'application/json',
          );
          forbiddenReq.write(
            jsonEncode({'url': 'http://127.0.0.1:${upstream.port}/v1/models'}),
          );
          final forbiddenRes = await forbiddenReq.close();
          expect(forbiddenRes.statusCode, HttpStatus.forbidden);
        }, createHttpClient: (_) => _DirectHttpOverrides().createHttpClient(null));
      },
    );

    test(
      'HTTP proxy and http.streamStart enforce SSRF guards, header sanitization, and redirect checks',
      () async {
        expect(effectiveHttpPort(Uri.parse('http://example.com/a')), 80);
        expect(effectiveHttpPort(Uri.parse('https://example.com/a')), 443);
        expect(effectiveHttpPort(Uri.parse('http://example.com:8080/a')), 8080);
        expect(isLoopbackOrUnspecifiedHostLiteral('localhost'), isTrue);
        expect(isLoopbackOrUnspecifiedHostLiteral('sub.localhost.'), isTrue);
        expect(isLoopbackOrUnspecifiedHostLiteral('127.0.0.2'), isTrue);
        expect(isLoopbackOrUnspecifiedHostLiteral('0.0.0.0'), isTrue);
        expect(isLoopbackOrUnspecifiedHostLiteral('[::1]'), isTrue);
        expect(isLoopbackOrUnspecifiedHostLiteral('[::ffff:127.0.0.1]'), isTrue);
        expect(isLoopbackOrUnspecifiedHostLiteral('93.184.216.34'), isFalse);
        expect(
          () => parseSafeHttpRequest(
            url: 'https://example.com/a',
            method: 'CONNECT',
          ),
          throwsFormatException,
        );
        expect(
          () => parseSafeHttpRequest(
            url: 'https://example.com/a',
            method: 'TRACE',
          ),
          throwsFormatException,
        );

        await HttpOverrides.runZoned(() async {
          final headerSeen = <String, String?>{};
          final secondHeaders = <String, String?>{};
          final upstreamB = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
          addTearDown(() => upstreamB.close(force: true));
          upstreamB.listen((req) async {
            secondHeaders['authorization'] = req.headers.value('authorization');
            secondHeaders['x-custom'] = req.headers.value('x-custom');
            req.response.statusCode = HttpStatus.ok;
            req.response.write('landed-on-b');
            await req.response.close();
          });

          late final LocalOriginServer targetLocalServerPortOwner;
          final upstreamA = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
          addTearDown(() => upstreamA.close(force: true));
          upstreamA.listen((req) async {
            if (req.uri.path == '/echo-headers') {
              headerSeen['cookie'] = req.headers.value('cookie');
              headerSeen['origin'] = req.headers.value('origin');
              headerSeen['referer'] = req.headers.value('referer');
              headerSeen['proxy-authorization'] = req.headers.value('proxy-authorization');
              headerSeen['x-spacekernel-token'] = req.headers.value('x-spacekernel-token');
              headerSeen['sec-fetch-site'] = req.headers.value('sec-fetch-site');
              headerSeen['authorization'] = req.headers.value('authorization');
              req.response.statusCode = HttpStatus.ok;
              req.response.write('ok');
              await req.response.close();
              return;
            }
            if (req.uri.path == '/redirect-to-local') {
              req.response.statusCode = HttpStatus.found;
              req.response.headers.set(
                HttpHeaders.locationHeader,
                'http://127.0.0.1:${targetLocalServerPortOwner.port}/_spacekernel/rpc',
              );
              await req.response.close();
              return;
            }
            if (req.uri.path == '/redirect-cross-origin') {
              req.response.statusCode = HttpStatus.found;
              req.response.headers.set(
                HttpHeaders.locationHeader,
                'http://127.0.0.1:${upstreamB.port}/final',
              );
              await req.response.close();
              return;
            }
            req.response.statusCode = HttpStatus.notFound;
            await req.response.close();
          });

          final appProc = LaunchedProcessDto(
            pid: BigInt.from(702),
            kind: ProcessKindDto.gui,
            appId: kPkgAgent,
            name: {'en': 'Agent Proxy Test'},
            scope: DomainKindDto.home,
            uiKit: true,
            launchType: LaunchTypeDto.singleton,
            treeHashHex: '12',
            entryPath: '/app/index.html',
            entryHtml: '<!doctype html><html><head></head><body>Agent</body></html>',
            appFiles: const [],
            mounts: const [],
            capabilities: const [capNetHttpAny],
            httpHosts: const ['*'],
          );

          final server = await LocalOriginServer.start(
            process: appProc,
            role: const ChildOriginRole(),
            sdkJsBytes: Uint8List.fromList(utf8.encode('/* sdk */')),
            tokens: const {},
            isDark: false,
            sessionMetaBuilder: () => const {'abiVersion': 1},
            onRpc: (_, _, _, {connectionId}) async => null,
            encodeError: (e) => (errorCode: 'Internal', errorMessage: '$e'),
            httpTargetPolicy: (uri, {bool isRedirect = false}) async =>
                const HostHttpTargetDecision.allow(allowExplicitLoopback: true),
          );
          addTearDown(server.close);

          final otherServer = await LocalOriginServer.start(
            process: LaunchedProcessDto(
              pid: BigInt.from(703),
              kind: ProcessKindDto.gui,
              appId: 'sys.files',
              name: {'en': 'Files'},
              scope: DomainKindDto.space,
              uiKit: true,
              launchType: LaunchTypeDto.singleton,
              treeHashHex: '13',
              entryPath: '/app/index.html',
              entryHtml: '<!doctype html><html></html>',
              appFiles: const [],
              mounts: const [],
              capabilities: const [],
              httpHosts: const [],
            ),
            role: const ChildOriginRole(),
            sdkJsBytes: Uint8List.fromList(utf8.encode('/* sdk */')),
            tokens: const {},
            isDark: false,
            sessionMetaBuilder: () => const {'abiVersion': 1},
            onRpc: (_, _, _, {connectionId}) async => null,
            encodeError: (e) => (errorCode: 'Internal', errorMessage: '$e'),
          );
          targetLocalServerPortOwner = otherServer;
          addTearDown(otherServer.close);

          final client = HttpClient();
          addTearDown(() => client.close(force: true));

          Future<HttpClientResponse> postProxy(Map<String, Object?> payload) async {
            final r = await client.postUrl(
              Uri.parse('${server.origin}/_spacekernel/http/proxy'),
            );
            r.headers.set('Origin', server.origin);
            r.headers.set('X-SpaceKernel-Token', server.rpcToken);
            r.headers.set(HttpHeaders.contentTypeHeader, 'application/json');
            r.write(jsonEncode(payload));
            return r.close();
          }

          // 1. Sensitive / hop-by-hop headers are stripped.
          final sanitizeRes = await postProxy({
            'url': 'http://127.0.0.1:${upstreamA.port}/echo-headers',
            'method': 'GET',
            'headers': {
              'Authorization': 'Bearer keep-me',
              'Cookie': 'session=leak',
              'Origin': 'http://evil.example',
              'Referer': 'http://evil.example/pwn',
              'Proxy-Authorization': 'Basic aaa',
              'X-SpaceKernel-Token': 'leak',
              'Sec-Fetch-Site': 'same-origin',
            },
          });
          await sanitizeRes.drain<void>();
          expect(sanitizeRes.statusCode, HttpStatus.ok);
          expect(headerSeen['authorization'], 'Bearer keep-me');
          expect(headerSeen['cookie'], isNull);
          expect(headerSeen['origin'], isNull);
          expect(headerSeen['referer'], isNull);
          expect(headerSeen['proxy-authorization'], isNull);
          expect(headerSeen['x-spacekernel-token'], isNull);
          expect(headerSeen['sec-fetch-site'], isNull);

          // 2. Direct SSRF to active LocalOriginServer port and metadata IP must fail with 403.
          for (final blockedUrl in [
            'http://127.0.0.1:${otherServer.port}/_spacekernel/rpc',
            'http://localhost:${server.port}/_spacekernel/rpc',
            'http://127.0.0.2:${otherServer.port}/',
            'http://169.254.169.254/latest/meta-data/',
          ]) {
            final res = await postProxy({'url': blockedUrl, 'method': 'GET'});
            await res.drain<void>();
            expect(res.statusCode, HttpStatus.forbidden, reason: blockedUrl);
          }

          // 3. Redirect to active LocalOriginServer port must fail with 403.
          final redirLocalRes = await postProxy({
            'url': 'http://127.0.0.1:${upstreamA.port}/redirect-to-local',
            'method': 'GET',
          });
          await redirLocalRes.drain<void>();
          expect(redirLocalRes.statusCode, HttpStatus.forbidden);

          // 4. Cross-origin redirect strips Authorization.
          final crossRes = await postProxy({
            'url': 'http://127.0.0.1:${upstreamA.port}/redirect-cross-origin',
            'method': 'GET',
            'headers': {
              'Authorization': 'Bearer super-secret',
              'X-Custom': 'retained',
            },
          });
          final crossBody = await utf8.decodeStream(crossRes);
          expect(crossRes.statusCode, HttpStatus.ok);
          expect(crossBody, 'landed-on-b');
          expect(secondHeaders['authorization'], isNull);
          expect(secondHeaders['x-custom'], 'retained');

          // 5. HostHttpStreamClient (http.streamStart backend) also blocks redirect SSRF.
          final streamClient = HostHttpStreamClient();
          final streamErr = Completer<String>();
          await streamClient.startStream(
            pid: appProc.pid,
            streamId: 'ssrf-stream-1',
            request: parseSafeHttpRequest(
              url: 'http://127.0.0.1:${upstreamA.port}/redirect-to-local',
              method: 'GET',
            ),
            body: null,
            onMeta: (_, _) {},
            onChunk: (_) {},
            onDone: () {
              if (!streamErr.isCompleted) streamErr.complete('DONE');
            },
            onError: (String code, String msg) {
              if (!streamErr.isCompleted) streamErr.complete('$code:$msg');
            },
          );
          final outcome = await streamErr.future;
          expect(outcome, startsWith('PermissionDenied:'));
        }, createHttpClient: (_) => _DirectHttpOverrides().createHttpClient(null));
      },
    );

    test(
      'HTTP egress enforces global unicast IP allowlist, explicit loopback approval, internal port hard-ban, and hop-by-hop redirect policy',
      () async {
        // 1. Global unicast IPv4/IPv6 allowlist rejects RFC1918, CGNAT, IMDS, benchmark, TEST-NET,
        //    multicast, IPv6 ULA/link-local/NAT64/IPv4-mapped, and accepts genuine public unicast.
        for (final privateOrReserved in [
          '127.0.0.1',
          '10.0.0.1',
          '172.16.0.1',
          '192.168.1.1',
          '100.64.0.1',
          '169.254.169.254',
          '198.18.0.1',
          '192.0.2.1',
          '198.51.100.1',
          '203.0.113.1',
          '224.0.0.1',
          '240.0.0.1',
          '0.0.0.0',
          '[::1]',
          '[fc00::1]',
          '[fd12:3456::1]',
          '[fe80::1]',
          '[64:ff9b::1]',
          '[::ffff:192.168.1.1]',
          '[::ffff:127.0.0.1]',
          '0177.0.0.1',
          '012.0.0.1',
          '127.1',
          '10.1',
          '192.168.1',
          '0x7f000001',
          '2130706433',
          'localhost',
          'api.localhost',
        ]) {
          expect(
            isPrivateOrReservedHostLiteral(privateOrReserved),
            isTrue,
            reason: 'Expected $privateOrReserved to be classified private/reserved',
          );
        }
        for (final publicHost in [
          '93.184.216.34',
          '1.1.1.1',
          '8.8.8.8',
          '[2606:2800:220:1:248:1893:25c8:1946]',
          'api.openai.com',
        ]) {
          expect(
            isPrivateOrReservedHostLiteral(publicHost),
            isFalse,
            reason: 'Expected $publicHost to be classified public',
          );
        }

        await HttpOverrides.runZoned(() async {
          var unapprovedHits = 0;
          final unapprovedUpstream =
              await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
          addTearDown(() => unapprovedUpstream.close(force: true));
          unapprovedUpstream.listen((req) async {
            unapprovedHits++;
            req.response.statusCode = HttpStatus.ok;
            req.response.write('should-never-be-reached');
            await req.response.close();
          });

          final approvedUpstream =
              await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
          addTearDown(() => approvedUpstream.close(force: true));
          approvedUpstream.listen((req) async {
            if (req.uri.path == '/ok') {
              req.response.statusCode = HttpStatus.ok;
              req.response.write('approved-ok');
              await req.response.close();
              return;
            }
            if (req.uri.path == '/redir-unapproved') {
              req.response.statusCode = HttpStatus.found;
              req.response.headers.set(
                HttpHeaders.locationHeader,
                'http://127.0.0.1:${unapprovedUpstream.port}/leaked',
              );
              await req.response.close();
              return;
            }
            req.response.statusCode = HttpStatus.notFound;
            await req.response.close();
          });

          final appProc = LaunchedProcessDto(
            pid: BigInt.from(709),
            kind: ProcessKindDto.gui,
            appId: kPkgAgent,
            name: {'en': 'Agent Egress Policy Test'},
            scope: DomainKindDto.home,
            uiKit: true,
            launchType: LaunchTypeDto.singleton,
            treeHashHex: '19',
            entryPath: '/app/index.html',
            entryHtml: '<!doctype html><html><body>Agent</body></html>',
            appFiles: const [],
            mounts: const [],
            capabilities: const [capNetHttpAny],
            httpHosts: const ['*'],
          );

          final approvedPorts = <int>{approvedUpstream.port};
          var policyCallsForSelf = 0;
          var redirectPolicyCalls = 0;
          int? serverPort;
          final server = await LocalOriginServer.start(
            process: appProc,
            role: const ChildOriginRole(),
            sdkJsBytes: Uint8List.fromList(utf8.encode('/* sdk */')),
            tokens: const {},
            isDark: false,
            sessionMetaBuilder: () => const {'abiVersion': 1},
            onRpc: (_, _, _, {connectionId}) async => null,
            encodeError: (e) => (errorCode: 'Internal', errorMessage: '$e'),
            httpTargetPolicy: (uri, {bool isRedirect = false}) async {
              if (isRedirect) redirectPolicyCalls++;
              final p = effectiveHttpPort(uri);
              if (serverPort != null && p == serverPort) policyCallsForSelf++;
              if (approvedPorts.contains(p)) {
                return const HostHttpTargetDecision.allow(
                  allowExplicitLoopback: true,
                );
              }
              return const HostHttpTargetDecision.deny('Host not approved');
            },
          );
          serverPort = server.port;
          addTearDown(server.close);

          final client = HttpClient();
          addTearDown(() => client.close(force: true));

          Future<HttpClientResponse> postProxy(String url) async {
            final r = await client.postUrl(
              Uri.parse('${server.origin}/_spacekernel/http/proxy'),
            );
            r.headers.set('Origin', server.origin);
            r.headers.set('X-SpaceKernel-Token', server.rpcToken);
            r.headers.set(HttpHeaders.contentTypeHeader, 'application/json');
            r.write(jsonEncode({'url': url, 'method': 'GET'}));
            return r.close();
          }

          // 2. Approved loopback port succeeds.
          final okRes = await postProxy('http://127.0.0.1:${approvedUpstream.port}/ok');
          expect(okRes.statusCode, HttpStatus.ok);
          expect(await utf8.decodeStream(okRes), 'approved-ok');

          // 3. Unapproved loopback port is rejected BEFORE any connection is made.
          final deniedRes =
              await postProxy('http://127.0.0.1:${unapprovedUpstream.port}/secret');
          await deniedRes.drain<void>();
          expect(deniedRes.statusCode, HttpStatus.forbidden);
          expect(unapprovedHits, 0);

          // 4. Hop-by-hop redirect from approved port to unapproved port is rejected with ZERO hits.
          final redirRes = await postProxy(
            'http://127.0.0.1:${approvedUpstream.port}/redir-unapproved',
          );
          await redirRes.drain<void>();
          expect(redirRes.statusCode, HttpStatus.forbidden);
          expect(unapprovedHits, 0);
          expect(redirectPolicyCalls, 1);

          // 5. Active internal LocalOriginServer port is permanently hard-banned BEFORE policy callback!
          approvedPorts.add(server.port);
          final selfRes = await postProxy('http://127.0.0.1:${server.port}/_spacekernel/rpc');
          await selfRes.drain<void>();
          expect(selfRes.statusCode, HttpStatus.forbidden);
          expect(policyCallsForSelf, 0);
        }, createHttpClient: (_) => _DirectHttpOverrides().createHttpClient(null));
      },
    );

    test(
      'HostRpcDispatcher handles standalone Plan 9 RPCs: vfs.readVersion, shell.reset, cross-space mount & revoke',
      () async {
        final gateway = _StandaloneTestGateway();
        final controller = WorkspaceController(gateway: gateway, dataDir: '/tmp/noosalt_standalone_rpc');
        await controller.bootstrap();
        addTearDown(controller.dispose);

        final launched = await gateway.makeAgentProcess();
        final transport = _RecordingTransport();
        final mountCallbacks = <List<VfsMountDto>>[];
        final uiDelegate = _NoopUiDelegate()
          ..portalPickResult = const PortalPickedSpaceTarget(
            spaceHex: 'space_alpha',
            subpath: '/',
            kind: 'directory',
            writable: true,
            persistent: true,
            displayName: 'Alpha',
          );
        final dispatcher = HostRpcDispatcher(
          controller: controller,
          nodeId: controller.nodeId!,
          space: null,
          uiDelegate: uiDelegate,
          transportDelegate: transport,
          useWebShell: false,
          onRootMountsChanged: mountCallbacks.add,
        );
        dispatcher.registerDesktop(launched);
        addTearDown(dispatcher.dispose);

        // 1. vfs.readVersion returns versioned text by default and raw bytes with encoding: 'bytes'.
        final verRes = await dispatcher.dispatch(
          launched.pid,
          'vfs.readVersion',
          const {
            'path': '/home/sessions/s1.jsonl',
            'versionHex': 'abc123',
            'encoding': 'bytes',
          },
        ) as Map<String, Object?>;
        expect(
          utf8.decode(verRes['bytes'] as Uint8List),
          'version-body:abc123',
        );

        // 2. portal.pick grants durable /open/<handle> mount and broadcasts host-update.
        final pickRes = await dispatcher.dispatch(
          launched.pid,
          'portal.pick',
          const {
            'kind': 'directory',
            'writable': true,
            'persistent': true,
          },
        ) as List<Object?>;
        expect(pickRes, hasLength(1));
        final pickedHandle = pickRes.single as Map<String, Object?>;
        final handleId = pickedHandle['handleId'] as String;
        final handlePath = pickedHandle['path'] as String;
        expect(handlePath, '/open/$handleId');
        expect(mountCallbacks.last.any((m) => m.mountPoint == handlePath), isTrue);
        expect(
          transport.events.any(
            (e) => e.event == 'host-update' && e.pid == launched.pid,
          ),
          isTrue,
        );

        // 3. permissions.revoke removes /open/<handle>.
        final revokeRes = await dispatcher.dispatch(
          launched.pid,
          'permissions.revoke',
          {'kind': 'handle', 'handleId': handleId},
        ) as Map<String, Object?>;
        expect(revokeRes['state'], 'prompt');
        expect(mountCallbacks.last.any((m) => m.mountPoint == handlePath), isFalse);

        // 4. shell.reset forwards to Rust host.
        await dispatcher.dispatch(launched.pid, 'shell.reset', const {});
        expect(gateway.shellResetCount, 1);
      },
    );
  });

  group('Host Preferences & Node RPC Capability Isolation', () {
    test(
      'host.getPreferences, host.updatePreferences, and host.getNodeStatus enforce orthogonal capabilities',
      () async {
        final gateway = _StandaloneTestGateway();
        addTearDown(gateway.dispose);
        final controller = WorkspaceController(
          gateway: gateway,
          dataDir: '/tmp/noosalt_host_settings_cap_test',
        );
        await controller.bootstrap();
        addTearDown(controller.dispose);

        final uiDelegate = _NoopUiDelegate();
        final dispatcher = HostRpcDispatcher(
          controller: controller,
          nodeId: BigInt.one,
          uiDelegate: uiDelegate,
          transportDelegate: _RecordingTransport(),
          useWebShell: false,
        );
        addTearDown(dispatcher.dispose);

        LaunchedProcessDto makeProc({
          required int pid,
          required String appId,
          required List<String> capabilities,
        }) => LaunchedProcessDto(
          pid: BigInt.from(pid),
          kind: ProcessKindDto.gui,
          appId: appId,
          name: {'en': appId},
          scope: DomainKindDto.home,
          uiKit: true,
          launchType: LaunchTypeDto.singleton,
          treeHashHex: 'aa',
          entryPath: '/app/index.html',
          entryHtml: '<!doctype html><html><body>$appId</body></html>',
          appFiles: const [],
          mounts: const [],
          capabilities: capabilities,
          httpHosts: const [],
        );

        final unprivileged = makeProc(
          pid: 901,
          appId: kPkgAgent,
          capabilities: const [capNetHttpAny],
        );
        final prefsOnlyApp = makeProc(
          pid: 902,
          appId: 'org.example.theme_switcher',
          capabilities: const [
            capHostPreferencesRead,
            capHostPreferencesWrite,
            capNetHttpAny,
          ],
        );
        final nodeOnlyApp = makeProc(
          pid: 903,
          appId: 'org.example.node_inspector',
          capabilities: const [capHostNodeRead, capNetHttpAny],
        );
        dispatcher.registerDesktop(unprivileged);
        dispatcher.registerChildProcess(prefsOnlyApp);
        dispatcher.registerChildProcess(nodeOnlyApp);

        // Unprivileged app is rejected from all host preference/node/security RPCs.
        for (final call in const [
          ('host.getPreferences', <String, dynamic>{}),
          ('host.getNodeStatus', <String, dynamic>{}),
          ('host.updatePreferences', <String, dynamic>{'themeMode': 'dark'}),
          (
            'host.openSecurityAction',
            <String, dynamic>{'action': 'devices_pairing'},
          ),
        ]) {
          await expectLater(
            dispatcher.dispatch(BigInt.from(901), call.$1, call.$2),
            throwsA(isA<HostRpcException>()),
          );
        }

        // Preferences-only app can read & update appearance preferences, NEVER node/device details.
        final prefs =
            await dispatcher.dispatch(
                  BigInt.from(902),
                  'host.getPreferences',
                  const {},
                )
                as Map<String, Object?>;
        expect(prefs['themeMode'], 'system');
        expect(prefs.containsKey('dataDir'), isFalse);
        expect(prefs.containsKey('devices'), isFalse);
        expect(prefs.containsKey('addrs'), isFalse);

        await expectLater(
          dispatcher.dispatch(
            BigInt.from(902),
            'host.getNodeStatus',
            const {},
          ),
          throwsA(isA<HostRpcException>()),
        );

        final updated =
            await dispatcher.dispatch(
                  BigInt.from(902),
                  'host.updatePreferences',
                  const {'themeMode': 'dark', 'locale': 'zh_CN'},
                )
                as Map<String, Object?>;
        expect(updated['themeMode'], 'dark');
        expect(updated['locale'], 'zh_CN');
        expect(controller.preferences.themeMode, ClientThemeModeDto.dark);
        expect(controller.preferences.locale, ClientLocaleDto.zhCn);

        // Node-only app can read node diagnostics and storage overview, NEVER preferences or storage mutations.
        final nodeStatus =
            await dispatcher.dispatch(
                  BigInt.from(903),
                  'host.getNodeStatus',
                  const {},
                )
                as Map<String, Object?>;
        expect(nodeStatus['dataDir'], '/tmp/noosalt_host_settings_cap_test');
        expect(nodeStatus.containsKey('themeMode'), isFalse);

        final storageOverview =
            await dispatcher.dispatch(
                  BigInt.from(903),
                  'host.getStorageOverview',
                  const {},
                )
                as Map<String, Object?>;
        expect(storageOverview['totalUsedBytes'], 4096);
        expect(storageOverview['reclaimableBytes'], 1024);

        for (final call in const [
          ('host.getPreferences', <String, dynamic>{}),
          ('host.getAssetMeta', <String, dynamic>{'slot': 'workbench.backdrop'}),
          ('host.updatePreferences', <String, dynamic>{'themeMode': 'light'}),
          ('host.setStorageQuota', <String, dynamic>{'quotaBytes': 1048576}),
          ('host.reclaimStorage', <String, dynamic>{}),
        ]) {
          await expectLater(
            dispatcher.dispatch(BigInt.from(903), call.$1, call.$2),
            throwsA(isA<HostRpcException>()),
          );
        }

        // Storage-manage app can update quota and reclaim cache, NEVER read node/storage overview without node_read.
        final storageManageApp = makeProc(
          pid: 906,
          appId: 'org.example.storage_manager',
          capabilities: const [capHostStorageManage],
        );
        dispatcher.registerChildProcess(storageManageApp);
        await expectLater(
          dispatcher.dispatch(
            BigInt.from(906),
            'host.getStorageOverview',
            const {},
          ),
          throwsA(isA<HostRpcException>()),
        );
        await expectLater(
          dispatcher.dispatch(
            BigInt.from(906),
            'host.setStorageQuota',
            const {'quotaBytes': 0},
          ),
          throwsA(isA<ArgumentError>()),
        );
        final quotaUpdated =
            await dispatcher.dispatch(
                  BigInt.from(906),
                  'host.setStorageQuota',
                  const {'quotaBytes': 5368709120},
                )
                as Map<String, Object?>;
        expect(quotaUpdated['quotaBytes'], 5368709120);
        expect(gateway.lastSetQuotaBytes, BigInt.from(5368709120));

        final reclaimed =
            await dispatcher.dispatch(
                  BigInt.from(906),
                  'host.reclaimStorage',
                  const {},
                )
                as Map<String, Object?>;
        expect(reclaimed['freedBytes'], 1024);
        expect(gateway.reclaimStorageCalls, 1);

        // Narrowed intent:security action group enforcement:
        // space_lifecycle only allows create_space/join_space/remove_space, NEVER account/device actions.
        final spaceOnlyApp = makeProc(
          pid: 904,
          appId: 'org.example.space_switcher',
          capabilities: const [capIntentSecuritySpaceLifecycle],
        );
        final acctOnlyApp = makeProc(
          pid: 905,
          appId: 'org.example.acct_settings',
          capabilities: const [capIntentSecurityAccountAndDevice],
        );
        gateway.processCapsByPid[BigInt.from(904)] = spaceOnlyApp.capabilities;
        gateway.processCapsByPid[BigInt.from(905)] = acctOnlyApp.capabilities;
        dispatcher.registerChildProcess(spaceOnlyApp);
        dispatcher.registerChildProcess(acctOnlyApp);

        // Background window cannot open security action even with matching capability.
        await expectLater(
          dispatcher.dispatch(
            BigInt.from(904),
            'host.openSecurityAction',
            const {'action': 'create_space'},
          ),
          throwsA(isA<HostRpcException>()),
        );

        dispatcher.syncFocusedPid(BigInt.from(904));
        await dispatcher.dispatch(
          BigInt.from(904),
          'host.openSecurityAction',
          const {'action': 'create_space'},
        );
        expect(uiDelegate.openedSecurityActions, contains('create_space'));
        await expectLater(
          dispatcher.dispatch(
            BigInt.from(904),
            'host.openSecurityAction',
            const {'action': 'devices_pairing'},
          ),
          throwsA(isA<HostRpcException>()),
        );

        dispatcher.syncFocusedPid(BigInt.from(905));
        await dispatcher.dispatch(
          BigInt.from(905),
          'host.openSecurityAction',
          const {'action': 'devices_pairing'},
        );
        expect(uiDelegate.openedSecurityActions, contains('devices_pairing'));
        await expectLater(
          dispatcher.dispatch(
            BigInt.from(905),
            'host.openSecurityAction',
            const {'action': 'create_space'},
          ),
          throwsA(isA<HostRpcException>()),
        );
      },
    );
  });
}
