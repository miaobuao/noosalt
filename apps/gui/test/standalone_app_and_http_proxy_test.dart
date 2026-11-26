import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:gui/l10n/app_localizations.dart';
import 'package:gui/src/bridge/gateway.dart';
import 'package:gui/src/runtime/host_http_proxy.dart';
import 'package:gui/src/runtime/host_rpc_dispatcher.dart';
import 'package:gui/src/runtime/local_origin_server_io.dart';
import 'package:gui/src/rust/api/dto.dart';
import 'package:gui/src/state/workspace_controller.dart';
import 'package:gui/src/ui/screens/app_modals.dart';
import 'package:gui/src/ui/screens/settings_screen.dart';
import 'package:gui/src/ui/screens/workspace_shell.dart';

class _DirectHttpOverrides extends HttpOverrides {}

class _RecordingTransport implements HostProcessTransportDelegate {
  final List<({BigInt pid, String event, Map<String, Object?> payload})> events =
      [];

  @override
  Future<LaunchDescriptor> onChildSpawned(
    LaunchedProcessDto launched, {
    OpenTargetDto? initialTarget,
  }) async => const LaunchNone();

  @override
  Future<void> onProcessKilled(BigInt pid) async {}

  @override
  void pushEvent(BigInt pid, String eventName, Map<String, Object?> payload) {
    events.add((pid: pid, event: eventName, payload: payload));
  }
}

class _NoopUiDelegate implements HostUiDelegate {
  @override
  Future<List<ImportedFilePayload>> pickFiles() async => const [];

  @override
  Future<AppMountSpecDto?> showDynamicMountGrant({
    required String appName,
    required String mountPoint,
    required String spaceSubpath,
    required bool writable,
  }) async => null;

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
    required GrantAudienceSpecDto audience,
    BigInt? expiresAtUnixSecs,
    required Future<InvitationCreatedDto> Function(
      GrantableRoleDto role,
      GrantAudienceSpecDto audience,
      BigInt? expiresAtUnixSecs,
    )
    onConfirm,
  }) async => null;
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

  @override
  Future<List<SpaceSummaryDto>> listSpaces({required BigInt nodeId}) async =>
      List<SpaceSummaryDto>.of(spaces);

  @override
  Future<List<ApproverPairingDto>> listPairings({
    required BigInt nodeId,
  }) async => const [];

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

  @override
  Future<LaunchedProcessDto> procSpawnDesktop({
    required BigInt nodeId,
    required String spaceHex,
    required TargetKindDto target,
  }) async {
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
      capabilities: const [capWm],
    );
  }

  @override
  Future<LaunchedProcessDto> procSpawnStandaloneApp({
    required BigInt nodeId,
    required String appId,
  }) async {
    spawnCount++;
    final pid = _nextPid;
    _nextPid += BigInt.one;
    final initialMounts = <VfsMountDto>[
      const VfsMountDto(mountPoint: '/app', readonly: true, source: 'sys:agent'),
      const VfsMountDto(
        mountPoint: '/home',
        readonly: false,
        source: 'personal:/agent',
      ),
      const VfsMountDto(mountPoint: '/var', readonly: false, source: 'local:var'),
    ];
    mountsByPid[pid] = initialMounts;
    return LaunchedProcessDto(
      pid: pid,
      kind: ProcessKindDto.gui,
      appId: appId,
      name: 'Agent',
      uiKit: true,
      launchMode: LaunchModeDto.singleInstance,
      builtIn: true,
      treeHashHex: 'aa',
      entryPath: '/app/index.html',
      entryHtml: '<!doctype html><html><head></head><body>Agent</body></html>',
      appFiles: const [],
      mounts: initialMounts,
      capabilities: const [capNetHttp, capHomeAgent, capShellExec],
    );
  }

  @override
  Future<List<VfsMountDto>> procGrantSpaceMount({
    required BigInt nodeId,
    required BigInt pid,
    required String spaceHex,
    required String mountPoint,
    required String spaceSubpath,
    required bool writable,
  }) async {
    final list = mountsByPid.putIfAbsent(pid, () => <VfsMountDto>[]);
    list.removeWhere((m) => m.mountPoint == mountPoint);
    list.add(
      VfsMountDto(
        mountPoint: mountPoint,
        readonly: !writable,
        source: 'space:$spaceHex:$spaceSubpath',
      ),
    );
    return List<VfsMountDto>.of(list);
  }

  @override
  Future<List<VfsMountDto>> procRevokeMount({
    required BigInt nodeId,
    required BigInt pid,
    required String mountPoint,
  }) async {
    final list = mountsByPid.putIfAbsent(pid, () => <VfsMountDto>[]);
    list.removeWhere((m) => m.mountPoint == mountPoint);
    return List<VfsMountDto>.of(list);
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
      'LocalOriginServer /_noosalt/http/proxy enforces com.noosalt.net@1:http, rejects invalid schemes, and streams SSE',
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
            name: 'Agent',
            uiKit: true,
            launchMode: LaunchModeDto.singleInstance,
            builtIn: true,
            treeHashHex: '11',
            entryPath: '/app/index.html',
            entryHtml: '<!doctype html><html><head></head><body>Agent</body></html>',
            appFiles: const [],
            mounts: const [],
            capabilities: const [capNetHttp, capHomeAgent],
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
          );
          addTearDown(server.close);

          final client = HttpClient();
          addTearDown(() => client.close(force: true));

          // 1. Valid streaming request forwards headers & streams SSE.
          final req = await client.postUrl(
            Uri.parse('${server.origin}/_noosalt/http/proxy'),
          );
          req.headers.set('Origin', server.origin);
          req.headers.set('X-Noosalt-Token', server.rpcToken);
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
            Uri.parse('${server.origin}/_noosalt/http/proxy'),
          );
          badReq.headers.set('Origin', server.origin);
          badReq.headers.set('X-Noosalt-Token', server.rpcToken);
          badReq.headers.set(HttpHeaders.contentTypeHeader, 'application/json');
          badReq.write(
            jsonEncode({
              'url': 'file:///etc/passwd',
              'method': 'GET',
            }),
          );
          final badRes = await badReq.close();
          expect(badRes.statusCode, HttpStatus.badRequest);

          // 3. Process WITHOUT com.noosalt.net@1:http must receive 403 Forbidden.
          final unprivProc = LaunchedProcessDto(
            pid: BigInt.from(78),
            kind: ProcessKindDto.gui,
            appId: 'com.noosalt.files',
            name: 'Files',
            uiKit: true,
            launchMode: LaunchModeDto.singleInstance,
            builtIn: true,
            treeHashHex: '22',
            entryPath: '/app/index.html',
            entryHtml: '<!doctype html><html><head></head><body>Files</body></html>',
            appFiles: const [],
            mounts: const [],
            capabilities: const [],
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
            Uri.parse('${unprivServer.origin}/_noosalt/http/proxy'),
          );
          forbiddenReq.headers.set('Origin', unprivServer.origin);
          forbiddenReq.headers.set('X-Noosalt-Token', unprivServer.rpcToken);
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
              headerSeen['x-noosalt-token'] = req.headers.value('x-noosalt-token');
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
                'http://127.0.0.1:${targetLocalServerPortOwner.port}/_noosalt/rpc',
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
            name: 'Agent Proxy Test',
            uiKit: true,
            launchMode: LaunchModeDto.singleInstance,
            builtIn: true,
            treeHashHex: '12',
            entryPath: '/app/index.html',
            entryHtml: '<!doctype html><html><head></head><body>Agent</body></html>',
            appFiles: const [],
            mounts: const [],
            capabilities: const [capNetHttp, capHomeAgent],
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
          );
          addTearDown(server.close);

          final otherServer = await LocalOriginServer.start(
            process: LaunchedProcessDto(
              pid: BigInt.from(703),
              kind: ProcessKindDto.gui,
              appId: 'com.noosalt.files',
              name: 'Files',
              uiKit: true,
              launchMode: LaunchModeDto.singleInstance,
              builtIn: true,
              treeHashHex: '13',
              entryPath: '/app/index.html',
              entryHtml: '<!doctype html><html></html>',
              appFiles: const [],
              mounts: const [],
              capabilities: const [],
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
              Uri.parse('${server.origin}/_noosalt/http/proxy'),
            );
            r.headers.set('Origin', server.origin);
            r.headers.set('X-Noosalt-Token', server.rpcToken);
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
              'X-Noosalt-Token': 'leak',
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
          expect(headerSeen['x-noosalt-token'], isNull);
          expect(headerSeen['sec-fetch-site'], isNull);

          // 2. Direct SSRF to active LocalOriginServer port and metadata IP must fail with 403.
          for (final blockedUrl in [
            'http://127.0.0.1:${otherServer.port}/_noosalt/rpc',
            'http://localhost:${server.port}/_noosalt/rpc',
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
      'HostRpcDispatcher handles standalone Plan 9 RPCs: vfs.readVersion, shell.reset, cross-space mount & revoke',
      () async {
        final gateway = _StandaloneTestGateway();
        final controller = WorkspaceController(gateway: gateway, dataDir: '/tmp/noosalt_standalone_rpc');
        await controller.bootstrap();
        addTearDown(controller.dispose);

        final launched = await controller.procSpawnStandaloneApp(kPkgAgent);
        final transport = _RecordingTransport();
        final mountCallbacks = <List<VfsMountDto>>[];
        final dispatcher = HostRpcDispatcher(
          controller: controller,
          nodeId: controller.nodeId!,
          space: null,
          uiDelegate: _NoopUiDelegate(),
          transportDelegate: transport,
          useWebShell: false,
          onRequestSpaceMount: ({
            required appName,
            required spaceHex,
            required mountPoint,
            required spaceSubpath,
            required writable,
          }) async => (
            spaceHex: spaceHex,
            mountPoint: mountPoint,
            spaceSubpath: spaceSubpath,
            writable: writable,
          ),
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

        // 2. sys.requestSpaceMount grants cross-space mount and broadcasts host-update.
        final mountRes = await dispatcher.dispatch(
          launched.pid,
          'sys.requestSpaceMount',
          const {
            'spaceHex': 'space_alpha',
            'mountPoint': '/ctx/alpha',
            'spaceSubpath': '/',
            'writable': true,
          },
        ) as List<Object?>;
        expect(mountRes.any((m) => (m as Map)['mountPoint'] == '/ctx/alpha'), isTrue);
        expect(mountCallbacks.last.any((m) => m.mountPoint == '/ctx/alpha'), isTrue);
        expect(
          transport.events.any(
            (e) => e.event == 'host-update' && e.pid == launched.pid,
          ),
          isTrue,
        );

        // 3. sys.revokeMount removes /ctx/alpha.
        final revokeRes = await dispatcher.dispatch(
          launched.pid,
          'sys.revokeMount',
          const {'mountPoint': '/ctx/alpha'},
        ) as List<Object?>;
        expect(revokeRes.any((m) => (m as Map)['mountPoint'] == '/ctx/alpha'), isFalse);
        expect(mountCallbacks.last.any((m) => m.mountPoint == '/ctx/alpha'), isFalse);

        // 4. shell.reset forwards to Rust host.
        await dispatcher.dispatch(launched.pid, 'shell.reset', const {});
        expect(gateway.shellResetCount, 1);
      },
    );
  });

  group('Standalone App Companion Drawer UI', () {
    testWidgets(
      'Global Settings stays free of app-scoped AI settings',
      (tester) async {
        tester.view.physicalSize = const Size(1280, 800);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final gateway = _StandaloneTestGateway();
        addTearDown(gateway.dispose);
        final controller = WorkspaceController(
          gateway: gateway,
          dataDir: '/tmp/noosalt_ai_settings_test',
        );
        await controller.bootstrap();
        addTearDown(controller.dispose);

        await tester.pumpWidget(
          MaterialApp(
            localizationsDelegates: AppLocalizations.localizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            home: Builder(
              builder: (ctx) => Scaffold(
                body: Center(
                  child: FilledButton(
                    key: const ValueKey('open_global_settings'),
                    onPressed: () => showClientSettings(ctx, controller),
                    child: const Text('Global Settings'),
                  ),
                ),
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        await tester.tap(find.byKey(const ValueKey('open_global_settings')));
        await tester.pumpAndSettle();
        expect(find.byKey(const ValueKey('client_settings_dialog')), findsOneWidget);
        expect(find.byKey(const ValueKey('settings_nav_ai')), findsNothing);
        expect(find.text('AI Models'), findsNothing);
      },
    );

    testWidgets(
      'WorkspaceShell Standalone App drawer survives Space switch and Expand/Collapse with Plan 9 mounts intact',
      (tester) async {
        tester.view.physicalSize = const Size(1400, 860);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);

        final gateway = _StandaloneTestGateway();
        addTearDown(gateway.dispose);
        final controller = WorkspaceController(
          gateway: gateway,
          dataDir: '/tmp/noosalt_standalone_drawer_test',
        );
        await controller.bootstrap();
        await controller.selectSpace(gateway.spaces[1]); // Alpha Docs
        addTearDown(controller.dispose);

        await tester.pumpWidget(
          MaterialApp(
            localizationsDelegates: AppLocalizations.localizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            home: WorkspaceShell(controller: controller),
          ),
        );
        await tester.pumpAndSettle();

        // Toggle Agent drawer open.
        await tester.tap(
          find.byKey(const ValueKey('desktop_agent_toggle_button')),
        );
        await tester.pumpAndSettle();

        expect(
          find.byKey(const ValueKey('desktop_agent_drawer_card')),
          findsOneWidget,
        );
        expect(
          find.byKey(const ValueKey('standalone_context_mount_bar')),
          findsOneWidget,
        );
        expect(gateway.spawnCount, 1);

        // Open floating Context popover and quick-mount Alpha Docs RW in 1 click!
        await tester.tap(
          find.byKey(const ValueKey('standalone_context_mount_bar')),
        );
        await tester.pumpAndSettle();
        expect(
          find.byKey(const ValueKey('standalone_context_popover')),
          findsOneWidget,
        );
        await tester.tap(
          find.byKey(const ValueKey('standalone_context_mount_rw_space_alpha')),
        );
        await tester.pumpAndSettle();
        // Close popover by tapping outside barrier
        await tester.tapAt(const Offset(10, 10));
        await tester.pumpAndSettle();

        expect(find.text('Alpha Docs'), findsWidgets);

        // Switch active Space from Alpha Docs -> Beta Notes.
        await tester.tap(
          find.byKey(const ValueKey('space_nav_item_space_beta')),
        );
        await tester.pumpAndSettle();

        // Standalone app process MUST NOT respawn, and Alpha Docs mount MUST remain active!
        expect(gateway.spawnCount, 1);
        bool hasAlphaMount() => gateway.mountsByPid.values
            .expand((m) => m)
            .any((m) => m.mountPoint == '/ctx/alpha-docs');
        expect(hasAlphaMount(), isTrue);

        // Expand Standalone App to fullscreen and restore side panel: MUST NEVER respawn or lose mounts!
        await tester.tap(
          find.byKey(const ValueKey('standalone_expand_toggle_button')),
        );
        await tester.pumpAndSettle();
        expect(gateway.spawnCount, 1);
        expect(hasAlphaMount(), isTrue);

        await tester.tap(
          find.byKey(const ValueKey('standalone_expand_toggle_button')),
        );
        await tester.pumpAndSettle();
        expect(gateway.spawnCount, 1);
        expect(hasAlphaMount(), isTrue);
      },
    );
  });
}
