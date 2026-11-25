import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:gui/src/bridge/gateway.dart';
import 'package:gui/src/bridge/web_shell_service.dart';
import 'package:gui/src/runtime/host_rpc_dispatcher.dart';
import 'package:gui/src/runtime/local_origin_server_io.dart';
import 'package:gui/src/rust/api/dto.dart';
import 'package:gui/src/state/workspace_controller.dart';
import 'package:gui/src/ui/screens/app_modals.dart';
import 'package:gui/src/ui/screens/app_web_surface_io.dart';
import 'package:gui/src/ui/screens/file_import.dart';

class _StubUiDelegate implements HostUiDelegate {
  List<ImportedFilePayload> pickedFiles = const [];
  SaveAsResult? saveAsResult = const SaveAsResult(
    dirSubpath: '/',
    fileName: 'saved.bin',
  );

  @override
  Future<List<ImportedFilePayload>> pickFiles() async => pickedFiles;

  @override
  Future<AppMountSpecDto?> showDynamicMountGrant({
    required String appName,
    required String mountPoint,
    required String spaceSubpath,
    required bool writable,
  }) async => AppMountSpecDto(
    mountPoint: mountPoint,
    spaceSubpath: spaceSubpath,
    writable: writable,
  );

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
  Future<SaveAsResult?> showSaveAs({String? suggestedName}) async =>
      saveAsResult;

  @override
  Future<TrustedInviteResult?> showTrustedInvite({
    required String spaceName,
    required MemberRoleDto requestedRole,
    String? expectedUserHex,
    int? maxUses,
    BigInt? expiresAtUnixSecs,
    required Future<InvitationCreatedDto> Function(
      MemberRoleDto role,
      String? expectedUserHex,
      int? maxUses,
      BigInt? expiresAtUnixSecs,
    )
    onConfirm,
  }) async => null;
}

class _RpcTestGateway implements ClientGateway {
  final Map<String, Uint8List> files = {};
  final List<(String path, VfsWritePolicyDto? policy)> mkdirCalls = [];
  BigInt _nextPid = BigInt.from(100);
  BigInt? editorPid;

  static const _ownerHex =
      'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';

  final SpaceSummaryDto space = SpaceSummaryDto(
    spaceHex: 'space_rpc',
    domainHex: 'dom_rpc',
    rootResourceHex: 'root_rpc',
    name: 'RPC Space',
    ownerHex: _ownerHex,
    role: MemberRoleDto.owner,
    memberCount: BigInt.one,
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
    activeAccountId: 'acct_rpc',
    accounts: [
      AccountSessionDto(
        accountId: 'acct_rpc',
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
  Future<void> closeAccountsWorkspace({required String rootDir}) async {}

  @override
  Future<NodeStatusDto> nodeStatus({required BigInt nodeId}) async =>
      NodeStatusDto(
        nodeId: nodeId,
        storeHex: 'store_rpc',
        lockState: LockStateDto.unlocked,
        userHex: _ownerHex,
        deviceHex: 'dev_1',
        endpointHex: 'ep_1',
        addrs: const [],
      );

  @override
  Future<List<SpaceSummaryDto>> listSpaces({required BigInt nodeId}) async => [
    space,
  ];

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
  }) => const Stream<WatchBatchDto>.empty();

  LaunchedProcessDto makeDesktopProc() => LaunchedProcessDto(
    pid: BigInt.from(1),
    kind: ProcessKindDto.gui,
    appId: 'com.noosalt.desktop',
    name: 'Desktop',
    uiKit: true,
    launchMode: LaunchModeDto.singleInstance,
    builtIn: true,
    treeHashHex: '00',
    entryPath: '/app/index.html',
    entryHtml: '<!doctype html><html><head></head><body>Desktop</body></html>',
    appFiles: [
      AppBundleFileDto(
        path: 'assets/main.js',
        mime: 'text/javascript',
        bytes: Uint8List.fromList(utf8.encode('console.log("desktop");')),
      ),
    ],
    mounts: const [],
    capabilities: const [
      capWm,
      capPkgRead,
      capIntentOpen,
      capBindingsManage,
    ],
  );

  @override
  Future<LaunchedProcessDto> procSpawnApp({
    required BigInt nodeId,
    required BigInt desktopPid,
    required String appId,
    String? sourceSpaceHex,
  }) async {
    final pid = _nextPid;
    _nextPid += BigInt.one;
    return LaunchedProcessDto(
      pid: pid,
      ppid: desktopPid,
      kind: ProcessKindDto.gui,
      appId: appId,
      name: appId,
      uiKit: true,
      launchMode: LaunchModeDto.multiInstance,
      builtIn: true,
      treeHashHex: '11',
      entryPath: '/app/index.html',
      entryHtml:
          '<!doctype html><html><head></head><body>PRIVATE_HTML_$appId</body></html>',
      appFiles: [
        AppBundleFileDto(
          path: 'assets/app.js',
          mime: 'text/javascript',
          bytes: Uint8List.fromList(utf8.encode('export const ok = true;')),
        ),
      ],
      mounts: const [],
      capabilities: const [
        capIntentOpen,
        capIntentSaveAs,
        capIntentPickFiles,
        capShellExec,
      ],
    );
  }

  @override
  Future<List<BigInt>> procKill({
    required BigInt nodeId,
    required BigInt pid,
  }) async => [pid];

  @override
  Future<void> vfsWrite({
    required BigInt nodeId,
    required BigInt pid,
    required String path,
    required List<int> data,
    bool shellScoped = false,
  }) async {
    files[path] = Uint8List.fromList(data);
  }

  @override
  Future<Uint8List> vfsRead({
    required BigInt nodeId,
    required BigInt pid,
    required String path,
    bool shellScoped = false,
  }) async => files[path] ?? Uint8List(0);

  @override
  Future<VfsReadChunkDto> vfsReadRange({
    required BigInt nodeId,
    required BigInt pid,
    required BigInt handleId,
    required BigInt offset,
    required BigInt len,
  }) async {
    final full = files['/space/raw.bin'] ?? Uint8List(0);
    final start = offset.toInt().clamp(0, full.length);
    final end = (start + len.toInt()).clamp(start, full.length);
    return VfsReadChunkDto(
      data: Uint8List.fromList(full.sublist(start, end)),
      totalSize: BigInt.from(full.length),
      eof: end >= full.length,
    );
  }

  @override
  Future<String?> vfsWriteCas({
    required BigInt nodeId,
    required BigInt pid,
    required String path,
    required List<int> data,
    String? expectedVersionHex,
  }) async {
    files[path] = Uint8List.fromList(data);
    return 'ver_cas_1';
  }

  @override
  Future<String?> vfsMergeWrite({
    required BigInt nodeId,
    required BigInt pid,
    required String path,
    required List<String> parentVersionHexes,
    required List<int> data,
  }) async {
    files[path] = Uint8List.fromList(data);
    return 'ver_merge_1';
  }

  @override
  Future<void> vfsMkdir({
    required BigInt nodeId,
    required BigInt pid,
    required String path,
    VfsWritePolicyDto? writePolicy,
    bool shellScoped = false,
  }) async {
    mkdirCalls.add((path, writePolicy));
  }

  @override
  Future<VfsStatDto> vfsStat({
    required BigInt nodeId,
    required BigInt pid,
    required String path,
    bool shellScoped = false,
  }) async => VfsStatDto(
    path: path,
    kind: VfsNodeKindDto.directory,
    size: BigInt.zero,
    readonly: false,
    writePolicy: switch (path) {
      '/space/apps' => const VfsWritePolicyDto(
        kind: VfsWritePolicyKindDto.managersOnly,
      ),
      '/space/group-dir' => VfsWritePolicyDto(
        kind: VfsWritePolicyKindDto.group,
        groupId: 'aa' * 32,
      ),
      _ => const VfsWritePolicyDto(kind: VfsWritePolicyKindDto.authorOnly),
    },
    creatorUserHex: _ownerHex,
  );

  @override
  Future<List<VfsDirEntryDto>> vfsReaddir({
    required BigInt nodeId,
    required BigInt pid,
    required String path,
    bool shellScoped = false,
  }) async => [
    VfsDirEntryDto(
      name: 'apps',
      kind: VfsNodeKindDto.directory,
      size: BigInt.zero,
      readonly: false,
      writePolicy: const VfsWritePolicyDto(kind: VfsWritePolicyKindDto.managersOnly),
      creatorUserHex: _ownerHex,
    ),
    VfsDirEntryDto(
      name: 'notes.txt',
      kind: VfsNodeKindDto.file,
      size: BigInt.from(5),
      readonly: false,
      writePolicy: const VfsWritePolicyDto(kind: VfsWritePolicyKindDto.domainEditors),
      creatorUserHex: _ownerHex,
    ),
  ];

  @override
  Future<OpenTargetDto> sysCommitSaveAs({
    required BigInt nodeId,
    required BigInt callerPid,
    required String dirSubpath,
    required String fileName,
    required List<int> data,
  }) async {
    final path = '/space/$fileName';
    files[path] = Uint8List.fromList(data);
    return OpenTargetDto(
      handleId: 'h_save',
      path: path,
      displayPath: '/$fileName',
      name: fileName,
      mime: 'application/octet-stream',
      action: 'edit',
      writable: true,
    );
  }

  @override
  Future<OpenResolutionDto> sysResolveOpen({
    required BigInt nodeId,
    required BigInt callerPid,
    required String path,
    required String action,
    required bool forceChooser,
  }) async => OpenResolutionDto(
    decision: OpenDecisionDto.autoLaunch,
    autoAppId: 'com.noosalt.text-editor',
    candidates: const [],
    path: path,
    fileName: path.split('/').last,
    extension_: '.txt',
    mime: 'text/plain',
    action: action,
    writable: action == 'edit',
  );

  @override
  Future<CommittedOpenDto> sysCommitOpen({
    required BigInt nodeId,
    required BigInt callerPid,
    required BigInt desktopPid,
    required String path,
    required String action,
    required String targetAppId,
    String? targetSourceSpaceHex,
    BindingScopeDto? saveBindingScope,
    BindingMatchKindDto? saveBindingMatchKind,
  }) async {
    final target = OpenTargetDto(
      handleId: 'h_open_$path',
      path: path,
      displayPath: path,
      name: path.split('/').last,
      mime: 'text/plain',
      action: action,
      writable: true,
    );
    if (editorPid != null) {
      return CommittedOpenDto(
        reusedExisting: true,
        pid: editorPid!,
        target: target,
      );
    }
    final launched = await procSpawnApp(
      nodeId: nodeId,
      desktopPid: desktopPid,
      appId: targetAppId,
    );
    editorPid = launched.pid;
    return CommittedOpenDto(
      reusedExisting: false,
      pid: launched.pid,
      launched: launched,
      target: target,
    );
  }

  @override
  Future<ShellPtyOpenDto> shellPtyOpen({
    required BigInt nodeId,
    required BigInt pid,
    String? initialCwd,
    required int rows,
    required int cols,
  }) async => ShellPtyOpenDto(
    ptyId: BigInt.from(7),
    status: ShellPtyStatusDto.idle,
    output: Uint8List.fromList([0x1B, 0x5B, 0x30, 0x6D, 0x24, 0x20]),
  );

  @override
  Future<ShellPtyPollDto> shellPtyWrite({
    required BigInt nodeId,
    required BigInt pid,
    required BigInt ptyId,
    required List<int> input,
  }) async => ShellPtyPollDto(
    status: ShellPtyStatusDto.idle,
    output: Uint8List.fromList([...input, 0xFF, 0x00]),
  );

  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}

Future<({int status, String contentType, Uint8List body, HttpHeaders headers})>
_postRpcRaw({
  required HttpClient client,
  required LocalOriginServer server,
  required String contentType,
  required Uint8List body,
  String? originOverride,
  String? hostOverride,
  String? tokenOverride,
  bool omitToken = false,
  String method = 'POST',
}) async {
  final req = await client.openUrl(
    method,
    Uri.parse('${server.origin}/_noosalt/rpc'),
  );
  if (hostOverride != null) {
    req.headers.set(HttpHeaders.hostHeader, hostOverride);
  }
  req.headers.set('Origin', originOverride ?? server.origin);
  if (!omitToken) {
    req.headers.set('X-Noosalt-Token', tokenOverride ?? server.rpcToken);
  }
  req.headers.set(HttpHeaders.contentTypeHeader, contentType);
  req.add(body);
  final resp = await req.close();
  final builder = BytesBuilder(copy: false);
  await for (final chunk in resp) {
    builder.add(chunk);
  }
  return (
    status: resp.statusCode,
    contentType: resp.headers.value(HttpHeaders.contentTypeHeader) ?? '',
    body: builder.takeBytes(),
    headers: resp.headers,
  );
}

void main() {
  test(
    'LocalOriginServer enforces per-pid origin isolation, single-use bootSecret, token/Origin/Host auth, binary RPC framing, authenticated WS push, and teardown',
    () async {
      final gateway = _RpcTestGateway();
      final controller = WorkspaceController(
        gateway: gateway,
        dataDir: '/tmp/noosalt-local-origin-test',
      );
      await controller.bootstrap();
      final uiDelegate = _StubUiDelegate();
      final transport = AppWebSurfaceTransport(
        sdkJsBytes: Uint8List.fromList(utf8.encode('/* sdk-body */')),
        uiKitCssBytes: Uint8List.fromList(utf8.encode('.ns-btn{}')),
      );
      final dispatcher = HostRpcDispatcher(
        controller: controller,
        nodeId: BigInt.one,
        space: gateway.space,
        uiDelegate: uiDelegate,
        transportDelegate: transport,
        useWebShell: false,
      );
      final desktopProc = gateway.makeDesktopProc();
      dispatcher.registerDesktop(desktopProc);
      dispatcher.updateDesignState(
        tokens: const {'--ns-primary': '#3366ff'},
        env: const {'locale': 'en', 'isDark': false},
        isDark: false,
      );
      transport.bindDispatcher(dispatcher);

      final desktopServer = await transport.startDesktopOrigin(desktopProc);
      final client = HttpClient();
      addTearDown(() async {
        client.close(force: true);
        await dispatcher.dispose();
        await transport.dispose();
        controller.dispose();
      });

      // 1. Desktop CSP, headers, single-use bootSecret, and Host check.
      expect(desktopServer.cspHeaderValue, contains("frame-ancestors 'none';"));
      expect(
        desktopServer.cspHeaderValue,
        contains('frame-src http://localhost:*;'),
      );

      final bootReq1 = await client.getUrl(Uri.parse(desktopServer.launchUrl));
      final bootResp1 = await bootReq1.close();
      expect(bootResp1.statusCode, HttpStatus.ok);
      expect(
        bootResp1.headers.value('cross-origin-resource-policy'),
        'same-origin',
      );
      expect(bootResp1.headers.value('referrer-policy'), 'no-referrer');
      expect(bootResp1.headers.value('cache-control'), 'no-store');
      expect(bootResp1.headers.value('x-content-type-options'), 'nosniff');
      expect(bootResp1.headers[HttpHeaders.setCookieHeader], isNull);
      await bootResp1.drain<void>();

      // Replay of single-use bootSecret MUST fail with 403!
      final bootReq2 = await client.getUrl(Uri.parse(desktopServer.launchUrl));
      final bootResp2 = await bootReq2.close();
      expect(bootResp2.statusCode, HttpStatus.forbidden);
      await bootResp2.drain<void>();

      // Wrong Host header (DNS rebinding defense) MUST fail with 403!
      final rebindReq = await client.getUrl(
        Uri.parse('${desktopServer.origin}/assets/main.js'),
      );
      rebindReq.headers.set(HttpHeaders.hostHeader, 'evil.example:${desktopServer.port}');
      final rebindResp = await rebindReq.close();
      expect(rebindResp.statusCode, HttpStatus.forbidden);
      await rebindResp.drain<void>();

      // 2. Spawn two child apps via desktop HTTP RPC -> distinct per-pid ports & origins, zero entryHtml/appFiles!
      final spawnFilesResp = await _postRpcRaw(
        client: client,
        server: desktopServer,
        contentType: 'application/json',
        body: Uint8List.fromList(
          utf8.encode(
            jsonEncode({
              'method': 'proc.spawn',
              'params': {'appId': 'com.noosalt.files'},
            }),
          ),
        ),
      );
      expect(spawnFilesResp.status, HttpStatus.ok);
      final spawnFilesJson =
          jsonDecode(utf8.decode(spawnFilesResp.body)) as Map<String, dynamic>;
      expect(spawnFilesJson['ok'], isTrue);
      final filesResult = spawnFilesJson['result'] as Map<String, dynamic>;
      expect(filesResult.containsKey('entryHtml'), isFalse);
      expect(filesResult.containsKey('appFiles'), isFalse);
      expect(filesResult['launchUrl'], isA<String>());

      final filesPid = BigInt.from(filesResult['pid'] as int);
      final filesServer = transport.serverForPid(filesPid)!;
      expect(filesServer.port, isNot(desktopServer.port));
      expect(filesServer.bootSecret, isNot(desktopServer.bootSecret));
      expect(filesServer.sdkBootSecret, isNot(desktopServer.sdkBootSecret));
      expect(filesServer.rpcToken, isNot(desktopServer.rpcToken));
      expect(
        filesServer.cspHeaderValue,
        contains('frame-ancestors http://localhost:${desktopServer.port};'),
      );

      // Stage-2 SDK bootstrap URL rejects pre-boot fetches, wrong secrets, legacy path, and replays.
      final unbootedSdkReq = await client.getUrl(
        Uri.parse('${filesServer.origin}/s/${filesServer.sdkBootSecret}/noosalt.js'),
      );
      final unbootedSdkResp = await unbootedSdkReq.close();
      expect(unbootedSdkResp.statusCode, HttpStatus.forbidden);
      await unbootedSdkResp.drain<void>();

      final legacySdkReq = await client.getUrl(
        Uri.parse('${filesServer.origin}/_noosalt/noosalt.js'),
      );
      final legacySdkResp = await legacySdkReq.close();
      expect(legacySdkResp.statusCode, HttpStatus.notFound);
      await legacySdkResp.drain<void>();

      final filesBootReq = await client.getUrl(Uri.parse(filesServer.launchUrl));
      final filesBootResp = await filesBootReq.close();
      final filesBootHtml = await utf8.decodeStream(filesBootResp);
      expect(filesBootResp.statusCode, HttpStatus.ok);
      expect(
        filesBootHtml,
        contains('/s/${filesServer.sdkBootSecret}/noosalt.js'),
      );

      // /s/<sdkBootSecret>/noosalt.js wraps rpcToken in private IIFE parameter (never window global).
      final sdkReq = await client.getUrl(
        Uri.parse('${filesServer.origin}/s/${filesServer.sdkBootSecret}/noosalt.js'),
      );
      final sdkResp = await sdkReq.close();
      final sdkBody = await utf8.decodeStream(sdkResp);
      expect(sdkResp.statusCode, HttpStatus.ok);
      expect(sdkBody, contains('(function(__NOOSALT_BOOT__){'));
      expect(sdkBody, contains(filesServer.rpcToken));

      final sdkReplayReq = await client.getUrl(
        Uri.parse('${filesServer.origin}/s/${filesServer.sdkBootSecret}/noosalt.js'),
      );
      final sdkReplayResp = await sdkReplayReq.close();
      expect(sdkReplayResp.statusCode, HttpStatus.forbidden);
      await sdkReplayResp.drain<void>();

      // 3. RPC auth rejections: missing token, wrong token, cross-origin, OPTIONS preflight.
      final noTok = await _postRpcRaw(
        client: client,
        server: filesServer,
        contentType: 'application/json',
        body: Uint8List.fromList(utf8.encode('{"method":"vfs.mounts","params":{}}')),
        omitToken: true,
      );
      expect(noTok.status, HttpStatus.forbidden);

      final wrongTok = await _postRpcRaw(
        client: client,
        server: filesServer,
        contentType: 'application/json',
        body: Uint8List.fromList(utf8.encode('{"method":"vfs.mounts","params":{}}')),
        tokenOverride: desktopServer.rpcToken, // Desktop token rejected on child port!
      );
      expect(wrongTok.status, HttpStatus.forbidden);

      final wrongOrigin = await _postRpcRaw(
        client: client,
        server: filesServer,
        contentType: 'application/json',
        body: Uint8List.fromList(utf8.encode('{"method":"vfs.mounts","params":{}}')),
        originOverride: desktopServer.origin,
      );
      expect(wrongOrigin.status, HttpStatus.forbidden);

      final preflight = await _postRpcRaw(
        client: client,
        server: filesServer,
        method: 'OPTIONS',
        contentType: 'application/json',
        body: Uint8List(0),
      );
      expect(preflight.status, HttpStatus.forbidden);
      expect(preflight.headers.value('access-control-allow-origin'), isNull);

      // 4. Child CANNOT call desktop-only RPCs or proc.proxy.
      for (final forbiddenMethod in const [
        'proc.spawn',
        'proc.list',
        'proc.kill',
        'wm.setActiveWindow',
        'wm.grantMount',
      ]) {
        final r = await _postRpcRaw(
          client: client,
          server: filesServer,
          contentType: 'application/json',
          body: Uint8List.fromList(
            utf8.encode(
              jsonEncode(<String, Object?>{
                'method': forbiddenMethod,
                'params': <String, Object?>{},
              }),
            ),
          ),
        );
        final decoded = jsonDecode(utf8.decode(r.body)) as Map<String, dynamic>;
        expect(decoded['ok'], isFalse);
        expect(decoded['errorCode'], 'PermissionDenied');
      }

      // 5. Direct binary framing (application/x-noosalt-frame, ZERO Base64) for all binary RPCs.
      final rawBytes = Uint8List.fromList(List<int>.generate(256, (i) => i));

      // 5a. vfs.write (binary request)
      final writeResp = await _postRpcRaw(
        client: client,
        server: filesServer,
        contentType: noosaltFrameMime,
        body: encodeNoosaltFrame({
          'method': 'vfs.write',
          'params': {'path': '/space/raw.bin'},
          'binaryKey': 'bytes',
        }, rawBytes),
      );
      expect(writeResp.status, HttpStatus.ok);
      expect(gateway.files['/space/raw.bin'], rawBytes);

      // 5b. vfs.read (binary response)
      final readResp = await _postRpcRaw(
        client: client,
        server: filesServer,
        contentType: 'application/json',
        body: Uint8List.fromList(
          utf8.encode(
            jsonEncode({
              'method': 'vfs.read',
              'params': {'path': '/space/raw.bin', 'encoding': 'bytes'},
            }),
          ),
        ),
      );
      expect(readResp.contentType, startsWith(noosaltFrameMime));
      final readFrame = decodeNoosaltFrame(readResp.body);
      expect(readFrame.header['ok'], isTrue);
      expect(readFrame.header['binaryKey'], 'bytes');
      expect(readFrame.payload, rawBytes);

      // 5c. vfs.readRange (binary response)
      final rangeResp = await _postRpcRaw(
        client: client,
        server: filesServer,
        contentType: 'application/json',
        body: Uint8List.fromList(
          utf8.encode(
            jsonEncode({
              'method': 'vfs.readRange',
              'params': {'handleId': 1, 'offset': 10, 'len': 20},
            }),
          ),
        ),
      );
      expect(rangeResp.contentType, startsWith(noosaltFrameMime));
      final rangeFrame = decodeNoosaltFrame(rangeResp.body);
      expect(rangeFrame.header['binaryKey'], 'data');
      expect((rangeFrame.header['result'] as Map)['totalSize'], 256);
      expect(rangeFrame.payload, rawBytes.sublist(10, 30));

      // 5d. vfs.writeCas & vfs.mergeWrite (binary request)
      final casBytes = Uint8List.fromList([0xDE, 0xAD, 0xBE, 0xEF, 0x00]);
      final casResp = await _postRpcRaw(
        client: client,
        server: filesServer,
        contentType: noosaltFrameMime,
        body: encodeNoosaltFrame({
          'method': 'vfs.writeCas',
          'params': {'path': '/space/cas.bin', 'expectedVersionHex': null},
          'binaryKey': 'bytes',
        }, casBytes),
      );
      expect((jsonDecode(utf8.decode(casResp.body)) as Map)['result'], 'ver_cas_1');
      expect(gateway.files['/space/cas.bin'], casBytes);

      final mergeBytes = Uint8List.fromList([0xCA, 0xFE, 0x00, 0x01]);
      final mergeResp = await _postRpcRaw(
        client: client,
        server: filesServer,
        contentType: noosaltFrameMime,
        body: encodeNoosaltFrame({
          'method': 'vfs.mergeWrite',
          'params': {
            'path': '/space/merge.bin',
            'parentVersionHexes': ['v1', 'v2'],
          },
          'binaryKey': 'bytes',
        }, mergeBytes),
      );
      expect(
        (jsonDecode(utf8.decode(mergeResp.body)) as Map)['result'],
        'ver_merge_1',
      );
      expect(gateway.files['/space/merge.bin'], mergeBytes);

      // 5e. sys.saveAs (binary request)
      final saveBytes = Uint8List.fromList([0, 255, 128, 42]);
      final saveResp = await _postRpcRaw(
        client: client,
        server: filesServer,
        contentType: noosaltFrameMime,
        body: encodeNoosaltFrame({
          'method': 'sys.saveAs',
          'params': {'suggestedName': 'saved.bin'},
          'binaryKey': 'bytes',
        }, saveBytes),
      );
      expect(saveResp.status, HttpStatus.ok);
      expect(gateway.files['/space/saved.bin'], saveBytes);

      // 5f. sys.pickFiles (multi-file binary response)
      uiDelegate.pickedFiles = [
        ImportedFilePayload(name: 'one.bin', bytes: Uint8List.fromList([1, 2, 3])),
        ImportedFilePayload(name: 'two.bin', bytes: Uint8List.fromList([0, 255])),
      ];
      final pickResp = await _postRpcRaw(
        client: client,
        server: filesServer,
        contentType: 'application/json',
        body: Uint8List.fromList(
          utf8.encode(
            jsonEncode(<String, Object?>{
              'method': 'sys.pickFiles',
              'params': <String, Object?>{},
            }),
          ),
        ),
      );
      expect(pickResp.contentType, startsWith(noosaltFrameMime));
      final pickFrame = decodeNoosaltFrame(pickResp.body);
      expect(pickFrame.header['binaryMode'], 'files');
      final pickMetas = pickFrame.header['files'] as List;
      expect(pickMetas, hasLength(2));
      expect(pickFrame.payload, Uint8List.fromList([1, 2, 3, 0, 255]));

      // 5g. shell.ptyOpen & shell.ptyWrite (binary request + response)
      final ptyOpenResp = await _postRpcRaw(
        client: client,
        server: filesServer,
        contentType: 'application/json',
        body: Uint8List.fromList(
          utf8.encode(
            jsonEncode({
              'method': 'shell.ptyOpen',
              'params': {'rows': 24, 'cols': 80},
            }),
          ),
        ),
      );
      expect(ptyOpenResp.contentType, startsWith(noosaltFrameMime));
      final ptyOpenFrame = decodeNoosaltFrame(ptyOpenResp.body);
      expect(ptyOpenFrame.header['binaryKey'], 'output');
      expect((ptyOpenFrame.header['result'] as Map)['ptyId'], 7);
      expect(ptyOpenFrame.payload, [0x1B, 0x5B, 0x30, 0x6D, 0x24, 0x20]);

      final ptyWriteResp = await _postRpcRaw(
        client: client,
        server: filesServer,
        contentType: noosaltFrameMime,
        body: encodeNoosaltFrame({
          'method': 'shell.ptyWrite',
          'params': {'ptyId': 7},
          'binaryKey': 'input',
        }, Uint8List.fromList([108, 115, 10])),
      );
      expect(ptyWriteResp.contentType, startsWith(noosaltFrameMime));
      final ptyWriteFrame = decodeNoosaltFrame(ptyWriteResp.body);
      expect(ptyWriteFrame.header['binaryKey'], 'output');
      expect(ptyWriteFrame.payload, [108, 115, 10, 0xFF, 0x00]);

      // 6. Authenticated WebSocket /_noosalt/events + rejection of unauthenticated/cross-origin WS + wm-event flow.
      await expectLater(
        WebSocket.connect(
          'ws://localhost:${desktopServer.port}/_noosalt/events',
          headers: {
            'Origin': filesServer.origin,
            'X-Noosalt-Token': desktopServer.rpcToken,
          },
        ),
        throwsA(isA<WebSocketException>()),
      );

      // Unauthenticated WS sending wrong first-frame token gets closed with 4403!
      final badWs = await WebSocket.connect(
        'ws://localhost:${desktopServer.port}/_noosalt/events',
        headers: {'Origin': desktopServer.origin},
      );
      addTearDown(badWs.close);
      final badClosed = Completer<int?>();
      badWs.listen(
        (_) {},
        onDone: () => badClosed.complete(badWs.closeCode),
      );
      badWs.add(jsonEncode({'type': 'auth', 'token': 'wrong-token'}));
      expect(await badClosed.future.timeout(const Duration(seconds: 2)), 4403);

      // Authenticated desktop WS receives wm-event on sys.open and space-changed broadcast.
      final desktopWs = await WebSocket.connect(
        'ws://localhost:${desktopServer.port}/_noosalt/events',
        headers: {'Origin': desktopServer.origin},
      );
      addTearDown(desktopWs.close);
      final desktopEvents = <Map<String, dynamic>>[];
      desktopWs.listen((dynamic data) {
        if (data is String) {
          desktopEvents.add(jsonDecode(data) as Map<String, dynamic>);
        }
      });
      desktopWs.add(jsonEncode({'type': 'auth', 'token': desktopServer.rpcToken}));
      await Future<void>.delayed(const Duration(milliseconds: 30));

      // Background window focus-steal protection via wm.setActiveWindow:
      await dispatcher.dispatch(desktopProc.pid, 'wm.setActiveWindow', {
        'pid': desktopProc.pid.toInt(),
      });
      final stolenOpen = await _postRpcRaw(
        client: client,
        server: filesServer,
        contentType: 'application/json',
        body: Uint8List.fromList(
          utf8.encode(
            jsonEncode({
              'method': 'sys.open',
              'params': {'path': '/space/note.txt'},
            }),
          ),
        ),
      );
      final stolenJson =
          jsonDecode(utf8.decode(stolenOpen.body)) as Map<String, dynamic>;
      expect(stolenJson['ok'], isFalse);
      expect(stolenJson['errorCode'], 'PermissionDenied');

      // Focus filesPid -> sys.open succeeds, returns sanitized result, pushes wm-event to desktop!
      await dispatcher.dispatch(desktopProc.pid, 'wm.setActiveWindow', {
        'pid': filesPid.toInt(),
      });
      final openResp = await _postRpcRaw(
        client: client,
        server: filesServer,
        contentType: 'application/json',
        body: Uint8List.fromList(
          utf8.encode(
            jsonEncode({
              'method': 'sys.open',
              'params': {'path': '/space/note.txt'},
            }),
          ),
        ),
      );
      final openJson =
          jsonDecode(utf8.decode(openResp.body)) as Map<String, dynamic>;
      expect(openJson['ok'], isTrue);
      final openResult = openJson['result'] as Map<String, dynamic>;
      expect(openResult['status'], 'opened');
      expect(openResult['targetName'], 'note.txt');
      expect(openResult.containsKey('process'), isFalse);
      expect(openResult.containsKey('launchUrl'), isFalse);

      await Future<void>.delayed(const Duration(milliseconds: 40));
      final wmOpened = desktopEvents.firstWhere(
        (e) =>
            e['event'] == 'wm-event' &&
            (e['payload'] as Map?)?['kind'] == 'window-opened',
      );
      final openedPayload = wmOpened['payload'] as Map<String, dynamic>;
      final openedProc = openedPayload['process'] as Map<String, dynamic>;
      expect(openedProc['appId'], 'com.noosalt.text-editor');
      expect(openedProc['launchUrl'], isA<String>());
      expect(openedProc.containsKey('entryHtml'), isFalse);
      expect(openedProc.containsKey('appFiles'), isFalse);

      // 7. proc.kill tears down child loopback listener immediately!
      expect(filesServer.isClosed, isFalse);
      await dispatcher.dispatch(desktopProc.pid, 'proc.kill', {
        'pid': filesPid.toInt(),
      });
      expect(filesServer.isClosed, isTrue);
      expect(transport.serverForPid(filesPid), isNull);
      await expectLater(
        client.getUrl(Uri.parse('${filesServer.origin}/assets/app.js')),
        throwsA(isA<SocketException>()),
      );
    },
  );

  test(
    'HostRpcDispatcher forwards vfs.mkdir writePolicy and serializes vfs.stat/vfs.readdir policies',
    () async {
      final gateway = _RpcTestGateway();
      final controller = WorkspaceController(
        gateway: gateway,
        dataDir: '/tmp/noosalt-write-policy-rpc-test',
      );
      await controller.bootstrap();
      final uiDelegate = _StubUiDelegate();
      final transport = AppWebSurfaceTransport(
        sdkJsBytes: Uint8List(0),
        uiKitCssBytes: Uint8List(0),
      );
      final dispatcher = HostRpcDispatcher(
        controller: controller,
        nodeId: BigInt.one,
        space: gateway.space,
        uiDelegate: uiDelegate,
        transportDelegate: transport,
        useWebShell: false,
      );
      final desktopProc = gateway.makeDesktopProc();
      dispatcher.registerDesktop(desktopProc);
      addTearDown(() async {
        await dispatcher.dispose();
        await transport.dispose();
        controller.dispose();
      });

      final filesRaw =
          await dispatcher.dispatch(desktopProc.pid, 'proc.spawn', {
                'appId': 'com.noosalt.files',
              })
              as Map<String, dynamic>;
      final filesPid = BigInt.from(filesRaw['pid'] as int);

      await dispatcher.dispatch(filesPid, 'vfs.mkdir', {
        'path': '/space/apps',
        'writePolicy': 'managers_only',
      });
      await dispatcher.dispatch(filesPid, 'vfs.mkdir', {
        'path': '/space/notes',
        'writePolicy': 'author_only',
      });
      await dispatcher.dispatch(filesPid, 'vfs.mkdir', {
        'path': '/space/shared',
      });
      expect(gateway.mkdirCalls, [
        ('/space/apps', const VfsWritePolicyDto(kind: VfsWritePolicyKindDto.managersOnly)),
        ('/space/notes', const VfsWritePolicyDto(kind: VfsWritePolicyKindDto.authorOnly)),
        ('/space/shared', null),
      ]);

      await expectLater(
        dispatcher.dispatch(filesPid, 'vfs.mkdir', {
          'path': '/space/bad',
          'writePolicy': 'bogus_policy',
        }),
        throwsArgumentError,
      );

      final statResult =
          await dispatcher.dispatch(filesPid, 'vfs.stat', {
                'path': '/space/apps',
              })
              as Map<String, dynamic>;
      expect(statResult['writePolicy'], 'managers_only');
      expect(statResult['creatorUserHex'], _RpcTestGateway._ownerHex);

      final readdirResult =
          await dispatcher.dispatch(filesPid, 'vfs.readdir', {'path': '/space'})
              as List<dynamic>;
      expect(
        (readdirResult[0] as Map<String, dynamic>)['writePolicy'],
        'managers_only',
      );
      expect(
        (readdirResult[1] as Map<String, dynamic>)['writePolicy'],
        'domain_editors',
      );
      expect(
        (readdirResult[0] as Map<String, dynamic>)['creatorUserHex'],
        _RpcTestGateway._ownerHex,
      );

      final upperGroupHex = 'AA' * 32;
      final lowerGroupHex = 'aa' * 32;
      await dispatcher.dispatch(filesPid, 'vfs.mkdir', {
        'path': '/space/group-dir',
        'writePolicy': 'group:$upperGroupHex',
      });
      expect(
        gateway.mkdirCalls.last,
        (
          '/space/group-dir',
          VfsWritePolicyDto(
            kind: VfsWritePolicyKindDto.group,
            groupId: lowerGroupHex,
          ),
        ),
      );
      final groupStatResult =
          await dispatcher.dispatch(filesPid, 'vfs.stat', {
                'path': '/space/group-dir',
              })
              as Map<String, dynamic>;
      expect(groupStatResult['writePolicy'], 'group:$lowerGroupHex');
      await expectLater(
        () => dispatcher.dispatch(filesPid, 'vfs.mkdir', {
          'path': '/space/bad-group-dir',
          'writePolicy': 'group:short',
        }),
        throwsArgumentError,
      );

      final parsedGroup = parseVfsWritePolicy('group:$upperGroupHex');
      expect(
        parsedGroup,
        VfsWritePolicyDto(
          kind: VfsWritePolicyKindDto.group,
          groupId: lowerGroupHex,
        ),
      );
      expect(vfsWritePolicyWire(parsedGroup), 'group:$lowerGroupHex');
      expect(() => parseVfsWritePolicy('group:short'), throwsArgumentError);
    },
  );

  test(
    'LocalOriginServer adversarial framing, host/method fuzzing, WS binary rejection, and concurrent RPC burst',
    () async {
      final gateway = _RpcTestGateway();
      final controller = WorkspaceController(
        gateway: gateway,
        dataDir: '/tmp/noosalt-adversarial-origin-test',
      );
      await controller.bootstrap();
      final uiDelegate = _StubUiDelegate();
      final transport = AppWebSurfaceTransport(
        sdkJsBytes: Uint8List.fromList(utf8.encode('// sdk')),
        uiKitCssBytes: Uint8List.fromList(utf8.encode(':root{}')),
      );
      final dispatcher = HostRpcDispatcher(
        controller: controller,
        nodeId: BigInt.one,
        space: gateway.space,
        uiDelegate: uiDelegate,
        transportDelegate: transport,
        useWebShell: false,
      );
      final desktopProc = gateway.makeDesktopProc();
      dispatcher.registerDesktop(desktopProc);
      dispatcher.updateDesignState(
        tokens: const {'--ns-primary': '#3366ff'},
        env: const {'locale': 'en', 'isDark': true},
        isDark: true,
      );
      transport.bindDispatcher(dispatcher);
      final desktopServer = await transport.startDesktopOrigin(desktopProc);
      final client = HttpClient();
      addTearDown(() async {
        client.close(force: true);
        await dispatcher.dispose();
        await transport.dispose();
        controller.dispose();
      });

      // 1. Malformed binary frames over POST /_noosalt/rpc must fail closed with InvalidInput.
      final malformedFrames = <Uint8List>[
        Uint8List(0),
        Uint8List.fromList([0x00, 0x01]),
        // Claimed header length 0xFFFFFFFF (4 GiB) with 4 bytes payload.
        Uint8List.fromList([0xff, 0xff, 0xff, 0xff, 1, 2, 3, 4]),
        // Valid length prefix pointing to invalid UTF-8 bytes.
        Uint8List.fromList([0x00, 0x00, 0x00, 0x03, 0xff, 0xfe, 0xfd]),
        // Valid UTF-8 JSON array instead of JSON object header.
        Uint8List.fromList([0x00, 0x00, 0x00, 0x05, ...utf8.encode('[1,2]')]),
        // Truncated JSON object header.
        Uint8List.fromList([0x00, 0x00, 0x00, 0x07, ...utf8.encode('{"metho')]),
      ];
      for (final badFrame in malformedFrames) {
        final resp = await _postRpcRaw(
          client: client,
          server: desktopServer,
          contentType: noosaltFrameMime,
          body: badFrame,
        );
        expect(resp.status, HttpStatus.ok);
        final decoded =
            jsonDecode(utf8.decode(resp.body)) as Map<String, dynamic>;
        expect(decoded['ok'], isFalse);
        expect(decoded['errorCode'], 'InvalidInput');
      }

      // 2. Host DNS-rebinding, CORS OPTIONS, wrong method, unsupported media type, and path traversal.
      final rebindReq = await client.getUrl(
        Uri.parse('${desktopServer.origin}/assets/main.js'),
      );
      rebindReq.headers.set(HttpHeaders.hostHeader, 'evil.attacker.test');
      final rebindRes = await rebindReq.close();
      expect(rebindRes.statusCode, HttpStatus.forbidden);

      final optReq = await client.openUrl(
        'OPTIONS',
        Uri.parse('${desktopServer.origin}/_noosalt/rpc'),
      );
      final optRes = await optReq.close();
      expect(optRes.statusCode, HttpStatus.forbidden);

      final getRpcReq = await client.getUrl(
        Uri.parse('${desktopServer.origin}/_noosalt/rpc'),
      );
      final getRpcRes = await getRpcReq.close();
      expect(getRpcRes.statusCode, HttpStatus.methodNotAllowed);

      final badCt = await _postRpcRaw(
        client: client,
        server: desktopServer,
        contentType: 'text/plain',
        body: Uint8List.fromList(utf8.encode('hello')),
      );
      expect(badCt.status, HttpStatus.unsupportedMediaType);

      final nonUpgradeWs = await client.getUrl(
        Uri.parse('${desktopServer.origin}/_noosalt/events'),
      );
      nonUpgradeWs.headers.set('Origin', desktopServer.origin);
      final nonUpgradeRes = await nonUpgradeWs.close();
      expect(nonUpgradeRes.statusCode, HttpStatus.badRequest);

      for (final badPath in [
        '/../etc/passwd',
        '/%2e%2e/secret',
        '/_noosalt/unknown',
      ]) {
        final r = await client.getUrl(
          Uri.parse('${desktopServer.origin}$badPath'),
        );
        final res = await r.close();
        expect(res.statusCode, HttpStatus.notFound);
      }

      // 3. Binary first frame on /_noosalt/events WS must be closed with 4403 immediately.
      final binWs = await WebSocket.connect(
        'ws://localhost:${desktopServer.port}/_noosalt/events',
        headers: {'Origin': desktopServer.origin},
      );
      try {
        final binClosed = Completer<int?>();
        binWs.listen((_) {}, onDone: () => binClosed.complete(binWs.closeCode));
        binWs.add(Uint8List.fromList([0xde, 0xad, 0xbe, 0xef]));
        expect(
          await binClosed.future.timeout(const Duration(seconds: 2)),
          4403,
        );
      } finally {
        await binWs.close();
      }

      // 4. Concurrent binary RPC burst (24 simultaneous writes + reads) with zero corruption.
      final writes = List.generate(24, (i) async {
        final payload = Uint8List.fromList(utf8.encode('burst-payload-$i'));
        final frame = encodeNoosaltFrame(<String, Object?>{
          'method': 'vfs.write',
          'params': {'path': '/space/burst-$i.bin'},
          'binaryKey': 'bytes',
        }, payload);
        final resp = await _postRpcRaw(
          client: client,
          server: desktopServer,
          contentType: noosaltFrameMime,
          body: frame,
        );
        expect(resp.status, HttpStatus.ok);
        final json = jsonDecode(utf8.decode(resp.body)) as Map<String, dynamic>;
        expect(json['ok'], isTrue);
      });
      await Future.wait(writes);
      for (var i = 0; i < 24; i++) {
        expect(
          utf8.decode(gateway.files['/space/burst-$i.bin']!),
          'burst-payload-$i',
        );
      }

      // 5. Server close during active state cleanly terminates listener and rejects new traffic.
      await desktopServer.close();
      expect(desktopServer.isClosed, isTrue);
      final freshClient = HttpClient();
      addTearDown(() => freshClient.close(force: true));
      await expectLater(
        freshClient.getUrl(Uri.parse('${desktopServer.origin}/assets/main.js')),
        throwsA(isA<SocketException>()),
      );
    },
  );
}
