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
import 'package:gui/src/ui/screens/file_import.dart';

class _TestLocalOriginTransport implements HostProcessTransportDelegate {
  final Uint8List sdkJsBytes;
  final Uint8List uiKitCssBytes;
  HostRpcDispatcher? _dispatcher;
  int? _desktopPort;
  final Map<BigInt, LocalOriginServer> _servers = <BigInt, LocalOriginServer>{};

  _TestLocalOriginTransport({
    required this.sdkJsBytes,
    required this.uiKitCssBytes,
  });

  void bindDispatcher(HostRpcDispatcher dispatcher) {
    _dispatcher = dispatcher;
  }

  LocalOriginServer? serverForPid(BigInt pid) => _servers[pid];

  Future<LocalOriginServer> startDesktopOrigin(
    LaunchedProcessDto process,
  ) async {
    final dispatcher = _dispatcher!;
    final server = await LocalOriginServer.start(
      process: process,
      role: const ChildOriginRole(),
      sdkJsBytes: sdkJsBytes,
      uiKitCssBytes: uiKitCssBytes,
      tokens: dispatcher.tokens,
      isDark: dispatcher.isDark,
      sessionMetaBuilder: () => dispatcher.buildSessionMeta(process),
      onRpc: (pid, method, params, {connectionId}) => dispatcher.dispatch(
        pid,
        method,
        params,
        connectionId: connectionId,
      ),
      encodeError: dispatcher.encodeRpcError,
      httpTargetPolicy: (uri, {isRedirect = false}) =>
          dispatcher.authorizeHttpTarget(
            process.pid,
            uri,
            isRedirect: isRedirect,
          ),
    );
    _desktopPort = server.port;
    _servers[process.pid] = server;
    return server;
  }

  @override
  Future<LaunchDescriptor> onChildSpawned(
    LaunchedProcessDto launched, {
    OpenTargetDto? initialTarget,
    BigInt? callerPid,
  }) async {
    final dispatcher = _dispatcher;
    if (dispatcher == null) {
      return const LaunchNone();
    }
    final server = await LocalOriginServer.start(
      process: launched,
      role: ChildOriginRole(desktopPort: _desktopPort),
      sdkJsBytes: sdkJsBytes,
      uiKitCssBytes: uiKitCssBytes,
      tokens: dispatcher.tokens,
      isDark: dispatcher.isDark,
      sessionMetaBuilder: () => dispatcher.buildSessionMeta(
        launched,
        launchTarget: initialTarget,
      ),
      onRpc: (pid, method, params, {connectionId}) => dispatcher.dispatch(
        pid,
        method,
        params,
        connectionId: connectionId,
      ),
      encodeError: dispatcher.encodeRpcError,
      httpTargetPolicy: (uri, {isRedirect = false}) =>
          dispatcher.authorizeHttpTarget(
            launched.pid,
            uri,
            isRedirect: isRedirect,
          ),
    );
    _servers[launched.pid] = server;
    return LaunchNativeUrl(server.launchUrl);
  }

  @override
  Future<void> onProcessKilled(BigInt pid) async {
    final server = _servers.remove(pid);
    await server?.close();
  }

  @override
  void pushEvent(BigInt pid, String eventName, Map<String, Object?> payload) {
    _servers[pid]?.pushEvent(eventName, payload);
  }

  Future<void> dispose() async {
    final all = List<LocalOriginServer>.of(_servers.values);
    _servers.clear();
    for (final s in all) {
      await s.close();
    }
  }
}

class _StubUiDelegate implements HostUiDelegate {
  List<ImportedFilePayload> pickedFiles = const [];
  PortalPickResult? portalPickResult;
  CapabilityGrantResult? capabilityGrantResult = const CapabilityGrantResult(
    decision: PermissionDecisionDto.grantSession,
  );
  SaveAsResult? saveAsResult = const SaveAsResult(
    dirSubpath: '/',
    fileName: 'saved.bin',
  );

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
  }) async => true;

  @override
  Future<PortalPickResult?> pickPortalHandles({
    required String appName,
    required String kind,
    required bool writable,
    required bool persistent,
    required bool multiple,
    String? source,
    String? initialSpaceHex,
  }) async {
    if (portalPickResult != null) return portalPickResult;
    if (pickedFiles.isNotEmpty) {
      return PortalPickedDeviceFiles(files: pickedFiles);
    }
    return null;
  }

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

  bool confirmHostAssetResult = true;
  final List<(String appName, HostAssetSourceInfoDto source)>
      hostAssetConfirmCalls = [];

  @override
  Future<bool> showSetHostAssetConfirm({
    required String appName,
    required HostAssetSourceInfoDto source,
  }) async {
    hostAssetConfirmCalls.add((appName, source));
    return confirmHostAssetResult;
  }

  @override
  Future<bool> confirmRevokeGrant({
    required String spaceName,
    required String grantIdHex,
  }) async => true;

  @override
  Future<bool> confirmSetMemberRole({
    required String spaceName,
    required String memberLabel,
    required GrantableRoleDto role,
  }) async => true;

  @override
  Future<bool> confirmRemoveMember({
    required String spaceName,
    required String memberLabel,
  }) async => true;

  @override
  Future<bool> confirmTransferOwnership({
    required String spaceName,
    required String memberLabel,
  }) async => true;

  final List<String> openedSecurityActions = [];

  @override
  Future<void> openSecurityAction(String action, {String? spaceHex}) async {
    openedSecurityActions.add(action);
  }
}

class _RpcTestGateway implements ClientGateway {
  final Map<String, Uint8List> files = {};
  final Map<String, ({String path, List<int> buffer})> _vfsWriteSessions = {};
  final Map<String, ({String fileName, List<int> buffer})> _saveAsSessions = {};
  final Map<String, ({String name, List<int> buffer})> _attUploadSessions = {};
  final Map<String, ({String name, Uint8List bytes})> uploadedAttachments = {};
  final Map<String, HostAssetInfoDto> hostAssets = {};
  final Map<String, Uint8List> hostAssetBytes = {};
  final List<String> seenSourcePins = [];
  int _hostAssetRev = 0;
  final List<(String path, VfsWritePolicyDto? policy)> mkdirCalls = [];
  Stream<WatchBatchDto> Function(BigInt nodeId, BigInt cursor)?
  watchEventsHandler;
  final List<
    ({
      BigInt pid,
      String connectionId,
      String method,
      String paramsJson,
      Uint8List? binaryPayload,
    })
  >
  srvCalls = [];
  final List<({BigInt pid, String connectionId})> srvDisconnects = [];
  int listSpacesCalls = 0;
  int _srvSeq = 1;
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
  Future<void> closeAccountsWorkspace({required String rootDir}) async {}

  @override
  Future<NodeStatusDto> nodeStatus({required BigInt nodeId}) async =>
      NodeStatusDto(
        nodeId: nodeId,
        storeHex: 'store_rpc',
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
  }) async => StorageOverviewDto(
    totalUsedBytes: BigInt.zero,
    physicalBlobBytes: BigInt.zero,
    quotaBytes: quotaBytes,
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
    listSpacesCalls++;
    return [space];
  }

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
  }) =>
      watchEventsHandler?.call(nodeId, cursor) ??
      const Stream<WatchBatchDto>.empty();

  LaunchedProcessDto makeDesktopProc() => LaunchedProcessDto(
    pid: BigInt.from(1),
    kind: ProcessKindDto.gui,
    appId: 'sys.workbench',
    name: {'en': 'Workbench'},
    scope: DomainKindDto.space,
    uiKit: true,
    launchType: LaunchTypeDto.singleton,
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
      capPkgManage,
      capIntentOpen,
    ],
    httpHosts: const [],
  );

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
      name: {'en': appId},
      scope: DomainKindDto.space,
      uiKit: true,
      launchType: LaunchTypeDto.multiton,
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
      httpHosts: const [],
      capabilities: const [
        capIntentOpen,
        capIntentSaveAs,
        capIntentPickFiles,
        capIntentSetHostAsset,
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
  }) async {
    files[path] = Uint8List.fromList(data);
  }

  int _hostFileSeq = 0;

  @override
  Future<PickedHandleOutcomeDto> portalGrantPickedHostFile({
    required BigInt nodeId,
    required BigInt pid,
    required String fileName,
    required List<int> bytes,
  }) async {
    _hostFileSeq++;
    final handleId = 'hi_$_hostFileSeq';
    final path = '/open/$handleId/$fileName';
    files[path] = Uint8List.fromList(bytes);
    return PickedHandleOutcomeDto(
      handle: PickedHandleDto(
        handleId: handleId,
        kind: 'file',
        path: path,
        displayName: fileName,
        writable: false,
        persistent: false,
        size: BigInt.from(bytes.length),
      ),
      mounts: [
        VfsMountDto(
          mountPoint: '/open/$handleId',
          readonly: true,
          source: 'handle-import:$handleId',
        ),
      ],
    );
  }

  @override
  Future<Uint8List> vfsRead({
    required BigInt nodeId,
    required BigInt pid,
    required String path,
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
  Future<VfsWriteSessionDto> vfsBeginWrite({
    required BigInt nodeId,
    required BigInt pid,
    required String path,
    String? expectedVersionHex,
    BigInt? totalSize,
  }) async {
    final sessionId = 'vfsw_${_srvSeq++}';
    _vfsWriteSessions[sessionId] = (path: path, buffer: <int>[]);
    return VfsWriteSessionDto(
      sessionId: sessionId,
      maxChunkBytes: BigInt.from(4 * 1024 * 1024),
      chunkBytesHint: BigInt.from(2 * 1024 * 1024),
    );
  }

  @override
  Future<VfsWriteChunkAckDto> vfsWriteChunk({
    required BigInt nodeId,
    required BigInt pid,
    required String sessionId,
    required BigInt offset,
    required List<int> data,
  }) async {
    final sess = _vfsWriteSessions[sessionId];
    if (sess == null) {
      throw StateError('unknown vfs session $sessionId');
    }
    if (offset.toInt() != sess.buffer.length) {
      throw ArgumentError('offset mismatch');
    }
    sess.buffer.addAll(data);
    return VfsWriteChunkAckDto(
      sessionId: sessionId,
      receivedBytes: BigInt.from(sess.buffer.length),
    );
  }

  @override
  Future<String?> vfsCommitWrite({
    required BigInt nodeId,
    required BigInt pid,
    required String sessionId,
  }) async {
    final sess = _vfsWriteSessions.remove(sessionId);
    if (sess == null) {
      throw StateError('unknown vfs session $sessionId');
    }
    files[sess.path] = Uint8List.fromList(sess.buffer);
    return 'ver_stream_1';
  }

  @override
  Future<void> vfsAbortWrite({
    required BigInt nodeId,
    required BigInt pid,
    required String sessionId,
  }) async {
    _vfsWriteSessions.remove(sessionId);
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
  }) async {
    mkdirCalls.add((path, writePolicy));
  }

  @override
  Future<VfsStatDto> vfsStat({
    required BigInt nodeId,
    required BigInt pid,
    required String path,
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

  String _computeSourcePin(String path, Uint8List data) =>
      'pin:$path:${data.length}:${data.isEmpty ? 0 : data.first}:${data.isEmpty ? 0 : data.last}';

  @override
  Future<HostAssetSourceInfoDto> sysInspectHostAssetSource({
    required BigInt nodeId,
    required BigInt callerPid,
    required String slot,
    required String path,
  }) async {
    final data = files[path] ?? Uint8List(0);
    final name = path.split('/').last;
    final isVideo = name.endsWith('.mp4') || name.endsWith('.webm');
    return HostAssetSourceInfoDto(
      slot: slot,
      fileName: name,
      mime: isVideo ? 'video/mp4' : 'image/png',
      kind: isVideo ? HostAssetMediaKindDto.video : HostAssetMediaKindDto.image,
      sizeBytes: BigInt.from(data.length),
      sourcePin: _computeSourcePin(path, data),
    );
  }

  @override
  Future<HostAssetInfoDto> sysCommitHostAssetFromVfs({
    required BigInt nodeId,
    required BigInt callerPid,
    required String slot,
    required String path,
    required String expectedSourcePin,
  }) async {
    seenSourcePins.add(expectedSourcePin);
    final src = await sysInspectHostAssetSource(
      nodeId: nodeId,
      callerPid: callerPid,
      slot: slot,
      path: path,
    );
    if (src.sourcePin != expectedSourcePin) {
      throw const ClientErrorDto(
        code: ClientErrorCodeDto.conflict,
        message: 'host asset source changed during confirmation',
      );
    }
    _hostAssetRev++;
    hostAssetBytes[slot] = Uint8List.fromList(files[path] ?? const <int>[]);
    final info = HostAssetInfoDto(
      slot: slot,
      revision: BigInt.from(_hostAssetRev),
      fileName: src.fileName,
      mime: src.mime,
      kind: src.kind,
      sizeBytes: src.sizeBytes,
    );
    hostAssets[slot] = info;
    return info;
  }

  @override
  Future<SafeRasterImageDto?> getSelfAvatarBytes({required BigInt nodeId}) async =>
      null;

  @override
  Future<OpenTargetDto> sysCommitSaveAs({
    required BigInt nodeId,
    required BigInt callerPid,
    required String dirSubpath,
    required String fileName,
    required List<int> data,
    String? targetSpaceHex,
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
  Future<SaveAsStreamSessionDto> sysBeginSaveAs({
    required BigInt nodeId,
    required BigInt callerPid,
    required String dirSubpath,
    required String fileName,
    BigInt? totalSize,
    String? targetSpaceHex,
  }) async {
    final sessionId = 'saveas_${_srvSeq++}';
    _saveAsSessions[sessionId] = (fileName: fileName, buffer: <int>[]);
    return SaveAsStreamSessionDto(
      sessionId: sessionId,
      maxChunkBytes: BigInt.from(4 * 1024 * 1024),
      chunkBytesHint: BigInt.from(2 * 1024 * 1024),
    );
  }

  @override
  Future<VfsWriteChunkAckDto> sysWriteSaveAsChunk({
    required BigInt nodeId,
    required BigInt callerPid,
    required String sessionId,
    required BigInt offset,
    required List<int> data,
  }) async {
    final sess = _saveAsSessions[sessionId];
    if (sess == null) {
      throw StateError('unknown save_as session $sessionId');
    }
    if (offset.toInt() != sess.buffer.length) {
      throw ArgumentError('offset mismatch');
    }
    sess.buffer.addAll(data);
    return VfsWriteChunkAckDto(
      sessionId: sessionId,
      receivedBytes: BigInt.from(sess.buffer.length),
    );
  }

  @override
  Future<OpenTargetDto> sysCommitSaveAsStream({
    required BigInt nodeId,
    required BigInt callerPid,
    required String sessionId,
  }) async {
    final sess = _saveAsSessions.remove(sessionId);
    if (sess == null) {
      throw StateError('unknown save_as session $sessionId');
    }
    final path = '/space/${sess.fileName}';
    files[path] = Uint8List.fromList(sess.buffer);
    return OpenTargetDto(
      handleId: 'h_save_stream',
      path: path,
      displayPath: '/${sess.fileName}',
      name: sess.fileName,
      mime: 'application/octet-stream',
      action: 'edit',
      writable: true,
    );
  }

  @override
  Future<void> sysAbortSaveAs({
    required BigInt nodeId,
    required BigInt callerPid,
    required String sessionId,
  }) async {
    _saveAsSessions.remove(sessionId);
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
    autoTarget: const PackageTargetDto(appId: 'sys.text-editor'),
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
    SaveBindingSpecDto? saveBinding,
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

  final Map<String, String> _srvServiceByConn = {};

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
    final connId = 'conn_${_srvSeq++}';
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
    srvCalls.add((
      pid: pid,
      connectionId: connectionId,
      method: method,
      paramsJson: paramsJson,
      binaryPayload: binaryPayload,
    ));
    final serviceId = _srvServiceByConn[connectionId] ?? '';
    if (serviceId == 'kernel.host.assets.read@1' ||
        serviceId == 'kernel.host.assets.write@1') {
      final decoded = jsonDecode(paramsJson) as Map<String, dynamic>;
      final slot = decoded['slot']?.toString() ?? '';
      if (method == 'getMeta') {
        final info = hostAssets[slot];
        return ServiceCallResponseDto(
          resultJson: jsonEncode(<String, Object?>{
            'asset': info == null
                ? null
                : <String, Object?>{
                    'slot': info.slot,
                    'revision': info.revision.toInt(),
                    'fileName': info.fileName,
                    'mime': info.mime,
                    'kind': info.kind == HostAssetMediaKindDto.video
                        ? 'video'
                        : 'image',
                    'sizeBytes': info.sizeBytes.toInt(),
                  },
          }),
        );
      }
      if (method == 'readRange') {
        final full = hostAssetBytes[slot] ?? Uint8List(0);
        final offset = (decoded['offset'] as num?)?.toInt() ?? 0;
        final len = (decoded['len'] as num?)?.toInt() ?? full.length;
        final start = offset.clamp(0, full.length);
        final end = (start + len).clamp(start, full.length);
        return ServiceCallResponseDto(
          resultJson: jsonEncode(<String, Object?>{
            'totalSize': full.length,
            'eof': end >= full.length,
          }),
          binary: BinaryAttachmentDto(
            key: 'data',
            payload: Uint8List.fromList(full.sublist(start, end)),
          ),
        );
      }
      if (method == 'setBytes') {
        _hostAssetRev++;
        final fileName = decoded['fileName']?.toString() ?? 'asset.bin';
        final bytes = binaryPayload ?? Uint8List(0);
        final isVideo =
            fileName.endsWith('.mp4') || fileName.endsWith('.webm');
        hostAssetBytes[slot] = Uint8List.fromList(bytes);
        final info = HostAssetInfoDto(
          slot: slot,
          revision: BigInt.from(_hostAssetRev),
          fileName: fileName,
          mime: isVideo ? 'video/mp4' : 'image/png',
          kind: isVideo
              ? HostAssetMediaKindDto.video
              : HostAssetMediaKindDto.image,
          sizeBytes: BigInt.from(bytes.length),
        );
        hostAssets[slot] = info;
        return ServiceCallResponseDto(
          resultJson: jsonEncode(<String, Object?>{
            'asset': <String, Object?>{
              'slot': info.slot,
              'revision': info.revision.toInt(),
              'fileName': info.fileName,
              'mime': info.mime,
              'kind': info.kind == HostAssetMediaKindDto.video
                  ? 'video'
                  : 'image',
              'sizeBytes': info.sizeBytes.toInt(),
            },
          }),
        );
      }
      if (method == 'clear') {
        hostAssets.remove(slot);
        hostAssetBytes.remove(slot);
        return const ServiceCallResponseDto(resultJson: 'null');
      }
    }
    if (method == 'uploadAttachmentBegin') {
      final decoded = jsonDecode(paramsJson) as Map<String, dynamic>;
      final uploadId = 'attup_${_srvSeq++}';
      _attUploadSessions[uploadId] = (
        name: decoded['name']?.toString() ?? 'attachment.bin',
        buffer: <int>[],
      );
      return ServiceCallResponseDto(
        resultJson: jsonEncode(<String, Object?>{
          'uploadId': uploadId,
          'maxChunkBytes': 4 * 1024 * 1024,
          'chunkBytesHint': 2 * 1024 * 1024,
        }),
      );
    }
    if (method == 'uploadAttachmentChunk') {
      final decoded = jsonDecode(paramsJson) as Map<String, dynamic>;
      final uploadId = decoded['uploadId'] as String;
      final offset = (decoded['offset'] as num).toInt();
      final sess = _attUploadSessions[uploadId];
      if (sess == null) {
        throw HostRpcException(
          ClientErrorCodeDto.notFound,
          'unknown upload session $uploadId',
        );
      }
      if (offset != sess.buffer.length) {
        throw HostRpcException(
          ClientErrorCodeDto.invalidInput,
          'offset mismatch: expected ${sess.buffer.length}, got $offset',
        );
      }
      if (binaryPayload != null) {
        sess.buffer.addAll(binaryPayload);
      }
      return ServiceCallResponseDto(
        resultJson: jsonEncode(<String, Object?>{
          'uploadId': uploadId,
          'receivedBytes': sess.buffer.length,
        }),
      );
    }
    if (method == 'uploadAttachmentCommit') {
      final decoded = jsonDecode(paramsJson) as Map<String, dynamic>;
      final uploadId = decoded['uploadId'] as String;
      final sess = _attUploadSessions.remove(uploadId);
      if (sess == null) {
        throw HostRpcException(
          ClientErrorCodeDto.notFound,
          'unknown upload session $uploadId',
        );
      }
      final resHex = (_srvSeq++).toRadixString(16).padLeft(64, 'a');
      final bytes = Uint8List.fromList(sess.buffer);
      uploadedAttachments[resHex] = (name: sess.name, bytes: bytes);
      return ServiceCallResponseDto(
        resultJson: jsonEncode(<String, Object?>{
          'name': sess.name,
          'resourceHex': resHex,
          'size': bytes.length,
        }),
      );
    }
    if (method == 'uploadAttachmentAbort') {
      final decoded = jsonDecode(paramsJson) as Map<String, dynamic>;
      final uploadId = decoded['uploadId'] as String;
      _attUploadSessions.remove(uploadId);
      return const ServiceCallResponseDto(resultJson: '{}');
    }
    if (method == 'readAttachmentRange') {
      final decoded = jsonDecode(paramsJson) as Map<String, dynamic>;
      final resourceHex = decoded['resourceHex'] as String;
      final full =
          uploadedAttachments[resourceHex]?.bytes ??
          (throw HostRpcException(
            ClientErrorCodeDto.notFound,
            'attachment not found: $resourceHex',
          ));
      final offset = (decoded['offset'] as num?)?.toInt() ?? 0;
      final len = (decoded['len'] as num).toInt();
      if (offset > full.length) {
        throw const HostRpcException(
          ClientErrorCodeDto.invalidInput,
          'offset exceeds size',
        );
      }
      final end = (offset + len) > full.length ? full.length : (offset + len);
      final slice = Uint8List.fromList(full.sublist(offset, end));
      return ServiceCallResponseDto(
        resultJson: jsonEncode(<String, Object?>{
          'offset': offset,
          'totalSize': full.length,
          'eof': end >= full.length,
        }),
        binary: BinaryAttachmentDto(key: 'data', payload: slice),
      );
    }
    return ServiceCallResponseDto(
      resultJson: jsonEncode(<String, Object?>{
        'echoMethod': method,
        'echoParams': jsonDecode(paramsJson),
        'hadBinary': binaryPayload != null,
        'binaryLen': binaryPayload?.length ?? 0,
      }),
    );
  }

  @override
  Future<void> srvDisconnect({
    required BigInt nodeId,
    required BigInt pid,
    required String connectionId,
  }) async {
    srvDisconnects.add((pid: pid, connectionId: connectionId));
  }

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
    Uri.parse('${server.origin}/_spacekernel/rpc'),
  );
  if (hostOverride != null) {
    req.headers.set(HttpHeaders.hostHeader, hostOverride);
  }
  req.headers.set('Origin', originOverride ?? server.origin);
  if (!omitToken) {
    req.headers.set('X-SpaceKernel-Token', tokenOverride ?? server.rpcToken);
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
      final transport = _TestLocalOriginTransport(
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
        tokens: const {'--ui-primary': '#3366ff'},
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
        contains("frame-src 'none'; object-src 'none';"),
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

      // Relative assets in entry HTML (e.g. `./assets/main.js`) must resolve to origin root
      // during preload scanning before `spacekernel.js` runs `history.replaceState(..., "/")`.
      final relAssetUri = Uri.parse(desktopServer.launchUrl).resolve('./assets/main.js');
      expect(relAssetUri.path, '/assets/main.js');
      final relAssetReq = await client.getUrl(relAssetUri);
      final relAssetResp = await relAssetReq.close();
      expect(relAssetResp.statusCode, HttpStatus.ok);
      await relAssetResp.drain<void>();

      // Wrong Host header (DNS rebinding defense) MUST fail with 403!
      final rebindReq = await client.getUrl(
        Uri.parse('${desktopServer.origin}/assets/main.js'),
      );
      rebindReq.headers.set(HttpHeaders.hostHeader, 'evil.example:${desktopServer.port}');
      final rebindResp = await rebindReq.close();
      expect(rebindResp.statusCode, HttpStatus.forbidden);
      await rebindResp.drain<void>();

      // 2. Register child app on HostRpcDispatcher + transport -> distinct per-pid ports & origins, zero entryHtml/appFiles!
      final filesProc = await gateway.procSpawnApp(
        nodeId: BigInt.one,
        desktopPid: desktopProc.pid,
        appId: 'sys.files',
      );
      dispatcher.registerChildProcess(filesProc);
      dispatcher.syncFocusedPid(filesProc.pid);
      final filesDesc = await transport.onChildSpawned(filesProc);
      final filesResult = dispatcher.buildSafeLaunchedProcessMap(
        filesProc,
        filesDesc,
      );
      expect(filesResult.containsKey('entryHtml'), isFalse);
      expect(filesResult.containsKey('appFiles'), isFalse);
      expect(filesResult['launchUrl'], isA<String>());

      final filesPid = filesProc.pid;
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
        Uri.parse('${filesServer.origin}/s/${filesServer.sdkBootSecret}/spacekernel.js'),
      );
      final unbootedSdkResp = await unbootedSdkReq.close();
      expect(unbootedSdkResp.statusCode, HttpStatus.forbidden);
      await unbootedSdkResp.drain<void>();

      final legacySdkReq = await client.getUrl(
        Uri.parse('${filesServer.origin}/_spacekernel/spacekernel.js'),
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
        contains('/s/${filesServer.sdkBootSecret}/spacekernel.js'),
      );

      // /s/<sdkBootSecret>/spacekernel.js wraps rpcToken in private IIFE parameter (never window global).
      final sdkReq = await client.getUrl(
        Uri.parse('${filesServer.origin}/s/${filesServer.sdkBootSecret}/spacekernel.js'),
      );
      final sdkResp = await sdkReq.close();
      final sdkBody = await utf8.decodeStream(sdkResp);
      expect(sdkResp.statusCode, HttpStatus.ok);
      expect(sdkBody, contains('(function(__SPACEKERNEL_BOOT__){'));
      expect(sdkBody, contains(filesServer.rpcToken));

      final sdkReplayReq = await client.getUrl(
        Uri.parse('${filesServer.origin}/s/${filesServer.sdkBootSecret}/spacekernel.js'),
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

      // 4. Child CANNOT call desktop-only RPCs.
      for (final forbiddenMethod in const [
        'proc.kill',
        'wm.setActiveWindow',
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

      // 5. Direct binary framing (application/x-spacekernel-frame, ZERO Base64) for all binary RPCs.
      final rawBytes = Uint8List.fromList(List<int>.generate(256, (i) => i));

      // 5a. vfs.write (binary request)
      final writeResp = await _postRpcRaw(
        client: client,
        server: filesServer,
        contentType: spaceKernelFrameMime,
        body: encodeSpaceKernelFrame({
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
      expect(readResp.contentType, startsWith(spaceKernelFrameMime));
      final readFrame = decodeSpaceKernelFrame(readResp.body);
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
      expect(rangeResp.contentType, startsWith(spaceKernelFrameMime));
      final rangeFrame = decodeSpaceKernelFrame(rangeResp.body);
      expect(rangeFrame.header['binaryKey'], 'data');
      expect((rangeFrame.header['result'] as Map)['totalSize'], 256);
      expect(rangeFrame.payload, rawBytes.sublist(10, 30));

      // 5d. vfs.writeCas & vfs.mergeWrite (binary request)
      final casBytes = Uint8List.fromList([0xDE, 0xAD, 0xBE, 0xEF, 0x00]);
      final casResp = await _postRpcRaw(
        client: client,
        server: filesServer,
        contentType: spaceKernelFrameMime,
        body: encodeSpaceKernelFrame({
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
        contentType: spaceKernelFrameMime,
        body: encodeSpaceKernelFrame({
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
        contentType: spaceKernelFrameMime,
        body: encodeSpaceKernelFrame({
          'method': 'sys.saveAs',
          'params': {'suggestedName': 'saved.bin'},
          'binaryKey': 'bytes',
        }, saveBytes),
      );
      expect(saveResp.status, HttpStatus.ok);
      expect(gateway.files['/space/saved.bin'], saveBytes);

      // 5e2. vfs streaming write (beginWrite / writeChunk / commitWrite / abortWrite)
      final vfsBeginResp = await _postRpcRaw(
        client: client,
        server: filesServer,
        contentType: 'application/json',
        body: Uint8List.fromList(
          utf8.encode(
            jsonEncode({
              'method': 'vfs.beginWrite',
              'params': {'path': '/space/stream.bin', 'totalSize': 5},
            }),
          ),
        ),
      );
      final vfsSessId =
          ((jsonDecode(utf8.decode(vfsBeginResp.body)) as Map)['result']
                  as Map)['sessionId']
              as String;
      await _postRpcRaw(
        client: client,
        server: filesServer,
        contentType: spaceKernelFrameMime,
        body: encodeSpaceKernelFrame({
          'method': 'vfs.writeChunk',
          'params': {'sessionId': vfsSessId, 'offset': 0},
          'binaryKey': 'data',
        }, Uint8List.fromList([1, 2, 3])),
      );
      await _postRpcRaw(
        client: client,
        server: filesServer,
        contentType: spaceKernelFrameMime,
        body: encodeSpaceKernelFrame({
          'method': 'vfs.writeChunk',
          'params': {'sessionId': vfsSessId, 'offset': 3},
          'binaryKey': 'bytes',
        }, Uint8List.fromList([4, 5])),
      );
      final vfsCommitResp = await _postRpcRaw(
        client: client,
        server: filesServer,
        contentType: 'application/json',
        body: Uint8List.fromList(
          utf8.encode(
            jsonEncode({
              'method': 'vfs.commitWrite',
              'params': {'sessionId': vfsSessId},
            }),
          ),
        ),
      );
      expect(
        (jsonDecode(utf8.decode(vfsCommitResp.body)) as Map)['result'],
        'ver_stream_1',
      );
      expect(gateway.files['/space/stream.bin'], [1, 2, 3, 4, 5]);

      final vfsAbortBegin = await _postRpcRaw(
        client: client,
        server: filesServer,
        contentType: 'application/json',
        body: Uint8List.fromList(
          utf8.encode(
            jsonEncode({
              'method': 'vfs.beginWrite',
              'params': {'path': '/space/aborted_stream.bin'},
            }),
          ),
        ),
      );
      final vfsAbortId =
          ((jsonDecode(utf8.decode(vfsAbortBegin.body)) as Map)['result']
                  as Map)['sessionId']
              as String;
      await _postRpcRaw(
        client: client,
        server: filesServer,
        contentType: 'application/json',
        body: Uint8List.fromList(
          utf8.encode(
            jsonEncode({
              'method': 'vfs.abortWrite',
              'params': {'sessionId': vfsAbortId},
            }),
          ),
        ),
      );
      expect(gateway.files.containsKey('/space/aborted_stream.bin'), isFalse);

      // 0-byte VFS streaming write
      final zeroVfsBegin = await _postRpcRaw(
        client: client,
        server: filesServer,
        contentType: 'application/json',
        body: Uint8List.fromList(
          utf8.encode(
            jsonEncode({
              'method': 'vfs.beginWrite',
              'params': {'path': '/space/zero_stream.bin', 'totalSize': 0},
            }),
          ),
        ),
      );
      final zeroVfsId =
          ((jsonDecode(utf8.decode(zeroVfsBegin.body)) as Map)['result']
                  as Map)['sessionId']
              as String;
      final zeroVfsCommit = await _postRpcRaw(
        client: client,
        server: filesServer,
        contentType: 'application/json',
        body: Uint8List.fromList(
          utf8.encode(
            jsonEncode({
              'method': 'vfs.commitWrite',
              'params': {'sessionId': zeroVfsId},
            }),
          ),
        ),
      );
      expect((jsonDecode(utf8.decode(zeroVfsCommit.body)) as Map)['ok'], isTrue);
      expect(gateway.files['/space/zero_stream.bin'], isEmpty);

      // vfs.writeChunk rejects base64, negative offset, and invalid binaryKey
      final vfsBase64Chunk = await _postRpcRaw(
        client: client,
        server: filesServer,
        contentType: 'application/json',
        body: Uint8List.fromList(
          utf8.encode(
            jsonEncode({
              'method': 'vfs.writeChunk',
              'params': {
                'sessionId': 's1',
                'offset': 0,
                'base64': base64Encode([1, 2, 3]),
              },
            }),
          ),
        ),
      );
      expect(
        (jsonDecode(utf8.decode(vfsBase64Chunk.body)) as Map)['errorCode'],
        'InvalidInput',
      );

      final vfsNegOffset = await _postRpcRaw(
        client: client,
        server: filesServer,
        contentType: 'application/json',
        body: Uint8List.fromList(
          utf8.encode(
            jsonEncode({
              'method': 'vfs.writeChunk',
              'params': {'sessionId': 's1', 'offset': -1},
            }),
          ),
        ),
      );
      expect(
        (jsonDecode(utf8.decode(vfsNegOffset.body)) as Map)['errorCode'],
        'InvalidInput',
      );

      final badBinaryKeyResp = await _postRpcRaw(
        client: client,
        server: filesServer,
        contentType: spaceKernelFrameMime,
        body: encodeSpaceKernelFrame({
          'method': 'vfs.writeChunk',
          'params': {'sessionId': 's1', 'offset': 0},
          'binaryKey': '__connectionId',
        }, Uint8List.fromList([1])),
      );
      expect(
        (jsonDecode(utf8.decode(badBinaryKeyResp.body)) as Map)['errorCode'],
        'InvalidInput',
      );

      // 5e3. sys Save As streaming (beginSaveAs / writeSaveAsChunk / commitSaveAsStream / abortSaveAs / cancel)
      final savedOrig = uiDelegate.saveAsResult;
      uiDelegate.saveAsResult = null;
      final saveCancelResp = await _postRpcRaw(
        client: client,
        server: filesServer,
        contentType: 'application/json',
        body: Uint8List.fromList(
          utf8.encode(
            jsonEncode({
              'method': 'sys.beginSaveAs',
              'params': {'suggestedName': 'cancelled.bin', 'totalSize': 4},
            }),
          ),
        ),
      );
      final saveCancelJson =
          jsonDecode(utf8.decode(saveCancelResp.body)) as Map<String, dynamic>;
      expect(saveCancelJson['ok'], isTrue);
      expect(saveCancelJson['result'], isNull);
      uiDelegate.saveAsResult = savedOrig;

      final saveBeginResp = await _postRpcRaw(
        client: client,
        server: filesServer,
        contentType: 'application/json',
        body: Uint8List.fromList(
          utf8.encode(
            jsonEncode({
              'method': 'sys.beginSaveAs',
              'params': {'suggestedName': 'stream_saved.bin', 'totalSize': 4},
            }),
          ),
        ),
      );
      final saveSessId =
          ((jsonDecode(utf8.decode(saveBeginResp.body)) as Map)['result']
                  as Map)['sessionId']
              as String;
      await _postRpcRaw(
        client: client,
        server: filesServer,
        contentType: spaceKernelFrameMime,
        body: encodeSpaceKernelFrame({
          'method': 'sys.writeSaveAsChunk',
          'params': {'sessionId': saveSessId, 'offset': 0},
          'binaryKey': 'data',
        }, Uint8List.fromList([9, 8, 7, 6])),
      );
      final saveCommitResp = await _postRpcRaw(
        client: client,
        server: filesServer,
        contentType: 'application/json',
        body: Uint8List.fromList(
          utf8.encode(
            jsonEncode({
              'method': 'sys.commitSaveAsStream',
              'params': {'sessionId': saveSessId},
            }),
          ),
        ),
      );
      expect(saveCommitResp.status, HttpStatus.ok);
      expect(gateway.files['/space/saved.bin'], [9, 8, 7, 6]);

      final saveAbortBegin = await _postRpcRaw(
        client: client,
        server: filesServer,
        contentType: 'application/json',
        body: Uint8List.fromList(
          utf8.encode(
            jsonEncode({
              'method': 'sys.beginSaveAs',
              'params': {'suggestedName': 'aborted_save.bin'},
            }),
          ),
        ),
      );
      final saveAbortId =
          ((jsonDecode(utf8.decode(saveAbortBegin.body)) as Map)['result']
                  as Map)['sessionId']
              as String;
      final saveAbortResp = await _postRpcRaw(
        client: client,
        server: filesServer,
        contentType: 'application/json',
        body: Uint8List.fromList(
          utf8.encode(
            jsonEncode({
              'method': 'sys.abortSaveAs',
              'params': {'sessionId': saveAbortId},
            }),
          ),
        ),
      );
      expect((jsonDecode(utf8.decode(saveAbortResp.body)) as Map)['ok'], isTrue);

      final saveBase64Resp = await _postRpcRaw(
        client: client,
        server: filesServer,
        contentType: 'application/json',
        body: Uint8List.fromList(
          utf8.encode(
            jsonEncode({
              'method': 'sys.writeSaveAsChunk',
              'params': {
                'sessionId': 's1',
                'offset': 0,
                'base64': base64Encode([1, 2]),
              },
            }),
          ),
        ),
      );
      expect(
        (jsonDecode(utf8.decode(saveBase64Resp.body)) as Map)['errorCode'],
        'InvalidInput',
      );

      // 5f. portal.pick (zero-copy /open/<handle> mount + vfs.read)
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
              'method': 'portal.pick',
              'params': <String, Object?>{
                'kind': 'file',
                'multiple': true,
                'source': 'device',
              },
            }),
          ),
        ),
      );
      expect(pickResp.status, 200);
      final pickJson = jsonDecode(utf8.decode(pickResp.body)) as Map;
      expect(pickJson['ok'], isTrue);
      final pickedHandles = pickJson['result'] as List;
      expect(pickedHandles, hasLength(2));
      final firstHandle = pickedHandles[0] as Map;
      final secondHandle = pickedHandles[1] as Map;
      expect(firstHandle['displayName'], 'one.bin');
      expect(firstHandle['writable'], isFalse);
      expect(firstHandle['path'], startsWith('/open/hi_'));
      expect(secondHandle['displayName'], 'two.bin');

      // Reading the picked handle via standard vfs.read returns the exact bytes.
      final readFirstResp = await _postRpcRaw(
        client: client,
        server: filesServer,
        contentType: 'application/json',
        body: Uint8List.fromList(
          utf8.encode(
            jsonEncode(<String, Object?>{
              'method': 'vfs.read',
              'params': <String, Object?>{
                'path': firstHandle['path'],
                'encoding': 'bytes',
              },
            }),
          ),
        ),
      );
      expect(readFirstResp.contentType, startsWith(spaceKernelFrameMime));
      final readFirstFrame = decodeSpaceKernelFrame(readFirstResp.body);
      expect(readFirstFrame.payload, Uint8List.fromList([1, 2, 3]));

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
      expect(ptyOpenResp.contentType, startsWith(spaceKernelFrameMime));
      final ptyOpenFrame = decodeSpaceKernelFrame(ptyOpenResp.body);
      expect(ptyOpenFrame.header['binaryKey'], 'output');
      final ptyOpenResult = ptyOpenFrame.header['result'] as Map;
      expect(ptyOpenResult['ptyId'], 7);
      expect(ptyOpenResult['status'], 'Idle');
      expect(ptyOpenResult.containsKey('exitCode'), isFalse);
      expect(ptyOpenFrame.payload, [0x1B, 0x5B, 0x30, 0x6D, 0x24, 0x20]);

      final ptyWriteResp = await _postRpcRaw(
        client: client,
        server: filesServer,
        contentType: spaceKernelFrameMime,
        body: encodeSpaceKernelFrame({
          'method': 'shell.ptyWrite',
          'params': {'ptyId': 7},
          'binaryKey': 'input',
        }, Uint8List.fromList([108, 115, 10])),
      );
      expect(ptyWriteResp.contentType, startsWith(spaceKernelFrameMime));
      final ptyWriteFrame = decodeSpaceKernelFrame(ptyWriteResp.body);
      expect(ptyWriteFrame.header['binaryKey'], 'output');
      expect(ptyWriteFrame.payload, [108, 115, 10, 0xFF, 0x00]);

      // 6. Authenticated WebSocket /_spacekernel/events + rejection of unauthenticated/cross-origin WS + wm-event flow.
      await expectLater(
        WebSocket.connect(
          'ws://localhost:${desktopServer.port}/_spacekernel/events',
          headers: {
            'Origin': filesServer.origin,
            'X-SpaceKernel-Token': desktopServer.rpcToken,
          },
        ),
        throwsA(isA<WebSocketException>()),
      );

      // Unauthenticated WS sending wrong first-frame token gets closed with 4403!
      final badWs = await WebSocket.connect(
        'ws://localhost:${desktopServer.port}/_spacekernel/events',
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
        'ws://localhost:${desktopServer.port}/_spacekernel/events',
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

      // Focus filesPid with localized metadata -> activeWindowInfo updates & requestNavigateBack pushes wm-event!
      await dispatcher.dispatch(desktopProc.pid, 'wm.setActiveWindow', {
        'pid': filesPid.toInt(),
        'title': 'Files',
        'subtitle': 'Demo Space',
      });
      expect(dispatcher.activeWindowInfo?.pid, filesPid);
      expect(dispatcher.activeWindowInfo?.title, 'Files');
      expect(dispatcher.activeWindowInfo?.subtitle, 'Demo Space');
      expect(dispatcher.requestNavigateBack(), isTrue);
      await Future<void>.delayed(const Duration(milliseconds: 30));
      expect(
        desktopEvents.any(
          (e) =>
              e['event'] == 'wm-event' &&
              (e['payload'] as Map?)?['kind'] == 'navigate-back',
        ),
        isTrue,
      );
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
      expect(openedProc['appId'], 'sys.text-editor');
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
      final transport = _TestLocalOriginTransport(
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

      final filesProc = await gateway.procSpawnApp(
        nodeId: BigInt.one,
        desktopPid: desktopProc.pid,
        appId: 'sys.files',
      );
      dispatcher.registerChildProcess(filesProc);
      dispatcher.syncFocusedPid(filesProc.pid);
      final filesPid = filesProc.pid;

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

      await expectLater(
        () => dispatcher.dispatch(filesPid, 'vfs.readLog', {
          'path': '/space/chat.log',
          'direction': 'Sideways',
        }),
        throwsArgumentError,
      );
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
      final transport = _TestLocalOriginTransport(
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
        tokens: const {'--ui-primary': '#3366ff'},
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

      // 1. Malformed binary frames over POST /_spacekernel/rpc must fail closed with InvalidInput.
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
          contentType: spaceKernelFrameMime,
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
        Uri.parse('${desktopServer.origin}/_spacekernel/rpc'),
      );
      final optRes = await optReq.close();
      expect(optRes.statusCode, HttpStatus.forbidden);

      final getRpcReq = await client.getUrl(
        Uri.parse('${desktopServer.origin}/_spacekernel/rpc'),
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
        Uri.parse('${desktopServer.origin}/_spacekernel/events'),
      );
      nonUpgradeWs.headers.set('Origin', desktopServer.origin);
      final nonUpgradeRes = await nonUpgradeWs.close();
      expect(nonUpgradeRes.statusCode, HttpStatus.badRequest);

      for (final badPath in [
        '/../etc/passwd',
        '/%2e%2e/secret',
        '/_spacekernel/unknown',
      ]) {
        final r = await client.getUrl(
          Uri.parse('${desktopServer.origin}$badPath'),
        );
        final res = await r.close();
        expect(res.statusCode, HttpStatus.notFound);
      }

      // 3. Binary first frame on /_spacekernel/events WS must be closed with 4403 immediately.
      final binWs = await WebSocket.connect(
        'ws://localhost:${desktopServer.port}/_spacekernel/events',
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
        final frame = encodeSpaceKernelFrame(<String, Object?>{
          'method': 'vfs.write',
          'params': {'path': '/space/burst-$i.bin'},
          'binaryKey': 'bytes',
        }, payload);
        final resp = await _postRpcRaw(
          client: client,
          server: desktopServer,
          contentType: spaceKernelFrameMime,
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

  test(
    '/srv service bus relay handles connect, JSON+binary call, WebSocket srv-event push, and disconnect without space refresh spam',
    () async {
      final gateway = _RpcTestGateway();
      final watchController = StreamController<WatchBatchDto>.broadcast();
      gateway.watchEventsHandler = (_, _) => watchController.stream;
      final controller = WorkspaceController(
        gateway: gateway,
        dataDir: '/tmp/noosalt-srv-bus-test',
      );
      await controller.bootstrap();
      final uiDelegate = _StubUiDelegate();
      final transport = _TestLocalOriginTransport(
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
        tokens: const {'--ui-primary': '#3366ff'},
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
        await watchController.close();
        controller.dispose();
      });

      final chatProc = await gateway.procSpawnApp(
        nodeId: BigInt.one,
        desktopPid: desktopProc.pid,
        appId: 'sys.chat',
      );
      dispatcher.registerChildProcess(chatProc);
      dispatcher.syncFocusedPid(chatProc.pid);
      await transport.onChildSpawned(chatProc);
      final chatPid = chatProc.pid;
      final chatServer = transport.serverForPid(chatPid)!;

      // 1. sys.connect over HTTP JSON
      final connectResp = await _postRpcRaw(
        client: client,
        server: chatServer,
        contentType: 'application/json',
        body: Uint8List.fromList(
          utf8.encode(
            jsonEncode({
              'method': 'sys.connect',
              'params': {
                'serviceId': 'sys.domains@1',
                'versionRange': '^1',
              },
            }),
          ),
        ),
      );
      expect(connectResp.status, HttpStatus.ok);
      final connectJson =
          jsonDecode(utf8.decode(connectResp.body)) as Map<String, dynamic>;
      expect(connectJson['ok'], isTrue);
      final connId =
          (connectJson['result'] as Map<String, dynamic>)['connectionId']
              as String;
      expect(connId, 'conn_1');

      // 2. Binary request via application/x-spacekernel-frame with connectionId in header
      final sendFrame = encodeSpaceKernelFrame(<String, Object?>{
        'method': 'sendMessage',
        'connectionId': connId,
        'params': {
          'conversationId': 'channel:general',
          'clientMessageId': 'msg-1',
          'body': 'hello',
          'attachmentName': 'hi.bin',
        },
        'binaryKey': 'bytes',
      }, Uint8List.fromList([1, 2, 3, 4]));
      final sendResp = await _postRpcRaw(
        client: client,
        server: chatServer,
        contentType: spaceKernelFrameMime,
        body: sendFrame,
      );
      expect(sendResp.status, HttpStatus.ok);
      final sendJson =
          jsonDecode(utf8.decode(sendResp.body)) as Map<String, dynamic>;
      expect(sendJson['ok'], isTrue);
      final sendResult = sendJson['result'] as Map<String, dynamic>;
      expect(sendResult['echoMethod'], 'sendMessage');
      expect(sendResult['hadBinary'], isTrue);
      expect(sendResult['binaryLen'], 4);
      expect(gateway.srvCalls.last.pid, chatPid);
      expect(gateway.srvCalls.last.connectionId, connId);
      expect(gateway.srvCalls.last.binaryPayload, [1, 2, 3, 4]);

      // 3. Streaming conversation attachment upload + range read via application/x-spacekernel-frame (ZERO Base64)
      final attBeginResp = await _postRpcRaw(
        client: client,
        server: chatServer,
        contentType: 'application/json',
        body: Uint8List.fromList(
          utf8.encode(
            jsonEncode({
              'method': 'uploadAttachmentBegin',
              'connectionId': connId,
              'params': {
                'conversationId': 'channel:general',
                'name': 'clip.bin',
                'totalSize': 5,
              },
            }),
          ),
        ),
      );
      expect(attBeginResp.status, HttpStatus.ok);
      final attUploadId =
          ((jsonDecode(utf8.decode(attBeginResp.body)) as Map)['result']
                  as Map)['uploadId']
              as String;

      // Chunk 1 via HTTP binary frame (top-level binaryKey: 'bytes')
      final attChunk1Resp = await _postRpcRaw(
        client: client,
        server: chatServer,
        contentType: spaceKernelFrameMime,
        body: encodeSpaceKernelFrame({
          'method': 'uploadAttachmentChunk',
          'connectionId': connId,
          'params': {'uploadId': attUploadId, 'offset': 0},
          'binaryKey': 'bytes',
        }, Uint8List.fromList([10, 20, 30])),
      );
      expect(attChunk1Resp.status, HttpStatus.ok);
      expect(
        ((jsonDecode(utf8.decode(attChunk1Resp.body)) as Map)['result']
            as Map)['receivedBytes'],
        3,
      );

      // Chunk 2 via Web MessagePort nested payload.bytes dispatch path
      final attChunk2Res =
          await dispatcher.dispatch(
                chatPid,
                'uploadAttachmentChunk',
                {
                  'uploadId': attUploadId,
                  'offset': 3,
                  'payload': {'bytes': Uint8List.fromList([40, 50])},
                },
                connectionId: connId,
              )
              as Map<String, dynamic>;
      expect(attChunk2Res['receivedBytes'], 5);
      expect(gateway.srvCalls.last.binaryPayload, [40, 50]);
      expect(
        (jsonDecode(gateway.srvCalls.last.paramsJson) as Map<String, dynamic>)
            .containsKey('payload'),
        isFalse,
      );

      final attCommitResp = await _postRpcRaw(
        client: client,
        server: chatServer,
        contentType: 'application/json',
        body: Uint8List.fromList(
          utf8.encode(
            jsonEncode({
              'method': 'uploadAttachmentCommit',
              'connectionId': connId,
              'params': {'uploadId': attUploadId},
            }),
          ),
        ),
      );
      final attCommitResult =
          (jsonDecode(utf8.decode(attCommitResp.body)) as Map)['result']
              as Map<String, dynamic>;
      final attResHex = attCommitResult['resourceHex'] as String;
      expect(attCommitResult['size'], 5);
      expect(gateway.uploadedAttachments[attResHex]?.bytes, [10, 20, 30, 40, 50]);

      // Send message referencing committed resourceHex
      final attMsgResp = await _postRpcRaw(
        client: client,
        server: chatServer,
        contentType: 'application/json',
        body: Uint8List.fromList(
          utf8.encode(
            jsonEncode({
              'method': 'sendMessage',
              'connectionId': connId,
              'params': {
                'conversationId': 'channel:general',
                'clientMessageId': 'msg-att-1',
                'body': 'see clip',
                'attachments': [
                  {'resourceHex': attResHex, 'name': 'clip.bin'},
                ],
              },
            }),
          ),
        ),
      );
      expect((jsonDecode(utf8.decode(attMsgResp.body)) as Map)['ok'], isTrue);

      // Abort flow invalidates upload session
      final abortAttBegin = await _postRpcRaw(
        client: client,
        server: chatServer,
        contentType: 'application/json',
        body: Uint8List.fromList(
          utf8.encode(
            jsonEncode({
              'method': 'uploadAttachmentBegin',
              'connectionId': connId,
              'params': {'conversationId': 'channel:general', 'name': 'drop.bin'},
            }),
          ),
        ),
      );
      final abortUploadId =
          ((jsonDecode(utf8.decode(abortAttBegin.body)) as Map)['result']
                  as Map)['uploadId']
              as String;
      await _postRpcRaw(
        client: client,
        server: chatServer,
        contentType: 'application/json',
        body: Uint8List.fromList(
          utf8.encode(
            jsonEncode({
              'method': 'uploadAttachmentAbort',
              'connectionId': connId,
              'params': {'uploadId': abortUploadId},
            }),
          ),
        ),
      );
      final commitAfterAbortResp = await _postRpcRaw(
        client: client,
        server: chatServer,
        contentType: 'application/json',
        body: Uint8List.fromList(
          utf8.encode(
            jsonEncode({
              'method': 'uploadAttachmentCommit',
              'connectionId': connId,
              'params': {'uploadId': abortUploadId},
            }),
          ),
        ),
      );
      expect(
        (jsonDecode(utf8.decode(commitAfterAbortResp.body)) as Map)['errorCode'],
        'NotFound',
      );

      // Multi-chunk readAttachmentRange + 0-byte attachment range read
      final rangeAttResp = await _postRpcRaw(
        client: client,
        server: chatServer,
        contentType: 'application/json',
        body: Uint8List.fromList(
          utf8.encode(
            jsonEncode({
              'method': 'readAttachmentRange',
              'connectionId': connId,
              'params': {
                'conversationId': 'channel:general',
                'resourceHex': attResHex,
                'offset': 1,
                'len': 3,
              },
            }),
          ),
        ),
      );
      expect(rangeAttResp.status, HttpStatus.ok);
      expect(rangeAttResp.contentType, startsWith(spaceKernelFrameMime));
      final rangeAttFrame = decodeSpaceKernelFrame(rangeAttResp.body);
      expect(rangeAttFrame.header['binaryKey'], 'data');
      expect((rangeAttFrame.header['result'] as Map)['totalSize'], 5);
      expect((rangeAttFrame.header['result'] as Map)['eof'], isFalse);
      expect(rangeAttFrame.payload, [20, 30, 40]);

      final zeroBeginResp = await _postRpcRaw(
        client: client,
        server: chatServer,
        contentType: 'application/json',
        body: Uint8List.fromList(
          utf8.encode(
            jsonEncode({
              'method': 'uploadAttachmentBegin',
              'connectionId': connId,
              'params': {
                'conversationId': 'channel:general',
                'name': 'empty.txt',
                'totalSize': 0,
              },
            }),
          ),
        ),
      );
      final zeroUploadId =
          ((jsonDecode(utf8.decode(zeroBeginResp.body)) as Map)['result']
                  as Map)['uploadId']
              as String;
      final zeroCommitResp = await _postRpcRaw(
        client: client,
        server: chatServer,
        contentType: 'application/json',
        body: Uint8List.fromList(
          utf8.encode(
            jsonEncode({
              'method': 'uploadAttachmentCommit',
              'connectionId': connId,
              'params': {'uploadId': zeroUploadId},
            }),
          ),
        ),
      );
      final zeroResHex =
          ((jsonDecode(utf8.decode(zeroCommitResp.body)) as Map)['result']
                  as Map)['resourceHex']
              as String;
      final zeroRangeResp = await _postRpcRaw(
        client: client,
        server: chatServer,
        contentType: 'application/json',
        body: Uint8List.fromList(
          utf8.encode(
            jsonEncode({
              'method': 'readAttachmentRange',
              'connectionId': connId,
              'params': {
                'conversationId': 'channel:general',
                'resourceHex': zeroResHex,
                'offset': 0,
                'len': 64,
              },
            }),
          ),
        ),
      );
      final zeroRangeFrame = decodeSpaceKernelFrame(zeroRangeResp.body);
      expect(zeroRangeFrame.header['binaryKey'], 'data');
      expect((zeroRangeFrame.header['result'] as Map)['totalSize'], 0);
      expect((zeroRangeFrame.header['result'] as Map)['eof'], isTrue);
      expect(zeroRangeFrame.payload, isEmpty);

      // 4. WebSocket srv-event delivery without triggering listSpaces refresh
      final ws = await WebSocket.connect(
        'ws://localhost:${chatServer.port}/_spacekernel/events',
        headers: {'Origin': chatServer.origin},
      );
      addTearDown(ws.close);
      final gotEvent = Completer<Map<String, dynamic>>();
      ws.listen((raw) {
        if (raw is String && !gotEvent.isCompleted) {
          final parsed = jsonDecode(raw) as Map<String, dynamic>;
          if (parsed['event'] == 'srv-event') {
            gotEvent.complete(parsed);
          }
        }
      });
      ws.add(jsonEncode({'type': 'auth', 'token': chatServer.rpcToken}));
      await Future<void>.delayed(const Duration(milliseconds: 50));

      final unsub = controller.addServiceEventListener(
        BigInt.one,
        dispatcher.dispatchServiceEvent,
      );
      addTearDown(unsub);
      final spacesBefore = gateway.listSpacesCalls;
      watchController.add(
        WatchBatchDto(
          events: const [],
          serviceEvents: [
            ServiceEventDto(
              pid: chatPid,
              connectionId: connId,
              serviceId: 'sys.pubsub@1',
              eventJson: jsonEncode({
                'appId': 'sys.chat',
                'channel': 'chat.typing',
                'senderUserHex': 'bb' * 32,
                'senderDeviceHex': 'cc' * 32,
              }),
              binaryPayload: Uint8List.fromList([0xca, 0xfe]),
            ),
          ],
          serviceDirectives: const [],
          nextCursor: BigInt.one,
          lagged: false,
        ),
      );

      final pushed = await gotEvent.future.timeout(const Duration(seconds: 3));
      expect(pushed['connectionId'], connId);
      expect(pushed['serviceId'], 'sys.pubsub@1');
      expect((pushed['data'] as Map<String, dynamic>)['channel'], 'chat.typing');
      expect(
        base64Decode(pushed['payloadBase64'] as String),
        [0xca, 0xfe],
      );
      await Future<void>.delayed(const Duration(milliseconds: 50));
      expect(gateway.listSpacesCalls, spacesBefore);
      expect(controller.syncingPulse, isFalse);

      // 5. sys.disconnect
      final discResp = await _postRpcRaw(
        client: client,
        server: chatServer,
        contentType: 'application/json',
        body: Uint8List.fromList(
          utf8.encode(
            jsonEncode({
              'method': 'sys.disconnect',
              'params': {'connectionId': connId},
            }),
          ),
        ),
      );
      expect(discResp.status, HttpStatus.ok);
      expect(gateway.srvDisconnects, [(pid: chatPid, connectionId: connId)]);
      await desktopServer.close();
    },
  );

  test(
    'host asset portal sys.setHostAsset confirmation, fail-closed sourcePin, and LocalOriginServer HTTP 206 Range streaming',
    () async {
      final gateway = _RpcTestGateway();
      final videoPayload = Uint8List.fromList(
        List<int>.generate(1024, (i) => i & 0xff),
      );
      gateway.files['/space/loop.mp4'] = videoPayload;

      final controller = WorkspaceController(
        gateway: gateway,
        dataDir: '/tmp/spacekernel-host-asset-rpc',
      );
      await controller.bootstrap();

      final uiDelegate = _StubUiDelegate();
      final transport = _TestLocalOriginTransport(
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
      final desktopProc = LaunchedProcessDto(
        pid: BigInt.from(1),
        kind: ProcessKindDto.gui,
        appId: 'sys.workbench',
        name: {'en': 'Workbench'},
        scope: DomainKindDto.home,
        uiKit: true,
        launchType: LaunchTypeDto.singleton,
        treeHashHex: '00',
        entryPath: '/app/index.html',
        entryHtml: '<html></html>',
        appFiles: const [],
        mounts: const [],
        capabilities: const [capWm, capHostAssetRead],
        httpHosts: const [],
      );
      dispatcher.registerDesktop(desktopProc);
      dispatcher.updateDesignState(
        tokens: const {'--ui-primary': '#3366ff'},
        env: const {'locale': 'en', 'isDark': false},
        isDark: false,
      );
      transport.bindDispatcher(dispatcher);
      final desktopServer = await transport.startDesktopOrigin(desktopProc);

      const testBackdropSlot = 'workbench.backdrop';
      final filesProc = await gateway.procSpawnApp(
        nodeId: BigInt.one,
        desktopPid: desktopProc.pid,
        appId: 'sys.files',
      );
      dispatcher.registerChildProcess(filesProc);
      dispatcher.syncFocusedPid(filesProc.pid);
      await transport.onChildSpawned(filesProc);
      final filesPid = filesProc.pid;
      final filesServer = transport.serverForPid(filesPid)!;

      final client = HttpClient();
      addTearDown(() async {
        client.close(force: true);
        await dispatcher.dispose();
        await transport.dispose();
        controller.dispose();
      });

      // 1. User cancels portal confirmation -> no host asset committed.
      uiDelegate.confirmHostAssetResult = false;
      final cancelled = await dispatcher.dispatch(
        filesPid,
        'sys.setHostAsset',
        {'slot': testBackdropSlot, 'path': '/space/loop.mp4'},
      );
      expect((cancelled as Map)['status'], 'cancelled');
      expect(controller.cachedHostAsset(testBackdropSlot), isNull);
      expect(uiDelegate.hostAssetConfirmCalls.length, 1);

      // 2. User approves portal confirmation -> host asset committed with sourcePin & cached on controller.
      uiDelegate.confirmHostAssetResult = true;
      final applied = await dispatcher.dispatch(
        filesPid,
        'sys.setHostAsset',
        {'slot': testBackdropSlot, 'path': '/space/loop.mp4'},
      );
      expect((applied as Map)['status'], 'applied');
      expect(gateway.seenSourcePins, hasLength(1));
      expect(controller.cachedHostAsset(testBackdropSlot)?.fileName, 'loop.mp4');
      expect(
        controller.cachedHostAsset(testBackdropSlot)?.kind,
        HostAssetMediaKindDto.video,
      );

      // 3. Workbench server (with sys:host:asset_read) serves HTTP 206 Partial Content Range streaming.
      final rev = controller.cachedHostAsset(testBackdropSlot)!.revision;
      final assetUri = Uri.parse(
        'http://localhost:${desktopServer.port}/_spacekernel/host-asset/$testBackdropSlot/$rev',
      );
      final req = await client.getUrl(assetUri);
      req.headers.set(HttpHeaders.rangeHeader, 'bytes=100-199');
      final resp = await req.close();
      final body = await resp.fold<List<int>>(<int>[], (acc, b) => acc..addAll(b));

      expect(resp.statusCode, HttpStatus.partialContent);
      expect(resp.headers.value(HttpHeaders.acceptRangesHeader), 'bytes');
      expect(
        resp.headers.value(HttpHeaders.contentRangeHeader),
        'bytes 100-199/1024',
      );
      expect(body, videoPayload.sublist(100, 200));

      // 4. Unauthorized child process (without sys:host:asset_read / sys:host:asset_write) gets 403.
      final deniedReq = await client.getUrl(
        Uri.parse(
          'http://localhost:${filesServer.port}/_spacekernel/host-asset/$testBackdropSlot/$rev',
        ),
      );
      final deniedResp = await deniedReq.close();
      expect(deniedResp.statusCode, HttpStatus.forbidden);
    },
  );
}
