import 'dart:async';
import 'dart:typed_data';

import '../runtime/host_http_proxy.dart';

/// Pure host-to-compositor boundary file bundle entry (zero FRB imports).
class HostAppBundleFile {
  final String path;
  final String mime;
  final Uint8List bytes;

  const HostAppBundleFile({
    required this.path,
    required this.mime,
    required this.bytes,
  });
}

/// Pure host-to-compositor boundary representation of a launched guest process.
class HostLaunchedProcess {
  final int pid;
  final int? ppid;
  final String appId;
  final String? sourceSpaceHex;
  final Map<String, String> name;
  final String? iconDataUrl;
  final String scope;
  final bool uiKit;
  final String launchType;
  final String treeHashHex;
  final String entryPath;
  final String entryHtml;
  final List<HostAppBundleFile> appFiles;
  final List<Map<String, Object?>> mounts;
  final List<String> capabilities;
  final List<String> httpHosts;

  const HostLaunchedProcess({
    required this.pid,
    required this.ppid,
    required this.appId,
    required this.sourceSpaceHex,
    required this.name,
    required this.iconDataUrl,
    required this.scope,
    required this.uiKit,
    required this.launchType,
    required this.treeHashHex,
    required this.entryPath,
    required this.entryHtml,
    required this.appFiles,
    required this.mounts,
    required this.capabilities,
    required this.httpHosts,
  });
}

/// Pure host-to-compositor boundary result for spawning or reusing a logical instance.
class HostLaunchedInstanceResult {
  final String instanceId;
  final String surfaceId;
  final String domainId;
  final String domainKind;
  final bool reusedExisting;
  final HostLaunchedProcess? process;

  const HostLaunchedInstanceResult({
    required this.instanceId,
    required this.surfaceId,
    required this.domainId,
    required this.domainKind,
    required this.reusedExisting,
    required this.process,
  });
}

/// Pure host-to-compositor event when a child process is spawned or reused via `sys.open`.
class HostDerivedSpawnEvent {
  final HostLaunchedProcess? process;
  final int pid;
  final String domainId;
  final bool reusedExisting;
  final int? callerPid;
  final Map<String, Object?>? launchTarget;

  const HostDerivedSpawnEvent({
    required this.process,
    required this.pid,
    required this.domainId,
    required this.reusedExisting,
    this.callerPid,
    this.launchTarget,
  });
}

/// Pure host-to-compositor event pushed from kernel RPCs / `/srv` bus to a guest PID.
class HostProcessEvent {
  final int pid;
  final String eventName;
  final Map<String, Object?> payload;

  const HostProcessEvent({
    required this.pid,
    required this.eventName,
    required this.payload,
  });
}

/// Unidirectional `/srv` service-bus lifecycle directive emitted by the kernel
/// and consumed by the compositor / headless worker pool.
class HostServiceDirectiveEvent {
  final String kind; // 'ensure_provider_unit' | 'terminate_idle_worker'
  final String? requestId;
  final String? contract;
  final String? appId;
  final String? sourceSpaceHex;
  final String? unitId;
  final String? unitKind; // 'surface' | 'service' | 'oneshot'
  final String? targetSpaceHex;
  final int? callerPid;
  final bool callerIsGui;
  final int? workerPid;
  final String? reason;

  const HostServiceDirectiveEvent({
    required this.kind,
    this.requestId,
    this.contract,
    this.appId,
    this.sourceSpaceHex,
    this.unitId,
    this.unitKind,
    this.targetSpaceHex,
    this.callerPid,
    this.callerIsGui = false,
    this.workerPid,
    this.reason,
  });
}

/// Pure host-to-compositor boundary Space summary for `spaces@1:read`.
class HostSpaceSummary {
  final String spaceHex;
  final String name;
  final String role;
  final bool canWrite;
  final bool isPersonal;
  final int memberCount;
  final String syncState;

  const HostSpaceSummary({
    required this.spaceHex,
    required this.name,
    required this.role,
    required this.canWrite,
    required this.isPersonal,
    required this.memberCount,
    required this.syncState,
  });

  Map<String, Object?> toWireMap() => <String, Object?>{
    'spaceHex': spaceHex,
    'name': name,
    'role': role,
    'canWrite': canWrite,
    'isPersonal': isPersonal,
    'memberCount': memberCount,
    'syncState': syncState,
  };
}

/// Strict unidirectional host-to-compositor boundary injected by `app_root/`.
///
/// `compositor/` depends ONLY on this abstract contract and never imports
/// `rust/` FRB bindings or `host/` UI widgets directly.
abstract interface class TrustedHostGateway {
  Map<String, String> get currentTokens;
  Map<String, Object?> get currentEnv;
  bool get isDark;

  Stream<Map<String, Object?>> get hostUpdates;
  Stream<List<HostSpaceSummary>> get spacesUpdates;
  Stream<int> get packagesChanged;
  Stream<bool> get hostModalActiveStream;
  Stream<void> get sessionLockedStream;
  Stream<Map<String, Object?>> get kernelWmEvents;
  Stream<HostDerivedSpawnEvent> get derivedChildSpawns;
  Stream<HostProcessEvent> get processEvents;
  Stream<HostServiceDirectiveEvent> get serviceDirectives;

  Future<Uint8List> readSysAsset(String path);

  Future<HostLaunchedProcess> spawnWorkbench({required bool safeMode});

  Future<HostLaunchedProcess> spawnServiceUnit({
    required String appId,
    String? sourceSpaceHex,
    required String unitId,
    String? targetSpaceHex,
  });

  Future<void> reportProviderLaunchError({
    required String requestId,
    required String errorCode,
    required String message,
  });

  Future<Map<String, Object?>> sessionSnapshot({required int workbenchPid});

  Future<HostLaunchedInstanceResult> spawnInstanceInDomain({
    required int workbenchPid,
    required String appId,
    String? domainHex,
    String? sourceSpaceHex,
  });

  Future<List<int>> closeInstance({
    required int workbenchPid,
    required String instanceId,
  });

  Future<List<int>> reportSurfaceCrashed({
    required int pid,
    required String reason,
  });

  Future<List<HostSpaceSummary>> listSpacesForPid({required int pid});

  Future<List<Map<String, Object?>>> listInstalledInDomain({
    required int workbenchPid,
    required String domainHex,
  });

  Future<List<int>> killProcess({required int pid});

  Future<Object?> dispatchKernelRpc({
    required int pid,
    required String method,
    required Map<String, dynamic> params,
    String? connectionId,
  });

  void notifyFocusedPid(int? pid);

  HostHttpTargetPolicy httpTargetPolicyForPid(int pid);

  ({String errorCode, String errorMessage}) encodeError(Object error);
}
