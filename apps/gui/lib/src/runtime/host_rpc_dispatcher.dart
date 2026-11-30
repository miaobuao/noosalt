import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import '../bridge/gateway.dart' show HostAssetInfoDto, HostAssetMediaKindDto;
import '../bridge/web_shell_service.dart';
import '../rust/api/dto.dart';
import '../state/workspace_controller.dart';
import '../ui/localized_text.dart';
import '../ui/screens/app_modals.dart';
import '../ui/screens/file_import.dart';
import '../ui/theme/design_tokens.dart';
import 'host_http_proxy.dart';

part 'host_rpc_dispatcher_wire.dart';
part 'host_rpc_dispatcher_vfs.dart';
part 'host_rpc_dispatcher_srv.dart';
part 'host_rpc_dispatcher_permissions.dart';
part 'host_rpc_dispatcher_io_portals.dart';

const String capWm = 'srv:connect:kernel.wm@1';
const String capPkgRead = 'srv:connect:kernel.pkg.read@1';
const String capPkgManage = 'srv:connect:kernel.pkg.manage@1';
const String capIntentOpen = 'srv:connect:kernel.portal.open@1';
const String capIntentSaveAs = 'srv:connect:kernel.portal.save_as@1';
const String capIntentPickFiles = 'srv:connect:kernel.portal.pick@1';
const String capIntentSecuritySpaceLifecycle =
    'srv:connect:kernel.portal.security.space@1';
const String capIntentSecurityAccountAndDevice =
    'srv:connect:kernel.portal.security.account@1';
const String capShellExec = 'io:shell';
const String capNetHttpPrefix = 'io:http:';
const String capNetHttpAny = 'io:http:*';
const String capSpacesRead = 'srv:connect:kernel.spaces.read@1';
const String capHostPreferencesRead = 'srv:connect:kernel.host.prefs.read@1';
const String capHostPreferencesWrite = 'srv:connect:kernel.host.prefs.write@1';
const String capHostAssetRead = 'srv:connect:kernel.host.assets.read@1';
const String capHostAssetWrite = 'srv:connect:kernel.host.assets.write@1';
const String capHostNodeRead = 'srv:connect:kernel.host.node@1';
const String capHostStorageManage = 'srv:connect:kernel.host.storage@1';
const String capDomainReadAppChildren =
    'srv:connect:kernel.domains.children.read@1';
const String capDomainReadCurrentSpace = 'srv:connect:kernel.domains.read@1';
const String capDomainReadAllSpaces = 'srv:connect:kernel.domains.all.read@1';
const String capDomainManageAppChildren =
    'srv:connect:kernel.domains.children.manage@1';
const String capDomainManageSpaceGovernance =
    'srv:connect:kernel.domains.governance@1';
const String capVfsMountCurrentMembersRo = 'vfs:mount:current_space:members:ro';
const String capVfsMountCurrentMembersRw = 'vfs:mount:current_space:members:rw';
const String capVfsMountAllMembersRo = 'vfs:mount:all_spaces:members:ro';
const String capVfsMountAllMembersRw = 'vfs:mount:all_spaces:members:rw';

class HostRpcException implements Exception {
  final ClientErrorCodeDto code;
  final String message;

  const HostRpcException(this.code, this.message);

  @override
  String toString() => '${clientErrorCodeWire(code)}: $message';
}

sealed class LaunchDescriptor {
  const LaunchDescriptor();
}

final class LaunchNone extends LaunchDescriptor {
  const LaunchNone();
}

final class LaunchNativeUrl extends LaunchDescriptor {
  final String launchUrl;

  const LaunchNativeUrl(this.launchUrl);
}

final class LaunchWebAttach extends LaunchDescriptor {
  final String attachNonce;

  const LaunchWebAttach(this.attachNonce);
}

class _ChildProcessEntry {
  final LaunchedProcessDto process;
  final OpenTargetDto? initialTarget;
  final String? domainHex;

  const _ChildProcessEntry(
    this.process, {
    this.initialTarget,
    this.domainHex,
  });

  _ChildProcessEntry withProcess(LaunchedProcessDto next) => _ChildProcessEntry(
    next,
    initialTarget: initialTarget,
    domainHex: domainHex,
  );
}

sealed class _ActiveFocusState {
  const _ActiveFocusState();
}

final class _NoActiveFocus extends _ActiveFocusState {
  const _NoActiveFocus();
}

final class _DesktopFocus extends _ActiveFocusState {
  final BigInt pid;

  const _DesktopFocus(this.pid);
}

final class _ChildPendingFocus extends _ActiveFocusState {
  final BigInt pid;

  const _ChildPendingFocus(this.pid);
}

final class _ChildWindowFocus extends _ActiveFocusState {
  final ActiveWindowInfo info;

  const _ChildWindowFocus(this.info);
}

class ActiveWindowInfo {
  final BigInt pid;
  final String title;
  final String? subtitle;

  const ActiveWindowInfo({
    required this.pid,
    required this.title,
    this.subtitle,
  });

  @override
  bool operator ==(Object other) {
    return other is ActiveWindowInfo &&
        other.pid == pid &&
        other.title == title &&
        other.subtitle == subtitle;
  }

  @override
  int get hashCode => Object.hash(pid, title, subtitle);
}

abstract interface class HostUiDelegate {
  Future<PackageApprovalResult?> showPackageApproval(
    PackageSummaryDto summary, {
    required bool isUpdate,
  });

  Future<OpenWithChoiceResult?> showOpenWithChooser(
    OpenResolutionDto resolution,
  );

  Future<SaveAsResult?> showSaveAs({String? suggestedName});

  Future<CapabilityGrantResult?> showCapabilityGrant({
    required String appName,
    required PermissionTargetDto target,
    PickedHandleDto? handle,
    String? reason,
    List<CapabilityProviderCandidate> providerCandidates = const [],
  });

  Future<bool> confirmHostPermissionChange({
    required String appName,
    required PermissionTargetDto target,
    PickedHandleDto? handle,
    required PermissionDecisionDto decision,
    SpaceBindingDto? spaceBinding,
  });

  Future<PortalPickResult?> pickPortalHandles({
    required String appName,
    required String kind,
    required bool writable,
    required bool persistent,
    required bool multiple,
    String? source,
    String? initialSpaceHex,
  });

  Future<TrustedInviteResult?> showTrustedInvite({
    required String spaceName,
    required GrantableRoleDto requestedRole,
    required InviteAudienceSpec audience,
    required BigInt? expiresAtUnixSecs,
    required Future<CreatedInvitation> Function(
      GrantableRoleDto role,
      InviteAudienceSpec audience,
      BigInt? expiresAtUnixSecs,
    )
    onConfirm,
  });

  Future<bool> confirmRevokeGrant({
    required String spaceName,
    required String grantIdHex,
  });

  Future<bool> confirmSetMemberRole({
    required String spaceName,
    required String memberLabel,
    required GrantableRoleDto role,
  });

  Future<bool> confirmRemoveMember({
    required String spaceName,
    required String memberLabel,
  });

  Future<bool> confirmTransferOwnership({
    required String spaceName,
    required String memberLabel,
  });

  Future<void> openSecurityAction(String action, {String? spaceHex});
}

abstract interface class HostProcessTransportDelegate {
  Future<LaunchDescriptor> onChildSpawned(
    LaunchedProcessDto process, {
    OpenTargetDto? initialTarget,
    BigInt? callerPid,
  });

  Future<void> onProcessKilled(BigInt pid);

  void pushEvent(BigInt pid, String eventName, Map<String, Object?> payload);
}

const Object _unhandledRpcSentinel = Object();

class HostRpcDispatcher {
  final WorkspaceController controller;
  final BigInt nodeId;
  SpaceSummaryDto? _space;
  final HostUiDelegate uiDelegate;
  final HostProcessTransportDelegate transportDelegate;
  final bool useWebShell;
  final void Function()? onDesktopKilled;
  final void Function(List<VfsMountDto> mounts)? onRootMountsChanged;
  final void Function(ActiveWindowInfo? activeWindow)? onActiveWindowChanged;

  final WebShellService _webShell = WebShellService();
  final HostHttpStreamClient _httpStreams = HostHttpStreamClient();
  LaunchedProcessDto? _desktopProc;
  final Map<BigInt, _ChildProcessEntry> _children = {};
  final Map<(BigInt, String), String> _kernelSrvConns = {};
  _ActiveFocusState _focus = const _NoActiveFocus();
  Map<String, String> _tokens = const {};
  Map<String, Object?> _env = const {};
  bool _isDark = false;
  bool _disposed = false;

  HostRpcDispatcher({
    required this.controller,
    required this.nodeId,
    SpaceSummaryDto? space,
    required this.uiDelegate,
    required this.transportDelegate,
    required this.useWebShell,
    this.onDesktopKilled,
    this.onRootMountsChanged,
    this.onActiveWindowChanged,
  }) : _space = space; // ignore: prefer_initializing_formals

  SpaceSummaryDto? get space => _space;
  LaunchedProcessDto? get desktopProc => _desktopProc;
  BigInt? get activeWindowPid => switch (_focus) {
    _NoActiveFocus() => null,
    _DesktopFocus(:final pid) => pid,
    _ChildPendingFocus(:final pid) => pid,
    _ChildWindowFocus(:final info) => info.pid,
  };
  ActiveWindowInfo? get activeWindowInfo => switch (_focus) {
    _ChildWindowFocus(:final info) => info,
    _ => null,
  };
  Map<String, String> get tokens => _tokens;
  Map<String, Object?> get env => _env;
  bool get isDark => _isDark;

  void _setFocus(_ActiveFocusState next, {bool notify = true}) {
    final prevPid = activeWindowPid;
    final prevInfo = activeWindowInfo;
    _focus = next;
    final nextPid = activeWindowPid;
    final nextInfo = activeWindowInfo;
    final changed = prevPid != nextPid || prevInfo != nextInfo;
    if (notify && changed && !_disposed) {
      onActiveWindowChanged?.call(nextInfo);
    }
  }

  /// Request the active Desktop WM to pop its foreground Activity back stack.
  bool requestNavigateBack() {
    final desk = _desktopProc;
    if (_disposed || desk == null || activeWindowPid == null) {
      return false;
    }
    transportDelegate.pushEvent(desk.pid, 'wm-event', <String, Object?>{
      'payload': const <String, Object?>{'kind': 'navigate-back'},
    });
    return true;
  }

  LaunchedProcessDto? processForPid(BigInt pid) {
    if (_desktopProc?.pid == pid) return _desktopProc;
    return _children[pid]?.process;
  }

  List<BigInt> get allLivePids => <BigInt>[
    if (_desktopProc != null) _desktopProc!.pid,
    ..._children.keys,
  ];

  void registerDesktop(LaunchedProcessDto desktop) {
    _desktopProc = desktop;
    _children.clear();
    _setFocus(const _NoActiveFocus());
  }

  void registerChildProcess(
    LaunchedProcessDto proc, {
    OpenTargetDto? initialTarget,
    String? domainHex,
  }) {
    _children[proc.pid] = _ChildProcessEntry(
      proc,
      initialTarget: initialTarget,
      domainHex: domainHex,
    );
  }

  void unregisterChildProcess(BigInt pid) {
    _children.remove(pid);
    _kernelSrvConns.removeWhere((k, _) => k.$1 == pid);
    _webShell.invalidatePid(pid);
  }

  void syncFocusedPid(BigInt? pid) {
    if (pid == null) {
      _setFocus(const _NoActiveFocus(), notify: false);
    } else if (_desktopProc != null && pid == _desktopProc!.pid) {
      _setFocus(_DesktopFocus(pid), notify: false);
    } else {
      _setFocus(_ChildPendingFocus(pid), notify: false);
    }
  }

  void updateSpace(SpaceSummaryDto? space) {
    _space = space;
  }

  void updateDesignState({
    required Map<String, String> tokens,
    required Map<String, Object?> env,
    required bool isDark,
  }) {
    _tokens = tokens;
    _env = env;
    _isDark = isDark;
  }

  void broadcastSpaceChanged(int seq) {
    if (_disposed) return;
    for (final pid in allLivePids) {
      transportDelegate.pushEvent(pid, 'space-changed', <String, Object?>{
        'seq': seq,
      });
    }
  }

  Map<String, Object?> buildSessionMeta(
    LaunchedProcessDto proc, {
    OpenTargetDto? launchTarget,
  }) {
    final target = launchTarget ?? _children[proc.pid]?.initialTarget;
    final envWithPersonal = Map<String, Object?>.of(_env)
      ..['personalSpaceHex'] = proc.personalSpaceHex;
    return <String, Object?>{
      'abiVersion': 1,
      'pid': proc.pid.toInt(),
      'ppid': proc.ppid?.toInt(),
      'appId': proc.appId,
      'sourceSpaceHex': proc.sourceSpaceHex,
      'personalSpaceHex': proc.personalSpaceHex,
      'name': proc.name,
      'iconDataUrl': proc.iconDataUrl,
      'kind': _processKindWire(proc.kind),
      'mounts': mountsToList(proc.mounts),
      'capabilities': proc.capabilities,
      if (target != null) 'launchTarget': openTargetToMap(target),
      'env': envWithPersonal,
      'tokens': _tokens,
    };
  }

  /// Window metadata + opaque launch descriptor ONLY.
  /// NEVER exposes child `entryHtml` or `appFiles`.
  Map<String, Object?> buildSafeLaunchedProcessMap(
    LaunchedProcessDto p,
    LaunchDescriptor descriptor,
  ) => <String, Object?>{
    'pid': p.pid.toInt(),
    'ppid': p.ppid?.toInt(),
    'kind': _processKindWire(p.kind),
    'appId': p.appId,
    'sourceSpaceHex': p.sourceSpaceHex,
    'personalSpaceHex': p.personalSpaceHex,
    'name': p.name,
    'iconDataUrl': p.iconDataUrl,
    'uiKit': p.uiKit,
    'launchType': _launchTypeWire(p.launchType),
    'treeHashHex': p.treeHashHex,
    'entryPath': p.entryPath,
    'mounts': mountsToList(p.mounts),
    'capabilities': p.capabilities,
    'httpHosts': p.httpHosts,
    if (descriptor case LaunchNativeUrl(:final launchUrl))
      'launchUrl': launchUrl,
    if (descriptor case LaunchWebAttach(:final attachNonce))
      'attachNonce': attachNonce,
  };

  ({String errorCode, String errorMessage}) encodeRpcError(Object err) {
    if (err is ClientErrorDto) {
      return (
        errorCode: clientErrorCodeWire(err.code),
        errorMessage: err.message,
      );
    }
    if (err is HostRpcException) {
      return (
        errorCode: clientErrorCodeWire(err.code),
        errorMessage: err.message,
      );
    }
    if (err is WebShellRpcException) {
      return (
        errorCode: clientErrorCodeWire(err.code),
        errorMessage: err.message,
      );
    }
    if (err is ArgumentError) {
      return (
        errorCode: 'InvalidInput',
        errorMessage: err.message?.toString() ?? err.toString(),
      );
    }
    return (errorCode: 'Internal', errorMessage: err.toString());
  }

  Future<void> dispose() async {
    _disposed = true;
    _webShell.disposeAll();
    _httpStreams.disposeAll();
    final pidsToTeardown = List<BigInt>.of(allLivePids);
    _children.clear();
    _kernelSrvConns.clear();
    _focus = const _NoActiveFocus();
    _desktopProc = null;
    for (final pid in pidsToTeardown) {
      try {
        await transportDelegate.onProcessKilled(pid);
      } catch (_) {}
    }
  }

  Future<void> _handleKilledPids(List<BigInt> killedPids) async {
    var desktopKilled = false;
    for (final k in killedPids) {
      _children.remove(k);
      _kernelSrvConns.removeWhere((key, _) => key.$1 == k);
      _webShell.invalidatePid(k);
      _httpStreams.abortAllForPid(k);
      if (activeWindowPid == k) {
        _setFocus(const _NoActiveFocus());
      }
      if (_desktopProc?.pid == k) {
        desktopKilled = true;
      }
      try {
        await transportDelegate.onProcessKilled(k);
      } catch (_) {}
    }
    if (desktopKilled && !_disposed) {
      _desktopProc = null;
      onDesktopKilled?.call();
    }
  }

  void dispatchServiceEvent(ServiceEventDto ev) {
    if (_disposed) return;
    if (processForPid(ev.pid) == null) return;
    Object? data;
    try {
      data = jsonDecode(ev.eventJson);
    } catch (_) {
      data = <String, Object?>{};
    }
    transportDelegate.pushEvent(ev.pid, 'srv-event', <String, Object?>{
      'connectionId': ev.connectionId,
      'serviceId': ev.serviceId,
      'data': data,
      if (ev.binaryPayload != null)
        'payloadBase64': base64Encode(ev.binaryPayload!),
    });
  }

  /// Dispatch an authenticated RPC directly on behalf of [callerPid] across
  /// the four orthogonal pipelines (`vfs.*`, `srv.*`, `permissions.*`, `io + portals`).
  Future<Object?> dispatch(
    BigInt callerPid,
    String method,
    Map<String, dynamic> params, {
    String? connectionId,
  }) async {
    if (_disposed) {
      throw const HostRpcException(
        ClientErrorCodeDto.sessionInvalidated,
        'host session disposed',
      );
    }

    final desk = _desktopProc;
    final targetApp = processForPid(callerPid);
    if (desk == null || targetApp == null) {
      throw const HostRpcException(
        ClientErrorCodeDto.permissionDenied,
        'permission denied: unknown process',
      );
    }
    final pid = targetApp.pid;

    final trimmedConnId = connectionId?.trim();
    if (trimmedConnId != null &&
        trimmedConnId.isNotEmpty &&
        !_isSrvControlMethod(method)) {
      return _dispatchConnectedSrvCall(pid, trimmedConnId, method, params);
    }

    if (method.startsWith('vfs.')) {
      final result = await _dispatchVfs(pid, method, params);
      if (!identical(result, _unhandledRpcSentinel)) return result;
    } else if (method.startsWith('permissions.')) {
      final result = await _dispatchPermissions(
        pid: pid,
        desk: desk,
        targetApp: targetApp,
        method: method,
        params: params,
      );
      if (!identical(result, _unhandledRpcSentinel)) return result;
    } else if (method.startsWith('srv.') ||
        method == 'sys.connect' ||
        method == 'sys.disconnect' ||
        method.startsWith('pkg.') ||
        method.startsWith('bindings.') ||
        method.startsWith('media.') ||
        method.startsWith('members.')) {
      final result = await _dispatchSrv(
        pid: pid,
        desk: desk,
        targetApp: targetApp,
        method: method,
        params: params,
      );
      if (!identical(result, _unhandledRpcSentinel)) return result;
    } else {
      final result = await _dispatchIoAndPortals(
        callerPid: callerPid,
        pid: pid,
        desk: desk,
        targetApp: targetApp,
        method: method,
        params: params,
      );
      if (!identical(result, _unhandledRpcSentinel)) return result;
    }

    throw ArgumentError('unsupported RPC method: $method');
  }
}
