import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import '../bridge/web_shell_service.dart';
import '../rust/api/dto.dart';
import '../state/workspace_controller.dart';
import '../ui/localized_text.dart';
import '../ui/screens/app_modals.dart';
import '../ui/screens/file_import.dart';
import '../ui/theme/design_tokens.dart';
import 'host_http_proxy.dart';

const String capWm = 'sys:wm';
const String capPkgRead = 'sys:pkg:read';
const String capPkgManage = 'sys:pkg:manage';
const String capIntentOpen = 'intent:open';
const String capIntentSaveAs = 'intent:save_as';
const String capIntentPickFiles = 'intent:pick_files';
const String capIntentSetHostAssetPrefix = 'intent:set_host_asset:';
const String capIntentSecuritySpaceLifecycle =
    'intent:security:space_lifecycle';
const String capIntentSecurityAccountAndDevice =
    'intent:security:account_and_device';
const String capShellExec = 'io:shell';
const String capNetHttp = 'io:http';
const String capSpacesRead = 'sys:spaces:read';
const String capHostPreferencesRead = 'sys:host:prefs_read';
const String capHostPreferencesWrite = 'sys:host:prefs_write';
const String capHostAssetRead = 'sys:host:asset_read';
const String capHostAssetWrite = 'sys:host:asset_write';
const String capHostNodeRead = 'sys:host:node_read';
const String capDomainReadAppChildren = 'domain:read:app_children';
const String capDomainReadCurrentSpace = 'domain:read:current_space';
const String capDomainReadAllSpaces = 'domain:read:all_spaces';
const String capDomainManageAppChildren = 'domain:manage:app_children';
const String capDomainManageSpaceGovernance = 'domain:manage:space_governance';
const String capVfsMountHomeEtcMembersRo = 'vfs:mount:home_space:etc_members:ro';
const String capVfsMountHomeEtcMembersRw = 'vfs:mount:home_space:etc_members:rw';
const String capVfsMountCurrentEtcMembersRo =
    'vfs:mount:current_space:etc_members:ro';
const String capVfsMountAllEtcMembersRo = 'vfs:mount:all_spaces:etc_members:ro';
const String capVfsMountAllEtcMembersRw = 'vfs:mount:all_spaces:etc_members:rw';
const String capVfsMountHomeAliasesRo =
    'vfs:mount:home_space:etc_member_aliases:ro';
const String capVfsMountHomeAliasesRw =
    'vfs:mount:home_space:etc_member_aliases:rw';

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

  Future<AppMountSpecDto?> showDynamicMountGrant({
    required String appName,
    required String mountPoint,
    required String spaceSubpath,
    required bool writable,
  });

  Future<List<ImportedFilePayload>> pickFiles();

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
  });

  Future<HttpHostApprovalResult?> showHttpHostApproval({
    required String appName,
    required String scheme,
    required String host,
    required int port,
  });

  Future<bool> showSetHostAssetConfirm({
    required String appName,
    required HostAssetSourceInfoDto source,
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
    LaunchedProcessDto launched, {
    OpenTargetDto? initialTarget,
    BigInt? callerPid,
  });

  Future<void> onProcessKilled(BigInt pid);

  void pushEvent(BigInt pid, String eventName, Map<String, Object?> payload);
}

class HostRpcDispatcher {
  final WorkspaceController controller;
  final BigInt nodeId;
  SpaceSummaryDto? _space;
  final HostUiDelegate uiDelegate;
  final HostProcessTransportDelegate transportDelegate;
  final bool useWebShell;
  final void Function()? onDesktopKilled;
  final Future<
    ({
      String spaceHex,
      String mountPoint,
      String spaceSubpath,
      bool writable,
    })?
  >
  Function({
    required String appName,
    required String spaceHex,
    required String mountPoint,
    required String spaceSubpath,
    required bool writable,
  })?
  onRequestSpaceMount;
  final void Function(List<VfsMountDto> mounts)? onRootMountsChanged;
  final void Function(ActiveWindowInfo? activeWindow)? onActiveWindowChanged;

  final WebShellService _webShell = WebShellService();
  final HostHttpStreamClient _httpStreams = HostHttpStreamClient();
  LaunchedProcessDto? _desktopProc;
  final Map<BigInt, _ChildProcessEntry> _children = {};
  _ActiveFocusState _focus = const _NoActiveFocus();
  Map<String, String> _tokens = const {};
  Map<String, Object?> _env = const {};
  bool _isDark = false;
  String? _lastHostUpdateJson;
  bool _disposed = false;

  HostRpcDispatcher({
    required this.controller,
    required this.nodeId,
    SpaceSummaryDto? space,
    required this.uiDelegate,
    required this.transportDelegate,
    required this.useWebShell,
    this.onDesktopKilled,
    this.onRequestSpaceMount,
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
  bool get isDisposed => _disposed;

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

  OpenTargetDto? initialTargetForPid(BigInt pid) =>
      _children[pid]?.initialTarget;

  List<BigInt> get allLivePids => <BigInt>[
    if (_desktopProc != null) _desktopProc!.pid,
    ..._children.keys,
  ];

  void registerDesktop(LaunchedProcessDto desktop) {
    _desktopProc = desktop;
    _children.clear();
    _setFocus(const _NoActiveFocus());
    _lastHostUpdateJson = null;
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

  /// Apply an updated root mount table (triggered by trusted Host UI or RPC),
  /// invalidating any cached WebShell instance so shell commands re-bind fresh
  /// Plan 9 mounts and pushing `host-update` to the running process.
  void applyRootMounts(List<VfsMountDto> updated) {
    final desk = _desktopProc;
    if (desk == null || _disposed) return;
    _desktopProc = _withUpdatedMounts(desk, updated);
    _webShell.invalidatePid(desk.pid);
    final mountsWire = mountsToList(updated);
    transportDelegate.pushEvent(desk.pid, 'host-update', <String, Object?>{
      'meta': <String, Object?>{'mounts': mountsWire},
    });
    onRootMountsChanged?.call(updated);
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

  void broadcastHostUpdate({bool force = false}) {
    if (_disposed) return;
    final meta = <String, Object?>{'env': _env, 'tokens': _tokens};
    final serialized = jsonEncode(meta);
    if (!force && serialized == _lastHostUpdateJson) {
      return;
    }
    _lastHostUpdateJson = serialized;
    for (final pid in allLivePids) {
      transportDelegate.pushEvent(pid, 'host-update', <String, Object?>{
        'meta': meta,
      });
    }
  }

  void broadcastSpaceChanged(int seq) {
    if (_disposed) return;
    for (final pid in allLivePids) {
      transportDelegate.pushEvent(pid, 'space-changed', <String, Object?>{
        'seq': seq,
      });
    }
  }

  void broadcastPackagesChanged(int seq) {
    if (_disposed) return;
    for (final pid in allLivePids) {
      transportDelegate.pushEvent(pid, 'packages-changed', <String, Object?>{
        'seq': seq,
      });
    }
  }

  Map<String, Object?> buildSessionMeta(
    LaunchedProcessDto proc, {
    OpenTargetDto? launchTarget,
  }) {
    final target = launchTarget ?? _children[proc.pid]?.initialTarget;
    return <String, Object?>{
      'abiVersion': 1,
      'pid': proc.pid.toInt(),
      'ppid': proc.ppid?.toInt(),
      'appId': proc.appId,
      'sourceSpaceHex': proc.sourceSpaceHex,
      'name': proc.name,
      'iconDataUrl': proc.iconDataUrl,
      'kind': _processKindWire(proc.kind),
      'builtIn': proc.builtIn,
      'mounts': mountsToList(proc.mounts),
      'capabilities': proc.capabilities,
      if (target != null) 'launchTarget': openTargetToMap(target),
      'env': _env,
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
    'name': p.name,
    'iconDataUrl': p.iconDataUrl,
    'scope': _domainKindWire(p.scope),
    'uiKit': p.uiKit,
    'launchType': _launchTypeWire(p.launchType),
    'builtIn': p.builtIn,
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
    _focus = const _NoActiveFocus();
    _desktopProc = null;
    for (final pid in pidsToTeardown) {
      try {
        await transportDelegate.onProcessKilled(pid);
      } catch (_) {}
    }
  }

  String? _optionalTrimmedString(Object? raw) {
    final s = raw?.toString().trim();
    return (s == null || s.isEmpty) ? null : s;
  }

  String _requireNonEmptyString(Map<String, dynamic> params, String key) {
    final value = _optionalTrimmedString(params[key]);
    if (value == null) {
      throw ArgumentError('$key is required');
    }
    return value;
  }

  BigInt? _parseOptionalBigInt(Object? raw) {
    if (raw is BigInt) return raw;
    if (raw is int) return BigInt.from(raw);
    if (raw is num) return BigInt.from(raw.toInt());
    if (raw is String) return BigInt.tryParse(raw);
    return null;
  }

  BigInt? _parseOptionalNonNegativeBigInt(Object? raw, String key) {
    if (raw == null) return null;
    final BigInt? parsed;
    if (raw is BigInt) {
      parsed = raw;
    } else if (raw is int) {
      parsed = BigInt.from(raw);
    } else if (raw is num) {
      if (!raw.isFinite || raw != raw.truncateToDouble()) {
        throw HostRpcException(
          ClientErrorCodeDto.invalidInput,
          '$key must be a non-negative integer',
        );
      }
      parsed = BigInt.from(raw.toInt());
    } else if (raw is String) {
      parsed = BigInt.tryParse(raw.trim());
    } else {
      parsed = null;
    }
    if (parsed == null || parsed < BigInt.zero) {
      throw HostRpcException(
        ClientErrorCodeDto.invalidInput,
        '$key must be a non-negative integer',
      );
    }
    return parsed;
  }

  Uint8List _extractStreamingChunkParam(Map<String, dynamic> params) {
    if (params.containsKey('base64') && params['base64'] != null) {
      throw const HostRpcException(
        ClientErrorCodeDto.invalidInput,
        'base64 chunks are not supported; use raw binary framing',
      );
    }
    final raw = params['data'] ?? params['bytes'];
    if (raw == null) return Uint8List(0);
    if (raw is Uint8List) return raw;
    if (raw is List<int>) return Uint8List.fromList(raw);
    if (raw is List) {
      return Uint8List.fromList(raw.map((e) => (e as num).toInt()).toList());
    }
    throw const HostRpcException(
      ClientErrorCodeDto.invalidInput,
      'chunk data must be binary bytes',
    );
  }

  Uint8List _extractBytesParam(
    Map<String, dynamic> params, {
    String primaryKey = 'bytes',
  }) {
    final primary =
        params[primaryKey] ?? (primaryKey == 'bytes' ? params['data'] : null);
    if (primary is Uint8List) return primary;
    if (primary is List<int>) return Uint8List.fromList(primary);
    if (primary is List) {
      return Uint8List.fromList(primary.map((e) => (e as num).toInt()).toList());
    }
    if (params.containsKey('base64') && params['base64'] != null) {
      return Uint8List.fromList(base64Decode(params['base64'].toString()));
    }
    if (params.containsKey('text') && params['text'] != null) {
      return Uint8List.fromList(utf8.encode(params['text'].toString()));
    }
    return Uint8List(0);
  }

  Map<String, Object?> _finishSaveAsTarget(
    BigInt desktopPid,
    BigInt callerPid,
    OpenTargetDto target,
  ) {
    final targetWire = openTargetToMap(target);
    if (callerPid != desktopPid) {
      transportDelegate.pushEvent(desktopPid, 'wm-event', <String, Object?>{
        'payload': <String, Object?>{
          'kind': 'target-updated',
          'pid': callerPid.toInt(),
          'target': targetWire,
        },
      });
    }
    return targetWire;
  }

  String _launchTypeWire(LaunchTypeDto m) => switch (m) {
    LaunchTypeDto.singleton => 'singleton',
    LaunchTypeDto.specified => 'specified',
    LaunchTypeDto.multiton => 'multiton',
  };

  String _domainKindWire(DomainKindDto k) => switch (k) {
    DomainKindDto.space => 'space',
    DomainKindDto.home => 'home',
  };

  String _processKindWire(ProcessKindDto k) => switch (k) {
    ProcessKindDto.gui => 'Gui',
    ProcessKindDto.service => 'Service',
  };

  String _installStatusWire(PackageInstallStatusDto s) => switch (s) {
    PackageInstallStatusDto.builtIn => 'BuiltIn',
    PackageInstallStatusDto.notInstalled => 'NotInstalled',
    PackageInstallStatusDto.installed => 'Installed',
    PackageInstallStatusDto.updateAvailable => 'UpdateAvailable',
  };

  String _bindingScopeWire(BindingScopeDto s) => switch (s) {
    BindingScopeDto.global => 'Global',
    BindingScopeDto.space => 'Space',
  };

  String _bindingMatchKindWire(BindingMatchKindDto k) => switch (k) {
    BindingMatchKindDto.contract => 'Contract',
    BindingMatchKindDto.extension_ => 'Extension',
    BindingMatchKindDto.mimeExact => 'MimeExact',
    BindingMatchKindDto.mimeFamily => 'MimeFamily',
  };

  String _unitKindWire(UnitKindDto k) => switch (k) {
    UnitKindDto.surface => 'Surface',
    UnitKindDto.service => 'Service',
    UnitKindDto.oneshot => 'Oneshot',
  };

  String _unitActivationWire(UnitActivationDto a) => switch (a) {
    UnitActivationDto.manual => 'Manual',
    UnitActivationDto.onDemand => 'OnDemand',
  };

  BindingScopeDto _parseBindingScope(String raw) => switch (raw) {
    'Global' => BindingScopeDto.global,
    'Space' => BindingScopeDto.space,
    _ => throw ArgumentError('invalid binding scope: $raw'),
  };

  BindingMatchKindDto _parseBindingMatchKind(String raw) => switch (raw) {
    'Contract' => BindingMatchKindDto.contract,
    'Extension' => BindingMatchKindDto.extension_,
    'MimeExact' => BindingMatchKindDto.mimeExact,
    'MimeFamily' => BindingMatchKindDto.mimeFamily,
    _ => throw ArgumentError('invalid binding matchKind: $raw'),
  };

  String _vfsKindWire(VfsNodeKindDto k) => switch (k) {
    VfsNodeKindDto.file => 'File',
    VfsNodeKindDto.directory => 'Directory',
    VfsNodeKindDto.appendLog => 'AppendLog',
  };

  String _memberRoleWire(MemberRoleDto r) => switch (r) {
    MemberRoleDto.owner => 'Owner',
    MemberRoleDto.manager => 'Manager',
    MemberRoleDto.editor => 'Editor',
    MemberRoleDto.viewer => 'Viewer',
  };

  String _grantableRoleWire(GrantableRoleDto r) => switch (r) {
    GrantableRoleDto.manager => 'Manager',
    GrantableRoleDto.editor => 'Editor',
    GrantableRoleDto.viewer => 'Viewer',
  };

  String _grantLifecycleWire(GrantLifecycleDto l) => switch (l) {
    GrantLifecycleDto.active => 'active',
    GrantLifecycleDto.revoked => 'revoked',
    GrantLifecycleDto.exhausted => 'exhausted',
    GrantLifecycleDto.expired => 'expired',
  };

  GrantableRoleDto _parseInviteRole(String raw) => switch (raw) {
    'Manager' => GrantableRoleDto.manager,
    'Editor' => GrantableRoleDto.editor,
    'Viewer' => GrantableRoleDto.viewer,
    _ => throw ArgumentError('invalid invite role: $raw'),
  };

  int? _parseOptionalPositiveInt(Object? raw, String key) {
    if (raw == null) return null;
    final int? parsed;
    if (raw is int) {
      parsed = raw;
    } else if (raw is num) {
      if (!raw.isFinite || raw != raw.truncateToDouble()) {
        throw ArgumentError('$key must be a positive integer');
      }
      parsed = raw.toInt();
    } else if (raw is String) {
      parsed = int.tryParse(raw.trim());
    } else {
      parsed = null;
    }
    if (parsed == null || parsed <= 0) {
      throw ArgumentError('$key must be a positive integer');
    }
    return parsed;
  }

  GrantAudienceSpecDto _parseGrantAudience(Object? raw) {
    if (raw is! Map) {
      throw ArgumentError('audience is required');
    }
    final kind = raw['kind']?.toString();
    switch (kind) {
      case 'targeted':
        final targetUserHex = _optionalTrimmedString(raw['targetUserHex']);
        if (targetUserHex == null) {
          throw ArgumentError('targeted audience requires targetUserHex');
        }
        if (raw['maxUses'] != null) {
          throw ArgumentError('targeted audience cannot specify maxUses');
        }
        return GrantAudienceSpecDto(
          kind: GrantAudienceDto.targeted,
          targetUserHex: targetUserHex,
        );
      case 'open':
        if (_optionalTrimmedString(raw['targetUserHex']) != null) {
          throw ArgumentError('open audience cannot specify targetUserHex');
        }
        final maxUses = _parseOptionalPositiveInt(raw['maxUses'], 'maxUses');
        return GrantAudienceSpecDto(
          kind: GrantAudienceDto.open,
          maxUses: maxUses,
        );
      default:
        throw ArgumentError('invalid audience kind: $kind');
    }
  }

  Map<String, Object?> _webShellPtyStatusMap(
    WebShellPtyStatus status,
    Uint8List output, {
    int? ptyId,
  }) => switch (status) {
    WebShellPtyIdle() => <String, Object?>{
      'ptyId': ?ptyId,
      'status': 'Idle',
      'output': output,
    },
    WebShellPtyExited(:final exitCode) => <String, Object?>{
      'ptyId': ?ptyId,
      'status': 'Exited',
      'exitCode': exitCode,
      'output': output,
    },
  };

  Map<String, Object?> _nativeShellPtyStatusMap(
    ShellPtyStatusDto status,
    int? exitCode,
    Uint8List output, {
    int? ptyId,
  }) => switch (status) {
    ShellPtyStatusDto.idle => <String, Object?>{
      'ptyId': ?ptyId,
      'status': 'Idle',
      'output': output,
    },
    ShellPtyStatusDto.exited => <String, Object?>{
      'ptyId': ?ptyId,
      'status': 'Exited',
      'exitCode': exitCode ?? 0,
      'output': output,
    },
  };

  Map<String, Object?> _mountSpecToMap(AppMountSpecDto m) => {
    'mountPoint': m.mountPoint,
    'spaceSubpath': m.spaceSubpath,
    'writable': m.writable,
  };

  List<Map<String, Object?>> mountsToList(List<VfsMountDto> ms) => ms
      .map(
        (m) => <String, Object?>{
          'mountPoint': m.mountPoint,
          'writable': !m.readonly,
          'source': m.source,
        },
      )
      .toList();

  Map<String, Object?> _packageSummaryToMap(PackageSummaryDto p) => {
    'appId': p.appId,
    'sourceSpaceHex': p.sourceSpaceHex,
    'name': p.name,
    'version': p.version,
    'entry': p.entry,
    'description': p.description,
    'iconDataUrl': p.iconDataUrl,
    'scope': _domainKindWire(p.scope),
    'uiKit': p.uiKit,
    'launchType': _launchTypeWire(p.launchType),
    'builtIn': p.builtIn,
    'availability':
        p.availability == PackageAvailabilityDto.global ? 'Global' : 'SpaceScoped',
    'sourcePath': p.sourcePath,
    'installStatus': _installStatusWire(p.installStatus),
    'installedHashHex': p.installedHashHex,
    'sourceHashHex': p.sourceHashHex,
    'permissionSetHashHex': p.permissionSetHashHex,
    'httpHosts': p.httpHosts,
    'requestedMounts': p.requestedMounts.map(_mountSpecToMap).toList(),
    'approvedMounts': p.approvedMounts.map(_mountSpecToMap).toList(),
    'mountReasons': p.mountReasons,
    'requestedCapabilities': p.requestedCapabilities,
    'approvedCapabilities': p.approvedCapabilities,
    'capabilityReasons': p.capabilityReasons,
    'fileHandlers': p.fileHandlers
        .map(
          (h) => <String, Object?>{
            'id': h.id,
            'actions': h.actions,
            'mimeTypes': h.mimeTypes,
            'extensions': h.extensions,
          },
        )
        .toList(),
    'services': p.services
        .map(
          (s) => <String, Object?>{
            'id': s.id,
            'entry': s.entry,
            'triggers': s.triggers,
          },
        )
        .toList(),
    'provides': p.provides,
    'units': p.units
        .map(
          (u) => <String, Object?>{
            'id': u.id,
            'kind': _unitKindWire(u.kind),
            'activation': _unitActivationWire(u.activation),
            'launchType': _launchTypeWire(u.launchType),
            'exported': u.exported,
            'provides': u.provides,
          },
        )
        .toList(),
  };

  Map<String, Object?> openTargetToMap(OpenTargetDto t) => {
    'handleId': t.handleId,
    'path': t.path,
    'displayPath': t.displayPath,
    'name': t.name,
    'mime': t.mime,
    'action': t.action,
    'writable': t.writable,
  };

  Map<String, Object?> _processSummaryToMap(ProcessSummaryDto p) => {
    'pid': p.pid.toInt(),
    'ppid': p.ppid?.toInt(),
    'kind': _processKindWire(p.kind),
    'appId': p.appId,
    'sourceSpaceHex': p.sourceSpaceHex,
    'name': p.name,
    'spaceHex': p.spaceHex,
    'builtIn': p.builtIn,
    'activeTarget':
        p.activeTarget != null ? openTargetToMap(p.activeTarget!) : null,
  };

  Map<String, Object?> _logEventToMap(VfsLogEventDto ev) => <String, Object?>{
    'subkeyOwnerHex': ev.subkeyOwnerHex,
    'subkeyNonceHex': ev.subkeyNonceHex,
    'subkeyIdHex': ev.subkeyIdHex,
    'authorUserHex': ev.authorUserHex,
    'storageEpoch': ev.storageEpoch.toInt(),
    'latestCausalHeight': ev.latestCausalHeight.toInt(),
    'latestRecordHex': ev.latestRecordHex,
    'activeRecordHexes': ev.activeRecordHexes,
    if (ev.redacted)
      'redacted': true
    else ...<String, Object?>{
      'redacted': false,
      'body': ev.body ?? Uint8List(0),
    },
    'hasConflict': ev.hasConflict,
  };

  Map<String, Object?>? _memberAvatarToMap(MemberAvatarDto? avatar) {
    if (avatar == null) return null;
    return <String, Object?>{
      'digest': avatar.digest,
      'fileName': avatar.fileName,
      'mime': avatar.mime,
      'width': avatar.width,
      'height': avatar.height,
      'sizeBytes': avatar.sizeBytes.toInt(),
      'animated': avatar.animated,
    };
  }

  Map<String, Object?> _selfProfileToMap(SelfProfileDto profile) =>
      <String, Object?>{
        'defaultDisplayName': profile.defaultDisplayName,
        'defaultAvatar': _memberAvatarToMap(profile.defaultAvatar),
        'spaceDisplayName': profile.spaceDisplayName,
        'spaceAvatar': _memberAvatarToMap(profile.spaceAvatar),
        'hasSpaceNameOverride': profile.hasSpaceNameOverride,
        'hasSpaceAvatarOverride': profile.hasSpaceAvatarOverride,
      };

  Map<String, Object?> _safeRasterToMap(SafeRasterImageDto img) =>
      <String, Object?>{
        'bytes': img.bytes,
        'mime': img.mime,
        'digest': img.digest,
        'width': img.width,
        'height': img.height,
        'sizeBytes': img.sizeBytes.toInt(),
        'frames': img.frames,
        'animated': img.animated,
        'creatorUserHex': img.creatorUserHex,
      };

  SafeImageBoundsDto? _parseOptionalImageBounds(Object? raw) {
    if (raw == null) return null;
    if (raw is! Map) {
      throw ArgumentError('bounds must be an object');
    }
    final maxBytes =
        _parseOptionalNonNegativeBigInt(raw['maxBytes'], 'maxBytes') ??
        BigInt.from(512 * 1024);
    final maxWidth = _parseOptionalPositiveInt(raw['maxWidth'], 'maxWidth') ??
        512;
    final maxHeight =
        _parseOptionalPositiveInt(raw['maxHeight'], 'maxHeight') ?? 512;
    final maxFrames =
        _parseOptionalPositiveInt(raw['maxFrames'], 'maxFrames') ?? 120;
    final maxTotalPixels =
        _parseOptionalNonNegativeBigInt(
          raw['maxTotalPixels'],
          'maxTotalPixels',
        ) ??
        BigInt.from(32 * 1024 * 1024);
    return SafeImageBoundsDto(
      maxBytes: maxBytes,
      maxWidth: maxWidth,
      maxHeight: maxHeight,
      maxFrames: maxFrames,
      maxTotalPixels: maxTotalPixels,
    );
  }

  ProfileTextUpdateDto _parseProfileTextUpdate(Map<String, dynamic> params) {
    if (params['clearDisplayName'] == true) {
      return const ProfileTextUpdateDto(kind: ProfileTextUpdateKindDto.clear);
    }
    if (!params.containsKey('displayName')) {
      return const ProfileTextUpdateDto(kind: ProfileTextUpdateKindDto.keep);
    }
    final raw = params['displayName'];
    if (raw == null) {
      return const ProfileTextUpdateDto(kind: ProfileTextUpdateKindDto.clear);
    }
    final text = raw.toString().trim();
    if (text.isEmpty) {
      return const ProfileTextUpdateDto(kind: ProfileTextUpdateKindDto.clear);
    }
    return ProfileTextUpdateDto(
      kind: ProfileTextUpdateKindDto.set_,
      value: text,
    );
  }

  ProfileAvatarUpdateDto _parseProfileAvatarUpdate(
    Map<String, dynamic> params,
  ) {
    if (params['clearAvatar'] == true) {
      return const ProfileAvatarUpdateDto(
        kind: ProfileAvatarUpdateKindDto.clear,
      );
    }
    final hasRawBytes =
        params.containsKey('bytes') || params.containsKey('avatarBytes');
    if (!hasRawBytes) {
      return const ProfileAvatarUpdateDto(
        kind: ProfileAvatarUpdateKindDto.keep,
      );
    }
    final raw = params['bytes'] ?? params['avatarBytes'];
    if (raw == null) {
      return const ProfileAvatarUpdateDto(
        kind: ProfileAvatarUpdateKindDto.clear,
      );
    }
    final bytes = _extractBytesParam(
      params,
      primaryKey: params.containsKey('bytes') ? 'bytes' : 'avatarBytes',
    );
    if (bytes.isEmpty) {
      return const ProfileAvatarUpdateDto(
        kind: ProfileAvatarUpdateKindDto.clear,
      );
    }
    return ProfileAvatarUpdateDto(
      kind: ProfileAvatarUpdateKindDto.setBytes,
      bytes: bytes,
    );
  }

  SpaceSummaryDto _resolveGovernableSpace(
    BigInt pid,
    LaunchedProcessDto targetApp,
    String? requestedSpaceHex,
  ) {
    if (requestedSpaceHex == null && targetApp.scope != DomainKindDto.space) {
      throw const HostRpcException(
        ClientErrorCodeDto.permissionDenied,
        'home-scoped process must specify a collaborative target spaceHex',
      );
    }
    if (requestedSpaceHex != null &&
        !targetApp.capabilities.contains(capSpacesRead) &&
        !targetApp.capabilities.contains(capDomainReadAllSpaces)) {
      throw const HostRpcException(
        ClientErrorCodeDto.permissionDenied,
        'permission denied: $capSpacesRead required for explicit spaceHex',
      );
    }
    SpaceSummaryDto? space = requestedSpaceHex == null ? _space : null;
    final boundHex =
        requestedSpaceHex ??
        _children[pid]?.domainHex ??
        targetApp.sourceSpaceHex;
    if (boundHex != null && boundHex.isNotEmpty) {
      final lowerBound = boundHex.toLowerCase();
      for (final s in controller.spaces) {
        if (s.spaceHex.toLowerCase() == lowerBound) {
          space = s;
          break;
        }
      }
    }
    if (requestedSpaceHex == null) {
      space ??=
          controller.selectedSpace ??
          (controller.spaces.length == 1 ? controller.spaces.first : null);
    }
    if (space == null) {
      throw const HostRpcException(
        ClientErrorCodeDto.permissionDenied,
        'unknown target space for governance action',
      );
    }
    return space;
  }

  String _hostAssetMediaUrl(HostAssetInfoDto asset) =>
      '/_spacekernel/host-asset/${Uri.encodeComponent(asset.slot)}/${asset.revision.toInt()}';

  void _requireCapability(LaunchedProcessDto proc, String capability) {
    if (!proc.capabilities.contains(capability)) {
      throw HostRpcException(
        ClientErrorCodeDto.permissionDenied,
        'permission denied: $capability required',
      );
    }
  }

  void _requireAnyCapability(
    LaunchedProcessDto proc,
    List<String> capabilities,
  ) {
    if (!capabilities.any(proc.capabilities.contains)) {
      throw HostRpcException(
        ClientErrorCodeDto.permissionDenied,
        'permission denied: ${capabilities.first} required',
      );
    }
  }

  void _requireDesktopWm(BigInt callerPid, LaunchedProcessDto callerApp) {
    if (_desktopProc == null ||
        callerPid != _desktopProc!.pid ||
        !callerApp.capabilities.contains(capWm)) {
      throw const HostRpcException(
        ClientErrorCodeDto.permissionDenied,
        'permission denied: $capWm required',
      );
    }
  }

  String _requirePathParam(
    Map<String, dynamic> params, [
    String key = 'path',
  ]) {
    final raw = params[key]?.toString().trim() ?? '';
    if (raw.isEmpty) {
      throw HostRpcException(
        ClientErrorCodeDto.invalidInput,
        '$key is required',
      );
    }
    return raw;
  }

  LaunchedProcessDto _withUpdatedMounts(
    LaunchedProcessDto cur,
    List<VfsMountDto> mounts,
  ) => LaunchedProcessDto(
    pid: cur.pid,
    ppid: cur.ppid,
    kind: cur.kind,
    appId: cur.appId,
    sourceSpaceHex: cur.sourceSpaceHex,
    name: cur.name,
    iconDataUrl: cur.iconDataUrl,
    scope: cur.scope,
    uiKit: cur.uiKit,
    launchType: cur.launchType,
    builtIn: cur.builtIn,
    treeHashHex: cur.treeHashHex,
    entryPath: cur.entryPath,
    entryHtml: cur.entryHtml,
    appFiles: cur.appFiles,
    mounts: mounts,
    capabilities: cur.capabilities,
    httpHosts: cur.httpHosts,
  );

  Future<HostHttpTargetDecision> authorizeHttpTarget(
    BigInt pid,
    Uri uri, {
    bool isRedirect = false,
  }) async {
    final targetApp = processForPid(pid);
    if (targetApp == null) {
      return const HostHttpTargetDecision.deny('Process is no longer active');
    }
    return _authorizeHttpTarget(pid, targetApp, uri, isRedirect: isRedirect);
  }

  String _resolveAppLabel(Map<String, String> localizedName, String appId) {
    final localeTag = _env['locale']?.toString() ?? 'en';
    return resolveLocalizedTextTag(localizedName, localeTag, fallback: appId);
  }

  void _assertCanOpenHostModal(
    BigInt pid,
    BigInt deskPid, {
    required String actionDescription,
  }) {
    if (controller.rootModalDepth.value > 0) {
      throw const HostRpcException(
        ClientErrorCodeDto.permissionDenied,
        'permission denied: another host modal is already active',
      );
    }
    final focusedPid = activeWindowPid;
    if (pid != deskPid && (focusedPid == null || pid != focusedPid)) {
      throw HostRpcException(
        ClientErrorCodeDto.permissionDenied,
        'permission denied: background window cannot $actionDescription',
      );
    }
  }

  Future<HostHttpTargetDecision> _authorizeHttpTarget(
    BigInt pid,
    LaunchedProcessDto targetApp,
    Uri uri, {
    bool isRedirect = false,
  }) async {
    final port = effectiveHttpPort(uri);
    final decision = await controller.procCheckHttpTarget(
      pid: pid,
      scheme: uri.scheme.toLowerCase(),
      host: uri.host,
      port: port,
      nodeId: nodeId,
    );
    switch (decision.kind) {
      case HttpHostPolicyDecisionKindDto.allowed:
        return HostHttpTargetDecision.allow(
          allowExplicitLoopback: decision.isExplicitLoopback,
        );
      case HttpHostPolicyDecisionKindDto.denied:
        return HostHttpTargetDecision.deny(
          decision.reason ?? 'HTTP target denied by policy',
        );
      case HttpHostPolicyDecisionKindDto.requiresApproval:
        if (isRedirect) {
          return HostHttpTargetDecision.deny(
            'Refused redirect to unapproved target "${uri.host}:$port"',
          );
        }
        final deskPid = _desktopProc?.pid;
        final focusedPid = activeWindowPid;
        if (controller.rootModalDepth.value > 0 ||
            (deskPid != null &&
                pid != deskPid &&
                (focusedPid == null || pid != focusedPid))) {
          return const HostHttpTargetDecision.deny(
            'Denied HTTP approval prompt: caller is not foreground or another modal is active',
          );
        }
        final reqHost = decision.host ?? uri.host;
        final reqPort = decision.port ?? port;
        final reqScheme = decision.scheme ?? uri.scheme.toLowerCase();
        final choice = await uiDelegate.showHttpHostApproval(
          appName: _resolveAppLabel(targetApp.name, targetApp.appId),
          scheme: reqScheme,
          host: reqHost,
          port: reqPort,
        );
        if (choice == null) {
          return HostHttpTargetDecision.deny(
            'User denied HTTP access to $reqScheme://$reqHost:$reqPort',
          );
        }
        await controller.procApproveHttpHost(
          pid: pid,
          host: reqHost,
          port: reqPort,
          persist: choice.persist,
          nodeId: nodeId,
        );
        return HostHttpTargetDecision.allow(
          allowExplicitLoopback: isPrivateOrReservedHostLiteral(reqHost),
        );
    }
  }

  Future<void> _handleKilledPids(List<BigInt> killedPids) async {
    var desktopKilled = false;
    for (final k in killedPids) {
      _children.remove(k);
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

  WebShellVfsBridge _webShellVfsBridge(BigInt pid) {
    return WebShellVfsBridge(
      stat: (path) =>
          controller.vfsStat(pid, path, nodeId: nodeId, shellScoped: true),
      readdir: (path) =>
          controller.vfsReaddir(pid, path, nodeId: nodeId, shellScoped: true),
      read: (path) =>
          controller.vfsRead(pid, path, nodeId: nodeId, shellScoped: true),
      write: (path, data) => controller.vfsWrite(
        pid,
        path,
        data,
        nodeId: nodeId,
        shellScoped: true,
      ),
      mkdir: (path) =>
          controller.vfsMkdir(pid, path, nodeId: nodeId, shellScoped: true),
      mkdirWithPolicy: (path, policy) => controller.vfsMkdir(
        pid,
        path,
        writePolicy: policy,
        nodeId: nodeId,
        shellScoped: true,
      ),
      writeWithPolicy: (path, data, policy) => controller.vfsWriteWithPolicy(
        pid,
        path,
        data,
        policy,
        nodeId: nodeId,
        shellScoped: true,
      ),
      remove: (path) =>
          controller.vfsRemove(pid, path, nodeId: nodeId, shellScoped: true),
      rename: (from, to) => controller.vfsRename(
        pid,
        from,
        to,
        nodeId: nodeId,
        shellScoped: true,
      ),
    );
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

  /// Dispatch an authenticated RPC directly on behalf of [callerPid].
  /// Caller identity is bound to the per-process transport (never proxied).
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
    final desktopCanManageProcs = desk.capabilities.contains(capWm);

    final trimmedConnId = connectionId?.trim();
    if (trimmedConnId != null &&
        trimmedConnId.isNotEmpty &&
        method != 'sys.connect' &&
        method != 'sys.disconnect') {
      final forwardedParams = Map<String, dynamic>.from(params);
      Uint8List? binaryPayload;
      for (final key in const ['bytes', 'payload', 'data', 'input']) {
        if (forwardedParams.containsKey(key)) {
          final raw = forwardedParams[key];
          if (raw == null) {
            forwardedParams.remove(key);
            continue;
          }
          if (raw is Uint8List) {
            binaryPayload = raw;
            forwardedParams.remove(key);
            break;
          }
          if (raw is List<int>) {
            binaryPayload = Uint8List.fromList(raw);
            forwardedParams.remove(key);
            break;
          }
          if (raw is List) {
            final bytes = Uint8List(raw.length);
            for (var i = 0; i < raw.length; i++) {
              final e = raw[i];
              if (e is! int || e < 0 || e > 255) {
                throw ArgumentError(
                  'invalid binary byte array element at index $i',
                );
              }
              bytes[i] = e;
            }
            binaryPayload = bytes;
            forwardedParams.remove(key);
            break;
          }
        }
      }
      if (binaryPayload == null && forwardedParams['payload'] is Map) {
        final nested = Map<String, dynamic>.from(
          forwardedParams['payload'] as Map,
        );
        for (final key in const ['bytes', 'data', 'input']) {
          final raw = nested[key];
          if (raw is Uint8List) {
            binaryPayload = raw;
            nested.remove(key);
            break;
          }
        }
        if (binaryPayload != null) {
          if (nested.isEmpty) {
            forwardedParams.remove('payload');
          } else {
            forwardedParams['payload'] = nested;
          }
        }
      }
      final resp = await controller.srvCall(
        pid,
        trimmedConnId,
        method,
        jsonEncode(forwardedParams),
        binaryPayload: binaryPayload,
        nodeId: nodeId,
      );
      final decodedResult =
          resp.resultJson.trim().isEmpty ? null : jsonDecode(resp.resultJson);
      final binary = resp.binary;
      if (binary != null) {
        final out = decodedResult is Map
            ? Map<String, Object?>.from(decodedResult)
            : <String, Object?>{};
        out[binary.key] = binary.payload;
        return out;
      }
      return decodedResult;
    }

    switch (method) {
      case 'proc.spawn':
        _requireDesktopWm(callerPid, targetApp);
        final appId = params['appId']?.toString() ?? '';
        final sourceSpaceHex = _optionalTrimmedString(params['sourceSpaceHex']);
        final launched = await controller.procSpawnApp(
          desktopPid: desk.pid,
          appId: appId,
          sourceSpaceHex: sourceSpaceHex,
          nodeId: nodeId,
        );
        _children[launched.pid] = _ChildProcessEntry(launched);
        _setFocus(_ChildPendingFocus(launched.pid), notify: false);
        final descriptor = await transportDelegate.onChildSpawned(launched);
        return buildSafeLaunchedProcessMap(launched, descriptor);

      case 'proc.list':
        _requireDesktopWm(callerPid, targetApp);
        final list = await controller.procList(pid, nodeId: nodeId);
        return list.map(_processSummaryToMap).toList();

      case 'proc.kill':
        _requireDesktopWm(callerPid, targetApp);
        final killPid = _parseOptionalBigInt(params['pid']);
        if (killPid == null || killPid == desk.pid) {
          return const <int>[];
        }
        final killed = await controller.procKill(killPid, nodeId: nodeId);
        await _handleKilledPids(killed);
        return killed.map((k) => k.toInt()).toList();

      case 'wm.setActiveWindow':
        _requireDesktopWm(callerPid, targetApp);
        final rawPid = params['pid'];
        if (rawPid == null) {
          _setFocus(const _NoActiveFocus());
          return null;
        }
        final nextPid = _parseOptionalBigInt(rawPid);
        if (nextPid != null && nextPid == desk.pid) {
          _setFocus(_DesktopFocus(desk.pid));
        } else if (nextPid != null && _children.containsKey(nextPid)) {
          final child = _children[nextPid]!.process;
          final title =
              _optionalTrimmedString(params['title']) ??
              _resolveAppLabel(child.name, child.appId);
          final subtitle = _optionalTrimmedString(params['subtitle']);
          _setFocus(
            _ChildWindowFocus(
              ActiveWindowInfo(
                pid: nextPid,
                title: title,
                subtitle: subtitle,
              ),
            ),
          );
        }
        return null;

      case 'wm.grantMount':
        _requireDesktopWm(callerPid, targetApp);
        final targetPid = _parseOptionalBigInt(params['targetPid']);
        final child = targetPid != null ? _children[targetPid]?.process : null;
        if (targetPid == null || child == null) {
          throw const HostRpcException(
            ClientErrorCodeDto.notFound,
            'target process not found',
          );
        }
        final mp = params['mountPoint']?.toString() ?? '/space/shared';
        final sub = params['spaceSubpath']?.toString() ?? '/';
        final writable = params['writable'] == true;
        final appName = params['appName']?.toString().trim();
        final spec = await uiDelegate.showDynamicMountGrant(
          appName: (appName != null && appName.isNotEmpty)
              ? appName
              : _resolveAppLabel(child.name, child.appId),
          mountPoint: mp,
          spaceSubpath: sub,
          writable: writable,
        );
        if (spec == null) {
          throw const HostRpcException(
            ClientErrorCodeDto.cancelled,
            'cancelled',
          );
        }
        final updated = await controller.procGrantMount(
          pid: targetPid,
          mountPoint: spec.mountPoint,
          spaceSubpath: spec.spaceSubpath,
          writable: spec.writable,
          nodeId: nodeId,
        );
        final existing = _children[targetPid];
        if (existing != null) {
          _children[targetPid] = existing.withProcess(
            _withUpdatedMounts(existing.process, updated),
          );
        }
        final mountsWire = mountsToList(updated);
        transportDelegate.pushEvent(targetPid, 'host-update', <String, Object?>{
          'meta': <String, Object?>{'mounts': mountsWire},
        });
        transportDelegate.pushEvent(desk.pid, 'wm-event', <String, Object?>{
          'payload': <String, Object?>{
            'kind': 'mounts-updated',
            'pid': targetPid.toInt(),
            'mounts': mountsWire,
          },
        });
        return mountsWire;

      case 'pkg.listInstalled':
        _requireAnyCapability(targetApp, const [capPkgRead, capPkgManage]);
        final installed = await controller.pkgListInstalled(
          pid,
          nodeId: nodeId,
        );
        return installed.map(_packageSummaryToMap).toList();

      case 'pkg.inspectSource':
        _requireAnyCapability(targetApp, const [capPkgRead, capPkgManage]);
        final sourcePath = params['sourcePath']?.toString() ?? '';
        final sourceSpaceHex = _optionalTrimmedString(params['sourceSpaceHex']);
        final summary = await controller.pkgInspectSource(
          pid,
          sourcePath,
          sourceSpaceHex: sourceSpaceHex,
          nodeId: nodeId,
        );
        return _packageSummaryToMap(summary);

      case 'pkg.installFromSource':
        _requireCapability(targetApp, capPkgManage);
        _assertCanOpenHostModal(
          pid,
          desk.pid,
          actionDescription: 'open package approval dialog',
        );
        final sourcePath = params['sourcePath']?.toString() ?? '';
        final sourceSpaceHex = _optionalTrimmedString(params['sourceSpaceHex']);
        final summary = await controller.pkgInspectSource(
          pid,
          sourcePath,
          sourceSpaceHex: sourceSpaceHex,
          nodeId: nodeId,
        );
        final approval = await uiDelegate.showPackageApproval(
          summary,
          isUpdate:
              summary.installStatus == PackageInstallStatusDto.updateAvailable,
        );
        switch (approval) {
          case null:
          case PackageUseBuiltInFallback():
            return <String, Object?>{'status': 'cancelled'};
          case PackageApproved(
            :final mounts,
            :final capabilities,
            :final availability,
          ):
            final outcome = await controller.pkgInstallFromSource(
              pid: pid,
              sourceSpaceHex: sourceSpaceHex,
              sourcePath: sourcePath,
              approvedMounts: mounts,
              approvedCapabilities: capabilities,
              availability: availability,
              installedAtMs: DateTime.now().millisecondsSinceEpoch,
              expectedSourceHashHex: summary.sourceHashHex,
              nodeId: nodeId,
            );
            await _handleKilledPids(outcome.killedPids);
            return <String, Object?>{
              'status': 'installed',
              'summary': _packageSummaryToMap(outcome.summary),
              'killedPids': outcome.killedPids.map((k) => k.toInt()).toList(),
            };
        }

      case 'pkg.updateIfNotExpanded':
        _requireCapability(targetApp, capPkgManage);
        final sourcePath = params['sourcePath']?.toString() ?? '';
        final sourceSpaceHex = _optionalTrimmedString(params['sourceSpaceHex']);
        final updateOutcome = await controller.pkgUpdateIfNotExpanded(
          pid: pid,
          sourceSpaceHex: sourceSpaceHex,
          sourcePath: sourcePath,
          installedAtMs: DateTime.now().millisecondsSinceEpoch,
          nodeId: nodeId,
        );
        if (!updateOutcome.reapprovalRequired) {
          await _handleKilledPids(updateOutcome.killedPids);
          return <String, Object?>{
            'status': 'updated',
            'summary': _packageSummaryToMap(updateOutcome.summary),
            'killedPids':
                updateOutcome.killedPids.map((k) => k.toInt()).toList(),
          };
        }
        _assertCanOpenHostModal(
          pid,
          desk.pid,
          actionDescription: 'open package reapproval dialog',
        );
        final approval = await uiDelegate.showPackageApproval(
          updateOutcome.summary,
          isUpdate: true,
        );
        switch (approval) {
          case null:
          case PackageUseBuiltInFallback():
            return <String, Object?>{'status': 'cancelled'};
          case PackageApproved(
            :final mounts,
            :final capabilities,
            :final availability,
          ):
            final outcome = await controller.pkgInstallFromSource(
              pid: pid,
              sourceSpaceHex: sourceSpaceHex,
              sourcePath: sourcePath,
              approvedMounts: mounts,
              approvedCapabilities: capabilities,
              availability: availability,
              installedAtMs: DateTime.now().millisecondsSinceEpoch,
              expectedSourceHashHex: updateOutcome.summary.sourceHashHex,
              nodeId: nodeId,
            );
            await _handleKilledPids(outcome.killedPids);
            return <String, Object?>{
              'status': 'installed',
              'summary': _packageSummaryToMap(outcome.summary),
              'killedPids': outcome.killedPids.map((k) => k.toInt()).toList(),
            };
        }

      case 'pkg.uninstall':
        _requireCapability(targetApp, capPkgManage);
        final appId = params['appId']?.toString() ?? '';
        final sourceSpaceHex = _optionalTrimmedString(params['sourceSpaceHex']);
        final outcome = await controller.pkgUninstall(
          pid,
          appId,
          sourceSpaceHex: sourceSpaceHex,
          nodeId: nodeId,
        );
        await _handleKilledPids(outcome.killedPids);
        return <String, Object?>{
          'removed': outcome.removed,
          'killedPids': outcome.killedPids.map((k) => k.toInt()).toList(),
        };

      case 'bindings.list':
        _requireAnyCapability(targetApp, const [
          capPkgRead,
          capPkgManage,
          capWm,
        ]);
        final bindings = await controller.bindingsList(pid, nodeId: nodeId);
        return bindings
            .map(
              (b) => <String, Object?>{
                'scope': _bindingScopeWire(b.scope),
                'matchKind': _bindingMatchKindWire(b.matchKind),
                'key': b.key,
                'targetPackageId': b.targetPackageId,
                'targetSourceSpaceHex': b.targetSourceSpaceHex,
                'targetUnitId': b.targetUnitId,
              },
            )
            .toList();

      case 'bindings.set':
        _requireCapability(targetApp, capPkgManage);
        await controller.bindingsSet(
          pid: pid,
          scope: _parseBindingScope(params['scope']?.toString() ?? ''),
          matchKind: _parseBindingMatchKind(
            params['matchKind']?.toString() ?? '',
          ),
          key: params['key']?.toString() ?? '',
          targetPackageId: params['targetPackageId']?.toString() ?? '',
          targetSourceSpaceHex: _optionalTrimmedString(
            params['targetSourceSpaceHex'],
          ),
          targetUnitId: params['targetUnitId']?.toString(),
          nodeId: nodeId,
        );
        return null;

      case 'bindings.clear':
        _requireCapability(targetApp, capPkgManage);
        await controller.bindingsClear(
          pid: pid,
          scope: _parseBindingScope(params['scope']?.toString() ?? ''),
          matchKind: _parseBindingMatchKind(
            params['matchKind']?.toString() ?? '',
          ),
          key: params['key']?.toString() ?? '',
          nodeId: nodeId,
        );
        return null;

      case 'sys.open':
        if (!targetApp.capabilities.contains(capIntentOpen) ||
            !desktopCanManageProcs) {
          throw const HostRpcException(
            ClientErrorCodeDto.permissionDenied,
            'permission denied: $capIntentOpen required',
          );
        }
        _assertCanOpenHostModal(
          pid,
          desk.pid,
          actionDescription: 'steal focus via sys.open',
        );
        final path = params['path']?.toString() ?? '';
        final action = params['action']?.toString() ?? 'edit';
        final forceChooser = params['forceChooser'] == true;
        final res = await controller.sysResolveOpen(
          callerPid: pid,
          path: path,
          action: action,
          forceChooser: forceChooser,
          nodeId: nodeId,
        );
        if (res.decision == OpenDecisionDto.noHandler) {
          return <String, Object?>{
            'status': 'no_handler',
            'mime': res.mime,
            'targetName': res.fileName,
          };
        }
        final String targetAppId;
        final String? targetSourceSpaceHex;
        SaveBindingSpecDto? saveBinding;
        final autoTarget = res.autoTarget;
        if (res.decision == OpenDecisionDto.autoLaunch && autoTarget != null) {
          targetAppId = autoTarget.appId;
          targetSourceSpaceHex = autoTarget.sourceSpaceHex;
        } else {
          final choice = await uiDelegate.showOpenWithChooser(res);
          if (choice == null) {
            return <String, Object?>{'status': 'cancelled'};
          }
          targetAppId = choice.appId;
          targetSourceSpaceHex = choice.sourceSpaceHex;
          saveBinding = choice.saveBinding;
        }
        final committed = await controller.sysCommitOpen(
          callerPid: pid,
          desktopPid: desk.pid,
          path: res.path,
          action: res.action,
          targetAppId: targetAppId,
          targetSourceSpaceHex: targetSourceSpaceHex,
          saveBinding: saveBinding,
          nodeId: nodeId,
        );

        final targetWire = openTargetToMap(committed.target);
        Map<String, Object?> processMap;
        if (!committed.reusedExisting && committed.launched != null) {
          final launchedChild = committed.launched!;
          _children[launchedChild.pid] = _ChildProcessEntry(
            launchedChild,
            initialTarget: committed.target,
          );
          final descriptor = await transportDelegate.onChildSpawned(
            launchedChild,
            initialTarget: committed.target,
            callerPid: pid,
          );
          processMap = buildSafeLaunchedProcessMap(launchedChild, descriptor);
        } else {
          final reusedProc = _children[committed.pid]?.process;
          processMap = reusedProc != null
              ? buildSafeLaunchedProcessMap(reusedProc, const LaunchNone())
              : <String, Object?>{'pid': committed.pid.toInt()};
          transportDelegate.pushEvent(
            committed.pid,
            'open-target',
            <String, Object?>{'target': targetWire},
          );
        }

        _setFocus(_ChildPendingFocus(committed.pid), notify: false);
        transportDelegate.pushEvent(desk.pid, 'wm-event', <String, Object?>{
          'payload': <String, Object?>{
            'kind': 'window-opened',
            'reusedExisting': committed.reusedExisting,
            'process': processMap,
            'target': targetWire,
          },
        });
        return <String, Object?>{
          'status': 'opened',
          'mime': res.mime,
          'targetName': committed.target.name,
        };

      case 'sys.saveAs':
        _requireCapability(targetApp, capIntentSaveAs);
        _assertCanOpenHostModal(
          pid,
          desk.pid,
          actionDescription: 'open Save As portal',
        );
        final rawSuggested = params['suggestedName']?.toString().trim();
        final picked = await uiDelegate.showSaveAs(suggestedName: rawSuggested);
        if (picked == null) {
          return null;
        }
        final data = _extractBytesParam(params);
        final target = await controller.sysCommitSaveAs(
          callerPid: pid,
          dirSubpath: picked.dirSubpath,
          fileName: picked.fileName,
          data: data,
          targetSpaceHex: picked.spaceHex,
          nodeId: nodeId,
        );
        return _finishSaveAsTarget(desk.pid, pid, target);

      case 'sys.beginSaveAs':
        _requireCapability(targetApp, capIntentSaveAs);
        _assertCanOpenHostModal(
          pid,
          desk.pid,
          actionDescription: 'open Save As portal',
        );
        final rawSuggested = params['suggestedName']?.toString().trim();
        final picked = await uiDelegate.showSaveAs(suggestedName: rawSuggested);
        if (picked == null) {
          return null;
        }
        final totalSize = _parseOptionalNonNegativeBigInt(
          params['totalSize'],
          'totalSize',
        );
        final session = await controller.sysBeginSaveAs(
          callerPid: pid,
          dirSubpath: picked.dirSubpath,
          fileName: picked.fileName,
          totalSize: totalSize,
          targetSpaceHex: picked.spaceHex,
          nodeId: nodeId,
        );
        return <String, Object?>{
          'sessionId': session.sessionId,
          'maxChunkBytes': session.maxChunkBytes.toInt(),
          'chunkBytesHint': session.chunkBytesHint.toInt(),
        };

      case 'sys.writeSaveAsChunk':
        _requireCapability(targetApp, capIntentSaveAs);
        final sessionId = _requireNonEmptyString(params, 'sessionId');
        final offset =
            _parseOptionalNonNegativeBigInt(params['offset'], 'offset') ??
            BigInt.zero;
        final data = _extractStreamingChunkParam(params);
        final ack = await controller.sysWriteSaveAsChunk(
          callerPid: pid,
          sessionId: sessionId,
          offset: offset,
          data: data,
          nodeId: nodeId,
        );
        return <String, Object?>{
          'sessionId': ack.sessionId,
          'receivedBytes': ack.receivedBytes.toInt(),
        };

      case 'sys.commitSaveAsStream':
        _requireCapability(targetApp, capIntentSaveAs);
        final sessionId = _requireNonEmptyString(params, 'sessionId');
        final target = await controller.sysCommitSaveAsStream(
          callerPid: pid,
          sessionId: sessionId,
          nodeId: nodeId,
        );
        return _finishSaveAsTarget(desk.pid, pid, target);

      case 'sys.abortSaveAs':
        _requireCapability(targetApp, capIntentSaveAs);
        final sessionId = _requireNonEmptyString(params, 'sessionId');
        await controller.sysAbortSaveAs(
          callerPid: pid,
          sessionId: sessionId,
          nodeId: nodeId,
        );
        return null;

      case 'sys.setHostAsset':
        final assetSlot = _requireNonEmptyString(params, 'slot');
        final requiredSlotCap = '$capIntentSetHostAssetPrefix$assetSlot';
        if (!targetApp.capabilities.contains(requiredSlotCap) &&
            !targetApp.capabilities.contains(capHostAssetWrite)) {
          throw HostRpcException(
            ClientErrorCodeDto.permissionDenied,
            'permission denied: $requiredSlotCap required',
          );
        }
        _assertCanOpenHostModal(
          pid,
          desk.pid,
          actionDescription: 'trigger host asset portal',
        );
        final assetPath = _requireNonEmptyString(params, 'path');
        final assetSource = await controller.sysInspectHostAssetSource(
          callerPid: pid,
          slot: assetSlot,
          path: assetPath,
          nodeId: nodeId,
        );
        final confirmed = await uiDelegate.showSetHostAssetConfirm(
          appName: _resolveAppLabel(targetApp.name, targetApp.appId),
          source: assetSource,
        );
        if (!confirmed) {
          return const <String, Object?>{'status': 'cancelled'};
        }
        final applied = await controller.sysCommitHostAssetFromVfs(
          callerPid: pid,
          slot: assetSlot,
          path: assetPath,
          expectedSourcePin: assetSource.sourcePin,
          nodeId: nodeId,
        );
        return <String, Object?>{
          'status': 'applied',
          'asset': hostAssetInfoToWireMap(applied),
        };

      case 'media.sanitizeRaster':
        final rawImgBytes = _extractBytesParam(params);
        final bounds = _parseOptionalImageBounds(params['bounds']);
        final sanitized = await controller.mediaSanitizeRaster(
          bytes: rawImgBytes,
          bounds: bounds,
        );
        return _safeRasterToMap(sanitized);

      case 'media.readSafeImage':
        final imgPath = _requirePathParam(params);
        final imgBounds = _parseOptionalImageBounds(params['bounds']);
        final safeImg = await controller.mediaReadSafeImage(
          callerPid: pid,
          path: imgPath,
          bounds: imgBounds,
          nodeId: nodeId,
        );
        return _safeRasterToMap(safeImg);

      case 'sys.requestMount':
        _assertCanOpenHostModal(
          pid,
          desk.pid,
          actionDescription: 'open mount permission dialog',
        );
        final mp = params['mountPoint']?.toString() ?? '/space/shared';
        final sub = params['spaceSubpath']?.toString() ?? '/';
        final writable = params['writable'] == true;
        final spec = await uiDelegate.showDynamicMountGrant(
          appName: _resolveAppLabel(targetApp.name, targetApp.appId),
          mountPoint: mp,
          spaceSubpath: sub,
          writable: writable,
        );
        if (spec == null) {
          throw const HostRpcException(
            ClientErrorCodeDto.cancelled,
            'cancelled',
          );
        }
        final updated = await controller.procGrantMount(
          pid: pid,
          mountPoint: spec.mountPoint,
          spaceSubpath: spec.spaceSubpath,
          writable: spec.writable,
          nodeId: nodeId,
        );
        _webShell.invalidatePid(pid);
        if (pid == desk.pid) {
          _desktopProc = _withUpdatedMounts(desk, updated);
          onRootMountsChanged?.call(updated);
        } else {
          final existing = _children[pid];
          if (existing != null) {
            _children[pid] = existing.withProcess(
              _withUpdatedMounts(existing.process, updated),
            );
          }
        }
        final mountsWire = mountsToList(updated);
        transportDelegate.pushEvent(pid, 'host-update', <String, Object?>{
          'meta': <String, Object?>{'mounts': mountsWire},
        });
        if (pid != desk.pid) {
          transportDelegate.pushEvent(desk.pid, 'wm-event', <String, Object?>{
            'payload': <String, Object?>{
              'kind': 'mounts-updated',
              'pid': pid.toInt(),
              'mounts': mountsWire,
            },
          });
        }
        return mountsWire;

      case 'sys.requestSpaceMount':
        final requester = onRequestSpaceMount;
        if (requester == null) {
          throw const HostRpcException(
            ClientErrorCodeDto.unsupported,
            'cross-space mount prompt is unavailable in this host surface',
          );
        }
        final reqSpaceHex = params['spaceHex']?.toString().trim() ?? '';
        final reqMp = params['mountPoint']?.toString().trim() ?? '/ctx/space';
        final reqSub = params['spaceSubpath']?.toString().trim() ?? '/';
        final reqWritable = params['writable'] == true;
        final approved = await requester(
          appName: _resolveAppLabel(targetApp.name, targetApp.appId),
          spaceHex: reqSpaceHex,
          mountPoint: reqMp,
          spaceSubpath: reqSub.isEmpty ? '/' : reqSub,
          writable: reqWritable,
        );
        if (approved == null) {
          throw const HostRpcException(
            ClientErrorCodeDto.cancelled,
            'cancelled',
          );
        }
        final updatedSpaceMounts = await controller.procGrantSpaceMount(
          pid: pid,
          spaceHex: approved.spaceHex,
          mountPoint: approved.mountPoint,
          spaceSubpath: approved.spaceSubpath,
          writable: approved.writable,
          nodeId: nodeId,
        );
        _webShell.invalidatePid(pid);
        if (pid == desk.pid) {
          _desktopProc = _withUpdatedMounts(desk, updatedSpaceMounts);
          onRootMountsChanged?.call(updatedSpaceMounts);
        } else {
          final existing = _children[pid];
          if (existing != null) {
            _children[pid] = existing.withProcess(
              _withUpdatedMounts(existing.process, updatedSpaceMounts),
            );
          }
        }
        final spaceMountsWire = mountsToList(updatedSpaceMounts);
        transportDelegate.pushEvent(pid, 'host-update', <String, Object?>{
          'meta': <String, Object?>{'mounts': spaceMountsWire},
        });
        return spaceMountsWire;

      case 'sys.revokeMount':
        final revokeMp = _requirePathParam(params, 'mountPoint');
        final remainingMounts = await controller.procRevokeMount(
          pid: pid,
          mountPoint: revokeMp,
          nodeId: nodeId,
        );
        _webShell.invalidatePid(pid);
        if (pid == desk.pid) {
          _desktopProc = _withUpdatedMounts(desk, remainingMounts);
          onRootMountsChanged?.call(remainingMounts);
        } else {
          final existing = _children[pid];
          if (existing != null) {
            _children[pid] = existing.withProcess(
              _withUpdatedMounts(existing.process, remainingMounts),
            );
          }
        }
        final remainingWire = mountsToList(remainingMounts);
        transportDelegate.pushEvent(pid, 'host-update', <String, Object?>{
          'meta': <String, Object?>{'mounts': remainingWire},
        });
        return remainingWire;

      case 'sys.pickFiles':
        _requireCapability(targetApp, capIntentPickFiles);
        _assertCanOpenHostModal(
          pid,
          desk.pid,
          actionDescription: 'open file picker dialog',
        );
        final picked = await uiDelegate.pickFiles();
        return picked
            .map(
              (f) => <String, Object?>{
                'name': f.name,
                'bytes': Uint8List.fromList(f.bytes),
              },
            )
            .toList();

      case 'sys.connect':
        final serviceId = params['serviceId']?.toString().trim() ?? '';
        if (serviceId.isEmpty) {
          throw const HostRpcException(
            ClientErrorCodeDto.invalidInput,
            'serviceId is required',
          );
        }
        final versionRange = _optionalTrimmedString(params['versionRange']);
        final conn = await controller.srvConnect(
          pid,
          serviceId,
          versionRange: versionRange,
          nodeId: nodeId,
        );
        return <String, Object?>{
          'connectionId': conn.connectionId,
          'serviceId': conn.serviceId,
        };

      case 'sys.disconnect':
        final connectionId = params['connectionId']?.toString().trim() ?? '';
        if (connectionId.isEmpty) {
          throw const HostRpcException(
            ClientErrorCodeDto.invalidInput,
            'connectionId is required',
          );
        }
        await controller.srvDisconnect(pid, connectionId, nodeId: nodeId);
        return null;

      case 'vfs.stat':
        final st = await controller.vfsStat(
          pid,
          params['path']?.toString() ?? '/',
          nodeId: nodeId,
        );
        return <String, Object?>{
          'path': st.path,
          'kind': _vfsKindWire(st.kind),
          'size': st.size.toInt(),
          'readonly': st.readonly,
          'versionHex': st.versionHex,
          'resourceHex': st.resourceHex,
          'entryHex': st.entryHex,
          'writePolicy': vfsWritePolicyWire(st.writePolicy),
          'creatorUserHex': st.creatorUserHex,
        };

      case 'vfs.readdir':
        final entries = await controller.vfsReaddir(
          pid,
          params['path']?.toString() ?? '/',
          nodeId: nodeId,
        );
        return entries
            .map(
              (e) => <String, Object?>{
                'name': e.name,
                'kind': _vfsKindWire(e.kind),
                'size': e.size.toInt(),
                'readonly': e.readonly,
                'resourceHex': e.resourceHex,
                'entryHex': e.entryHex,
                'writePolicy': vfsWritePolicyWire(e.writePolicy),
                'creatorUserHex': e.creatorUserHex,
              },
            )
            .toList();

      case 'vfs.read':
        final bytes = await controller.vfsRead(
          pid,
          params['path']?.toString() ?? '/',
          nodeId: nodeId,
        );
        final encoding = params['encoding']?.toString();
        if (encoding == 'bytes') {
          return <String, Object?>{'bytes': bytes};
        }
        if (encoding == 'base64') {
          return <String, Object?>{'base64': base64Encode(bytes)};
        }
        return <String, Object?>{
          'text': utf8.decode(bytes, allowMalformed: true),
        };

      case 'vfs.write':
        final path = _requirePathParam(params);
        final data = _extractBytesParam(params);
        await controller.vfsWrite(pid, path, data, nodeId: nodeId);
        return null;

      case 'vfs.open':
        final handleId = await controller.vfsOpen(
          pid,
          params['path']?.toString() ?? '/',
          writable: params['writable'] == true,
          nodeId: nodeId,
        );
        return handleId.toInt();

      case 'vfs.readRange':
        final handleId = _parseOptionalBigInt(params['handleId']);
        final offset = _parseOptionalBigInt(params['offset']) ?? BigInt.zero;
        final len = _parseOptionalBigInt(params['len']) ?? BigInt.zero;
        if (handleId == null) {
          throw ArgumentError('handleId is required');
        }
        final chunk = await controller.vfsReadRange(
          pid,
          handleId,
          offset,
          len,
          nodeId: nodeId,
        );
        return <String, Object?>{
          'data': chunk.data,
          'totalSize': chunk.totalSize.toInt(),
          'eof': chunk.eof,
        };

      case 'vfs.writeCas':
        final path = _requirePathParam(params);
        final expectedVer = params['expectedVersionHex']?.toString();
        final data = _extractBytesParam(params);
        return controller.vfsWriteCas(
          pid,
          path,
          data,
          expectedVersionHex: expectedVer,
          nodeId: nodeId,
        );

      case 'vfs.beginWrite':
        final path = _requirePathParam(params);
        final expectedVer = params['expectedVersionHex']?.toString();
        final totalSize = _parseOptionalNonNegativeBigInt(
          params['totalSize'],
          'totalSize',
        );
        final session = await controller.vfsBeginWrite(
          pid,
          path,
          expectedVersionHex: expectedVer,
          totalSize: totalSize,
          nodeId: nodeId,
        );
        return <String, Object?>{
          'sessionId': session.sessionId,
          'maxChunkBytes': session.maxChunkBytes.toInt(),
          'chunkBytesHint': session.chunkBytesHint.toInt(),
        };

      case 'vfs.writeChunk':
        final sessionId = _requireNonEmptyString(params, 'sessionId');
        final offset =
            _parseOptionalNonNegativeBigInt(params['offset'], 'offset') ??
            BigInt.zero;
        final data = _extractStreamingChunkParam(params);
        final ack = await controller.vfsWriteChunk(
          pid,
          sessionId,
          offset,
          data,
          nodeId: nodeId,
        );
        return <String, Object?>{
          'sessionId': ack.sessionId,
          'receivedBytes': ack.receivedBytes.toInt(),
        };

      case 'vfs.commitWrite':
        final sessionId = _requireNonEmptyString(params, 'sessionId');
        return controller.vfsCommitWrite(pid, sessionId, nodeId: nodeId);

      case 'vfs.abortWrite':
        final sessionId = _requireNonEmptyString(params, 'sessionId');
        await controller.vfsAbortWrite(pid, sessionId, nodeId: nodeId);
        return null;

      case 'vfs.close':
        final handleId = _parseOptionalBigInt(params['handleId']);
        if (handleId == null) {
          throw ArgumentError('handleId is required');
        }
        await controller.vfsClose(pid, handleId, nodeId: nodeId);
        return null;

      case 'vfs.readTips':
        final tips = await controller.vfsReadTips(
          pid,
          params['path']?.toString() ?? '/',
          nodeId: nodeId,
        );
        return tips
            .map(
              (t) => <String, Object?>{
                'versionHex': t.versionHex,
                'size': t.size.toInt(),
              },
            )
            .toList();

      case 'vfs.readVersion':
        final versionBytes = await controller.vfsReadVersion(
          pid,
          _requirePathParam(params),
          _requirePathParam(params, 'versionHex'),
          nodeId: nodeId,
        );
        final verEncoding = params['encoding']?.toString();
        if (verEncoding == 'bytes') {
          return <String, Object?>{'bytes': versionBytes};
        }
        if (verEncoding == 'base64') {
          return <String, Object?>{'base64': base64Encode(versionBytes)};
        }
        return <String, Object?>{
          'text': utf8.decode(versionBytes, allowMalformed: true),
        };

      case 'vfs.mergeWrite':
        final path = _requirePathParam(params);
        final rawParents = params['parentVersionHexes'];
        final parents = rawParents is List
            ? rawParents.map((e) => e.toString()).toList()
            : <String>[];
        final data = _extractBytesParam(params);
        return controller.vfsMergeWrite(
          pid,
          path,
          parents,
          data,
          nodeId: nodeId,
        );

      case 'vfs.mkdir':
        final rawPolicy = params['writePolicy'];
        final VfsWritePolicyDto? writePolicy;
        if (rawPolicy == null) {
          writePolicy = null;
        } else if (rawPolicy is String) {
          final trimmed = rawPolicy.trim();
          writePolicy = trimmed.isEmpty ? null : parseVfsWritePolicy(trimmed);
        } else {
          throw ArgumentError('invalid writePolicy: $rawPolicy');
        }
        await controller.vfsMkdir(
          pid,
          _requirePathParam(params),
          writePolicy: writePolicy,
          nodeId: nodeId,
        );
        return null;

      case 'vfs.remove':
        await controller.vfsRemove(
          pid,
          _requirePathParam(params),
          nodeId: nodeId,
        );
        return null;

      case 'vfs.rename':
        await controller.vfsRename(
          pid,
          _requirePathParam(params, 'from'),
          _requirePathParam(params, 'to'),
          nodeId: nodeId,
        );
        return null;

      case 'vfs.mounts':
        final ms = await controller.vfsListMounts(pid, nodeId: nodeId);
        return mountsToList(ms);

      case 'vfs.history':
        final versions = await controller.vfsFileHistory(
          pid,
          params['path']?.toString() ?? '/',
          nodeId: nodeId,
        );
        return versions
            .map(
              (v) => <String, Object?>{
                'versionHex': v.versionHex,
                'authorUserHex': v.authorUserHex,
                'authorDeviceHex': v.authorDeviceHex,
                'totalLength': v.totalLength.toInt(),
                'parentCount': v.parentCount.toInt(),
              },
            )
            .toList();

      case 'vfs.createLog':
        final flags = (params['flags'] as num?)?.toInt() ?? 0;
        await controller.vfsCreateLog(
          pid,
          _requirePathParam(params),
          flags: flags,
          nodeId: nodeId,
        );
        return null;

      case 'vfs.appendLog':
        final logBody = _extractBytesParam(params);
        final appended = await controller.vfsAppendLog(
          pid,
          _requirePathParam(params),
          logBody,
          nodeId: nodeId,
        );
        return _logEventToMap(appended);

      case 'vfs.mutateLog':
        final kindStr = params['kind']?.toString() ?? '';
        final VfsLogMutationOpDto op;
        if (kindStr == 'Redact') {
          op = const VfsLogMutationOpDto(
            kind: VfsLogMutationKindDto.redact,
            body: null,
          );
        } else if (kindStr == 'Edit') {
          op = VfsLogMutationOpDto(
            kind: VfsLogMutationKindDto.edit,
            body: _extractBytesParam(params),
          );
        } else {
          throw ArgumentError('invalid log mutation kind: $kindStr');
        }
        final rawParents = params['parentRecordHexes'];
        final parents = rawParents is List
            ? rawParents.map((e) => e.toString()).toList()
            : <String>[];
        return controller.vfsMutateLog(
          pid,
          _requirePathParam(params),
          _requirePathParam(params, 'ownerHex'),
          _requirePathParam(params, 'nonceHex'),
          parents,
          op,
          nodeId: nodeId,
        );

      case 'vfs.readLog':
        final cursor = _optionalTrimmedString(params['cursor']);
        final limit = (params['limit'] as num?)?.toInt() ?? 50;
        final rawDir = params['direction'];
        final dir = switch (rawDir) {
          null || 'Forward' => VfsLogReadDirectionDto.forward,
          'Backward' => VfsLogReadDirectionDto.backward,
          _ => throw ArgumentError('invalid log read direction: $rawDir'),
        };
        final page = await controller.vfsReadLog(
          pid,
          _requirePathParam(params),
          cursor: cursor,
          limit: limit,
          direction: dir,
          nodeId: nodeId,
        );
        return <String, Object?>{
          'events': page.events.map(_logEventToMap).toList(),
          'nextCursor': page.nextCursor,
        };

      case 'shell.exec':
        _requireCapability(targetApp, capShellExec);
        final readOnly = params['readOnly'] == true;
        if (useWebShell) {
          final res = await _webShell.exec(
            pid,
            _webShellVfsBridge(pid),
            cwd: params['cwd']?.toString(),
            command: params['command']?.toString() ?? '',
            readOnly: readOnly,
          );
          return <String, Object?>{
            'stdout': res.stdout,
            'stderr': res.stderr,
            'exitCode': res.exitCode,
            'cwd': res.cwd,
          };
        }
        final res = await controller.shellExec(
          pid,
          params['command']?.toString() ?? '',
          cwd: params['cwd']?.toString(),
          readOnly: readOnly,
          nodeId: nodeId,
        );
        return <String, Object?>{
          'stdout': res.stdout,
          'stderr': res.stderr,
          'exitCode': res.exitCode,
          'cwd': res.cwd,
        };

      case 'shell.ptyOpen':
        _requireCapability(targetApp, capShellExec);
        final rows = (params['rows'] as num?)?.toInt() ?? 24;
        final cols = (params['cols'] as num?)?.toInt() ?? 80;
        final initialCwd = params['initialCwd']?.toString();
        if (useWebShell) {
          final opened = await _webShell.ptyOpen(
            pid,
            _webShellVfsBridge(pid),
            initialCwd: initialCwd,
            rows: rows,
            cols: cols,
          );
          return _webShellPtyStatusMap(
            opened.status,
            opened.output,
            ptyId: opened.ptyId,
          );
        }
        final opened = await controller.shellPtyOpen(
          pid,
          initialCwd: initialCwd,
          rows: rows,
          cols: cols,
          nodeId: nodeId,
        );
        return _nativeShellPtyStatusMap(
          opened.status,
          opened.exitCode,
          opened.output,
          ptyId: opened.ptyId.toInt(),
        );

      case 'shell.ptyWrite':
        _requireCapability(targetApp, capShellExec);
        final ptyId = _parseOptionalBigInt(params['ptyId']);
        if (ptyId == null) {
          throw ArgumentError('ptyId is required');
        }
        final inputBytes = _extractBytesParam(params, primaryKey: 'input');
        if (useWebShell) {
          final polled = await _webShell.ptyWrite(
            pid,
            ptyId.toInt(),
            inputBytes,
          );
          return _webShellPtyStatusMap(polled.status, polled.output);
        }
        final polled = await controller.shellPtyWrite(
          pid,
          ptyId,
          inputBytes,
          nodeId: nodeId,
        );
        return _nativeShellPtyStatusMap(
          polled.status,
          polled.exitCode,
          polled.output,
        );

      case 'shell.ptyResize':
        _requireCapability(targetApp, capShellExec);
        final ptyId = _parseOptionalBigInt(params['ptyId']);
        if (ptyId == null) {
          throw ArgumentError('ptyId is required');
        }
        final rows = (params['rows'] as num?)?.toInt() ?? 24;
        final cols = (params['cols'] as num?)?.toInt() ?? 80;
        if (useWebShell) {
          await _webShell.ptyResize(pid, ptyId.toInt(), rows, cols);
          return null;
        }
        await controller.shellPtyResize(pid, ptyId, rows, cols, nodeId: nodeId);
        return null;

      case 'shell.ptyTranscript':
        _requireCapability(targetApp, capShellExec);
        final ptyId = _parseOptionalBigInt(params['ptyId']);
        if (ptyId == null) {
          throw ArgumentError('ptyId is required');
        }
        if (useWebShell) {
          final records = await _webShell.ptyTranscript(pid, ptyId.toInt());
          return records
              .map(
                (r) => <String, Object?>{
                  'command': r.command,
                  'output': r.output,
                  'outputTruncated': r.outputTruncated,
                  'exitCode': r.exitCode,
                },
              )
              .toList();
        }
        final records = await controller.shellPtyTranscript(
          pid,
          ptyId,
          nodeId: nodeId,
        );
        return records
            .map(
              (r) => <String, Object?>{
                'command': r.command,
                'output': r.output,
                'outputTruncated': r.outputTruncated,
                'exitCode': r.exitCode,
              },
            )
            .toList();

      case 'shell.ptyClose':
        _requireCapability(targetApp, capShellExec);
        final ptyId = _parseOptionalBigInt(params['ptyId']);
        if (ptyId == null) {
          throw ArgumentError('ptyId is required');
        }
        if (useWebShell) {
          await _webShell.ptyClose(pid, ptyId.toInt());
          return null;
        }
        await controller.shellPtyClose(pid, ptyId, nodeId: nodeId);
        return null;

      case 'shell.reset':
        _requireCapability(targetApp, capShellExec);
        _webShell.invalidatePid(pid);
        if (!useWebShell) {
          await controller.shellReset(pid, nodeId: nodeId);
        }
        return null;

      case 'http.streamStart':
        _requireCapability(targetApp, capNetHttp);
        final streamId = _requirePathParam(params, 'streamId');
        final rawUrl = _requirePathParam(params, 'url');
        final reqMethod = params['method']?.toString() ?? 'GET';
        final rawHeaders = params['headers'];
        final extraHeaders = <String, String>{};
        if (rawHeaders is Map) {
          for (final e in rawHeaders.entries) {
            if (e.key != null && e.value != null) {
              extraHeaders[e.key.toString()] = e.value.toString();
            }
          }
        }
        final HostHttpRequest prepared;
        try {
          prepared = parseSafeHttpRequest(
            url: rawUrl,
            method: reqMethod,
            headers: extraHeaders,
          );
        } catch (err) {
          throw HostRpcException(
            ClientErrorCodeDto.invalidInput,
            err.toString(),
          );
        }
        await _httpStreams.startStream(
          pid: pid,
          streamId: streamId,
          request: prepared,
          body: params['body'],
          targetPolicy: (uri, {bool isRedirect = false}) =>
              _authorizeHttpTarget(pid, targetApp, uri, isRedirect: isRedirect),
          onMeta: (status, contentType) {
            transportDelegate.pushEvent(pid, 'http-stream', <String, Object?>{
              'streamId': streamId,
              'kind': 'meta',
              'status': status,
              'contentType': contentType,
            });
          },
          onChunk: (chunk) {
            transportDelegate.pushEvent(pid, 'http-stream', <String, Object?>{
              'streamId': streamId,
              'kind': 'chunk',
              'bytes': chunk,
            });
          },
          onDone: () {
            transportDelegate.pushEvent(pid, 'http-stream', <String, Object?>{
              'streamId': streamId,
              'kind': 'done',
            });
          },
          onError: (code, msg) {
            transportDelegate.pushEvent(pid, 'http-stream', <String, Object?>{
              'streamId': streamId,
              'kind': 'error',
              'errorCode': code,
              'errorMessage': msg,
            });
          },
        );
        return <String, Object?>{'started': true};

      case 'http.streamAbort':
        _requireCapability(targetApp, capNetHttp);
        final abortStreamId = params['streamId']?.toString() ?? '';
        if (abortStreamId.isNotEmpty) {
          _httpStreams.abortStream(pid, abortStreamId);
        }
        return null;

      case 'members.list':
        _requireAnyCapability(targetApp, const [
          capVfsMountCurrentEtcMembersRo,
          capVfsMountHomeEtcMembersRo,
          capVfsMountHomeEtcMembersRw,
          capVfsMountAllEtcMembersRo,
          capVfsMountAllEtcMembersRw,
          capDomainReadAppChildren,
          capDomainReadCurrentSpace,
          capDomainReadAllSpaces,
          capDomainManageSpaceGovernance,
        ]);
        final rawListSpaceHex = params['spaceHex']?.toString().trim();
        final listSpaceHex =
            (rawListSpaceHex != null && rawListSpaceHex.isNotEmpty)
            ? rawListSpaceHex
            : null;
        final list = await controller.membersList(
          pid,
          spaceHex: listSpaceHex,
          nodeId: nodeId,
        );
        return list
            .map(
              (m) => <String, Object?>{
                'userHex': m.userHex,
                'role': _memberRoleWire(m.role),
                if (m.displayName != null) 'displayName': m.displayName,
                if (m.profileName != null) 'profileName': m.profileName,
                if (m.localAlias != null) 'localAlias': m.localAlias,
                if (m.avatar != null) 'avatar': _memberAvatarToMap(m.avatar),
                'hasSpaceNameOverride': m.hasSpaceNameOverride,
                'hasSpaceAvatarOverride': m.hasSpaceAvatarOverride,
              },
            )
            .toList();

      case 'members.getSelfProfile':
        _requireAnyCapability(targetApp, const [
          capVfsMountCurrentEtcMembersRo,
          capVfsMountHomeEtcMembersRo,
          capVfsMountHomeEtcMembersRw,
          capVfsMountAllEtcMembersRo,
          capVfsMountAllEtcMembersRw,
        ]);
        final rawSelfSpaceHex = params['spaceHex']?.toString().trim();
        final selfSpaceHex =
            (rawSelfSpaceHex != null && rawSelfSpaceHex.isNotEmpty)
            ? rawSelfSpaceHex
            : null;
        final profile = await controller.membersGetSelfProfile(
          pid,
          spaceHex: selfSpaceHex,
          nodeId: nodeId,
        );
        return _selfProfileToMap(profile);

      case 'members.setSelfProfile':
        _requireAnyCapability(targetApp, const [
          capVfsMountHomeEtcMembersRw,
          capVfsMountAllEtcMembersRw,
        ]);
        if (targetApp.scope != DomainKindDto.home) {
          throw const HostRpcException(
            ClientErrorCodeDto.permissionDenied,
            'only home-scoped apps may modify the default personal profile',
          );
        }
        final updatedDefault = await controller.membersSetSelfProfile(
          pid,
          nameUpdate: _parseProfileTextUpdate(params),
          avatarUpdate: _parseProfileAvatarUpdate(params),
          nodeId: nodeId,
        );
        return _selfProfileToMap(updatedDefault);

      case 'members.setSpaceProfile':
        _requireAnyCapability(targetApp, const [
          capVfsMountHomeEtcMembersRw,
          capVfsMountAllEtcMembersRw,
        ]);
        final rawSetSpaceHex = params['spaceHex']?.toString().trim();
        final setSpaceHex =
            (rawSetSpaceHex != null && rawSetSpaceHex.isNotEmpty)
            ? rawSetSpaceHex
            : null;
        final updatedSpace = await controller.membersSetSpaceProfile(
          pid,
          spaceHex: setSpaceHex,
          nameUpdate: _parseProfileTextUpdate(params),
          avatarUpdate: _parseProfileAvatarUpdate(params),
          nodeId: nodeId,
        );
        return _selfProfileToMap(updatedSpace);

      case 'members.setAlias':
        _requireCapability(targetApp, capVfsMountHomeAliasesRw);
        if (targetApp.scope != DomainKindDto.home) {
          throw const HostRpcException(
            ClientErrorCodeDto.permissionDenied,
            'only home-scoped apps may modify private member aliases',
          );
        }
        final targetUserHex = params['targetUserHex']?.toString().trim() ?? '';
        if (targetUserHex.isEmpty) {
          throw ArgumentError('targetUserHex is required');
        }
        final nextAlias = params['alias']?.toString();
        final savedAlias = await controller.membersSetAlias(
          pid,
          targetUserHex: targetUserHex,
          alias: nextAlias,
          nodeId: nodeId,
        );
        return <String, Object?>{'alias': savedAlias};

      case 'members.createInvite':
        _requireCapability(targetApp, capDomainManageSpaceGovernance);
        _assertCanOpenHostModal(
          pid,
          desk.pid,
          actionDescription: 'open invitation approval dialog',
        );
        final rawInviteSpaceHex = params['spaceHex']?.toString().trim();
        final requestedSpaceHex =
            (rawInviteSpaceHex != null && rawInviteSpaceHex.isNotEmpty)
            ? rawInviteSpaceHex
            : null;
        final space = _resolveGovernableSpace(
          pid,
          targetApp,
          requestedSpaceHex,
        );
        final requestedRole = _parseInviteRole(
          params['role']?.toString() ?? 'Editor',
        );
        final allowed = invitableRolesForRole(space.role);
        if (!allowed.contains(requestedRole)) {
          throw HostRpcException(
            ClientErrorCodeDto.permissionDenied,
            'permission denied: current role cannot invite ${_grantableRoleWire(requestedRole)}',
          );
        }
        final audience = _parseGrantAudience(params['audience']);
        final expiresAtUnixSecs = _parseOptionalNonNegativeBigInt(
          params['expiresAtUnixSecs'],
          'expiresAtUnixSecs',
        );
        if (expiresAtUnixSecs != null && expiresAtUnixSecs <= BigInt.zero) {
          throw ArgumentError('expiresAtUnixSecs must be a positive integer');
        }
        final res = await uiDelegate.showTrustedInvite(
          spaceName: space.name,
          requestedRole: requestedRole,
          audience: audience,
          expiresAtUnixSecs: expiresAtUnixSecs,
          onConfirm: (role, aud, expAt) =>
              controller.membersCreateInvitation(
                pid: pid,
                role: role,
                audience: aud,
                expiresAtUnixSecs: expAt,
                spaceHex: requestedSpaceHex,
                nodeId: nodeId,
              ),
        );
        if (res == null) {
          return <String, Object?>{'status': 'cancelled'};
        }
        return <String, Object?>{
          'status': 'created',
          'invitationHex': res.invitationHex,
          'domainHex': res.domainHex,
          'role': _grantableRoleWire(res.role),
          'restricted': res.restricted,
        };

      case 'members.listGrants':
        _requireCapability(targetApp, capDomainManageSpaceGovernance);
        final rawGrantsSpaceHex = params['spaceHex']?.toString().trim();
        final grantsSpaceHex =
            (rawGrantsSpaceHex != null && rawGrantsSpaceHex.isNotEmpty)
            ? rawGrantsSpaceHex
            : null;
        final grants = await controller.membersListGrants(
          pid,
          spaceHex: grantsSpaceHex,
          nodeId: nodeId,
        );
        return grants
            .map(
              (g) => <String, Object?>{
                'grantIdHex': g.grantIdHex,
                'domainHex': g.domainHex,
                'spaceHex': g.spaceHex,
                'issuerHex': g.issuerHex,
                'role': _grantableRoleWire(g.role),
                'includeHistory': g.includeHistory,
                'audience': switch (g.audienceKind) {
                  GrantAudienceDto.open => <String, Object?>{
                    'kind': 'open',
                    'maxUses': g.maxUses,
                  },
                  GrantAudienceDto.targeted => <String, Object?>{
                    'kind': 'targeted',
                    'targetUserHex': g.targetUserHex ?? '',
                  },
                },
                'expiresAtUnixSecs': g.expiresAtUnixSecs?.toInt(),
                'uses': g.uses,
                'lifecycle': _grantLifecycleWire(g.lifecycle),
              },
            )
            .toList();

      case 'members.revokeGrant':
        _requireCapability(targetApp, capDomainManageSpaceGovernance);
        _assertCanOpenHostModal(
          pid,
          desk.pid,
          actionDescription: 'open grant revocation confirmation dialog',
        );
        final grantIdHex = params['grantIdHex']?.toString().trim() ?? '';
        if (grantIdHex.isEmpty) {
          throw ArgumentError('grantIdHex is required');
        }
        final rawRevokeSpaceHex = params['spaceHex']?.toString().trim();
        final revokeSpaceHex =
            (rawRevokeSpaceHex != null && rawRevokeSpaceHex.isNotEmpty)
            ? rawRevokeSpaceHex
            : null;
        final revokeSpace = _resolveGovernableSpace(
          pid,
          targetApp,
          revokeSpaceHex,
        );
        final revokeConfirmed = await uiDelegate.confirmRevokeGrant(
          spaceName: revokeSpace.name,
          grantIdHex: grantIdHex,
        );
        if (!revokeConfirmed) {
          return const <String, Object?>{'status': 'cancelled'};
        }
        final actionRes = await controller.membersRevokeGrant(
          pid,
          grantIdHex,
          spaceHex: revokeSpaceHex,
          nodeId: nodeId,
        );
        return <String, Object?>{
          'status': 'revoked',
          'controlHex': actionRes.controlHex,
        };

      case 'members.setRole':
        _requireCapability(targetApp, capDomainManageSpaceGovernance);
        _assertCanOpenHostModal(
          pid,
          desk.pid,
          actionDescription: 'open member role change confirmation dialog',
        );
        final roleUserHex = _requireNonEmptyString(params, 'userHex');
        final nextRole = _parseInviteRole(params['role']?.toString() ?? '');
        final rawRoleSpaceHex = params['spaceHex']?.toString().trim();
        final roleSpaceHex =
            (rawRoleSpaceHex != null && rawRoleSpaceHex.isNotEmpty)
            ? rawRoleSpaceHex
            : null;
        final roleSpace = _resolveGovernableSpace(pid, targetApp, roleSpaceHex);
        final roleConfirmed = await uiDelegate.confirmSetMemberRole(
          spaceName: roleSpace.name,
          memberLabel: shortHex(roleUserHex),
          role: nextRole,
        );
        if (!roleConfirmed) {
          return const <String, Object?>{'status': 'cancelled'};
        }
        final roleRes = await controller.membersSetRole(
          pid,
          userHex: roleUserHex,
          role: nextRole,
          spaceHex: roleSpaceHex,
          nodeId: nodeId,
        );
        return <String, Object?>{
          'status': 'updated',
          'controlHex': roleRes.controlHex,
        };

      case 'members.removeMember':
        _requireCapability(targetApp, capDomainManageSpaceGovernance);
        _assertCanOpenHostModal(
          pid,
          desk.pid,
          actionDescription: 'open member removal confirmation dialog',
        );
        final removeUserHex = _requireNonEmptyString(params, 'userHex');
        final rawRemoveSpaceHex = params['spaceHex']?.toString().trim();
        final removeSpaceHex =
            (rawRemoveSpaceHex != null && rawRemoveSpaceHex.isNotEmpty)
            ? rawRemoveSpaceHex
            : null;
        final removeSpace = _resolveGovernableSpace(
          pid,
          targetApp,
          removeSpaceHex,
        );
        final removeConfirmed = await uiDelegate.confirmRemoveMember(
          spaceName: removeSpace.name,
          memberLabel: shortHex(removeUserHex),
        );
        if (!removeConfirmed) {
          return const <String, Object?>{'status': 'cancelled'};
        }
        final removeRes = await controller.membersRemoveMember(
          pid,
          userHex: removeUserHex,
          spaceHex: removeSpaceHex,
          nodeId: nodeId,
        );
        return <String, Object?>{
          'status': 'removed',
          'controlHex': removeRes.controlHex,
        };

      case 'members.transferOwnership':
        _requireCapability(targetApp, capDomainManageSpaceGovernance);
        _assertCanOpenHostModal(
          pid,
          desk.pid,
          actionDescription: 'open ownership transfer confirmation dialog',
        );
        final newOwnerHex = _requireNonEmptyString(params, 'newOwnerHex');
        final rawTransferSpaceHex = params['spaceHex']?.toString().trim();
        final transferSpaceHex =
            (rawTransferSpaceHex != null && rawTransferSpaceHex.isNotEmpty)
            ? rawTransferSpaceHex
            : null;
        final transferSpace = _resolveGovernableSpace(
          pid,
          targetApp,
          transferSpaceHex,
        );
        final transferConfirmed = await uiDelegate.confirmTransferOwnership(
          spaceName: transferSpace.name,
          memberLabel: shortHex(newOwnerHex),
        );
        if (!transferConfirmed) {
          return const <String, Object?>{'status': 'cancelled'};
        }
        final transferRes = await controller.membersTransferOwnership(
          pid,
          newOwnerHex: newOwnerHex,
          spaceHex: transferSpaceHex,
          nodeId: nodeId,
        );
        return <String, Object?>{
          'status': 'transferred',
          'controlHex': transferRes.controlHex,
        };

      case 'host.getPreferences':
        _requireCapability(targetApp, capHostPreferencesRead);
        final prefs = controller.preferences;
        final themeWire = switch (prefs.themeMode) {
          ClientThemeModeDto.system => 'system',
          ClientThemeModeDto.light => 'light',
          ClientThemeModeDto.dark => 'dark',
        };
        final localeWire = switch (prefs.locale) {
          ClientLocaleDto.system => 'system',
          ClientLocaleDto.enUs => 'en_US',
          ClientLocaleDto.zhCn => 'zh_CN',
        };
        final uiScaleModeWire = switch (prefs.uiScaleMode) {
          ClientUiScaleModeDto.auto => 'auto',
          ClientUiScaleModeDto.manual => 'manual',
        };
        final wallpaperFitWire = switch (prefs.wallpaperFit) {
          WallpaperFitDto.cover => 'cover',
          WallpaperFitDto.contain => 'contain',
          WallpaperFitDto.center => 'center',
        };
        final effectiveUiScale = (_env['uiScale'] as num?)?.toDouble() ??
            (prefs.uiScaleMode == ClientUiScaleModeDto.manual
                ? prefs.uiScalePct.clamp(kMinUiScalePct, kMaxUiScalePct) / 100.0
                : 1.0);
        final viewportWidth = (_env['viewportWidth'] as num?)?.toInt();
        final viewportHeight = (_env['viewportHeight'] as num?)?.toInt();
        return <String, Object?>{
          'themeMode': themeWire,
          'locale': localeWire,
          'uiScaleMode': uiScaleModeWire,
          'uiScalePct': prefs.uiScalePct.clamp(kMinUiScalePct, kMaxUiScalePct),
          'effectiveUiScale': effectiveUiScale,
          'dockOpacityPct': prefs.dockOpacityPct.clamp(
            kMinDockOpacityPct,
            kMaxDockOpacityPct,
          ),
          'dockBlurPx': prefs.dockBlurPx.clamp(0, kMaxDockBlurPx),
          'windowOpacityPct': prefs.windowOpacityPct.clamp(
            kMinWindowOpacityPct,
            kMaxWindowOpacityPct,
          ),
          'windowBlurPx': prefs.windowBlurPx.clamp(0, kMaxWindowBlurPx),
          'wallpaperFit': wallpaperFitWire,
          'wallpaperDimPct': prefs.wallpaperDimPct.clamp(
            0,
            kMaxWallpaperDimPct,
          ),
          'viewportWidth': viewportWidth,
          'viewportHeight': viewportHeight,
        };

      case 'host.getNodeStatus':
        _requireCapability(targetApp, capHostNodeRead);
        if (params['refreshDevices'] == true) {
          await controller.refreshDevices();
        }
        final activeAcct = controller.activeAccount;
        final status = controller.status;
        return <String, Object?>{
          'accountLabel': activeAcct?.label,
          'userHex': status?.userHex ?? activeAcct?.effectiveUserHex,
          'localAccountCount': controller.accounts.length,
          'online': controller.nodeId != null,
          'syncing': controller.busy || controller.syncingPulse,
          'dataDir': controller.dataDir,
          'deviceHex': status?.deviceHex ?? activeAcct?.effectiveDeviceHex,
          'endpointHex': status?.endpointHex,
          'addrs': status?.addrs ?? const <String>[],
          'devices': [
            for (final d in controller.devices)
              <String, Object?>{
                'deviceHex': d.deviceHex,
                'isLocal': d.isLocal,
                'status': switch (d.status) {
                  DeviceStatusDto.active => 'active',
                  DeviceStatusDto.managementHost => 'management_host',
                  DeviceStatusDto.retired => 'retired',
                },
              },
          ],
          'pendingPairingsCount': controller.pendingPairingsCount,
        };

      case 'host.updatePreferences':
        _requireCapability(targetApp, capHostPreferencesWrite);
        ClientThemeModeDto? nextTheme;
        if (params.containsKey('themeMode') && params['themeMode'] != null) {
          nextTheme = switch (params['themeMode'].toString()) {
            'system' => ClientThemeModeDto.system,
            'light' => ClientThemeModeDto.light,
            'dark' => ClientThemeModeDto.dark,
            final other => throw ArgumentError('invalid themeMode: $other'),
          };
        }
        ClientLocaleDto? nextLocale;
        if (params.containsKey('locale') && params['locale'] != null) {
          nextLocale = switch (params['locale'].toString()) {
            'system' => ClientLocaleDto.system,
            'en_US' => ClientLocaleDto.enUs,
            'zh_CN' => ClientLocaleDto.zhCn,
            final other => throw ArgumentError('invalid locale: $other'),
          };
        }
        ClientUiScaleModeDto? nextUiScaleMode;
        if (params.containsKey('uiScaleMode') &&
            params['uiScaleMode'] != null) {
          nextUiScaleMode = switch (params['uiScaleMode'].toString()) {
            'auto' => ClientUiScaleModeDto.auto,
            'manual' => ClientUiScaleModeDto.manual,
            final other => throw ArgumentError('invalid uiScaleMode: $other'),
          };
        }
        int? parseBoundedInt(String key, int min, int max) {
          if (!params.containsKey(key) || params[key] == null) return null;
          final raw = params[key];
          final int? parsed;
          if (raw is int) {
            parsed = raw;
          } else if (raw is num && raw.isFinite && raw == raw.truncateToDouble()) {
            parsed = raw.toInt();
          } else if (raw is String) {
            parsed = int.tryParse(raw.trim());
          } else {
            parsed = null;
          }
          if (parsed == null || parsed < min || parsed > max) {
            throw ArgumentError('$key must be an integer between $min and $max');
          }
          return parsed;
        }
        final nextUiScalePct = parseBoundedInt(
          'uiScalePct',
          kMinUiScalePct,
          kMaxUiScalePct,
        );
        final nextDockOpacityPct = parseBoundedInt(
          'dockOpacityPct',
          kMinDockOpacityPct,
          kMaxDockOpacityPct,
        );
        final nextDockBlurPx = parseBoundedInt(
          'dockBlurPx',
          0,
          kMaxDockBlurPx,
        );
        final nextWindowOpacityPct = parseBoundedInt(
          'windowOpacityPct',
          kMinWindowOpacityPct,
          kMaxWindowOpacityPct,
        );
        final nextWindowBlurPx = parseBoundedInt(
          'windowBlurPx',
          0,
          kMaxWindowBlurPx,
        );
        final nextWallpaperDimPct = parseBoundedInt(
          'wallpaperDimPct',
          0,
          kMaxWallpaperDimPct,
        );
        WallpaperFitDto? nextWallpaperFit;
        if (params.containsKey('wallpaperFit') &&
            params['wallpaperFit'] != null) {
          nextWallpaperFit = switch (params['wallpaperFit'].toString()) {
            'cover' => WallpaperFitDto.cover,
            'contain' => WallpaperFitDto.contain,
            'center' => WallpaperFitDto.center,
            final other => throw ArgumentError('invalid wallpaperFit: $other'),
          };
        }
        if (nextTheme != null ||
            nextLocale != null ||
            nextUiScaleMode != null ||
            nextUiScalePct != null ||
            nextDockOpacityPct != null ||
            nextDockBlurPx != null ||
            nextWindowOpacityPct != null ||
            nextWindowBlurPx != null ||
            nextWallpaperFit != null ||
            nextWallpaperDimPct != null) {
          await controller.updateClientPreferences(
            themeMode: nextTheme,
            locale: nextLocale,
            uiScaleMode: nextUiScaleMode,
            uiScalePct: nextUiScalePct,
            dockOpacityPct: nextDockOpacityPct,
            dockBlurPx: nextDockBlurPx,
            windowOpacityPct: nextWindowOpacityPct,
            windowBlurPx: nextWindowBlurPx,
            wallpaperFit: nextWallpaperFit,
            wallpaperDimPct: nextWallpaperDimPct,
          );
        }
        final updated = controller.preferences;
        return <String, Object?>{
          'themeMode': switch (updated.themeMode) {
            ClientThemeModeDto.system => 'system',
            ClientThemeModeDto.light => 'light',
            ClientThemeModeDto.dark => 'dark',
          },
          'locale': switch (updated.locale) {
            ClientLocaleDto.system => 'system',
            ClientLocaleDto.enUs => 'en_US',
            ClientLocaleDto.zhCn => 'zh_CN',
          },
          'uiScaleMode': switch (updated.uiScaleMode) {
            ClientUiScaleModeDto.auto => 'auto',
            ClientUiScaleModeDto.manual => 'manual',
          },
          'uiScalePct': updated.uiScalePct.clamp(
            kMinUiScalePct,
            kMaxUiScalePct,
          ),
          'dockOpacityPct': updated.dockOpacityPct.clamp(
            kMinDockOpacityPct,
            kMaxDockOpacityPct,
          ),
          'dockBlurPx': updated.dockBlurPx.clamp(0, kMaxDockBlurPx),
          'windowOpacityPct': updated.windowOpacityPct.clamp(
            kMinWindowOpacityPct,
            kMaxWindowOpacityPct,
          ),
          'windowBlurPx': updated.windowBlurPx.clamp(0, kMaxWindowBlurPx),
          'wallpaperFit': switch (updated.wallpaperFit) {
            WallpaperFitDto.cover => 'cover',
            WallpaperFitDto.contain => 'contain',
            WallpaperFitDto.center => 'center',
          },
          'wallpaperDimPct': updated.wallpaperDimPct.clamp(
            0,
            kMaxWallpaperDimPct,
          ),
        };

      case 'host.getAssetMeta':
        _requireAnyCapability(targetApp, const [
          capHostAssetRead,
          capHostAssetWrite,
        ]);
        final metaSlot = _requireNonEmptyString(params, 'slot');
        final assetInfo = await controller.hostGetAssetMeta(
          callerPid: pid,
          slot: metaSlot,
          nodeId: nodeId,
        );
        return <String, Object?>{
          'asset': hostAssetInfoToWireMap(assetInfo),
          'mediaUrl': (!useWebShell && assetInfo != null)
              ? _hostAssetMediaUrl(assetInfo)
              : null,
        };

      case 'host.readAssetRange':
        _requireAnyCapability(targetApp, const [
          capHostAssetRead,
          capHostAssetWrite,
        ]);
        final rangeSlot = _requireNonEmptyString(params, 'slot');
        final assetOffset =
            _parseOptionalNonNegativeBigInt(params['offset'], 'offset') ??
            BigInt.zero;
        final assetLen =
            _parseOptionalNonNegativeBigInt(params['len'], 'len') ??
            BigInt.from(1024 * 1024);
        final assetChunk = await controller.hostReadAssetRange(
          callerPid: pid,
          slot: rangeSlot,
          offset: assetOffset,
          len: assetLen,
          nodeId: nodeId,
        );
        return <String, Object?>{
          'data': assetChunk.data,
          'totalSize': assetChunk.totalSize.toInt(),
          'eof': assetChunk.eof,
        };

      case 'host.setAssetBytes':
        _requireCapability(targetApp, capHostAssetWrite);
        final setSlot = _requireNonEmptyString(params, 'slot');
        final assetFileName = _requireNonEmptyString(params, 'fileName');
        final assetBytes = _extractBytesParam(params);
        final savedAsset = await controller.hostSetAssetBytes(
          callerPid: pid,
          slot: setSlot,
          fileName: assetFileName,
          bytes: assetBytes,
          nodeId: nodeId,
        );
        return <String, Object?>{
          'asset': hostAssetInfoToWireMap(savedAsset),
          'mediaUrl': !useWebShell ? _hostAssetMediaUrl(savedAsset) : null,
        };

      case 'host.clearAsset':
        _requireCapability(targetApp, capHostAssetWrite);
        final clearSlot = _requireNonEmptyString(params, 'slot');
        await controller.hostClearAsset(
          callerPid: pid,
          slot: clearSlot,
          nodeId: nodeId,
        );
        return null;

      case 'host.openSecurityAction':
        final secAction = params['action']?.toString().trim() ?? '';
        const spaceLifecycleActions = <String>{
          'create_space',
          'join_space',
          'remove_space',
        };
        const accountAndDeviceActions = <String>{
          'accounts',
          'devices_pairing',
          'rename_account',
          'remove_account',
          'lock',
        };
        final SecurityActionGroupDto secGroup;
        final String requiredSecCap;
        if (spaceLifecycleActions.contains(secAction)) {
          secGroup = SecurityActionGroupDto.spaceLifecycle;
          requiredSecCap = capIntentSecuritySpaceLifecycle;
        } else if (accountAndDeviceActions.contains(secAction)) {
          secGroup = SecurityActionGroupDto.accountAndDevice;
          requiredSecCap = capIntentSecurityAccountAndDevice;
        } else {
          throw ArgumentError('unsupported security action: $secAction');
        }
        _requireCapability(targetApp, requiredSecCap);
        await controller.procCheckSecurityAction(
          pid: pid,
          group: secGroup,
          nodeId: nodeId,
        );
        _assertCanOpenHostModal(
          pid,
          desk.pid,
          actionDescription: 'trigger host security action',
        );
        final spaceHex = params['spaceHex']?.toString().trim().toLowerCase();
        if (secAction == 'remove_space' &&
            (spaceHex == null || spaceHex.isEmpty)) {
          throw ArgumentError('spaceHex is required for remove_space');
        }
        await uiDelegate.openSecurityAction(secAction, spaceHex: spaceHex);
        return null;

      default:
        throw ArgumentError('unsupported RPC method: $method');
    }
  }
}
