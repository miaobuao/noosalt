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

const String capWm = 'srv:connect:kernel.wm@1';
const String capPkgRead = 'srv:connect:kernel.pkg.read@1';
const String capPkgManage = 'srv:connect:kernel.pkg.manage@1';
const String capIntentOpen = 'srv:connect:kernel.portal.open@1';
const String capIntentSaveAs = 'srv:connect:kernel.portal.save_as@1';
const String capIntentPickFiles = 'srv:connect:kernel.portal.pick@1';
const String capIntentSetHostAsset = 'srv:connect:kernel.portal.host_asset@1';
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
    BigInt? expiresAtUnixSecs,
    required Future<CreatedInvitation> Function(
      GrantableRoleDto role,
      InviteAudienceSpec audience,
      BigInt? expiresAtUnixSecs,
    )
    onConfirm,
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

  static Map<String, Object?> _largeFileToWire(LargeFileDto f) =>
      <String, Object?>{
        'spaceHex': f.spaceHex,
        'spaceName': f.spaceName,
        'path': f.path,
        'fileName': f.fileName,
        'sizeBytes': f.sizeBytes.toInt(),
        'category': switch (f.category) {
          StorageItemCategoryDto.file => 'file',
          StorageItemCategoryDto.appData => 'app_data',
        },
      };

  static Map<String, Object?> _storageOverviewToWire(StorageOverviewDto o) =>
      <String, Object?>{
        'totalUsedBytes': o.totalUsedBytes.toInt(),
        'physicalBlobBytes': o.physicalBlobBytes.toInt(),
        'quotaBytes': o.quotaBytes?.toInt(),
        'availableDiskBytes': o.availableDiskBytes?.toInt(),
        'filesBytes': o.filesBytes.toInt(),
        'appDataBytes': o.appDataBytes.toInt(),
        'historyBytes': o.historyBytes.toInt(),
        'reclaimableBytes': o.reclaimableBytes.toInt(),
        'otherBytes': o.otherBytes.toInt(),
        'reclaimableChunkCount': o.reclaimableChunkCount.toInt(),
        'reclaimBlockedPendingSync': o.reclaimBlockedPendingSync,
        'truncated': o.truncated,
        'largeFileThresholdBytes': o.largeFileThresholdBytes.toInt(),
        'spaces': [
          for (final s in o.spaces)
            <String, Object?>{
              'spaceHex': s.spaceHex,
              'name': s.name,
              'isPersonal': s.isPersonal,
              'canRemove': s.canRemove,
              'iconDataUrl': s.iconDataUrl,
              'totalBytes': s.totalBytes.toInt(),
              'filesBytes': s.filesBytes.toInt(),
              'appDataBytes': s.appDataBytes.toInt(),
              'otherBytes': s.otherBytes.toInt(),
              'largestFiles': [
                for (final f in s.largestFiles) _largeFileToWire(f),
              ],
            },
        ],
        'largestFiles': [
          for (final f in o.largestFiles) _largeFileToWire(f),
        ],
      };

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
    return <String, Object?>{
      'abiVersion': 1,
      'pid': proc.pid.toInt(),
      'ppid': proc.ppid?.toInt(),
      'appId': proc.appId,
      'sourceSpaceHex': proc.sourceSpaceHex,
      'name': proc.name,
      'iconDataUrl': proc.iconDataUrl,
      'kind': _processKindWire(proc.kind),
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

  Uint8List? _extractBinaryAttachment(Map<String, dynamic> map) {
    for (final key in const ['bytes', 'payload', 'data', 'input']) {
      if (!map.containsKey(key)) continue;
      final raw = map[key];
      if (raw == null) {
        if (key != 'data') map.remove(key);
        continue;
      }
      if (raw is Uint8List) {
        map.remove(key);
        return raw;
      }
      if (raw is List<int>) {
        map.remove(key);
        return Uint8List.fromList(raw);
      }
      if (raw is List && key == 'bytes') {
        final bytes = Uint8List(raw.length);
        for (var i = 0; i < raw.length; i++) {
          final e = raw[i];
          if (e is! int || e < 0 || e > 255) {
            throw ArgumentError('invalid binary byte array element at index $i');
          }
          bytes[i] = e;
        }
        map.remove(key);
        return bytes;
      }
    }
    if (map['payload'] is Map) {
      final nested = Map<String, dynamic>.from(map['payload'] as Map);
      for (final key in const ['bytes', 'data', 'input']) {
        final raw = nested[key];
        if (raw is Uint8List) {
          nested.remove(key);
          if (nested.isEmpty) {
            map.remove('payload');
          } else {
            map['payload'] = nested;
          }
          return raw;
        }
      }
    }
    return null;
  }

  ServiceTargetInputDto _parseSrvTargetInput(Map<String, dynamic> params) {
    final targetRaw = params['target'];
    if (targetRaw is Map) {
      final t = Map<String, dynamic>.from(targetRaw);
      final kind = t['kind']?.toString().trim().toLowerCase();
      final contract =
          _optionalTrimmedString(t['contract']) ??
          _optionalTrimmedString(t['serviceId']) ??
          '';
      if (contract.isEmpty) {
        throw const HostRpcException(
          ClientErrorCodeDto.invalidInput,
          'contract is required',
        );
      }
      if (kind == 'instance') {
        final instanceId = _optionalTrimmedString(t['instanceId']) ?? '';
        if (instanceId.isEmpty) {
          throw const HostRpcException(
            ClientErrorCodeDto.invalidInput,
            'instanceId is required for instance target',
          );
        }
        return ServiceTargetInputDto(
          kind: ServiceTargetKindDto.instance,
          contract: contract,
          instanceId: instanceId,
        );
      }
      return ServiceTargetInputDto(
        kind: ServiceTargetKindDto.contract,
        contract: contract,
        spaceHex: _optionalTrimmedString(t['spaceHex']),
      );
    }
    final contract =
        _optionalTrimmedString(params['contract']) ??
        _optionalTrimmedString(params['serviceId']) ??
        '';
    if (contract.isEmpty) {
      throw const HostRpcException(
        ClientErrorCodeDto.invalidInput,
        'serviceId or contract is required',
      );
    }
    final instanceId = _optionalTrimmedString(params['instanceId']);
    if (instanceId != null) {
      return ServiceTargetInputDto(
        kind: ServiceTargetKindDto.instance,
        contract: contract,
        instanceId: instanceId,
      );
    }
    return ServiceTargetInputDto(
      kind: ServiceTargetKindDto.contract,
      contract: contract,
      spaceHex: _optionalTrimmedString(params['spaceHex']),
    );
  }

  List<ServiceHandleAttachmentDto>? _parseSrvHandleAttachments(Object? raw) {
    if (raw is! List || raw.isEmpty) return null;
    final out = <ServiceHandleAttachmentDto>[];
    for (final item in raw) {
      if (item is! Map) {
        throw const HostRpcException(
          ClientErrorCodeDto.invalidInput,
          'handles entries must be objects',
        );
      }
      final path = _optionalTrimmedString(item['path']);
      if (path == null) {
        throw const HostRpcException(
          ClientErrorCodeDto.invalidInput,
          'handle attachment requires path',
        );
      }
      final scopeRaw = item['scope']?.toString().trim().toLowerCase();
      final scope = scopeRaw == 'connection'
          ? InboundHandleScopeDto.connection
          : InboundHandleScopeDto.call;
      out.add(
        ServiceHandleAttachmentDto(
          path: path,
          writable: item['writable'] == true,
          scope: scope,
        ),
      );
    }
    return out;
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

  InviteAudienceSpec _parseGrantAudience(Object? raw) {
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
        return InviteAudienceSpec(
          kind: InviteAudienceKind.targeted,
          targetUserHex: targetUserHex,
        );
      case 'open':
        if (_optionalTrimmedString(raw['targetUserHex']) != null) {
          throw ArgumentError('open audience cannot specify targetUserHex');
        }
        final maxUses = _parseOptionalPositiveInt(raw['maxUses'], 'maxUses');
        return InviteAudienceSpec(
          kind: InviteAudienceKind.open,
          maxUses: maxUses,
        );
      default:
        throw ArgumentError('invalid audience kind: $kind');
    }
  }

  Map<String, Object?> _inviteAudienceToWire(InviteAudienceSpec aud) =>
      switch (aud.kind) {
        InviteAudienceKind.targeted => <String, Object?>{
          'kind': 'targeted',
          'targetUserHex': aud.targetUserHex ?? '',
        },
        InviteAudienceKind.open => <String, Object?>{
          'kind': 'open',
          if (aud.maxUses != null) 'maxUses': aud.maxUses,
        },
      };

  Future<ServiceCallResponseDto> _callKernelSrv(
    BigInt pid,
    String contract,
    String method,
    Map<String, Object?> params, {
    Uint8List? binaryPayload,
    String? hostApprovalId,
  }) async {
    final key = (pid, contract);
    var connId = _kernelSrvConns[key];
    if (connId == null) {
      final conn = await controller.srvConnect(pid, contract, nodeId: nodeId);
      connId = conn.connectionId;
      _kernelSrvConns[key] = connId;
    }
    try {
      return await controller.srvCall(
        pid,
        connId,
        method,
        jsonEncode(params),
        binaryPayload: binaryPayload,
        hostApprovalId: hostApprovalId,
        nodeId: nodeId,
      );
    } on ClientErrorDto catch (e) {
      if (e.code != ClientErrorCodeDto.notFound) rethrow;
      _kernelSrvConns.remove(key);
      final conn = await controller.srvConnect(pid, contract, nodeId: nodeId);
      _kernelSrvConns[key] = conn.connectionId;
      return controller.srvCall(
        pid,
        conn.connectionId,
        method,
        jsonEncode(params),
        binaryPayload: binaryPayload,
        hostApprovalId: hostApprovalId,
        nodeId: nodeId,
      );
    }
  }

  List<BigInt> _parseBigIntList(Object? raw) {
    if (raw is! List) return const <BigInt>[];
    final out = <BigInt>[];
    for (final item in raw) {
      final parsed = _parseOptionalBigInt(item);
      if (parsed != null) out.add(parsed);
    }
    return out;
  }

  HostAssetInfoDto? _hostAssetFromJson(Object? raw) {
    if (raw is! Map) return null;
    final slot = raw['slot']?.toString();
    final fileName = raw['fileName']?.toString();
    final mime = raw['mime']?.toString();
    if (slot == null || fileName == null || mime == null) return null;
    return HostAssetInfoDto(
      slot: slot,
      revision: _parseOptionalBigInt(raw['revision']) ?? BigInt.zero,
      fileName: fileName,
      mime: mime,
      kind: raw['kind']?.toString() == 'video'
          ? HostAssetMediaKindDto.video
          : HostAssetMediaKindDto.image,
      sizeBytes: _parseOptionalBigInt(raw['sizeBytes']) ?? BigInt.zero,
    );
  }

  PackageSummaryDto _packageSummaryFromJson(Map<String, dynamic> m) {
    Map<String, String> strMap(Object? raw) {
      if (raw is! Map) return const <String, String>{};
      return <String, String>{
        for (final e in raw.entries) e.key.toString(): e.value?.toString() ?? '',
      };
    }

    Map<String, Map<String, String>> nestedStrMap(Object? raw) {
      if (raw is! Map) return const <String, Map<String, String>>{};
      return <String, Map<String, String>>{
        for (final e in raw.entries) e.key.toString(): strMap(e.value),
      };
    }

    List<String> strList(Object? raw) => raw is List
        ? raw.map((e) => e.toString()).toList()
        : const <String>[];

    List<AppMountSpecDto> mountList(Object? raw) {
      if (raw is! List) return const <AppMountSpecDto>[];
      return raw
          .whereType<Map<Object?, Object?>>()
          .map(
            (e) => AppMountSpecDto(
              mountPoint: e['mountPoint']?.toString() ?? '',
              spaceSubpath: e['spaceSubpath']?.toString() ?? '/',
              writable: e['writable'] == true,
            ),
          )
          .toList();
    }

    LaunchTypeDto parseLaunch(Object? raw) => switch (raw?.toString()) {
      'specified' => LaunchTypeDto.specified,
      'multiton' => LaunchTypeDto.multiton,
      _ => LaunchTypeDto.singleton,
    };

    return PackageSummaryDto(
      appId: m['appId']?.toString() ?? '',
      sourceSpaceHex: _optionalTrimmedString(m['sourceSpaceHex']),
      name: strMap(m['name']),
      version: m['version']?.toString() ?? '',
      entry: m['entry']?.toString() ?? '',
      description: m['description'] is Map ? strMap(m['description']) : null,
      iconDataUrl: _optionalTrimmedString(m['iconDataUrl']),
      scope: m['scope']?.toString() == 'home'
          ? DomainKindDto.home
          : DomainKindDto.space,
      uiKit: m['uiKit'] == true,
      launchType: parseLaunch(m['launchType']),
      availability: m['availability']?.toString() == 'Global'
          ? PackageAvailabilityDto.global
          : PackageAvailabilityDto.spaceScoped,
      sourcePath: m['sourcePath']?.toString() ?? '',
      installStatus: switch (m['installStatus']?.toString()) {
        'Installed' => PackageInstallStatusDto.installed,
        'UpdateAvailable' => PackageInstallStatusDto.updateAvailable,
        _ => PackageInstallStatusDto.notInstalled,
      },
      installedHashHex: _optionalTrimmedString(m['installedHashHex']),
      sourceHashHex: _optionalTrimmedString(m['sourceHashHex']),
      permissionSetHashHex: _optionalTrimmedString(m['permissionSetHashHex']),
      httpHosts: strList(m['httpHosts']),
      requestedMounts: mountList(m['requestedMounts']),
      approvedMounts: mountList(m['approvedMounts']),
      mountReasons: nestedStrMap(m['mountReasons']),
      requestedCapabilities: strList(m['requestedCapabilities']),
      approvedCapabilities: strList(m['approvedCapabilities']),
      capabilityReasons: nestedStrMap(m['capabilityReasons']),
      fileHandlers: m['fileHandlers'] is List
          ? (m['fileHandlers'] as List)
              .whereType<Map<Object?, Object?>>()
              .map(
                (h) => FileHandlerDto(
                  id: h['id']?.toString() ?? '',
                  actions: strList(h['actions']),
                  mimeTypes: strList(h['mimeTypes']),
                  extensions: strList(h['extensions']),
                ),
              )
              .toList()
          : const <FileHandlerDto>[],
      services: m['services'] is List
          ? (m['services'] as List)
              .whereType<Map<Object?, Object?>>()
              .map(
                (s) => ServiceSpecDto(
                  id: s['id']?.toString() ?? '',
                  entry: s['entry']?.toString() ?? '',
                  triggers: strList(s['triggers']),
                ),
              )
              .toList()
          : const <ServiceSpecDto>[],
      provides: strList(m['provides']),
      units: m['units'] is List
          ? (m['units'] as List)
              .whereType<Map<Object?, Object?>>()
              .map(
                (u) => UnitSummaryDto(
                  id: u['id']?.toString() ?? '',
                  kind: switch (u['kind']?.toString()) {
                    'Service' => UnitKindDto.service,
                    'Oneshot' => UnitKindDto.oneshot,
                    _ => UnitKindDto.surface,
                  },
                  activation: u['activation']?.toString() == 'OnDemand'
                      ? UnitActivationDto.onDemand
                      : UnitActivationDto.manual,
                  launchType: parseLaunch(u['launchType']),
                  exported: u['exported'] == true,
                  provides: strList(u['provides']),
                ),
              )
              .toList()
          : const <UnitSummaryDto>[],
    );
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

  Map<String, Object?> openTargetToMap(OpenTargetDto t) => {
    'handleId': t.handleId,
    'path': t.path,
    'displayPath': t.displayPath,
    'name': t.name,
    'mime': t.mime,
    'action': t.action,
    'writable': t.writable,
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

  Map<String, Object?>? _parseOptionalImageBoundsMap(Object? raw) {
    if (raw == null) return null;
    if (raw is! Map) {
      throw ArgumentError('bounds must be an object');
    }
    final maxBytes = _parseOptionalNonNegativeBigInt(
      raw['maxBytes'],
      'maxBytes',
    );
    final maxWidth = _parseOptionalPositiveInt(raw['maxWidth'], 'maxWidth');
    final maxHeight = _parseOptionalPositiveInt(raw['maxHeight'], 'maxHeight');
    final maxFrames = _parseOptionalPositiveInt(raw['maxFrames'], 'maxFrames');
    final maxTotalPixels = _parseOptionalNonNegativeBigInt(
      raw['maxTotalPixels'] ?? raw['maxPixels'],
      'maxTotalPixels',
    );
    return <String, Object?>{
      if (maxBytes != null) 'maxBytes': maxBytes.toInt(),
      'maxWidth': ?maxWidth,
      'maxHeight': ?maxHeight,
      'maxFrames': ?maxFrames,
      if (maxTotalPixels != null) 'maxTotalPixels': maxTotalPixels.toInt(),
    };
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
    final granted = capability == capNetHttpPrefix
        ? proc.capabilities.any((c) => c.startsWith(capNetHttpPrefix))
        : proc.capabilities.contains(capability);
    if (!granted) {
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

  LaunchedProcessDto _withUpdatedProcessGrants(
    LaunchedProcessDto cur, {
    required List<VfsMountDto> mounts,
    List<String>? capabilities,
  }) {
    final nextCaps = capabilities ?? cur.capabilities;
    final nextHttpHosts = capabilities == null
        ? cur.httpHosts
        : nextCaps
              .where((c) => c.startsWith(capNetHttpPrefix))
              .map((c) => c.substring(capNetHttpPrefix.length))
              .toList();
    return LaunchedProcessDto(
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
      treeHashHex: cur.treeHashHex,
      entryPath: cur.entryPath,
      entryHtml: cur.entryHtml,
      appFiles: cur.appFiles,
      mounts: mounts,
      capabilities: nextCaps,
      httpHosts: nextHttpHosts,
    );
  }

  void _applyMountsUpdate(
    BigInt pid,
    List<VfsMountDto> mounts,
    LaunchedProcessDto desk,
  ) {
    _webShell.invalidatePid(pid);
    if (pid == desk.pid) {
      _desktopProc = _withUpdatedProcessGrants(desk, mounts: mounts);
      onRootMountsChanged?.call(mounts);
    } else {
      final existing = _children[pid];
      if (existing != null) {
        _children[pid] = existing.withProcess(
          _withUpdatedProcessGrants(existing.process, mounts: mounts),
        );
      }
    }
    final mountsWire = mountsToList(mounts);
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
  }

  void _applyPermissionProcessUpdates(
    List<PermissionProcessUpdateDto> updates,
    LaunchedProcessDto desk,
  ) {
    for (final u in updates) {
      _webShell.invalidatePid(u.pid);
      if (u.pid == desk.pid) {
        _desktopProc = _withUpdatedProcessGrants(
          _desktopProc ?? desk,
          mounts: u.mounts,
          capabilities: u.capabilities,
        );
        onRootMountsChanged?.call(u.mounts);
      } else {
        final existing = _children[u.pid];
        if (existing != null) {
          _children[u.pid] = existing.withProcess(
            _withUpdatedProcessGrants(
              existing.process,
              mounts: u.mounts,
              capabilities: u.capabilities,
            ),
          );
        }
      }
      final mountsWire = mountsToList(u.mounts);
      transportDelegate.pushEvent(u.pid, 'host-update', <String, Object?>{
        'meta': <String, Object?>{
          'mounts': mountsWire,
          'capabilities': u.capabilities,
        },
      });
      if (u.pid != desk.pid) {
        transportDelegate.pushEvent(desk.pid, 'wm-event', <String, Object?>{
          'payload': <String, Object?>{
            'kind': 'mounts-updated',
            'pid': u.pid.toInt(),
            'mounts': mountsWire,
          },
        });
      }
    }
  }

  static PermissionTargetDto _parsePermissionTarget(Object? raw) {
    if (raw is! Map) {
      throw const HostRpcException(
        ClientErrorCodeDto.invalidInput,
        'target must be an object',
      );
    }
    final kindRaw = raw['kind']?.toString().trim() ?? '';
    switch (kindRaw) {
      case 'capability':
        final key = raw['key']?.toString().trim() ?? '';
        if (key.isEmpty) {
          throw const HostRpcException(
            ClientErrorCodeDto.invalidInput,
            'capability key is required',
          );
        }
        return PermissionTargetDto(
          kind: PermissionTargetKindDto.capability,
          key: key,
        );
      case 'httpEndpoint':
        final scheme = (raw['scheme']?.toString().trim().isNotEmpty == true)
            ? raw['scheme']!.toString().trim().toLowerCase()
            : 'https';
        final host = raw['host']?.toString().trim() ?? '';
        final portRaw = raw['port'];
        final port = portRaw is num
            ? portRaw.toInt()
            : int.tryParse(portRaw?.toString() ?? '');
        if (host.isEmpty || port == null || port <= 0 || port > 65535) {
          throw const HostRpcException(
            ClientErrorCodeDto.invalidInput,
            'httpEndpoint requires valid host and port',
          );
        }
        return PermissionTargetDto(
          kind: PermissionTargetKindDto.httpEndpoint,
          scheme: scheme,
          host: host,
          port: port,
        );
      case 'handle':
        final handleId = raw['handleId']?.toString().trim() ?? '';
        if (handleId.isEmpty) {
          throw const HostRpcException(
            ClientErrorCodeDto.invalidInput,
            'handleId is required',
          );
        }
        return PermissionTargetDto(
          kind: PermissionTargetKindDto.handle,
          handleId: handleId,
        );
      default:
        throw HostRpcException(
          ClientErrorCodeDto.invalidInput,
          'unsupported permission target kind: $kindRaw',
        );
    }
  }

  static PermissionDecisionDto _parseHostPermissionDecision(Object? raw) {
    return switch (raw?.toString().trim()) {
      'grant_persistent' || 'granted' => PermissionDecisionDto.grantPersistent,
      'prompt' => PermissionDecisionDto.prompt,
      'deny' || 'denied' => PermissionDecisionDto.deny,
      _ => throw const HostRpcException(
        ClientErrorCodeDto.invalidInput,
        'decision must be grant_persistent, prompt, or deny',
      ),
    };
  }

  static String _permissionStateWire(PermissionStateDto s) => switch (s) {
    PermissionStateDto.granted => 'granted',
    PermissionStateDto.prompt => 'prompt',
    PermissionStateDto.denied => 'denied',
  };

  static String? _permissionPersistenceWire(PermissionPersistenceDto? p) =>
      switch (p) {
        PermissionPersistenceDto.session => 'session',
        PermissionPersistenceDto.persistent => 'persistent',
        null => null,
      };

  static Map<String, Object?> _pickedHandleToWire(PickedHandleDto h) =>
      <String, Object?>{
        'handleId': h.handleId,
        'kind': h.kind,
        'path': h.path,
        'displayName': h.displayName,
        'writable': h.writable,
        'persistent': h.persistent,
        'spaceHex': h.spaceHex,
        'size': h.size?.toInt(),
      };

  static Map<String, Object?> _permissionTargetToWire(PermissionTargetDto t) =>
      switch (t.kind) {
        PermissionTargetKindDto.capability => <String, Object?>{
          'kind': 'capability',
          'key': t.key ?? '',
        },
        PermissionTargetKindDto.httpEndpoint => <String, Object?>{
          'kind': 'httpEndpoint',
          'scheme': t.scheme ?? 'https',
          'host': t.host ?? '',
          'port': t.port ?? 443,
        },
        PermissionTargetKindDto.handle => <String, Object?>{
          'kind': 'handle',
          'handleId': t.handleId ?? '',
        },
      };

  static Map<String, Object?> _permissionResultToWire({
    required PermissionStateDto state,
    PermissionPersistenceDto? persistence,
    PickedHandleDto? handle,
  }) => <String, Object?>{
    'state': _permissionStateWire(state),
    'persistence': _permissionPersistenceWire(persistence),
    if (handle != null) 'handle': _pickedHandleToWire(handle),
  };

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
        final httpTarget = PermissionTargetDto(
          kind: PermissionTargetKindDto.httpEndpoint,
          scheme: reqScheme,
          host: reqHost,
          port: reqPort,
        );
        final prepared = await controller.permissionsPrepareRequest(
          pid: pid,
          target: httpTarget,
          nodeId: nodeId,
        );
        if (prepared.state == PermissionStateDto.granted) {
          return HostHttpTargetDecision.allow(
            allowExplicitLoopback: isPrivateOrReservedHostLiteral(reqHost),
          );
        }
        if (prepared.state != PermissionStateDto.prompt ||
            prepared.approvalId == null) {
          return HostHttpTargetDecision.deny(
            prepared.reason ??
                'HTTP access denied for $reqScheme://$reqHost:$reqPort',
          );
        }
        final choice = await uiDelegate.showCapabilityGrant(
          appName: _resolveAppLabel(targetApp.name, targetApp.appId),
          target: httpTarget,
          reason: prepared.reason,
        );
        final committed = await controller.permissionsCommitApproval(
          pid: pid,
          approvalId: prepared.approvalId!,
          decision: choice?.decision ?? PermissionDecisionDto.prompt,
          nodeId: nodeId,
        );
        if (deskPid != null && _desktopProc != null) {
          _applyPermissionProcessUpdates(committed.updates, _desktopProc!);
        }
        if (committed.state != PermissionStateDto.granted) {
          return HostHttpTargetDecision.deny(
            'User denied HTTP access to $reqScheme://$reqHost:$reqPort',
          );
        }
        return HostHttpTargetDecision.allow(
          allowExplicitLoopback: isPrivateOrReservedHostLiteral(reqHost),
        );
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

  WebShellVfsBridge _webShellVfsBridge(BigInt pid) {
    return WebShellVfsBridge(
      stat: (path) => controller.vfsStat(pid, path, nodeId: nodeId),
      readdir: (path) => controller.vfsReaddir(pid, path, nodeId: nodeId),
      read: (path) => controller.vfsRead(pid, path, nodeId: nodeId),
      write: (path, data) =>
          controller.vfsWrite(pid, path, data, nodeId: nodeId),
      mkdir: (path) => controller.vfsMkdir(pid, path, nodeId: nodeId),
      mkdirWithPolicy: (path, policy) => controller.vfsMkdir(
        pid,
        path,
        writePolicy: policy,
        nodeId: nodeId,
      ),
      writeWithPolicy: (path, data, policy) => controller.vfsWriteWithPolicy(
        pid,
        path,
        data,
        policy,
        nodeId: nodeId,
      ),
      remove: (path) => controller.vfsRemove(pid, path, nodeId: nodeId),
      rename: (from, to) =>
          controller.vfsRename(pid, from, to, nodeId: nodeId),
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
        method != 'sys.disconnect' &&
        method != 'srv.connect' &&
        method != 'srv.disconnect' &&
        method != 'srv.ready' &&
        method != 'srv.unready' &&
        method != 'srv.listInstances' &&
        method != 'srv.callChunk' &&
        method != 'srv.callReply' &&
        method != 'srv.callError' &&
        method != 'srv.callCancel' &&
        method != 'srv.emit' &&
        method != 'srv.ack') {
      final forwardedParams = Map<String, dynamic>.from(params);
      final parsedHandles = _parseSrvHandleAttachments(
        forwardedParams.remove('__srvHandles'),
      );
      final binaryPayload = _extractBinaryAttachment(forwardedParams);
      final resp = await controller.srvCall(
        pid,
        trimmedConnId,
        method,
        jsonEncode(forwardedParams),
        binaryPayload: binaryPayload,
        handles: parsedHandles,
        hostApprovalId: null,
        nodeId: nodeId,
      );
      if (resp.pendingApproval != null) {
        throw const HostRpcException(
          ClientErrorCodeDto.permissionDenied,
          'native host confirmation required',
        );
      }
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

      case 'pkg.listInstalled':
        _requireAnyCapability(targetApp, const [capPkgRead, capPkgManage]);
        final installedResp = await _callKernelSrv(
          pid,
          'kernel.pkg.read@1',
          'listInstalled',
          const <String, Object?>{},
        );
        return jsonDecode(installedResp.resultJson);

      case 'pkg.inspectSource':
        _requireAnyCapability(targetApp, const [capPkgRead, capPkgManage]);
        final sourcePath = params['sourcePath']?.toString() ?? '';
        final sourceSpaceHex = _optionalTrimmedString(params['sourceSpaceHex']);
        final inspectResp = await _callKernelSrv(
          pid,
          'kernel.pkg.read@1',
          'inspectSource',
          <String, Object?>{
            'sourcePath': sourcePath,
            'sourceSpaceHex': ?sourceSpaceHex,
          },
        );
        return jsonDecode(inspectResp.resultJson);

      case 'pkg.installFromSource':
        _requireCapability(targetApp, capPkgManage);
        _assertCanOpenHostModal(
          pid,
          desk.pid,
          actionDescription: 'open package approval dialog',
        );
        final sourcePath = params['sourcePath']?.toString() ?? '';
        final sourceSpaceHex = _optionalTrimmedString(params['sourceSpaceHex']);
        final prepResp = await _callKernelSrv(
          pid,
          'kernel.pkg.manage@1',
          'installFromSource',
          <String, Object?>{
            'sourcePath': sourcePath,
            'sourceSpaceHex': ?sourceSpaceHex,
          },
        );
        final pendingInstall = prepResp.pendingApproval;
        if (pendingInstall == null) {
          throw const HostRpcException(
            ClientErrorCodeDto.permissionDenied,
            'kernel did not issue install approval challenge',
          );
        }
        final prepDetails = Map<String, dynamic>.from(
          jsonDecode(pendingInstall.detailsJson) as Map,
        );
        final summary = _packageSummaryFromJson(
          Map<String, dynamic>.from(prepDetails['summary'] as Map),
        );
        final approval = await uiDelegate.showPackageApproval(
          summary,
          isUpdate:
              summary.installStatus == PackageInstallStatusDto.updateAvailable,
        );
        switch (approval) {
          case null:
            return <String, Object?>{'status': 'cancelled'};
          case PackageApproved(
            :final mounts,
            :final capabilities,
            :final availability,
          ):
            final commitResp = await _callKernelSrv(
              pid,
              'kernel.pkg.manage@1',
              'installFromSource',
              <String, Object?>{
                'sourcePath': sourcePath,
                'sourceSpaceHex': ?sourceSpaceHex,
                'approvedMounts': mounts.map(_mountSpecToMap).toList(),
                'approvedCapabilities': capabilities,
                'availability': availability == PackageAvailabilityDto.global
                    ? 'Global'
                    : 'SpaceScoped',
                'installedAtMs': DateTime.now().millisecondsSinceEpoch,
                'expectedSourceHashHex': ?summary.sourceHashHex,
              },
              hostApprovalId: pendingInstall.approvalId,
            );
            controller.notifyPackagesMutated(nodeId: nodeId);
            final committed = Map<String, dynamic>.from(
              jsonDecode(commitResp.resultJson) as Map,
            );
            final killedPids = _parseBigIntList(committed['killedPids']);
            await _handleKilledPids(killedPids);
            return <String, Object?>{
              'status': 'installed',
              'summary': committed['summary'],
              'killedPids': killedPids.map((k) => k.toInt()).toList(),
            };
        }

      case 'pkg.updateIfNotExpanded':
        _requireCapability(targetApp, capPkgManage);
        final sourcePath = params['sourcePath']?.toString() ?? '';
        final sourceSpaceHex = _optionalTrimmedString(params['sourceSpaceHex']);
        final updateResp = await _callKernelSrv(
          pid,
          'kernel.pkg.manage@1',
          'updateIfNotExpanded',
          <String, Object?>{
            'sourcePath': sourcePath,
            'sourceSpaceHex': ?sourceSpaceHex,
            'installedAtMs': DateTime.now().millisecondsSinceEpoch,
          },
        );
        final updateBody = Map<String, dynamic>.from(
          jsonDecode(updateResp.resultJson) as Map,
        );
        if (updateBody['reapprovalRequired'] != true) {
          controller.notifyPackagesMutated(nodeId: nodeId);
          final killedPids = _parseBigIntList(updateBody['killedPids']);
          await _handleKilledPids(killedPids);
          return <String, Object?>{
            'status': 'updated',
            'summary': updateBody['summary'],
            'killedPids': killedPids.map((k) => k.toInt()).toList(),
          };
        }
        final pendingUpdate = updateResp.pendingApproval;
        if (pendingUpdate == null) {
          throw const HostRpcException(
            ClientErrorCodeDto.permissionDenied,
            'kernel did not issue reapproval challenge',
          );
        }
        _assertCanOpenHostModal(
          pid,
          desk.pid,
          actionDescription: 'open package reapproval dialog',
        );
        final updateSummary = _packageSummaryFromJson(
          Map<String, dynamic>.from(updateBody['summary'] as Map),
        );
        final approval = await uiDelegate.showPackageApproval(
          updateSummary,
          isUpdate: true,
        );
        switch (approval) {
          case null:
            return <String, Object?>{'status': 'cancelled'};
          case PackageApproved(
            :final mounts,
            :final capabilities,
            :final availability,
          ):
            final commitResp = await _callKernelSrv(
              pid,
              'kernel.pkg.manage@1',
              'installFromSource',
              <String, Object?>{
                'sourcePath': sourcePath,
                'sourceSpaceHex': ?sourceSpaceHex,
                'approvedMounts': mounts.map(_mountSpecToMap).toList(),
                'approvedCapabilities': capabilities,
                'availability': availability == PackageAvailabilityDto.global
                    ? 'Global'
                    : 'SpaceScoped',
                'installedAtMs': DateTime.now().millisecondsSinceEpoch,
                'expectedSourceHashHex': ?updateSummary.sourceHashHex,
              },
              hostApprovalId: pendingUpdate.approvalId,
            );
            controller.notifyPackagesMutated(nodeId: nodeId);
            final committed = Map<String, dynamic>.from(
              jsonDecode(commitResp.resultJson) as Map,
            );
            final killedPids = _parseBigIntList(committed['killedPids']);
            await _handleKilledPids(killedPids);
            return <String, Object?>{
              'status': 'installed',
              'summary': committed['summary'],
              'killedPids': killedPids.map((k) => k.toInt()).toList(),
            };
        }

      case 'pkg.uninstall':
        _requireCapability(targetApp, capPkgManage);
        final appId = params['appId']?.toString() ?? '';
        final sourceSpaceHex = _optionalTrimmedString(params['sourceSpaceHex']);
        final uninstallResp = await _callKernelSrv(
          pid,
          'kernel.pkg.manage@1',
          'uninstall',
          <String, Object?>{
            'appId': appId,
            'sourceSpaceHex': ?sourceSpaceHex,
          },
        );
        controller.notifyPackagesMutated(nodeId: nodeId);
        final uninstallBody = Map<String, dynamic>.from(
          jsonDecode(uninstallResp.resultJson) as Map,
        );
        final killedPids = _parseBigIntList(uninstallBody['killedPids']);
        await _handleKilledPids(killedPids);
        return <String, Object?>{
          'removed': uninstallBody['removed'] == true,
          'killedPids': killedPids.map((k) => k.toInt()).toList(),
        };

      case 'bindings.list':
        _requireAnyCapability(targetApp, const [
          capPkgRead,
          capPkgManage,
          capWm,
        ]);
        final bindingsResp = await _callKernelSrv(
          pid,
          'kernel.pkg.read@1',
          'bindingsList',
          const <String, Object?>{},
        );
        return jsonDecode(bindingsResp.resultJson);

      case 'bindings.set':
        _requireCapability(targetApp, capPkgManage);
        final bindingSourceSpace = _optionalTrimmedString(
          params['targetSourceSpaceHex'],
        );
        final bindingUnitId = params['targetUnitId']?.toString();
        await _callKernelSrv(
          pid,
          'kernel.pkg.manage@1',
          'bindingsSet',
          <String, Object?>{
            'scope': params['scope']?.toString() ?? '',
            'matchKind': params['matchKind']?.toString() ?? '',
            'key': params['key']?.toString() ?? '',
            'targetPackageId': params['targetPackageId']?.toString() ?? '',
            'targetSourceSpaceHex': ?bindingSourceSpace,
            'targetUnitId': ?bindingUnitId,
          },
        );
        controller.notifyPackagesMutated(nodeId: nodeId);
        return null;

      case 'bindings.clear':
        _requireCapability(targetApp, capPkgManage);
        await _callKernelSrv(
          pid,
          'kernel.pkg.manage@1',
          'bindingsClear',
          <String, Object?>{
            'scope': params['scope']?.toString() ?? '',
            'matchKind': params['matchKind']?.toString() ?? '',
            'key': params['key']?.toString() ?? '',
          },
        );
        controller.notifyPackagesMutated(nodeId: nodeId);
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
        if (!targetApp.capabilities.contains(capIntentSetHostAsset) &&
            !targetApp.capabilities.contains(capHostAssetWrite)) {
          throw const HostRpcException(
            ClientErrorCodeDto.permissionDenied,
            'permission denied: $capIntentSetHostAsset required',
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
        final bounds = _parseOptionalImageBoundsMap(params['bounds']);
        final sanitizedResp = await _callKernelSrv(
          pid,
          'kernel.media@1',
          'sanitizeRaster',
          <String, Object?>{'bounds': ?bounds},
          binaryPayload: rawImgBytes,
        );
        final sanitizedMeta = Map<String, Object?>.from(
          jsonDecode(sanitizedResp.resultJson) as Map,
        );
        sanitizedMeta['bytes'] = sanitizedResp.binary?.payload ?? Uint8List(0);
        return sanitizedMeta;

      case 'media.readSafeImage':
        final imgPath = _requirePathParam(params);
        final imgBounds = _parseOptionalImageBoundsMap(params['bounds']);
        final safeImgResp = await _callKernelSrv(
          pid,
          'kernel.media@1',
          'readSafeImage',
          <String, Object?>{
            'path': imgPath,
            'bounds': ?imgBounds,
          },
        );
        final safeImgMeta = Map<String, Object?>.from(
          jsonDecode(safeImgResp.resultJson) as Map,
        );
        safeImgMeta['bytes'] = safeImgResp.binary?.payload ?? Uint8List(0);
        return safeImgMeta;

      case 'portal.pick':
        _requireCapability(targetApp, capIntentPickFiles);
        _assertCanOpenHostModal(
          pid,
          desk.pid,
          actionDescription: 'open file or folder picker',
        );
        final pickKind = (params['kind']?.toString().trim().isNotEmpty == true)
            ? params['kind']!.toString().trim()
            : 'file';
        if (pickKind != 'file' && pickKind != 'directory') {
          throw const HostRpcException(
            ClientErrorCodeDto.invalidInput,
            'kind must be "file" or "directory"',
          );
        }
        final pickWritable = params['writable'] == true;
        final pickPersistent = params.containsKey('persistent')
            ? params['persistent'] == true
            : pickKind == 'directory';
        final pickMultiple = params['multiple'] == true;
        final pickSource = params['source']?.toString().trim();
        final initialSpaceHex = _optionalTrimmedString(
          params['initialSpaceHex'],
        );
        final pickedResult = await uiDelegate.pickPortalHandles(
          appName: _resolveAppLabel(targetApp.name, targetApp.appId),
          kind: pickKind,
          writable: pickWritable,
          persistent: pickPersistent,
          multiple: pickMultiple,
          source: pickKind == 'directory' ? 'space' : pickSource,
          initialSpaceHex: initialSpaceHex,
        );
        if (pickedResult == null) {
          return const <Map<String, Object?>>[];
        }
        switch (pickedResult) {
          case PortalPickedSpaceTarget(
            :final spaceHex,
            :final subpath,
            :final kind,
            :final writable,
            :final persistent,
            :final displayName,
          ):
            final outcome = await controller.portalGrantPickedSpaceHandle(
              pid: pid,
              spaceHex: spaceHex,
              subpath: subpath,
              kind: kind,
              writable: writable,
              persistent: persistent,
              displayNameOverride: displayName,
              nodeId: nodeId,
            );
            _applyMountsUpdate(pid, outcome.mounts, desk);
            return <Map<String, Object?>>[_pickedHandleToWire(outcome.handle)];
          case PortalPickedDeviceFiles(:final files):
            if (files.isEmpty) return const <Map<String, Object?>>[];
            final chosen = pickMultiple ? files : <ImportedFilePayload>[files.first];
            final out = <Map<String, Object?>>[];
            List<VfsMountDto>? latestMounts;
            for (final f in chosen) {
              final outcome = await controller.portalGrantPickedHostFile(
                pid: pid,
                fileName: f.name,
                bytes: f.bytes,
                nodeId: nodeId,
              );
              latestMounts = outcome.mounts;
              out.add(_pickedHandleToWire(outcome.handle));
            }
            if (latestMounts != null) {
              _applyMountsUpdate(pid, latestMounts, desk);
            }
            return out;
        }

      case 'permissions.query':
        final queryTarget = _parsePermissionTarget(params['target'] ?? params);
        final q = await controller.permissionsQuery(
          pid: pid,
          target: queryTarget,
          nodeId: nodeId,
        );
        return _permissionResultToWire(
          state: q.state,
          persistence: q.persistence,
          handle: q.handle,
        );

      case 'permissions.request':
        final reqTarget = _parsePermissionTarget(params['target'] ?? params);
        final callerReason = _optionalTrimmedString(params['reason']);
        final prepared = await controller.permissionsPrepareRequest(
          pid: pid,
          target: reqTarget,
          nodeId: nodeId,
        );
        if (prepared.state != PermissionStateDto.prompt ||
            prepared.approvalId == null) {
          return _permissionResultToWire(
            state: prepared.state,
            persistence: prepared.persistence,
            handle: prepared.handle,
          );
        }
        _assertCanOpenHostModal(
          pid,
          desk.pid,
          actionDescription: 'open permission request sheet',
        );
        String? userlandSrvContract;
        List<ServiceProviderCandidateDto> srvCandidates = const [];
        List<CapabilityProviderCandidate> sheetProviders = const [];
        if (reqTarget.kind == PermissionTargetKindDto.capability) {
          final key = reqTarget.key ?? '';
          if (key.startsWith('srv:connect:')) {
            final contract = key.substring('srv:connect:'.length).trim();
            if (contract.isNotEmpty &&
                contract != '*' &&
                !contract.startsWith('kernel.')) {
              userlandSrvContract = contract;
              try {
                srvCandidates = await controller.srvListContractProviders(
                  pid,
                  contract,
                  nodeId: nodeId,
                );
                if (srvCandidates.length > 1 &&
                    !srvCandidates.any((c) => c.isBound)) {
                  sheetProviders = <CapabilityProviderCandidate>[
                    for (final c in srvCandidates)
                      CapabilityProviderCandidate(
                        id: '${c.packageRefKey}::${c.unitId}',
                        label: _resolveAppLabel(c.name, c.appId),
                      ),
                  ];
                }
              } catch (_) {
                srvCandidates = const [];
                sheetProviders = const [];
              }
            }
          }
        }
        final sheetChoice = await uiDelegate.showCapabilityGrant(
          appName: _resolveAppLabel(targetApp.name, targetApp.appId),
          target: reqTarget,
          handle: prepared.handle,
          reason: callerReason ?? prepared.reason,
          providerCandidates: sheetProviders,
        );
        final decision = sheetChoice?.decision ?? PermissionDecisionDto.prompt;
        if (userlandSrvContract != null &&
            sheetChoice?.selectedProviderId != null &&
            (decision == PermissionDecisionDto.grantSession ||
                decision == PermissionDecisionDto.grantPersistent)) {
          final chosenId = sheetChoice!.selectedProviderId!;
          for (final c in srvCandidates) {
            if ('${c.packageRefKey}::${c.unitId}' == chosenId) {
              await controller.srvSetContractBindingByHost(
                pid: pid,
                scope: BindingScopeDto.space,
                contract: userlandSrvContract,
                targetPackageId: c.appId,
                targetSourceSpaceHex: c.sourceSpaceHex,
                targetUnitId: c.unitId,
                nodeId: nodeId,
              );
              break;
            }
          }
        }
        final committed = await controller.permissionsCommitApproval(
          pid: pid,
          approvalId: prepared.approvalId!,
          decision: decision,
          nodeId: nodeId,
        );
        _applyPermissionProcessUpdates(committed.updates, desk);
        return _permissionResultToWire(
          state: committed.state,
          persistence: committed.persistence,
          handle: committed.handle,
        );

      case 'permissions.revoke':
        final revTarget = _parsePermissionTarget(params['target'] ?? params);
        final revCommitted = await controller.permissionsRevokeSelf(
          pid: pid,
          target: revTarget,
          nodeId: nodeId,
        );
        _applyPermissionProcessUpdates(revCommitted.updates, desk);
        return _permissionResultToWire(
          state: revCommitted.state,
          persistence: revCommitted.persistence,
          handle: revCommitted.handle,
        );

      case 'permissions.listForActor':
        _requireCapability(targetApp, capHostPreferencesRead);
        final subjects = await controller.permissionsListForActor(
          nodeId: nodeId,
        );
        return subjects
            .map(
              (s) => <String, Object?>{
                'actorHex': s.actorHex,
                'contextDomainHex': s.contextDomainHex,
                'packageRefKey': s.packageRefKey,
                'appId': s.appId,
                'sourceSpaceHex': s.sourceSpaceHex,
                'unitId': s.unitId,
                'appName': Map<String, String>.of(s.appName),
                'iconDataUrl': s.iconDataUrl,
                'scope': s.scope == DomainKindDto.home ? 'home' : 'space',
                'entries': s.entries
                    .map(
                      (e) => <String, Object?>{
                        'target': _permissionTargetToWire(e.target),
                        'state': _permissionStateWire(e.state),
                        'persistence': _permissionPersistenceWire(e.persistence),
                        if (e.handle != null)
                          'handle': _pickedHandleToWire(e.handle!),
                      },
                    )
                    .toList(),
              },
            )
            .toList();

      case 'permissions.setByHost':
        _requireCapability(targetApp, capHostPreferencesWrite);
        _assertCanOpenHostModal(
          pid,
          desk.pid,
          actionDescription: 'update app permissions',
        );
        final ctxHex = _requireNonEmptyString(params, 'contextDomainHex');
        final pkgRefKey = _requireNonEmptyString(params, 'packageRefKey');
        final targetUnitId = _requireNonEmptyString(params, 'unitId');
        final hostTarget = _parsePermissionTarget(params['target']);
        final hostDecision = _parseHostPermissionDecision(params['decision']);
        // Resolve subject label and handle metadata from trusted kernel snapshot.
        final allSubjects = await controller.permissionsListForActor(
          nodeId: nodeId,
        );
        SubjectPermissionsDto? matchedSubject;
        for (final s in allSubjects) {
          if (s.contextDomainHex == ctxHex &&
              s.packageRefKey == pkgRefKey &&
              s.unitId == targetUnitId) {
            matchedSubject = s;
            break;
          }
        }
        final resolvedSubjectName = matchedSubject != null
            ? _resolveAppLabel(matchedSubject.appName, matchedSubject.appId)
            : pkgRefKey;
        PickedHandleDto? resolvedHandle;
        if (matchedSubject != null &&
            hostTarget.kind == PermissionTargetKindDto.handle) {
          for (final entry in matchedSubject.entries) {
            if (entry.target.kind == PermissionTargetKindDto.handle &&
                entry.target.handleId == hostTarget.handleId) {
              resolvedHandle = entry.handle;
              break;
            }
          }
        }
        final ok = await uiDelegate.confirmHostPermissionChange(
          appName: resolvedSubjectName,
          target: hostTarget,
          handle: resolvedHandle,
          decision: hostDecision,
        );
        if (!ok) {
          throw const HostRpcException(
            ClientErrorCodeDto.cancelled,
            'cancelled',
          );
        }
        final hostCommitted = await controller.permissionsSetByHost(
          contextDomainHex: ctxHex,
          packageRefKey: pkgRefKey,
          unitId: targetUnitId,
          target: hostTarget,
          decision: hostDecision,
          nodeId: nodeId,
        );
        _applyPermissionProcessUpdates(hostCommitted.updates, desk);
        return _permissionResultToWire(
          state: hostCommitted.state,
          persistence: hostCommitted.persistence,
          handle: hostCommitted.handle,
        );

      case 'srv.listInstances':
        final listContract = _requireNonEmptyString(params, 'contract');
        final instances = await controller.srvListInstances(
          pid,
          listContract,
          nodeId: nodeId,
        );
        return <Map<String, Object?>>[
          for (final inst in instances)
            <String, Object?>{
              'instanceId': inst.instanceId,
              'pid': inst.pid.toInt(),
              'appId': inst.appId,
              'sourceSpaceHex': inst.sourceSpaceHex,
              'unitId': inst.unitId,
              'unitKind': switch (inst.unitKind) {
                UnitKindDto.surface => 'surface',
                UnitKindDto.service => 'service',
                UnitKindDto.oneshot => 'oneshot',
              },
              'contextDomainHex': inst.contextDomainHex,
              'contracts': inst.contracts,
            },
        ];

      case 'srv.connect':
      case 'sys.connect':
        final targetInput = _parseSrvTargetInput(params);
        final versionRange = _optionalTrimmedString(params['versionRange']);
        final conn = await controller.srvConnectTarget(
          pid,
          targetInput,
          versionRange: versionRange,
          nodeId: nodeId,
        );
        return <String, Object?>{
          'connectionId': conn.connectionId,
          'serviceId': conn.serviceId,
          'endpointKind': conn.endpointKind == ServiceEndpointKindDto.userland
              ? 'userland'
              : 'kernel',
          if (conn.providerPid != null) 'providerPid': conn.providerPid!.toInt(),
          if (conn.providerAppId != null) 'providerAppId': conn.providerAppId,
        };

      case 'srv.ready':
        final rawContracts = params['contracts'];
        final contracts = rawContracts is List
            ? [for (final item in rawContracts) item.toString().trim()]
                .where((s) => s.isNotEmpty)
                .toList()
            : <String>[];
        await controller.srvReady(pid, contracts, nodeId: nodeId);
        return null;

      case 'srv.unready':
        final rawUnready = params['contracts'];
        final unreadyContracts = rawUnready is List
            ? [for (final item in rawUnready) item.toString().trim()]
                .where((s) => s.isNotEmpty)
                .toList()
            : <String>[];
        await controller.srvUnready(pid, unreadyContracts, nodeId: nodeId);
        return null;

      case 'srv.call':
        final callConnId = _requireNonEmptyString(params, 'connectionId');
        final callMethod = _requireNonEmptyString(params, 'method');
        final rawCallParams = params['params'];
        final callParamsMap = rawCallParams is Map
            ? Map<String, dynamic>.from(rawCallParams)
            : <String, dynamic>{};
        Uint8List? callBinary = _extractBinaryAttachment(
          Map<String, dynamic>.from(params)..remove('params'),
        );
        callBinary ??= _extractBinaryAttachment(callParamsMap);
        final callHandles = _parseSrvHandleAttachments(params['handles']);
        final callResp = await controller.srvCall(
          pid,
          callConnId,
          callMethod,
          jsonEncode(callParamsMap),
          binaryPayload: callBinary,
          handles: callHandles,
          hostApprovalId: null,
          nodeId: nodeId,
        );
        if (callResp.pendingApproval != null) {
          throw const HostRpcException(
            ClientErrorCodeDto.permissionDenied,
            'native host confirmation required',
          );
        }
        final decoded = callResp.resultJson.trim().isEmpty
            ? null
            : jsonDecode(callResp.resultJson);
        final bin = callResp.binary;
        if (bin != null) {
          final out = decoded is Map
              ? Map<String, Object?>.from(decoded)
              : <String, Object?>{};
          out[bin.key] = bin.payload;
          return out;
        }
        return decoded;

      case 'srv.callChunk':
        final chunkConnId = _requireNonEmptyString(params, 'connectionId');
        final chunkCallId = _requireNonEmptyString(params, 'callId');
        final chunkCopy = Map<String, dynamic>.from(params);
        final chunkBin = _extractBinaryAttachment(chunkCopy);
        await controller.srvSendFrame(
          pid,
          chunkConnId,
          ServiceFrameInputDto(
            kind: ServiceFrameKindDto.callChunk,
            callId: chunkCallId,
            dataJson: jsonEncode(chunkCopy['data']),
            binaryPayload: chunkBin,
            handles: const [],
          ),
          nodeId: nodeId,
        );
        return null;

      case 'srv.callReply':
        final replyConnId = _requireNonEmptyString(params, 'connectionId');
        final replyCallId = _requireNonEmptyString(params, 'callId');
        final replyCopy = Map<String, dynamic>.from(params);
        final replyBin = _extractBinaryAttachment(replyCopy);
        final replyHandles = _parseSrvHandleAttachments(replyCopy['handles']);
        await controller.srvSendFrame(
          pid,
          replyConnId,
          ServiceFrameInputDto(
            kind: ServiceFrameKindDto.callReply,
            callId: replyCallId,
            dataJson: jsonEncode(replyCopy['data']),
            binaryPayload: replyBin,
            handles: replyHandles ?? const [],
          ),
          nodeId: nodeId,
        );
        return null;

      case 'srv.callError':
        final errConnId = _requireNonEmptyString(params, 'connectionId');
        final errCallId = _requireNonEmptyString(params, 'callId');
        await controller.srvSendFrame(
          pid,
          errConnId,
          ServiceFrameInputDto(
            kind: ServiceFrameKindDto.callError,
            callId: errCallId,
            errorCode: parseClientErrorCodeWire(params['errorCode']?.toString()),
            message: params['message']?.toString() ?? 'service error',
            handles: const [],
          ),
          nodeId: nodeId,
        );
        return null;

      case 'srv.callCancel':
        final cancelConnId = _requireNonEmptyString(params, 'connectionId');
        final cancelCallId = _requireNonEmptyString(params, 'callId');
        await controller.srvSendFrame(
          pid,
          cancelConnId,
          ServiceFrameInputDto(
            kind: ServiceFrameKindDto.callCancel,
            callId: cancelCallId,
            handles: const [],
          ),
          nodeId: nodeId,
        );
        return null;

      case 'srv.emit':
        final emitConnId = _requireNonEmptyString(params, 'connectionId');
        final emitName = _requireNonEmptyString(params, 'event');
        final emitCopy = Map<String, dynamic>.from(params);
        final emitBin = _extractBinaryAttachment(emitCopy);
        await controller.srvSendFrame(
          pid,
          emitConnId,
          ServiceFrameInputDto(
            kind: ServiceFrameKindDto.emit,
            eventName: emitName,
            dataJson: jsonEncode(emitCopy['data']),
            binaryPayload: emitBin,
            handles: const [],
          ),
          nodeId: nodeId,
        );
        return null;

      case 'srv.ack':
        final ackConnId = _requireNonEmptyString(params, 'connectionId');
        final frameCount = (params['frameCount'] as num?)?.toInt() ?? 1;
        final byteCount = (params['byteCount'] as num?)?.toInt() ?? 0;
        await controller.srvSendFrame(
          pid,
          ackConnId,
          ServiceFrameInputDto(
            kind: ServiceFrameKindDto.ack,
            frameCount: frameCount < 0 ? 0 : frameCount,
            byteCount: byteCount < 0 ? 0 : byteCount,
            handles: const [],
          ),
          nodeId: nodeId,
        );
        return null;

      case 'srv.disconnect':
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
        _requireCapability(targetApp, capNetHttpPrefix);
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
        _requireCapability(targetApp, capNetHttpPrefix);
        final abortStreamId = params['streamId']?.toString() ?? '';
        if (abortStreamId.isNotEmpty) {
          _httpStreams.abortStream(pid, abortStreamId);
        }
        return null;

      case 'members.list':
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
        final updatedDefault = await controller.membersSetSelfProfile(
          pid,
          nameUpdate: _parseProfileTextUpdate(params),
          avatarUpdate: _parseProfileAvatarUpdate(params),
          nodeId: nodeId,
        );
        return _selfProfileToMap(updatedDefault);

      case 'members.setSpaceProfile':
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
        _requireCapability(targetApp, capVfsMountAllMembersRw);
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
        final invitePrep = await _callKernelSrv(
          pid,
          'kernel.domains.governance@1',
          'createInvitation',
          <String, Object?>{
            'spaceHex': ?requestedSpaceHex,
          },
        );
        final invitePending = invitePrep.pendingApproval;
        if (invitePending == null) {
          throw const HostRpcException(
            ClientErrorCodeDto.permissionDenied,
            'kernel did not issue invitation approval challenge',
          );
        }
        final res = await uiDelegate.showTrustedInvite(
          spaceName: space.name,
          requestedRole: requestedRole,
          audience: audience,
          expiresAtUnixSecs: expiresAtUnixSecs,
          onConfirm: (role, aud, expAt) async {
            final commitResp = await _callKernelSrv(
              pid,
              'kernel.domains.governance@1',
              'createInvitation',
              <String, Object?>{
                'role': _grantableRoleWire(role),
                'audience': _inviteAudienceToWire(aud),
                if (expAt != null) 'expiresAtUnixSecs': expAt.toInt(),
                'spaceHex': ?requestedSpaceHex,
              },
              hostApprovalId: invitePending.approvalId,
            );
            final body = Map<String, dynamic>.from(
              jsonDecode(commitResp.resultJson) as Map,
            );
            return CreatedInvitation(
              invitationHex: body['invitationHex']?.toString() ?? '',
              domainHex: body['domainHex']?.toString() ?? '',
              bundleHex: body['bundleHex']?.toString() ?? '',
            );
          },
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
        final grantsResp = await _callKernelSrv(
          pid,
          'kernel.domains.governance@1',
          'listGrants',
          <String, Object?>{
            'spaceHex': ?grantsSpaceHex,
          },
        );
        return jsonDecode(grantsResp.resultJson);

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
        final revokeParams = <String, Object?>{
          'grantIdHex': grantIdHex,
          'spaceHex': ?revokeSpaceHex,
        };
        final revokePrep = await _callKernelSrv(
          pid,
          'kernel.domains.governance@1',
          'revokeGrant',
          revokeParams,
        );
        final revokePending = revokePrep.pendingApproval;
        if (revokePending == null) {
          throw const HostRpcException(
            ClientErrorCodeDto.permissionDenied,
            'kernel did not issue grant revocation approval challenge',
          );
        }
        final revokeConfirmed = await uiDelegate.confirmRevokeGrant(
          spaceName: revokeSpace.name,
          grantIdHex: grantIdHex,
        );
        if (!revokeConfirmed) {
          return const <String, Object?>{'status': 'cancelled'};
        }
        final revokeCommit = await _callKernelSrv(
          pid,
          'kernel.domains.governance@1',
          'revokeGrant',
          revokeParams,
          hostApprovalId: revokePending.approvalId,
        );
        return jsonDecode(revokeCommit.resultJson);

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
        final roleParams = <String, Object?>{
          'userHex': roleUserHex,
          'role': _grantableRoleWire(nextRole),
          'spaceHex': ?roleSpaceHex,
        };
        final rolePrep = await _callKernelSrv(
          pid,
          'kernel.domains.governance@1',
          'setRole',
          roleParams,
        );
        final rolePending = rolePrep.pendingApproval;
        if (rolePending == null) {
          throw const HostRpcException(
            ClientErrorCodeDto.permissionDenied,
            'kernel did not issue role change approval challenge',
          );
        }
        final roleConfirmed = await uiDelegate.confirmSetMemberRole(
          spaceName: roleSpace.name,
          memberLabel: shortHex(roleUserHex),
          role: nextRole,
        );
        if (!roleConfirmed) {
          return const <String, Object?>{'status': 'cancelled'};
        }
        final roleCommit = await _callKernelSrv(
          pid,
          'kernel.domains.governance@1',
          'setRole',
          roleParams,
          hostApprovalId: rolePending.approvalId,
        );
        controller.notifySpaceMutated(nodeId: nodeId);
        return jsonDecode(roleCommit.resultJson);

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
        final removeParams = <String, Object?>{
          'userHex': removeUserHex,
          'spaceHex': ?removeSpaceHex,
        };
        final removePrep = await _callKernelSrv(
          pid,
          'kernel.domains.governance@1',
          'removeMember',
          removeParams,
        );
        final removePending = removePrep.pendingApproval;
        if (removePending == null) {
          throw const HostRpcException(
            ClientErrorCodeDto.permissionDenied,
            'kernel did not issue member removal approval challenge',
          );
        }
        final removeConfirmed = await uiDelegate.confirmRemoveMember(
          spaceName: removeSpace.name,
          memberLabel: shortHex(removeUserHex),
        );
        if (!removeConfirmed) {
          return const <String, Object?>{'status': 'cancelled'};
        }
        final removeCommit = await _callKernelSrv(
          pid,
          'kernel.domains.governance@1',
          'removeMember',
          removeParams,
          hostApprovalId: removePending.approvalId,
        );
        controller.notifySpaceMutated(nodeId: nodeId);
        return jsonDecode(removeCommit.resultJson);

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
        final transferParams = <String, Object?>{
          'newOwnerHex': newOwnerHex,
          'spaceHex': ?transferSpaceHex,
        };
        final transferPrep = await _callKernelSrv(
          pid,
          'kernel.domains.governance@1',
          'transferOwnership',
          transferParams,
        );
        final transferPending = transferPrep.pendingApproval;
        if (transferPending == null) {
          throw const HostRpcException(
            ClientErrorCodeDto.permissionDenied,
            'kernel did not issue ownership transfer approval challenge',
          );
        }
        final transferConfirmed = await uiDelegate.confirmTransferOwnership(
          spaceName: transferSpace.name,
          memberLabel: shortHex(newOwnerHex),
        );
        if (!transferConfirmed) {
          return const <String, Object?>{'status': 'cancelled'};
        }
        final transferCommit = await _callKernelSrv(
          pid,
          'kernel.domains.governance@1',
          'transferOwnership',
          transferParams,
          hostApprovalId: transferPending.approvalId,
        );
        controller.notifySpaceMutated(nodeId: nodeId);
        return jsonDecode(transferCommit.resultJson);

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
          'surfacePrefs': Map<String, String>.of(prefs.surfacePrefs),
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

      case 'host.getStorageOverview':
        _requireCapability(targetApp, capHostNodeRead);
        final overview = await controller.gateway.storageOverview(
          nodeId: nodeId,
        );
        return _storageOverviewToWire(overview);

      case 'host.setStorageQuota':
        _requireCapability(targetApp, capHostStorageManage);
        final rawQuota = params['quotaBytes'];
        BigInt? parsedQuota;
        if (rawQuota != null) {
          if (rawQuota is int) {
            parsedQuota = BigInt.from(rawQuota);
          } else if (rawQuota is num &&
              rawQuota.isFinite &&
              rawQuota == rawQuota.truncateToDouble()) {
            parsedQuota = BigInt.from(rawQuota.toInt());
          } else if (rawQuota is String) {
            parsedQuota = BigInt.tryParse(rawQuota.trim());
          }
          if (parsedQuota == null || parsedQuota <= BigInt.zero) {
            throw ArgumentError(
              'quotaBytes must be null or a positive integer',
            );
          }
        }
        final updated = await controller.gateway.setStorageQuota(
          nodeId: nodeId,
          quotaBytes: parsedQuota,
        );
        return _storageOverviewToWire(updated);

      case 'host.reclaimStorage':
        _requireCapability(targetApp, capHostStorageManage);
        final result = await controller.gateway.reclaimStorage(nodeId: nodeId);
        return <String, Object?>{
          'freedBytes': result.freedBytes.toInt(),
          'freedChunks': result.freedChunks.toInt(),
          'remainingPhysicalBytes': result.remainingPhysicalBytes.toInt(),
          'abortedPendingDeps': result.abortedPendingDeps,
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
        Map<String, String?>? nextSurfacePrefsPatch;
        if (params.containsKey('surfacePrefs') && params['surfacePrefs'] != null) {
          final rawMap = params['surfacePrefs'];
          if (rawMap is! Map) {
            throw ArgumentError('surfacePrefs must be an object');
          }
          nextSurfacePrefsPatch = <String, String?>{};
          for (final entry in rawMap.entries) {
            final k = entry.key.toString();
            final v = entry.value;
            nextSurfacePrefsPatch[k] = v?.toString();
          }
        }
        if (nextTheme != null ||
            nextLocale != null ||
            nextUiScaleMode != null ||
            nextUiScalePct != null ||
            (nextSurfacePrefsPatch != null && nextSurfacePrefsPatch.isNotEmpty)) {
          await controller.updateClientPreferences(
            themeMode: nextTheme,
            locale: nextLocale,
            uiScaleMode: nextUiScaleMode,
            uiScalePct: nextUiScalePct,
            surfacePrefsPatch: nextSurfacePrefsPatch,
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
          'surfacePrefs': Map<String, String>.of(updated.surfacePrefs),
        };

      case 'host.getAssetMeta':
        _requireAnyCapability(targetApp, const [
          capHostAssetRead,
          capHostAssetWrite,
        ]);
        final metaSlot = _requireNonEmptyString(params, 'slot');
        final metaResp = await _callKernelSrv(
          pid,
          'kernel.host.assets.read@1',
          'getMeta',
          <String, Object?>{'slot': metaSlot},
        );
        final metaBody = Map<String, dynamic>.from(
          jsonDecode(metaResp.resultJson) as Map,
        );
        final assetInfo = _hostAssetFromJson(metaBody['asset']);
        controller.updateCachedHostAsset(metaSlot, assetInfo);
        return <String, Object?>{
          'asset': metaBody['asset'],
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
        final rangeResp = await _callKernelSrv(
          pid,
          'kernel.host.assets.read@1',
          'readRange',
          <String, Object?>{
            'slot': rangeSlot,
            'offset': assetOffset.toInt(),
            'len': assetLen.toInt(),
          },
        );
        final rangeBody = Map<String, dynamic>.from(
          jsonDecode(rangeResp.resultJson) as Map,
        );
        return <String, Object?>{
          'data': rangeResp.binary?.payload ?? Uint8List(0),
          'totalSize': (rangeBody['totalSize'] as num?)?.toInt() ?? 0,
          'eof': rangeBody['eof'] == true,
        };

      case 'host.setAssetBytes':
        _requireCapability(targetApp, capHostAssetWrite);
        final setSlot = _requireNonEmptyString(params, 'slot');
        final assetFileName = _requireNonEmptyString(params, 'fileName');
        final assetBytes = _extractBytesParam(params);
        final setResp = await _callKernelSrv(
          pid,
          'kernel.host.assets.write@1',
          'setBytes',
          <String, Object?>{'slot': setSlot, 'fileName': assetFileName},
          binaryPayload: assetBytes,
        );
        final setBody = Map<String, dynamic>.from(
          jsonDecode(setResp.resultJson) as Map,
        );
        final savedAsset = _hostAssetFromJson(setBody['asset']);
        if (savedAsset != null) {
          controller.updateCachedHostAsset(setSlot, savedAsset);
        }
        return <String, Object?>{
          'asset': setBody['asset'],
          'mediaUrl': (!useWebShell && savedAsset != null)
              ? _hostAssetMediaUrl(savedAsset)
              : null,
        };

      case 'host.clearAsset':
        _requireCapability(targetApp, capHostAssetWrite);
        final clearSlot = _requireNonEmptyString(params, 'slot');
        await _callKernelSrv(
          pid,
          'kernel.host.assets.write@1',
          'clear',
          <String, Object?>{'slot': clearSlot},
        );
        controller.updateCachedHostAsset(clearSlot, null);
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
        final String secContract;
        final String requiredSecCap;
        if (spaceLifecycleActions.contains(secAction)) {
          secContract = 'kernel.portal.security.space@1';
          requiredSecCap = capIntentSecuritySpaceLifecycle;
        } else if (accountAndDeviceActions.contains(secAction)) {
          secContract = 'kernel.portal.security.account@1';
          requiredSecCap = capIntentSecurityAccountAndDevice;
        } else {
          throw ArgumentError('unsupported security action: $secAction');
        }
        _requireCapability(targetApp, requiredSecCap);
        await _callKernelSrv(
          pid,
          secContract,
          'check',
          <String, Object?>{'action': secAction},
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
