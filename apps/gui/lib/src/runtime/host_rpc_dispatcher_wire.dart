part of 'host_rpc_dispatcher.dart';

bool _isSrvControlMethod(String method) => const <String>{
  'sys.connect',
  'sys.disconnect',
  'srv.connect',
  'srv.disconnect',
  'srv.ready',
  'srv.unready',
  'srv.listInstances',
  'srv.callChunk',
  'srv.callReply',
  'srv.callError',
  'srv.callCancel',
  'srv.emit',
  'srv.ack',
}.contains(method);

Map<String, Object?> _largeFileToWire(LargeFileDto f) => <String, Object?>{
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

Map<String, Object?> _storageOverviewToWire(StorageOverviewDto o) =>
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

String _launchTypeWire(LaunchTypeDto m) => switch (m) {
  LaunchTypeDto.singleton => 'singleton',
  LaunchTypeDto.specified => 'specified',
  LaunchTypeDto.multiton => 'multiton',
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
    uiKit: m['uiKit'] == true,
    launchType: parseLaunch(m['launchType']),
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

Map<String, Object?> _spaceBindingToWire(SpaceBindingDto binding) =>
    switch (binding.kind) {
      SpaceBindingKindDto.all => const <String, Object?>{'kind': 'all'},
      SpaceBindingKindDto.selected => <String, Object?>{
        'kind': 'selected',
        'spaceHexes': List<String>.of(binding.spaceHexes),
      },
    };

SpaceBindingDto? _parseOptionalSpaceBinding(Object? raw) {
  if (raw == null) return null;
  if (raw is! Map) {
    throw const HostRpcException(
      ClientErrorCodeDto.invalidInput,
      'spaceBinding must be an object',
    );
  }
  final kind = raw['kind']?.toString().trim().toLowerCase() ?? '';
  switch (kind) {
    case 'all':
      return const SpaceBindingDto(
        kind: SpaceBindingKindDto.all,
        spaceHexes: <String>[],
      );
    case 'selected':
      final rawList = raw['spaceHexes'];
      if (rawList is! List) {
        throw const HostRpcException(
          ClientErrorCodeDto.invalidInput,
          'selected spaceBinding requires spaceHexes list',
        );
      }
      final hexes = <String>[
        for (final item in rawList)
          if (item.toString().trim().isNotEmpty) item.toString().trim(),
      ];
      return SpaceBindingDto(
        kind: SpaceBindingKindDto.selected,
        spaceHexes: hexes,
      );
    default:
      throw HostRpcException(
        ClientErrorCodeDto.invalidInput,
        'unsupported spaceBinding kind: $kind',
      );
  }
}

String _openActionWire(OpenActionDto a) => switch (a) {
  OpenActionDto.view => 'view',
  OpenActionDto.edit => 'edit',
};

OpenActionDto _parseOpenAction(Object? raw) {
  if (raw == null) return OpenActionDto.edit;
  return switch (raw.toString().trim().toLowerCase()) {
    'view' => OpenActionDto.view,
    'edit' => OpenActionDto.edit,
    _ => throw HostRpcException(
      ClientErrorCodeDto.invalidInput,
      "unsupported sys.open action '$raw'",
    ),
  };
}

String _handleResourceKindWire(HandleResourceKindDto k) => switch (k) {
  HandleResourceKindDto.file => 'file',
  HandleResourceKindDto.directory => 'directory',
};

String _httpSchemeWire(HttpSchemeDto s) => switch (s) {
  HttpSchemeDto.http => 'http',
  HttpSchemeDto.https => 'https',
};

HttpSchemeDto _parseHttpScheme(Object? raw, {bool defaultHttps = false}) {
  final trimmed = raw?.toString().trim().toLowerCase() ?? '';
  if (trimmed.isEmpty && defaultHttps) return HttpSchemeDto.https;
  return switch (trimmed) {
    'http' => HttpSchemeDto.http,
    'https' => HttpSchemeDto.https,
    _ => throw HostRpcException(
      ClientErrorCodeDto.invalidInput,
      "unsupported http scheme '$raw'",
    ),
  };
}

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

PermissionTargetDto _parsePermissionTarget(Object? raw) {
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
      final scheme = _parseHttpScheme(raw['scheme'], defaultHttps: true);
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

PermissionDecisionDto _parseHostPermissionDecision(Object? raw) {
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

String _permissionStateWire(PermissionStateDto s) => switch (s) {
  PermissionStateDto.granted => 'granted',
  PermissionStateDto.prompt => 'prompt',
  PermissionStateDto.denied => 'denied',
};

String? _permissionPersistenceWire(PermissionPersistenceDto? p) =>
    switch (p) {
      PermissionPersistenceDto.session => 'session',
      PermissionPersistenceDto.persistent => 'persistent',
      null => null,
    };

Map<String, Object?> _pickedHandleToWire(PickedHandleDto h) =>
    <String, Object?>{
      'handleId': h.handleId,
      'kind': _handleResourceKindWire(h.kind),
      'path': h.path,
      'displayName': h.displayName,
      'writable': h.writable,
      'persistent': h.persistent,
      'spaceHex': h.spaceHex,
      'size': h.size?.toInt(),
    };

Map<String, Object?> _permissionTargetToWire(PermissionTargetDto t) =>
    switch (t.kind) {
      PermissionTargetKindDto.capability => <String, Object?>{
        'kind': 'capability',
        'key': t.key ?? '',
      },
      PermissionTargetKindDto.httpEndpoint => <String, Object?>{
        'kind': 'httpEndpoint',
        'scheme': _httpSchemeWire(t.scheme ?? HttpSchemeDto.https),
        'host': t.host ?? '',
        'port': t.port ?? 443,
      },
      PermissionTargetKindDto.handle => <String, Object?>{
        'kind': 'handle',
        'handleId': t.handleId ?? '',
      },
    };

Map<String, Object?> _permissionResultToWire({
  required PermissionStateDto state,
  PermissionPersistenceDto? persistence,
  PickedHandleDto? handle,
}) => <String, Object?>{
  'state': _permissionStateWire(state),
  'persistence': _permissionPersistenceWire(persistence),
  if (handle != null) 'handle': _pickedHandleToWire(handle),
};

Map<String, Object?> _preferencesBaseWire(ClientPreferencesDto prefs) =>
    <String, Object?>{
      'themeMode': switch (prefs.themeMode) {
        ClientThemeModeDto.system => 'system',
        ClientThemeModeDto.light => 'light',
        ClientThemeModeDto.dark => 'dark',
      },
      'locale': switch (prefs.locale) {
        ClientLocaleDto.system => 'system',
        ClientLocaleDto.enUs => 'en_US',
        ClientLocaleDto.zhCn => 'zh_CN',
      },
      'uiScaleMode': switch (prefs.uiScaleMode) {
        ClientUiScaleModeDto.auto => 'auto',
        ClientUiScaleModeDto.manual => 'manual',
      },
      'uiScalePct': prefs.uiScalePct.clamp(kMinUiScalePct, kMaxUiScalePct),
      'surfacePrefs': Map<String, String>.of(prefs.surfacePrefs),
    };

extension HostRpcDispatcherSharedHelpers on HostRpcDispatcher {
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
    'action': _openActionWire(t.action),
    'writable': t.writable,
  };

  Future<ServiceCallResponseDto> callKernelService(
    BigInt pid,
    String contract,
    String method,
    Map<String, Object?> params, {
    Uint8List? binaryPayload,
    String? hostApprovalId,
  }) => _callKernelSrv(
    pid,
    contract,
    method,
    params,
    binaryPayload: binaryPayload,
    hostApprovalId: hostApprovalId,
  );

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

  SpaceSummaryDto _resolveGovernableSpace(
    BigInt pid,
    LaunchedProcessDto targetApp,
    String? requestedSpaceHex,
  ) {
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
      personalSpaceHex: cur.personalSpaceHex,
      name: cur.name,
      iconDataUrl: cur.iconDataUrl,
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
}
