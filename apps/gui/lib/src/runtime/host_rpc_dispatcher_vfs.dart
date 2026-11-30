part of 'host_rpc_dispatcher.dart';

extension _HostRpcDispatcherVfs on HostRpcDispatcher {
  Future<Object?> _dispatchVfs(
    BigInt pid,
    String method,
    Map<String, dynamic> params,
  ) async {
    switch (method) {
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
        final rawWritePolicy = params['writePolicy'];
        if (rawWritePolicy != null &&
            rawWritePolicy.toString().trim().isNotEmpty) {
          final parsedPolicy = parseVfsWritePolicy(
            rawWritePolicy.toString().trim(),
          );
          await controller.vfsWriteWithPolicy(
            pid,
            path,
            data,
            parsedPolicy,
            nodeId: nodeId,
          );
        } else {
          await controller.vfsWrite(pid, path, data, nodeId: nodeId);
        }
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

      default:
        return _unhandledRpcSentinel;
    }
  }
}
