part of 'host_rpc_dispatcher.dart';

extension _HostRpcDispatcherIoAndPortals on HostRpcDispatcher {
  String _normalizeScopedVfsPath(String raw) {
    final trimmed = raw.trim();
    if (!trimmed.startsWith('/')) {
      throw const ClientErrorDto(
        code: ClientErrorCodeDto.invalidInput,
        message: 'path must be absolute',
      );
    }
    final out = <String>[];
    for (final seg in trimmed.split('/')) {
      if (seg.isEmpty || seg == '.') continue;
      if (seg == '..') {
        if (out.isNotEmpty) out.removeLast();
        continue;
      }
      out.add(seg);
    }
    return out.isEmpty ? '/' : '/${out.join('/')}';
  }

  bool _isWithinAllowedRoot(String path, String root) =>
      path == root || path.startsWith('$root/');

  bool _isAncestorOfAllowedRoot(String path, String root) =>
      path == '/' || root.startsWith('$path/');

  WebShellVfsBridge _webShellVfsBridge(
    BigInt pid, {
    List<String>? allowedRoots,
  }) {
    if (allowedRoots == null) {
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
    final normalizedRoots = allowedRoots
        .map(_normalizeScopedVfsPath)
        .toSet()
        .toList()
      ..sort();
    for (final r in normalizedRoots) {
      if (r == '/') {
        throw const ClientErrorDto(
          code: ClientErrorCodeDto.invalidInput,
          message: "shell allowed_roots cannot contain '/'",
        );
      }
    }
    String requireWithin(String raw) {
      final clean = _normalizeScopedVfsPath(raw);
      if (normalizedRoots.any((r) => _isWithinAllowedRoot(clean, r))) {
        return clean;
      }
      throw const ClientErrorDto(
        code: ClientErrorCodeDto.notFound,
        message: 'path not found in scoped shell namespace',
      );
    }

    return WebShellVfsBridge(
      stat: (path) async {
        final clean = _normalizeScopedVfsPath(path);
        if (normalizedRoots.any((r) => _isWithinAllowedRoot(clean, r))) {
          return controller.vfsStat(pid, clean, nodeId: nodeId);
        }
        if (normalizedRoots.any((r) => _isAncestorOfAllowedRoot(clean, r))) {
          return VfsStatDto(
            path: clean,
            kind: VfsNodeKindDto.directory,
            size: BigInt.zero,
            readonly: true,
          );
        }
        throw const ClientErrorDto(
          code: ClientErrorCodeDto.notFound,
          message: 'path not found in scoped shell namespace',
        );
      },
      readdir: (path) async {
        final clean = _normalizeScopedVfsPath(path);
        if (normalizedRoots.any((r) => _isWithinAllowedRoot(clean, r))) {
          return controller.vfsReaddir(pid, clean, nodeId: nodeId);
        }
        final prefix = clean == '/' ? '/' : '$clean/';
        final childNames = <String>{};
        for (final r in normalizedRoots) {
          if (r.startsWith(prefix)) {
            final rest = r.substring(prefix.length);
            if (rest.isNotEmpty) {
              childNames.add(rest.split('/').first);
            }
          }
        }
        if (childNames.isEmpty && clean != '/') {
          throw const ClientErrorDto(
            code: ClientErrorCodeDto.notFound,
            message: 'path not found in scoped shell namespace',
          );
        }
        final sorted = childNames.toList()..sort();
        return sorted
            .map(
              (name) => VfsDirEntryDto(
                name: name,
                kind: VfsNodeKindDto.directory,
                size: BigInt.zero,
                readonly: true,
              ),
            )
            .toList();
      },
      read: (path) =>
          controller.vfsRead(pid, requireWithin(path), nodeId: nodeId),
      write: (path, data) => controller.vfsWrite(
        pid,
        requireWithin(path),
        data,
        nodeId: nodeId,
      ),
      mkdir: (path) =>
          controller.vfsMkdir(pid, requireWithin(path), nodeId: nodeId),
      mkdirWithPolicy: (path, policy) => controller.vfsMkdir(
        pid,
        requireWithin(path),
        writePolicy: policy,
        nodeId: nodeId,
      ),
      writeWithPolicy: (path, data, policy) => controller.vfsWriteWithPolicy(
        pid,
        requireWithin(path),
        data,
        policy,
        nodeId: nodeId,
      ),
      remove: (path) =>
          controller.vfsRemove(pid, requireWithin(path), nodeId: nodeId),
      rename: (from, to) => controller.vfsRename(
        pid,
        requireWithin(from),
        requireWithin(to),
        nodeId: nodeId,
      ),
    );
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

  Map<String, Object?> _finalizeHostAssetResponse(
    String slot,
    String resultJson, {
    required bool cacheNull,
  }) {
    final body = Map<String, dynamic>.from(jsonDecode(resultJson) as Map);
    final info = _hostAssetFromJson(body['asset']);
    if (info != null || cacheNull) {
      controller.updateCachedHostAsset(slot, info);
    }
    return <String, Object?>{
      'asset': body['asset'],
      'mediaUrl': (!useWebShell && info != null)
          ? _hostAssetMediaUrl(info)
          : null,
    };
  }

  Future<Object?> _dispatchIoAndPortals({
    required BigInt callerPid,
    required BigInt pid,
    required LaunchedProcessDto desk,
    required LaunchedProcessDto targetApp,
    required String method,
    required Map<String, dynamic> params,
  }) async {
    final desktopCanManageProcs = desk.capabilities.contains(capWm);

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
        final action = _parseOpenAction(params['action']);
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

      case 'shell.exec':
        _requireCapability(targetApp, capShellExec);
        final readOnly = params['readOnly'] == true;
        final rawAllowedRoots = params['allowedRoots'];
        List<String>? allowedRoots;
        if (rawAllowedRoots != null) {
          if (rawAllowedRoots is! List) {
            throw ArgumentError('allowedRoots must be a list of strings');
          }
          allowedRoots = rawAllowedRoots
              .map((entry) => entry?.toString() ?? '')
              .toList(growable: false);
        }
        if (useWebShell) {
          if (allowedRoots != null) {
            final ephemeralPid = BigInt.from(
              -DateTime.now().microsecondsSinceEpoch.abs() - 1,
            );
            try {
              final res = await _webShell.exec(
                ephemeralPid,
                _webShellVfsBridge(pid, allowedRoots: allowedRoots),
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
            } finally {
              _webShell.invalidatePid(ephemeralPid);
            }
          }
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
          allowedRoots: allowedRoots,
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

      case 'host.getPreferences':
        _requireCapability(targetApp, capHostPreferencesRead);
        final prefs = controller.preferences;
        final effectiveUiScale =
            (_env['uiScale'] as num?)?.toDouble() ??
            (prefs.uiScaleMode == ClientUiScaleModeDto.manual
                ? prefs.uiScalePct.clamp(kMinUiScalePct, kMaxUiScalePct) / 100.0
                : 1.0);
        return <String, Object?>{
          ..._preferencesBaseWire(prefs),
          'effectiveUiScale': effectiveUiScale,
          'viewportWidth': (_env['viewportWidth'] as num?)?.toInt(),
          'viewportHeight': (_env['viewportHeight'] as num?)?.toInt(),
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
          } else if (raw is num &&
              raw.isFinite &&
              raw == raw.truncateToDouble()) {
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
        if (params.containsKey('surfacePrefs') &&
            params['surfacePrefs'] != null) {
          final rawMap = params['surfacePrefs'];
          if (rawMap is! Map) {
            throw ArgumentError('surfacePrefs must be an object');
          }
          nextSurfacePrefsPatch = <String, String?>{};
          for (final entry in rawMap.entries) {
            nextSurfacePrefsPatch[entry.key.toString()] =
                entry.value?.toString();
          }
        }
        if (nextTheme != null ||
            nextLocale != null ||
            nextUiScaleMode != null ||
            nextUiScalePct != null ||
            (nextSurfacePrefsPatch != null &&
                nextSurfacePrefsPatch.isNotEmpty)) {
          await controller.updateClientPreferences(
            themeMode: nextTheme,
            locale: nextLocale,
            uiScaleMode: nextUiScaleMode,
            uiScalePct: nextUiScalePct,
            surfacePrefsPatch: nextSurfacePrefsPatch,
          );
        }
        return _preferencesBaseWire(controller.preferences);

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
        return _finalizeHostAssetResponse(
          metaSlot,
          metaResp.resultJson,
          cacheNull: true,
        );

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
        return _finalizeHostAssetResponse(
          setSlot,
          setResp.resultJson,
          cacheNull: false,
        );

      case 'host.commitAssetFromVfs':
        _requireCapability(targetApp, capHostAssetWrite);
        final commitSlot = _requireNonEmptyString(params, 'slot');
        final commitPath = _requireNonEmptyString(params, 'path');
        final commitResp = await _callKernelSrv(
          pid,
          'kernel.host.assets.write@1',
          'commitFromVfs',
          <String, Object?>{'slot': commitSlot, 'path': commitPath},
        );
        return _finalizeHostAssetResponse(
          commitSlot,
          commitResp.resultJson,
          cacheNull: false,
        );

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
        return _unhandledRpcSentinel;
    }
  }
}
