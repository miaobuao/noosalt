part of 'host_rpc_dispatcher.dart';

extension _HostRpcDispatcherSrv on HostRpcDispatcher {
  Future<Object?> _dispatchConnectedSrvCall(
    BigInt pid,
    String connId,
    String method,
    Map<String, dynamic> params,
  ) async {
    final forwardedParams = Map<String, dynamic>.from(params);
    final parsedHandles = _parseSrvHandleAttachments(
      forwardedParams.remove('__srvHandles'),
    );
    final binaryPayload = _extractBinaryAttachment(forwardedParams);
    final resp = await controller.srvCall(
      pid,
      connId,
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

  Future<Map<String, Object?>> _commitPackageApproval({
    required BigInt pid,
    required String sourcePath,
    required String? sourceSpaceHex,
    required PackageSummaryDto summary,
    required bool isUpdate,
    required String approvalId,
  }) async {
    final approval = await uiDelegate.showPackageApproval(
      summary,
      isUpdate: isUpdate,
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
          hostApprovalId: approvalId,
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
  }

  Future<Object?> _runGovernedMemberAction({
    required BigInt pid,
    required LaunchedProcessDto desk,
    required LaunchedProcessDto targetApp,
    required Map<String, dynamic> params,
    required String actionDescription,
    required String kernelMethod,
    required String missingChallengeMessage,
    required Map<String, Object?> payloadWithoutSpace,
    required Future<bool> Function(SpaceSummaryDto space) confirm,
    required bool notifySpaceMutated,
  }) async {
    _requireCapability(targetApp, capDomainManageSpaceGovernance);
    _assertCanOpenHostModal(
      pid,
      desk.pid,
      actionDescription: actionDescription,
    );
    final requestedSpaceHex = _optionalTrimmedString(params['spaceHex']);
    final targetSpace = _resolveGovernableSpace(
      pid,
      targetApp,
      requestedSpaceHex,
    );
    final callParams = <String, Object?>{
      ...payloadWithoutSpace,
      'spaceHex': ?requestedSpaceHex,
    };
    final prep = await _callKernelSrv(
      pid,
      'kernel.domains.governance@1',
      kernelMethod,
      callParams,
    );
    final pending = prep.pendingApproval;
    if (pending == null) {
      throw HostRpcException(
        ClientErrorCodeDto.permissionDenied,
        missingChallengeMessage,
      );
    }
    final confirmed = await confirm(targetSpace);
    if (!confirmed) {
      return const <String, Object?>{'status': 'cancelled'};
    }
    final committed = await _callKernelSrv(
      pid,
      'kernel.domains.governance@1',
      kernelMethod,
      callParams,
      hostApprovalId: pending.approvalId,
    );
    if (notifySpaceMutated) {
      controller.notifySpaceMutated(nodeId: nodeId);
    }
    return jsonDecode(committed.resultJson);
  }

  Future<Object?> _dispatchSrv({
    required BigInt pid,
    required LaunchedProcessDto desk,
    required LaunchedProcessDto targetApp,
    required String method,
    required Map<String, dynamic> params,
  }) async {
    switch (method) {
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
        final rawErrMsg = params['message']?.toString().trim() ?? '';
        await controller.srvSendFrame(
          pid,
          errConnId,
          ServiceFrameInputDto(
            kind: ServiceFrameKindDto.callError,
            callId: errCallId,
            errorCode: parseClientErrorCodeWire(params['errorCode']?.toString()),
            message: rawErrMsg.isEmpty ? 'service error' : rawErrMsg,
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
        final connId = params['connectionId']?.toString().trim() ?? '';
        if (connId.isEmpty) {
          throw const HostRpcException(
            ClientErrorCodeDto.invalidInput,
            'connectionId is required',
          );
        }
        await controller.srvDisconnect(pid, connId, nodeId: nodeId);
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
        return _commitPackageApproval(
          pid: pid,
          sourcePath: sourcePath,
          sourceSpaceHex: sourceSpaceHex,
          summary: summary,
          isUpdate:
              summary.installStatus == PackageInstallStatusDto.updateAvailable,
          approvalId: pendingInstall.approvalId,
        );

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
        return _commitPackageApproval(
          pid: pid,
          sourcePath: sourcePath,
          sourceSpaceHex: sourceSpaceHex,
          summary: updateSummary,
          isUpdate: true,
          approvalId: pendingUpdate.approvalId,
        );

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

      case 'members.createInvite':
        _requireCapability(targetApp, capDomainManageSpaceGovernance);
        _assertCanOpenHostModal(
          pid,
          desk.pid,
          actionDescription: 'open invitation approval dialog',
        );
        final requestedSpaceHex = _optionalTrimmedString(params['spaceHex']);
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
        final grantsSpaceHex = _optionalTrimmedString(params['spaceHex']);
        final grantsResp = await _callKernelSrv(
          pid,
          'kernel.domains.governance@1',
          'listGrants',
          <String, Object?>{'spaceHex': ?grantsSpaceHex},
        );
        return jsonDecode(grantsResp.resultJson);

      case 'members.revokeGrant':
        final grantIdHex = _requireNonEmptyString(params, 'grantIdHex');
        return _runGovernedMemberAction(
          pid: pid,
          desk: desk,
          targetApp: targetApp,
          params: params,
          actionDescription: 'open grant revocation confirmation dialog',
          kernelMethod: 'revokeGrant',
          missingChallengeMessage:
              'kernel did not issue grant revocation approval challenge',
          payloadWithoutSpace: <String, Object?>{'grantIdHex': grantIdHex},
          confirm: (space) => uiDelegate.confirmRevokeGrant(
            spaceName: space.name,
            grantIdHex: grantIdHex,
          ),
          notifySpaceMutated: false,
        );

      case 'members.setRole':
        final roleUserHex = _requireNonEmptyString(params, 'userHex');
        final nextRole = _parseInviteRole(params['role']?.toString() ?? '');
        return _runGovernedMemberAction(
          pid: pid,
          desk: desk,
          targetApp: targetApp,
          params: params,
          actionDescription: 'open member role change confirmation dialog',
          kernelMethod: 'setRole',
          missingChallengeMessage:
              'kernel did not issue role change approval challenge',
          payloadWithoutSpace: <String, Object?>{
            'userHex': roleUserHex,
            'role': _grantableRoleWire(nextRole),
          },
          confirm: (space) => uiDelegate.confirmSetMemberRole(
            spaceName: space.name,
            memberLabel: shortHex(roleUserHex),
            role: nextRole,
          ),
          notifySpaceMutated: true,
        );

      case 'members.removeMember':
        final removeUserHex = _requireNonEmptyString(params, 'userHex');
        return _runGovernedMemberAction(
          pid: pid,
          desk: desk,
          targetApp: targetApp,
          params: params,
          actionDescription: 'open member removal confirmation dialog',
          kernelMethod: 'removeMember',
          missingChallengeMessage:
              'kernel did not issue member removal approval challenge',
          payloadWithoutSpace: <String, Object?>{'userHex': removeUserHex},
          confirm: (space) => uiDelegate.confirmRemoveMember(
            spaceName: space.name,
            memberLabel: shortHex(removeUserHex),
          ),
          notifySpaceMutated: true,
        );

      case 'members.transferOwnership':
        final newOwnerHex = _requireNonEmptyString(params, 'newOwnerHex');
        return _runGovernedMemberAction(
          pid: pid,
          desk: desk,
          targetApp: targetApp,
          params: params,
          actionDescription: 'open ownership transfer confirmation dialog',
          kernelMethod: 'transferOwnership',
          missingChallengeMessage:
              'kernel did not issue ownership transfer approval challenge',
          payloadWithoutSpace: <String, Object?>{'newOwnerHex': newOwnerHex},
          confirm: (space) => uiDelegate.confirmTransferOwnership(
            spaceName: space.name,
            memberLabel: shortHex(newOwnerHex),
          ),
          notifySpaceMutated: true,
        );

      default:
        return _unhandledRpcSentinel;
    }
  }
}
