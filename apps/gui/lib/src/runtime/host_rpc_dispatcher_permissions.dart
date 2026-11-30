part of 'host_rpc_dispatcher.dart';

extension HostRpcDispatcherPermissions on HostRpcDispatcher {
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

  Future<HostHttpTargetDecision> _authorizeHttpTarget(
    BigInt pid,
    LaunchedProcessDto targetApp,
    Uri uri, {
    bool isRedirect = false,
  }) async {
    final port = effectiveHttpPort(uri);
    final HttpSchemeDto parsedScheme;
    switch (uri.scheme.toLowerCase()) {
      case 'http':
        parsedScheme = HttpSchemeDto.http;
      case 'https':
        parsedScheme = HttpSchemeDto.https;
      default:
        return HostHttpTargetDecision.deny("unsupported scheme '${uri.scheme}'");
    }
    if (port <= 0 || port > 65535) {
      return HostHttpTargetDecision.deny("invalid port '$port'");
    }
    final decision = await controller.procCheckHttpTarget(
      pid: pid,
      scheme: parsedScheme,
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
        final reqScheme = decision.scheme ?? parsedScheme;
        final reqSchemeWire = _httpSchemeWire(reqScheme);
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
                'HTTP access denied for $reqSchemeWire://$reqHost:$reqPort',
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
            'User denied HTTP access to $reqSchemeWire://$reqHost:$reqPort',
          );
        }
        return HostHttpTargetDecision.allow(
          allowExplicitLoopback: isPrivateOrReservedHostLiteral(reqHost),
        );
    }
  }

  Future<Object?> _dispatchPermissions({
    required BigInt pid,
    required LaunchedProcessDto desk,
    required LaunchedProcessDto targetApp,
    required String method,
    required Map<String, dynamic> params,
  }) async {
    switch (method) {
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
                if (srvCandidates.length > 1) {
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
          spaceBinding: sheetChoice?.spaceBinding,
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
                'packageRefKey': s.packageRefKey,
                'appId': s.appId,
                'sourceSpaceHex': s.sourceSpaceHex,
                'unitId': s.unitId,
                'appName': Map<String, String>.of(s.appName),
                'iconDataUrl': s.iconDataUrl,
                'entries': s.entries
                    .map(
                      (e) => <String, Object?>{
                        'target': _permissionTargetToWire(e.target),
                        'state': _permissionStateWire(e.state),
                        'persistence': _permissionPersistenceWire(e.persistence),
                        if (e.handle != null)
                          'handle': _pickedHandleToWire(e.handle!),
                        if (e.spaceBinding != null)
                          'spaceBinding': _spaceBindingToWire(e.spaceBinding!),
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
        final pkgRefKey = _requireNonEmptyString(params, 'packageRefKey');
        final targetUnitId = _requireNonEmptyString(params, 'unitId');
        final hostTarget = _parsePermissionTarget(params['target']);
        final hostDecision = _parseHostPermissionDecision(params['decision']);
        final spaceBinding = _parseOptionalSpaceBinding(params['spaceBinding']);
        final allSubjects = await controller.permissionsListForActor(
          nodeId: nodeId,
        );
        SubjectPermissionsDto? matchedSubject;
        for (final s in allSubjects) {
          if (s.packageRefKey == pkgRefKey && s.unitId == targetUnitId) {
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
          spaceBinding: spaceBinding,
        );
        if (!ok) {
          throw const HostRpcException(
            ClientErrorCodeDto.cancelled,
            'cancelled',
          );
        }
        final hostCommitted = await controller.permissionsSetByHost(
          packageRefKey: pkgRefKey,
          unitId: targetUnitId,
          target: hostTarget,
          decision: hostDecision,
          spaceBinding: spaceBinding,
          nodeId: nodeId,
        );
        _applyPermissionProcessUpdates(hostCommitted.updates, desk);
        return _permissionResultToWire(
          state: hostCommitted.state,
          persistence: hostCommitted.persistence,
          handle: hostCommitted.handle,
        );

      default:
        return _unhandledRpcSentinel;
    }
  }
}
