part of 'workspace_controller.dart';

mixin _WorkspaceControllerMembers on _WorkspaceControllerBase {
  Future<SpaceSummaryDto?> claimInvitation(String bundleHex) async {
    final session = activeAccount;
    final id = session?.nodeId;
    if (session == null || id == null) {
      return null;
    }
    return _runBusyResult<SpaceSummaryDto?>(() async {
      final beforeHexes = session.spaces.map((s) => s.spaceHex).toSet();
      final claimed = await gateway.claimInvitation(
        nodeId: id,
        bundleHex: bundleHex.trim(),
      );
      if (claimed.phase == InvitationPhaseDto.rejected) {
        session.error = ClientErrorDto(
          code: ClientErrorCodeDto.permissionDenied,
          message: claimed.phase.name,
        );
        return null;
      }
      await _refreshSession(session);
      SpaceSummaryDto? joined;
      final byDomain =
          session.spaces.where((s) => s.domainHex == claimed.domainHex);
      if (byDomain.isNotEmpty) {
        joined = byDomain.first;
      } else {
        final added =
            session.spaces.where((s) => !beforeHexes.contains(s.spaceHex));
        if (added.isNotEmpty) {
          joined = added.first;
        }
      }
      if (joined != null) {
        session.pendingInvitations = session.pendingInvitations
            .where((p) => p.domainHex != claimed.domainHex)
            .toList(growable: false);
        session.pendingAutoSelectDomainHex = null;
        session.spaceEventSeq++;
      } else {
        session.pendingAutoSelectDomainHex = claimed.domainHex;
        _triggerPulse(session);
      }
      return joined;
    }, session: session);
  }

  Future<void> cancelPendingInvitation(String invitationHex) async {
    final session = activeAccount;
    final id = session?.nodeId;
    if (session == null || id == null) {
      return;
    }
    await _runSessionBusy(session, () async {
      await gateway.cancelPendingInvitation(
        nodeId: id,
        invitationHex: invitationHex,
      );
      await _refreshSession(session);
    });
  }

  Future<List<MemberDto>> membersList(
    BigInt pid, {
    String? spaceHex,
    BigInt? nodeId,
  }) =>
      gateway.membersList(
        nodeId: nodeId ?? _requireActiveNodeId(),
        pid: pid,
        spaceHex: spaceHex,
      );

  Future<SelfProfileDto> membersGetSelfProfile(
    BigInt pid, {
    String? spaceHex,
    BigInt? nodeId,
  }) =>
      gateway.membersGetSelfProfile(
        nodeId: nodeId ?? _requireActiveNodeId(),
        pid: pid,
        spaceHex: spaceHex,
      );

  Future<SelfProfileDto> membersSetSelfProfile(
    BigInt pid, {
    required ProfileTextUpdateDto nameUpdate,
    required ProfileAvatarUpdateDto avatarUpdate,
    BigInt? nodeId,
  }) async {
    final targetNodeId = nodeId ?? _requireActiveNodeId();
    final updated = await gateway.membersSetSelfProfile(
      nodeId: targetNodeId,
      pid: pid,
      nameUpdate: nameUpdate,
      avatarUpdate: avatarUpdate,
    );
    final session = sessionForNode(targetNodeId);
    if (session != null) {
      if (session.label != updated.defaultDisplayName) {
        try {
          final normalized = await gateway.renameAccount(
            rootDir: dataDir,
            accountId: session.accountId,
            label: updated.defaultDisplayName,
          );
          session.label = normalized;
        } catch (_) {}
      }
      if (avatarUpdate.kind != ProfileAvatarUpdateKindDto.keep) {
        try {
          session.selfAvatar = await gateway.getSelfAvatarBytes(
            nodeId: targetNodeId,
          );
        } catch (_) {
          if (avatarUpdate.kind == ProfileAvatarUpdateKindDto.clear) {
            session.selfAvatar = null;
          }
        }
      }
      session.spaceEventSeq++;
      _safeNotify();
    }
    return updated;
  }

  Future<SelfProfileDto> membersSetSpaceProfile(
    BigInt pid, {
    String? spaceHex,
    required ProfileTextUpdateDto nameUpdate,
    required ProfileAvatarUpdateDto avatarUpdate,
    BigInt? nodeId,
  }) async {
    final targetNodeId = nodeId ?? _requireActiveNodeId();
    final updated = await gateway.membersSetSpaceProfile(
      nodeId: targetNodeId,
      pid: pid,
      spaceHex: spaceHex,
      nameUpdate: nameUpdate,
      avatarUpdate: avatarUpdate,
    );
    final session = sessionForNode(targetNodeId);
    if (session != null) {
      session.spaceEventSeq++;
      _safeNotify();
    }
    return updated;
  }

  Future<String?> membersSetAlias(
    BigInt pid, {
    required String targetUserHex,
    String? alias,
    BigInt? nodeId,
  }) async {
    final targetNodeId = nodeId ?? _requireActiveNodeId();
    final saved = await gateway.membersSetAlias(
      nodeId: targetNodeId,
      pid: pid,
      targetUserHex: targetUserHex,
      alias: alias,
    );
    final session = sessionForNode(targetNodeId);
    if (session != null) {
      session.spaceEventSeq++;
      _safeNotify();
    }
    return saved;
  }

  Future<InvitationCreatedDto> membersCreateInvitation({
    required BigInt pid,
    required GrantableRoleDto role,
    required GrantAudienceSpecDto audience,
    BigInt? expiresAtUnixSecs,
    String? spaceHex,
    BigInt? nodeId,
  }) =>
      gateway.membersCreateInvitation(
        nodeId: nodeId ?? _requireActiveNodeId(),
        pid: pid,
        role: role,
        audience: audience,
        expiresAtUnixSecs: expiresAtUnixSecs,
        spaceHex: spaceHex,
      );

  Future<List<SpaceGrantDto>> membersListGrants(
    BigInt pid, {
    String? spaceHex,
    BigInt? nodeId,
  }) =>
      gateway.membersListGrants(
        nodeId: nodeId ?? _requireActiveNodeId(),
        pid: pid,
        spaceHex: spaceHex,
      );

  Future<ManagementActionResultDto> membersRevokeGrant(
    BigInt pid,
    String grantIdHex, {
    String? spaceHex,
    BigInt? nodeId,
  }) =>
      gateway.membersRevokeGrant(
        nodeId: nodeId ?? _requireActiveNodeId(),
        pid: pid,
        grantIdHex: grantIdHex,
        spaceHex: spaceHex,
      );

  Future<ManagementActionResultDto> membersSetRole(
    BigInt pid, {
    required String userHex,
    required GrantableRoleDto role,
    String? spaceHex,
    BigInt? nodeId,
  }) async {
    final targetNodeId = nodeId ?? _requireActiveNodeId();
    final res = await gateway.membersSetRole(
      nodeId: targetNodeId,
      pid: pid,
      userHex: userHex,
      role: role,
      spaceHex: spaceHex,
    );
    final session = sessionForNode(targetNodeId);
    if (session != null) {
      session.spaceEventSeq++;
      _safeNotify();
    }
    return res;
  }

  Future<ManagementActionResultDto> membersRemoveMember(
    BigInt pid, {
    required String userHex,
    String? spaceHex,
    BigInt? nodeId,
  }) async {
    final targetNodeId = nodeId ?? _requireActiveNodeId();
    final res = await gateway.membersRemoveMember(
      nodeId: targetNodeId,
      pid: pid,
      userHex: userHex,
      spaceHex: spaceHex,
    );
    final session = sessionForNode(targetNodeId);
    if (session != null) {
      session.spaceEventSeq++;
      _safeNotify();
    }
    return res;
  }

  Future<ManagementActionResultDto> membersTransferOwnership(
    BigInt pid, {
    required String newOwnerHex,
    String? spaceHex,
    BigInt? nodeId,
  }) async {
    final targetNodeId = nodeId ?? _requireActiveNodeId();
    final res = await gateway.membersTransferOwnership(
      nodeId: targetNodeId,
      pid: pid,
      newOwnerHex: newOwnerHex,
      spaceHex: spaceHex,
    );
    final session = sessionForNode(targetNodeId);
    if (session != null) {
      session.spaceEventSeq++;
      _safeNotify();
    }
    return res;
  }
}
