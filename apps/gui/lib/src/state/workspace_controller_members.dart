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
        session.errorCode = ClientErrorCodeDto.permissionDenied;
        session.errorDetail = claimed.phase.name;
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
        session.selectedSpace = joined;
      } else {
        if (!session.pendingInvitations.any(
          (p) => p.invitationHex == claimed.invitationHex,
        )) {
          session.pendingInvitations = [
            ...session.pendingInvitations.where(
              (p) => p.domainHex != claimed.domainHex,
            ),
            PendingInvitationDto(
              invitationHex: claimed.invitationHex,
              domainHex: claimed.domainHex,
              hintSpaceName: claimed.hintSpaceName,
              role: MemberRoleDto.viewer,
              includeHistory: true,
              phase: claimed.phase,
              inviterHex: '',
            ),
          ];
        }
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

  Future<List<SpaceGrantDto>> listSpaceGrants(String spaceHex) =>
      gateway.listSpaceGrants(
        nodeId: _requireActiveNodeId(),
        spaceHex: spaceHex,
      );

  Future<ManagementActionResultDto> revokeSpaceGrant(
    String spaceHex,
    String grantIdHex,
  ) =>
      gateway.revokeSpaceGrant(
        nodeId: _requireActiveNodeId(),
        spaceHex: spaceHex,
        grantIdHex: grantIdHex,
      );

  Future<List<MemberDto>> membersList(
    BigInt pid, {
    BigInt? nodeId,
  }) =>
      gateway.membersList(
        nodeId: nodeId ?? _requireActiveNodeId(),
        pid: pid,
      );

  Future<InvitationCreatedDto> membersCreateInvitation({
    required BigInt pid,
    required MemberRoleDto role,
    String? expectedUserHex,
    int? maxUses,
    BigInt? expiresAtUnixSecs,
    BigInt? nodeId,
  }) =>
      gateway.membersCreateInvitation(
        nodeId: nodeId ?? _requireActiveNodeId(),
        pid: pid,
        role: role,
        expectedUserHex: expectedUserHex,
        maxUses: maxUses,
        expiresAtUnixSecs: expiresAtUnixSecs,
      );

  Future<List<SpaceGrantDto>> membersListGrants(
    BigInt pid, {
    BigInt? nodeId,
  }) =>
      gateway.membersListGrants(
        nodeId: nodeId ?? _requireActiveNodeId(),
        pid: pid,
      );

  Future<ManagementActionResultDto> membersRevokeGrant(
    BigInt pid,
    String grantIdHex, {
    BigInt? nodeId,
  }) =>
      gateway.membersRevokeGrant(
        nodeId: nodeId ?? _requireActiveNodeId(),
        pid: pid,
        grantIdHex: grantIdHex,
      );
}
