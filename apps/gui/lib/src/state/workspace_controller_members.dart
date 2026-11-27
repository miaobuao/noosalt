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
        session.selectedSpace = joined;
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
}
