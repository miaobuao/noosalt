import 'dart:typed_data';

import '../rust/api.dart' as frb;
import '../rust/api/dto.dart';

abstract interface class ClientGateway {
  Future<PreparedEncryptedRecoveryCardDto> prepareEncryptedRecoveryCard({
    required String password,
    String? hint,
    String? displayName,
  });

  Future<void> discardPreparedRecoveryCard({required String preparationId});

  Future<void> exportRecoveryCardFile({
    required String targetPath,
    required String disallowedDataDir,
    required List<int> cardBytes,
  });

  Future<NodeInitDto> initializeNodeIdentityFromPrepared({
    required BigInt nodeId,
    required String preparationId,
  });

  Future<RecoveryCardPreviewDto> inspectRecoveryCard({
    required List<int> cardInput,
  });

  Future<BundlePreviewDto> inspectRecoveryAssistBundle({
    required String bundleHex,
  });

  Future<BundlePreviewDto> inspectPairingBundle({required String bundleHex});

  Future<NodeInitDto> recoverNodeIdentity({
    required BigInt nodeId,
    required List<int> cardInput,
    required String password,
    required String assistBundleHex,
  });

  Future<String> createRecoveryAssistBundle({required BigInt nodeId});

  Future<List<DeviceInfoDto>> listDevices({required BigInt nodeId});

  Future<ManagementActionResultDto> requestManagementHandover({
    required BigInt nodeId,
  });

  Future<ManagementActionResultDto> retireDevice({
    required BigInt nodeId,
    required String deviceHex,
  });

  Future<NodeStatusDto> nodeStatus({required BigInt nodeId});

  Future<List<SpaceSummaryDto>> listSpaces({required BigInt nodeId});

  Future<SpaceSummaryDto> createSpace({
    required BigInt nodeId,
    required String name,
  });

  Future<void> removeSpace({
    required BigInt nodeId,
    required String spaceHex,
  });

  Future<SpaceSummaryDto> setSpaceIcon({
    required BigInt nodeId,
    required String spaceHex,
    required String fileName,
    required List<int> bytes,
  });

  Future<SpaceSummaryDto> clearSpaceIcon({
    required BigInt nodeId,
    required String spaceHex,
  });

  Future<PairingOfferDto> createPairingOffer({required BigInt nodeId});

  Future<EnrolleePairingDto?> enrolleePairingStatus({required BigInt nodeId});

  Future<void> resetEnrolleePairing({required BigInt nodeId});

  Future<EnrolleePairingDto> joinPairing({
    required BigInt nodeId,
    required String bundleHex,
  });

  Future<List<ApproverPairingDto>> listPairings({required BigInt nodeId});

  Future<ApproverPairingDto> approvePairing({
    required BigInt nodeId,
    required String ceremonyHex,
  });

  Future<ApproverPairingDto> rejectPairing({
    required BigInt nodeId,
    required String ceremonyHex,
  });

  Future<void> dismissPairing({
    required BigInt nodeId,
    required String ceremonyHex,
  });

  Future<InvitationClaimedDto> claimInvitation({
    required BigInt nodeId,
    required String bundleHex,
  });

  Future<List<PendingInvitationDto>> listPendingInvitations({
    required BigInt nodeId,
  });

  Future<void> cancelPendingInvitation({
    required BigInt nodeId,
    required String invitationHex,
  });

  Future<List<DomainSyncProgressDto>> listDomainSyncProgress({
    required BigInt nodeId,
  });

  Future<void> triggerSync({required BigInt nodeId});

  Future<BigInt> latestCursor({required BigInt nodeId});

  Stream<WatchBatchDto> watchEvents({
    required BigInt nodeId,
    required BigInt cursor,
  });

  Future<Uint8List> readSysAsset({required String path});

  Future<LaunchedProcessDto> procSpawnApp({
    required BigInt nodeId,
    required BigInt desktopPid,
    required String appId,
    String? sourceSpaceHex,
  });

  Future<List<ProcessSummaryDto>> procList({
    required BigInt nodeId,
    required BigInt pid,
  });

  Future<List<BigInt>> procKill({
    required BigInt nodeId,
    required BigInt pid,
  });

  Future<List<VfsMountDto>> procGrantMount({
    required BigInt nodeId,
    required BigInt pid,
    required String mountPoint,
    required String spaceSubpath,
    required bool writable,
  });

  Future<List<VfsMountDto>> procGrantSpaceMount({
    required BigInt nodeId,
    required BigInt pid,
    required String spaceHex,
    required String mountPoint,
    required String spaceSubpath,
    required bool writable,
  });

  Future<List<VfsMountDto>> procRevokeMount({
    required BigInt nodeId,
    required BigInt pid,
    required String mountPoint,
  });

  Future<List<PackageSummaryDto>> pkgListInstalled({
    required BigInt nodeId,
    required BigInt pid,
  });

  Future<PackageSummaryDto> pkgInspectSource({
    required BigInt nodeId,
    required BigInt pid,
    String? sourceSpaceHex,
    required String sourcePath,
  });

  Future<PackageInstallOutcomeDto> pkgInstallFromSource({
    required BigInt nodeId,
    required BigInt pid,
    String? sourceSpaceHex,
    required String sourcePath,
    required List<AppMountSpecDto> approvedMounts,
    required List<String> approvedCapabilities,
    required PackageAvailabilityDto availability,
    required BigInt installedAtMs,
    String? expectedSourceHashHex,
  });

  Future<PackageUpdateOutcomeDto> pkgUpdateIfNotExpanded({
    required BigInt nodeId,
    required BigInt pid,
    String? sourceSpaceHex,
    required String sourcePath,
    required BigInt installedAtMs,
  });

  Future<PackageUninstallOutcomeDto> pkgUninstall({
    required BigInt nodeId,
    required BigInt pid,
    String? sourceSpaceHex,
    required String appId,
  });

  Future<OpenResolutionDto> sysResolveOpen({
    required BigInt nodeId,
    required BigInt callerPid,
    required String path,
    required String action,
    required bool forceChooser,
  });

  Future<CommittedOpenDto> sysCommitOpen({
    required BigInt nodeId,
    required BigInt callerPid,
    required BigInt desktopPid,
    required String path,
    required String action,
    required String targetAppId,
    String? targetSourceSpaceHex,
    SaveBindingSpecDto? saveBinding,
  });

  Future<OpenTargetDto> sysCommitSaveAs({
    required BigInt nodeId,
    required BigInt callerPid,
    required String dirSubpath,
    required String fileName,
    required List<int> data,
    String? targetSpaceHex,
  });

  Future<SaveAsStreamSessionDto> sysBeginSaveAs({
    required BigInt nodeId,
    required BigInt callerPid,
    required String dirSubpath,
    required String fileName,
    BigInt? totalSize,
    String? targetSpaceHex,
  });

  Future<VfsWriteChunkAckDto> sysWriteSaveAsChunk({
    required BigInt nodeId,
    required BigInt callerPid,
    required String sessionId,
    required BigInt offset,
    required List<int> data,
  });

  Future<OpenTargetDto> sysCommitSaveAsStream({
    required BigInt nodeId,
    required BigInt callerPid,
    required String sessionId,
  });

  Future<void> sysAbortSaveAs({
    required BigInt nodeId,
    required BigInt callerPid,
    required String sessionId,
  });

  Future<HostAssetSourceInfoDto> sysInspectHostAssetSource({
    required BigInt nodeId,
    required BigInt callerPid,
    required String slot,
    required String path,
  });

  Future<HostAssetInfoDto> sysCommitHostAssetFromVfs({
    required BigInt nodeId,
    required BigInt callerPid,
    required String slot,
    required String path,
    required String expectedSourcePin,
  });

  Future<HostAssetInfoDto> hostSetAssetBytes({
    required BigInt nodeId,
    required BigInt callerPid,
    required String slot,
    required String fileName,
    required List<int> bytes,
  });

  Future<void> hostClearAsset({
    required BigInt nodeId,
    required BigInt callerPid,
    required String slot,
  });

  Future<HostAssetInfoDto?> hostGetAssetMeta({
    required BigInt nodeId,
    required BigInt callerPid,
    required String slot,
  });

  Future<VfsReadChunkDto> hostReadAssetRange({
    required BigInt nodeId,
    required BigInt callerPid,
    required String slot,
    required BigInt offset,
    required BigInt len,
  });

  Future<SafeRasterImageDto> mediaSanitizeRaster({
    required List<int> bytes,
    SafeImageBoundsDto? bounds,
  });

  Future<SafeRasterImageDto> mediaReadSafeImage({
    required BigInt nodeId,
    required BigInt callerPid,
    required String path,
    SafeImageBoundsDto? bounds,
  });

  Future<List<BindingEntryDto>> bindingsList({
    required BigInt nodeId,
    required BigInt pid,
  });

  Future<void> bindingsSet({
    required BigInt nodeId,
    required BigInt pid,
    required BindingScopeDto scope,
    required BindingMatchKindDto matchKind,
    required String key,
    required String targetPackageId,
    String? targetSourceSpaceHex,
    String? targetUnitId,
  });

  Future<void> bindingsClear({
    required BigInt nodeId,
    required BigInt pid,
    required BindingScopeDto scope,
    required BindingMatchKindDto matchKind,
    required String key,
  });

  Future<VfsStatDto> vfsStat({
    required BigInt nodeId,
    required BigInt pid,
    required String path,
    bool shellScoped = false,
  });

  Future<List<VfsDirEntryDto>> vfsReaddir({
    required BigInt nodeId,
    required BigInt pid,
    required String path,
    bool shellScoped = false,
  });

  Future<Uint8List> vfsRead({
    required BigInt nodeId,
    required BigInt pid,
    required String path,
    bool shellScoped = false,
  });

  Future<void> vfsWrite({
    required BigInt nodeId,
    required BigInt pid,
    required String path,
    required List<int> data,
    bool shellScoped = false,
  });

  Future<void> vfsWriteWithPolicy({
    required BigInt nodeId,
    required BigInt pid,
    required String path,
    required List<int> data,
    required VfsWritePolicyDto writePolicy,
    bool shellScoped = false,
  });

  Future<void> vfsMkdir({
    required BigInt nodeId,
    required BigInt pid,
    required String path,
    VfsWritePolicyDto? writePolicy,
    bool shellScoped = false,
  });

  Future<void> vfsRemove({
    required BigInt nodeId,
    required BigInt pid,
    required String path,
    bool shellScoped = false,
  });

  Future<void> vfsRename({
    required BigInt nodeId,
    required BigInt pid,
    required String from,
    required String to,
    bool shellScoped = false,
  });

  Future<BigInt> vfsOpen({
    required BigInt nodeId,
    required BigInt pid,
    required String path,
    required bool writable,
  });

  Future<VfsReadChunkDto> vfsReadRange({
    required BigInt nodeId,
    required BigInt pid,
    required BigInt handleId,
    required BigInt offset,
    required BigInt len,
  });

  Future<String?> vfsWriteCas({
    required BigInt nodeId,
    required BigInt pid,
    required String path,
    required List<int> data,
    String? expectedVersionHex,
  });

  Future<VfsWriteSessionDto> vfsBeginWrite({
    required BigInt nodeId,
    required BigInt pid,
    required String path,
    String? expectedVersionHex,
    BigInt? totalSize,
  });

  Future<VfsWriteChunkAckDto> vfsWriteChunk({
    required BigInt nodeId,
    required BigInt pid,
    required String sessionId,
    required BigInt offset,
    required List<int> data,
  });

  Future<String?> vfsCommitWrite({
    required BigInt nodeId,
    required BigInt pid,
    required String sessionId,
  });

  Future<void> vfsAbortWrite({
    required BigInt nodeId,
    required BigInt pid,
    required String sessionId,
  });

  Future<void> vfsClose({
    required BigInt nodeId,
    required BigInt pid,
    required BigInt handleId,
  });

  Future<List<VfsFileTipDto>> vfsReadTips({
    required BigInt nodeId,
    required BigInt pid,
    required String path,
  });

  Future<Uint8List> vfsReadVersion({
    required BigInt nodeId,
    required BigInt pid,
    required String path,
    required String versionHex,
  });

  Future<String?> vfsMergeWrite({
    required BigInt nodeId,
    required BigInt pid,
    required String path,
    required List<String> parentVersionHexes,
    required List<int> data,
  });

  Future<List<VfsMountDto>> vfsListMounts({
    required BigInt nodeId,
    required BigInt pid,
  });

  Future<List<FileVersionDto>> vfsFileHistory({
    required BigInt nodeId,
    required BigInt pid,
    required String path,
  });

  Future<void> vfsCreateLog({
    required BigInt nodeId,
    required BigInt pid,
    required String path,
    required int flags,
  });

  Future<VfsLogEventDto> vfsAppendLog({
    required BigInt nodeId,
    required BigInt pid,
    required String path,
    required List<int> body,
  });

  Future<String> vfsMutateLog({
    required BigInt nodeId,
    required BigInt pid,
    required String path,
    required String ownerHex,
    required String nonceHex,
    required List<String> parentRecordHexes,
    required VfsLogMutationOpDto op,
  });

  Future<VfsLogReadPageDto> vfsReadLog({
    required BigInt nodeId,
    required BigInt pid,
    required String path,
    String? cursor,
    required int limit,
    required VfsLogReadDirectionDto direction,
  });

  Future<ShellExecDto> shellExec({
    required BigInt nodeId,
    required BigInt pid,
    String? cwd,
    required String command,
    bool readOnly = false,
  });

  Future<ShellPtyOpenDto> shellPtyOpen({
    required BigInt nodeId,
    required BigInt pid,
    String? initialCwd,
    required int rows,
    required int cols,
  });

  Future<ShellPtyPollDto> shellPtyWrite({
    required BigInt nodeId,
    required BigInt pid,
    required BigInt ptyId,
    required List<int> input,
  });

  Future<void> shellPtyResize({
    required BigInt nodeId,
    required BigInt pid,
    required BigInt ptyId,
    required int rows,
    required int cols,
  });

  Future<List<ShellCommandRecordDto>> shellPtyTranscript({
    required BigInt nodeId,
    required BigInt pid,
    required BigInt ptyId,
  });

  Future<void> shellPtyClose({
    required BigInt nodeId,
    required BigInt pid,
    required BigInt ptyId,
  });

  Future<void> shellReset({
    required BigInt nodeId,
    required BigInt pid,
  });

  Future<List<MemberDto>> membersList({
    required BigInt nodeId,
    required BigInt pid,
    String? spaceHex,
  });

  Future<SelfProfileDto> getSelfProfile({
    required BigInt nodeId,
    String? spaceHex,
  });

  Future<SafeRasterImageDto?> getSelfAvatarBytes({required BigInt nodeId});

  Future<SelfProfileDto> setSelfProfile({
    required BigInt nodeId,
    required ProfileTextUpdateDto nameUpdate,
    required ProfileAvatarUpdateDto avatarUpdate,
  });

  Future<SelfProfileDto> membersGetSelfProfile({
    required BigInt nodeId,
    required BigInt pid,
    String? spaceHex,
  });

  Future<SelfProfileDto> membersSetSelfProfile({
    required BigInt nodeId,
    required BigInt pid,
    required ProfileTextUpdateDto nameUpdate,
    required ProfileAvatarUpdateDto avatarUpdate,
  });

  Future<SelfProfileDto> membersSetSpaceProfile({
    required BigInt nodeId,
    required BigInt pid,
    String? spaceHex,
    required ProfileTextUpdateDto nameUpdate,
    required ProfileAvatarUpdateDto avatarUpdate,
  });

  Future<String?> membersSetAlias({
    required BigInt nodeId,
    required BigInt pid,
    required String targetUserHex,
    String? alias,
  });

  Future<InvitationCreatedDto> membersCreateInvitation({
    required BigInt nodeId,
    required BigInt pid,
    required GrantableRoleDto role,
    required GrantAudienceSpecDto audience,
    BigInt? expiresAtUnixSecs,
    String? spaceHex,
  });

  Future<List<SpaceGrantDto>> membersListGrants({
    required BigInt nodeId,
    required BigInt pid,
    String? spaceHex,
  });

  Future<ManagementActionResultDto> membersRevokeGrant({
    required BigInt nodeId,
    required BigInt pid,
    required String grantIdHex,
    String? spaceHex,
  });

  Future<ManagementActionResultDto> membersSetRole({
    required BigInt nodeId,
    required BigInt pid,
    required String userHex,
    required GrantableRoleDto role,
    String? spaceHex,
  });

  Future<ManagementActionResultDto> membersRemoveMember({
    required BigInt nodeId,
    required BigInt pid,
    required String userHex,
    String? spaceHex,
  });

  Future<ManagementActionResultDto> membersTransferOwnership({
    required BigInt nodeId,
    required BigInt pid,
    required String newOwnerHex,
    String? spaceHex,
  });

  Future<void> procCheckSecurityAction({
    required BigInt nodeId,
    required BigInt pid,
    required SecurityActionGroupDto group,
  });

  Future<AccountsWorkspaceDto> openAccountsWorkspace({
    required String rootDir,
    String? keyFile,
    String? bindAddr,
    required bool noRelay,
  });

  Future<AccountSessionDto> createAccountSlot({
    required String rootDir,
    String? keyFile,
    String? bindAddr,
    required bool noRelay,
    String? label,
  });

  Future<AccountSessionDto> reopenAccount({
    required String rootDir,
    required String accountId,
    String? keyFile,
    String? bindAddr,
    required bool noRelay,
  });

  Future<String> setActiveAccount({
    required String rootDir,
    required String accountId,
  });

  Future<String?> renameAccount({
    required String rootDir,
    required String accountId,
    String? label,
  });

  Future<AccountsWorkspaceDto> removeAccount({
    required String rootDir,
    required String accountId,
    String? keyFile,
    String? bindAddr,
    required bool noRelay,
  });

  Future<void> closeAccountsWorkspace({required String rootDir});

  Future<ClientPreferencesDto> updateClientPreferences({
    required String rootDir,
    required ClientPreferencesDto preferences,
  });

  Future<ServiceConnectionInfoDto> srvConnect({
    required BigInt nodeId,
    required BigInt pid,
    required String serviceId,
    String? versionRange,
  });

  Future<ServiceCallResponseDto> srvCall({
    required BigInt nodeId,
    required BigInt pid,
    required String connectionId,
    required String method,
    required String paramsJson,
    Uint8List? binaryPayload,
  });

  Future<void> srvDisconnect({
    required BigInt nodeId,
    required BigInt pid,
    required String connectionId,
  });

  Future<HttpHostPolicyDecisionDto> procCheckHttpTarget({
    required BigInt nodeId,
    required BigInt pid,
    required String scheme,
    required String host,
    required int port,
  });

  Future<ApprovedHttpHostDto> procApproveHttpHost({
    required BigInt nodeId,
    required BigInt pid,
    required String host,
    required int port,
    required bool persist,
  });

  Future<bool> revokeApprovedHttpHost({
    required BigInt nodeId,
    required String contextDomainHex,
    required String packageRefKey,
    required String unitId,
    required String host,
    required int port,
  });

  Future<List<ApprovedHttpHostDto>> listApprovedHttpHosts({
    required BigInt nodeId,
  });

  Future<BigInt> mergeAppDataConflicts({
    required BigInt nodeId,
    required String domainHex,
    required String domainLocalKey,
  });

  Future<LaunchedProcessDto> procSpawnWorkbench({
    required BigInt nodeId,
    required TargetKindDto target,
  });

  Future<String> procSessionSnapshotJson({
    required BigInt nodeId,
    required BigInt workbenchPid,
  });

  Future<LaunchedInstanceResultDto> procSpawnInstanceInDomain({
    required BigInt nodeId,
    required BigInt workbenchPid,
    String? targetSpaceHex,
    String? sourceSpaceHex,
    required String appId,
    required String launchOrigin,
    String? sourceSurface,
    String? focusGrant,
    BigInt? seatEpoch,
  });

  Future<String?> procCloseInstance({
    required BigInt nodeId,
    required BigInt workbenchPid,
    required String instanceId,
  });

  Future<bool> procSetSuspendable({
    required BigInt nodeId,
    required BigInt pid,
    required bool suspendable,
  });

  Future<String?> procReportSurfaceCrashed({
    required BigInt nodeId,
    required BigInt pid,
  });

  Future<List<SpaceSummaryDto>> procListSpacesForPid({
    required BigInt nodeId,
    required BigInt pid,
  });

  Future<List<PackageSummaryDto>> procListInstalledInDomain({
    required BigInt nodeId,
    required BigInt pid,
    String? targetSpaceHex,
  });
}

class FrbClientGateway implements ClientGateway {
  const FrbClientGateway();

  @override
  Future<PreparedEncryptedRecoveryCardDto> prepareEncryptedRecoveryCard({
    required String password,
    String? hint,
    String? displayName,
  }) => frb.prepareEncryptedRecoveryCard(
    password: password,
    hint: hint,
    displayName: displayName,
  );

  @override
  Future<void> discardPreparedRecoveryCard({required String preparationId}) =>
      frb.discardPreparedRecoveryCard(preparationId: preparationId);

  @override
  Future<void> exportRecoveryCardFile({
    required String targetPath,
    required String disallowedDataDir,
    required List<int> cardBytes,
  }) => frb.exportRecoveryCardFile(
    targetPath: targetPath,
    disallowedDataDir: disallowedDataDir,
    cardBytes: cardBytes,
  );

  @override
  Future<NodeInitDto> initializeNodeIdentityFromPrepared({
    required BigInt nodeId,
    required String preparationId,
  }) => frb.initializeNodeIdentityFromPrepared(
    nodeId: nodeId,
    preparationId: preparationId,
  );

  @override
  Future<RecoveryCardPreviewDto> inspectRecoveryCard({
    required List<int> cardInput,
  }) => frb.inspectRecoveryCard(cardInput: cardInput);

  @override
  Future<BundlePreviewDto> inspectRecoveryAssistBundle({
    required String bundleHex,
  }) => frb.inspectRecoveryAssistBundle(bundleHex: bundleHex);

  @override
  Future<BundlePreviewDto> inspectPairingBundle({required String bundleHex}) =>
      frb.inspectPairingBundle(bundleHex: bundleHex);

  @override
  Future<NodeInitDto> recoverNodeIdentity({
    required BigInt nodeId,
    required List<int> cardInput,
    required String password,
    required String assistBundleHex,
  }) => frb.recoverNodeIdentity(
    nodeId: nodeId,
    cardInput: cardInput,
    password: password,
    assistBundleHex: assistBundleHex,
  );

  @override
  Future<String> createRecoveryAssistBundle({required BigInt nodeId}) =>
      frb.createRecoveryAssistBundle(nodeId: nodeId);

  @override
  Future<List<DeviceInfoDto>> listDevices({required BigInt nodeId}) =>
      frb.listDevices(nodeId: nodeId);

  @override
  Future<ManagementActionResultDto> requestManagementHandover({
    required BigInt nodeId,
  }) => frb.requestManagementHandover(nodeId: nodeId);

  @override
  Future<ManagementActionResultDto> retireDevice({
    required BigInt nodeId,
    required String deviceHex,
  }) => frb.retireDevice(nodeId: nodeId, deviceHex: deviceHex);

  @override
  Future<NodeStatusDto> nodeStatus({required BigInt nodeId}) =>
      frb.nodeStatus(nodeId: nodeId);

  @override
  Future<List<SpaceSummaryDto>> listSpaces({required BigInt nodeId}) =>
      frb.listSpaces(nodeId: nodeId);

  @override
  Future<SpaceSummaryDto> createSpace({
    required BigInt nodeId,
    required String name,
  }) =>
      frb.createSpace(nodeId: nodeId, name: name);

  @override
  Future<void> removeSpace({
    required BigInt nodeId,
    required String spaceHex,
  }) =>
      frb.removeSpace(nodeId: nodeId, spaceHex: spaceHex);

  @override
  Future<SpaceSummaryDto> setSpaceIcon({
    required BigInt nodeId,
    required String spaceHex,
    required String fileName,
    required List<int> bytes,
  }) => frb.setSpaceIcon(
    nodeId: nodeId,
    spaceHex: spaceHex,
    fileName: fileName,
    bytes: bytes,
  );

  @override
  Future<SpaceSummaryDto> clearSpaceIcon({
    required BigInt nodeId,
    required String spaceHex,
  }) => frb.clearSpaceIcon(nodeId: nodeId, spaceHex: spaceHex);

  @override
  Future<PairingOfferDto> createPairingOffer({required BigInt nodeId}) =>
      frb.createPairingOffer(nodeId: nodeId);

  @override
  Future<EnrolleePairingDto?> enrolleePairingStatus({required BigInt nodeId}) =>
      frb.enrolleePairingStatus(nodeId: nodeId);

  @override
  Future<void> resetEnrolleePairing({required BigInt nodeId}) =>
      frb.resetEnrolleePairing(nodeId: nodeId);

  @override
  Future<EnrolleePairingDto> joinPairing({
    required BigInt nodeId,
    required String bundleHex,
  }) =>
      frb.joinPairing(nodeId: nodeId, bundleHex: bundleHex);

  @override
  Future<List<ApproverPairingDto>> listPairings({required BigInt nodeId}) =>
      frb.listPairings(nodeId: nodeId);

  @override
  Future<ApproverPairingDto> approvePairing({
    required BigInt nodeId,
    required String ceremonyHex,
  }) =>
      frb.approvePairing(nodeId: nodeId, ceremonyHex: ceremonyHex);

  @override
  Future<ApproverPairingDto> rejectPairing({
    required BigInt nodeId,
    required String ceremonyHex,
  }) =>
      frb.rejectPairing(nodeId: nodeId, ceremonyHex: ceremonyHex);

  @override
  Future<void> dismissPairing({
    required BigInt nodeId,
    required String ceremonyHex,
  }) =>
      frb.dismissPairing(nodeId: nodeId, ceremonyHex: ceremonyHex);

  @override
  Future<InvitationClaimedDto> claimInvitation({
    required BigInt nodeId,
    required String bundleHex,
  }) =>
      frb.claimInvitation(nodeId: nodeId, bundleHex: bundleHex);

  @override
  Future<List<PendingInvitationDto>> listPendingInvitations({
    required BigInt nodeId,
  }) =>
      frb.listPendingInvitations(nodeId: nodeId);

  @override
  Future<void> cancelPendingInvitation({
    required BigInt nodeId,
    required String invitationHex,
  }) =>
      frb.cancelPendingInvitation(
        nodeId: nodeId,
        invitationHex: invitationHex,
      );

  @override
  Future<List<DomainSyncProgressDto>> listDomainSyncProgress({
    required BigInt nodeId,
  }) =>
      frb.listDomainSyncProgress(nodeId: nodeId);

  @override
  Future<void> triggerSync({required BigInt nodeId}) =>
      frb.triggerSync(nodeId: nodeId);

  @override
  Future<BigInt> latestCursor({required BigInt nodeId}) =>
      frb.latestCursor(nodeId: nodeId);

  @override
  Stream<WatchBatchDto> watchEvents({
    required BigInt nodeId,
    required BigInt cursor,
  }) =>
      frb.watchEvents(nodeId: nodeId, cursor: cursor);

  @override
  Future<Uint8List> readSysAsset({required String path}) =>
      frb.readSysAsset(path: path);

  @override
  Future<LaunchedProcessDto> procSpawnApp({
    required BigInt nodeId,
    required BigInt desktopPid,
    required String appId,
    String? sourceSpaceHex,
  }) =>
      frb.procSpawnApp(
        nodeId: nodeId,
        desktopPid: desktopPid,
        appId: appId,
        sourceSpaceHex: sourceSpaceHex,
      );

  @override
  Future<List<ProcessSummaryDto>> procList({
    required BigInt nodeId,
    required BigInt pid,
  }) =>
      frb.procList(nodeId: nodeId, pid: pid);

  @override
  Future<List<BigInt>> procKill({
    required BigInt nodeId,
    required BigInt pid,
  }) =>
      frb.procKill(nodeId: nodeId, pid: pid);

  @override
  Future<List<VfsMountDto>> procGrantMount({
    required BigInt nodeId,
    required BigInt pid,
    required String mountPoint,
    required String spaceSubpath,
    required bool writable,
  }) =>
      frb.procGrantMount(
        nodeId: nodeId,
        pid: pid,
        mountPoint: mountPoint,
        spaceSubpath: spaceSubpath,
        writable: writable,
      );

  @override
  Future<List<VfsMountDto>> procGrantSpaceMount({
    required BigInt nodeId,
    required BigInt pid,
    required String spaceHex,
    required String mountPoint,
    required String spaceSubpath,
    required bool writable,
  }) => frb.procGrantSpaceMount(
    nodeId: nodeId,
    pid: pid,
    spaceHex: spaceHex,
    mountPoint: mountPoint,
    spaceSubpath: spaceSubpath,
    writable: writable,
  );

  @override
  Future<List<VfsMountDto>> procRevokeMount({
    required BigInt nodeId,
    required BigInt pid,
    required String mountPoint,
  }) => frb.procRevokeMount(
    nodeId: nodeId,
    pid: pid,
    mountPoint: mountPoint,
  );

  @override
  Future<List<PackageSummaryDto>> pkgListInstalled({
    required BigInt nodeId,
    required BigInt pid,
  }) =>
      frb.pkgListInstalled(nodeId: nodeId, pid: pid);

  @override
  Future<PackageSummaryDto> pkgInspectSource({
    required BigInt nodeId,
    required BigInt pid,
    String? sourceSpaceHex,
    required String sourcePath,
  }) =>
      frb.pkgInspectSource(
        nodeId: nodeId,
        pid: pid,
        sourceSpaceHex: sourceSpaceHex,
        sourcePath: sourcePath,
      );

  @override
  Future<PackageInstallOutcomeDto> pkgInstallFromSource({
    required BigInt nodeId,
    required BigInt pid,
    String? sourceSpaceHex,
    required String sourcePath,
    required List<AppMountSpecDto> approvedMounts,
    required List<String> approvedCapabilities,
    required PackageAvailabilityDto availability,
    required BigInt installedAtMs,
    String? expectedSourceHashHex,
  }) =>
      frb.pkgInstallFromSource(
        nodeId: nodeId,
        pid: pid,
        sourceSpaceHex: sourceSpaceHex,
        sourcePath: sourcePath,
        approvedMounts: approvedMounts,
        approvedCapabilities: approvedCapabilities,
        availability: availability,
        installedAtMs: installedAtMs,
        expectedSourceHashHex: expectedSourceHashHex,
      );

  @override
  Future<PackageUpdateOutcomeDto> pkgUpdateIfNotExpanded({
    required BigInt nodeId,
    required BigInt pid,
    String? sourceSpaceHex,
    required String sourcePath,
    required BigInt installedAtMs,
  }) =>
      frb.pkgUpdateIfNotExpanded(
        nodeId: nodeId,
        pid: pid,
        sourceSpaceHex: sourceSpaceHex,
        sourcePath: sourcePath,
        installedAtMs: installedAtMs,
      );

  @override
  Future<PackageUninstallOutcomeDto> pkgUninstall({
    required BigInt nodeId,
    required BigInt pid,
    String? sourceSpaceHex,
    required String appId,
  }) =>
      frb.pkgUninstall(
        nodeId: nodeId,
        pid: pid,
        sourceSpaceHex: sourceSpaceHex,
        appId: appId,
      );

  @override
  Future<OpenResolutionDto> sysResolveOpen({
    required BigInt nodeId,
    required BigInt callerPid,
    required String path,
    required String action,
    required bool forceChooser,
  }) =>
      frb.sysResolveOpen(
        nodeId: nodeId,
        callerPid: callerPid,
        path: path,
        action: action,
        forceChooser: forceChooser,
      );

  @override
  Future<CommittedOpenDto> sysCommitOpen({
    required BigInt nodeId,
    required BigInt callerPid,
    required BigInt desktopPid,
    required String path,
    required String action,
    required String targetAppId,
    String? targetSourceSpaceHex,
    SaveBindingSpecDto? saveBinding,
  }) =>
      frb.sysCommitOpen(
        nodeId: nodeId,
        callerPid: callerPid,
        desktopPid: desktopPid,
        path: path,
        action: action,
        targetAppId: targetAppId,
        targetSourceSpaceHex: targetSourceSpaceHex,
        saveBinding: saveBinding,
      );

  @override
  Future<OpenTargetDto> sysCommitSaveAs({
    required BigInt nodeId,
    required BigInt callerPid,
    required String dirSubpath,
    required String fileName,
    required List<int> data,
    String? targetSpaceHex,
  }) =>
      frb.sysCommitSaveAs(
        nodeId: nodeId,
        callerPid: callerPid,
        dirSubpath: dirSubpath,
        fileName: fileName,
        data: data,
        targetSpaceHex: targetSpaceHex,
      );

  @override
  Future<SaveAsStreamSessionDto> sysBeginSaveAs({
    required BigInt nodeId,
    required BigInt callerPid,
    required String dirSubpath,
    required String fileName,
    BigInt? totalSize,
    String? targetSpaceHex,
  }) =>
      frb.sysBeginSaveAs(
        nodeId: nodeId,
        callerPid: callerPid,
        dirSubpath: dirSubpath,
        fileName: fileName,
        totalSize: totalSize,
        targetSpaceHex: targetSpaceHex,
      );

  @override
  Future<VfsWriteChunkAckDto> sysWriteSaveAsChunk({
    required BigInt nodeId,
    required BigInt callerPid,
    required String sessionId,
    required BigInt offset,
    required List<int> data,
  }) =>
      frb.sysWriteSaveAsChunk(
        nodeId: nodeId,
        callerPid: callerPid,
        sessionId: sessionId,
        offset: offset,
        data: data,
      );

  @override
  Future<OpenTargetDto> sysCommitSaveAsStream({
    required BigInt nodeId,
    required BigInt callerPid,
    required String sessionId,
  }) =>
      frb.sysCommitSaveAsStream(
        nodeId: nodeId,
        callerPid: callerPid,
        sessionId: sessionId,
      );

  @override
  Future<void> sysAbortSaveAs({
    required BigInt nodeId,
    required BigInt callerPid,
    required String sessionId,
  }) =>
      frb.sysAbortSaveAs(
        nodeId: nodeId,
        callerPid: callerPid,
        sessionId: sessionId,
      );

  @override
  Future<HostAssetSourceInfoDto> sysInspectHostAssetSource({
    required BigInt nodeId,
    required BigInt callerPid,
    required String slot,
    required String path,
  }) =>
      frb.sysInspectHostAssetSource(
        nodeId: nodeId,
        callerPid: callerPid,
        slot: slot,
        path: path,
      );

  @override
  Future<HostAssetInfoDto> sysCommitHostAssetFromVfs({
    required BigInt nodeId,
    required BigInt callerPid,
    required String slot,
    required String path,
    required String expectedSourcePin,
  }) =>
      frb.sysCommitHostAssetFromVfs(
        nodeId: nodeId,
        callerPid: callerPid,
        slot: slot,
        path: path,
        expectedSourcePin: expectedSourcePin,
      );

  @override
  Future<HostAssetInfoDto> hostSetAssetBytes({
    required BigInt nodeId,
    required BigInt callerPid,
    required String slot,
    required String fileName,
    required List<int> bytes,
  }) =>
      frb.hostSetAssetBytes(
        nodeId: nodeId,
        callerPid: callerPid,
        slot: slot,
        fileName: fileName,
        bytes: bytes,
      );

  @override
  Future<void> hostClearAsset({
    required BigInt nodeId,
    required BigInt callerPid,
    required String slot,
  }) =>
      frb.hostClearAsset(nodeId: nodeId, callerPid: callerPid, slot: slot);

  @override
  Future<HostAssetInfoDto?> hostGetAssetMeta({
    required BigInt nodeId,
    required BigInt callerPid,
    required String slot,
  }) =>
      frb.hostGetAssetMeta(nodeId: nodeId, callerPid: callerPid, slot: slot);

  @override
  Future<VfsReadChunkDto> hostReadAssetRange({
    required BigInt nodeId,
    required BigInt callerPid,
    required String slot,
    required BigInt offset,
    required BigInt len,
  }) =>
      frb.hostReadAssetRange(
        nodeId: nodeId,
        callerPid: callerPid,
        slot: slot,
        offset: offset,
        len: len,
      );

  @override
  Future<SafeRasterImageDto> mediaSanitizeRaster({
    required List<int> bytes,
    SafeImageBoundsDto? bounds,
  }) =>
      frb.mediaSanitizeRaster(bytes: bytes, bounds: bounds);

  @override
  Future<SafeRasterImageDto> mediaReadSafeImage({
    required BigInt nodeId,
    required BigInt callerPid,
    required String path,
    SafeImageBoundsDto? bounds,
  }) =>
      frb.mediaReadSafeImage(
        nodeId: nodeId,
        callerPid: callerPid,
        path: path,
        bounds: bounds,
      );

  @override
  Future<List<BindingEntryDto>> bindingsList({
    required BigInt nodeId,
    required BigInt pid,
  }) =>
      frb.bindingsList(nodeId: nodeId, pid: pid);

  @override
  Future<void> bindingsSet({
    required BigInt nodeId,
    required BigInt pid,
    required BindingScopeDto scope,
    required BindingMatchKindDto matchKind,
    required String key,
    required String targetPackageId,
    String? targetSourceSpaceHex,
    String? targetUnitId,
  }) =>
      frb.bindingsSet(
        nodeId: nodeId,
        pid: pid,
        scope: scope,
        matchKind: matchKind,
        key: key,
        targetPackageId: targetPackageId,
        targetSourceSpaceHex: targetSourceSpaceHex,
        targetUnitId: targetUnitId,
      );

  @override
  Future<void> bindingsClear({
    required BigInt nodeId,
    required BigInt pid,
    required BindingScopeDto scope,
    required BindingMatchKindDto matchKind,
    required String key,
  }) =>
      frb.bindingsClear(
        nodeId: nodeId,
        pid: pid,
        scope: scope,
        matchKind: matchKind,
        key: key,
      );

  @override
  Future<VfsStatDto> vfsStat({
    required BigInt nodeId,
    required BigInt pid,
    required String path,
    bool shellScoped = false,
  }) => frb.vfsStat(
    nodeId: nodeId,
    pid: pid,
    path: path,
    shellScoped: shellScoped,
  );

  @override
  Future<List<VfsDirEntryDto>> vfsReaddir({
    required BigInt nodeId,
    required BigInt pid,
    required String path,
    bool shellScoped = false,
  }) => frb.vfsReaddir(
    nodeId: nodeId,
    pid: pid,
    path: path,
    shellScoped: shellScoped,
  );

  @override
  Future<Uint8List> vfsRead({
    required BigInt nodeId,
    required BigInt pid,
    required String path,
    bool shellScoped = false,
  }) => frb.vfsRead(
    nodeId: nodeId,
    pid: pid,
    path: path,
    shellScoped: shellScoped,
  );

  @override
  Future<void> vfsWrite({
    required BigInt nodeId,
    required BigInt pid,
    required String path,
    required List<int> data,
    bool shellScoped = false,
  }) => frb.vfsWrite(
    nodeId: nodeId,
    pid: pid,
    path: path,
    data: data,
    shellScoped: shellScoped,
  );

  @override
  Future<void> vfsWriteWithPolicy({
    required BigInt nodeId,
    required BigInt pid,
    required String path,
    required List<int> data,
    required VfsWritePolicyDto writePolicy,
    bool shellScoped = false,
  }) => frb.vfsWriteWithPolicy(
    nodeId: nodeId,
    pid: pid,
    path: path,
    data: data,
    writePolicy: writePolicy,
    shellScoped: shellScoped,
  );

  @override
  Future<void> vfsMkdir({
    required BigInt nodeId,
    required BigInt pid,
    required String path,
    VfsWritePolicyDto? writePolicy,
    bool shellScoped = false,
  }) => frb.vfsMkdir(
    nodeId: nodeId,
    pid: pid,
    path: path,
    writePolicy: writePolicy,
    shellScoped: shellScoped,
  );

  @override
  Future<void> vfsRemove({
    required BigInt nodeId,
    required BigInt pid,
    required String path,
    bool shellScoped = false,
  }) => frb.vfsRemove(
    nodeId: nodeId,
    pid: pid,
    path: path,
    shellScoped: shellScoped,
  );

  @override
  Future<void> vfsRename({
    required BigInt nodeId,
    required BigInt pid,
    required String from,
    required String to,
    bool shellScoped = false,
  }) => frb.vfsRename(
    nodeId: nodeId,
    pid: pid,
    from: from,
    to: to,
    shellScoped: shellScoped,
  );

  @override
  Future<BigInt> vfsOpen({
    required BigInt nodeId,
    required BigInt pid,
    required String path,
    required bool writable,
  }) =>
      frb.vfsOpen(nodeId: nodeId, pid: pid, path: path, writable: writable);

  @override
  Future<VfsReadChunkDto> vfsReadRange({
    required BigInt nodeId,
    required BigInt pid,
    required BigInt handleId,
    required BigInt offset,
    required BigInt len,
  }) =>
      frb.vfsReadRange(
        nodeId: nodeId,
        pid: pid,
        handleId: handleId,
        offset: offset,
        len: len,
      );

  @override
  Future<String?> vfsWriteCas({
    required BigInt nodeId,
    required BigInt pid,
    required String path,
    required List<int> data,
    String? expectedVersionHex,
  }) =>
      frb.vfsWriteCas(
        nodeId: nodeId,
        pid: pid,
        path: path,
        data: data,
        expectedVersionHex: expectedVersionHex,
      );

  @override
  Future<VfsWriteSessionDto> vfsBeginWrite({
    required BigInt nodeId,
    required BigInt pid,
    required String path,
    String? expectedVersionHex,
    BigInt? totalSize,
  }) =>
      frb.vfsBeginWrite(
        nodeId: nodeId,
        pid: pid,
        path: path,
        expectedVersionHex: expectedVersionHex,
        totalSize: totalSize,
      );

  @override
  Future<VfsWriteChunkAckDto> vfsWriteChunk({
    required BigInt nodeId,
    required BigInt pid,
    required String sessionId,
    required BigInt offset,
    required List<int> data,
  }) =>
      frb.vfsWriteChunk(
        nodeId: nodeId,
        pid: pid,
        sessionId: sessionId,
        offset: offset,
        data: data,
      );

  @override
  Future<String?> vfsCommitWrite({
    required BigInt nodeId,
    required BigInt pid,
    required String sessionId,
  }) =>
      frb.vfsCommitWrite(nodeId: nodeId, pid: pid, sessionId: sessionId);

  @override
  Future<void> vfsAbortWrite({
    required BigInt nodeId,
    required BigInt pid,
    required String sessionId,
  }) =>
      frb.vfsAbortWrite(nodeId: nodeId, pid: pid, sessionId: sessionId);

  @override
  Future<void> vfsClose({
    required BigInt nodeId,
    required BigInt pid,
    required BigInt handleId,
  }) =>
      frb.vfsClose(nodeId: nodeId, pid: pid, handleId: handleId);

  @override
  Future<List<VfsFileTipDto>> vfsReadTips({
    required BigInt nodeId,
    required BigInt pid,
    required String path,
  }) =>
      frb.vfsReadTips(nodeId: nodeId, pid: pid, path: path);

  @override
  Future<Uint8List> vfsReadVersion({
    required BigInt nodeId,
    required BigInt pid,
    required String path,
    required String versionHex,
  }) => frb.vfsReadVersion(
    nodeId: nodeId,
    pid: pid,
    path: path,
    versionHex: versionHex,
  );

  @override
  Future<String?> vfsMergeWrite({
    required BigInt nodeId,
    required BigInt pid,
    required String path,
    required List<String> parentVersionHexes,
    required List<int> data,
  }) =>
      frb.vfsMergeWrite(
        nodeId: nodeId,
        pid: pid,
        path: path,
        parentVersionHexes: parentVersionHexes,
        data: data,
      );

  @override
  Future<List<VfsMountDto>> vfsListMounts({
    required BigInt nodeId,
    required BigInt pid,
  }) =>
      frb.vfsListMounts(nodeId: nodeId, pid: pid);

  @override
  Future<List<FileVersionDto>> vfsFileHistory({
    required BigInt nodeId,
    required BigInt pid,
    required String path,
  }) =>
      frb.vfsFileHistory(nodeId: nodeId, pid: pid, path: path);

  @override
  Future<void> vfsCreateLog({
    required BigInt nodeId,
    required BigInt pid,
    required String path,
    required int flags,
  }) => frb.vfsCreateLog(
    nodeId: nodeId,
    pid: pid,
    path: path,
    flags: flags,
  );

  @override
  Future<VfsLogEventDto> vfsAppendLog({
    required BigInt nodeId,
    required BigInt pid,
    required String path,
    required List<int> body,
  }) => frb.vfsAppendLog(
    nodeId: nodeId,
    pid: pid,
    path: path,
    body: body,
  );

  @override
  Future<String> vfsMutateLog({
    required BigInt nodeId,
    required BigInt pid,
    required String path,
    required String ownerHex,
    required String nonceHex,
    required List<String> parentRecordHexes,
    required VfsLogMutationOpDto op,
  }) => frb.vfsMutateLog(
    nodeId: nodeId,
    pid: pid,
    path: path,
    ownerHex: ownerHex,
    nonceHex: nonceHex,
    parentRecordHexes: parentRecordHexes,
    op: op,
  );

  @override
  Future<VfsLogReadPageDto> vfsReadLog({
    required BigInt nodeId,
    required BigInt pid,
    required String path,
    String? cursor,
    required int limit,
    required VfsLogReadDirectionDto direction,
  }) => frb.vfsReadLog(
    nodeId: nodeId,
    pid: pid,
    path: path,
    cursor: cursor,
    limit: limit,
    direction: direction,
  );

  @override
  Future<ShellExecDto> shellExec({
    required BigInt nodeId,
    required BigInt pid,
    String? cwd,
    required String command,
    bool readOnly = false,
  }) =>
      frb.shellExec(
        nodeId: nodeId,
        pid: pid,
        cwd: cwd,
        command: command,
        readOnly: readOnly,
      );

  @override
  Future<ShellPtyOpenDto> shellPtyOpen({
    required BigInt nodeId,
    required BigInt pid,
    String? initialCwd,
    required int rows,
    required int cols,
  }) =>
      frb.shellPtyOpen(
        nodeId: nodeId,
        pid: pid,
        initialCwd: initialCwd,
        rows: rows,
        cols: cols,
      );

  @override
  Future<ShellPtyPollDto> shellPtyWrite({
    required BigInt nodeId,
    required BigInt pid,
    required BigInt ptyId,
    required List<int> input,
  }) =>
      frb.shellPtyWrite(
        nodeId: nodeId,
        pid: pid,
        ptyId: ptyId,
        input: input,
      );

  @override
  Future<void> shellPtyResize({
    required BigInt nodeId,
    required BigInt pid,
    required BigInt ptyId,
    required int rows,
    required int cols,
  }) =>
      frb.shellPtyResize(
        nodeId: nodeId,
        pid: pid,
        ptyId: ptyId,
        rows: rows,
        cols: cols,
      );

  @override
  Future<List<ShellCommandRecordDto>> shellPtyTranscript({
    required BigInt nodeId,
    required BigInt pid,
    required BigInt ptyId,
  }) =>
      frb.shellPtyTranscript(
        nodeId: nodeId,
        pid: pid,
        ptyId: ptyId,
      );

  @override
  Future<void> shellPtyClose({
    required BigInt nodeId,
    required BigInt pid,
    required BigInt ptyId,
  }) =>
      frb.shellPtyClose(
        nodeId: nodeId,
        pid: pid,
        ptyId: ptyId,
      );

  @override
  Future<void> shellReset({
    required BigInt nodeId,
    required BigInt pid,
  }) => frb.shellReset(nodeId: nodeId, pid: pid);

  @override
  Future<List<MemberDto>> membersList({
    required BigInt nodeId,
    required BigInt pid,
    String? spaceHex,
  }) =>
      frb.membersList(nodeId: nodeId, pid: pid, spaceHex: spaceHex);

  @override
  Future<SelfProfileDto> getSelfProfile({
    required BigInt nodeId,
    String? spaceHex,
  }) => frb.getSelfProfile(nodeId: nodeId, spaceHex: spaceHex);

  @override
  Future<SafeRasterImageDto?> getSelfAvatarBytes({required BigInt nodeId}) =>
      frb.getSelfAvatarBytes(nodeId: nodeId);

  @override
  Future<SelfProfileDto> setSelfProfile({
    required BigInt nodeId,
    required ProfileTextUpdateDto nameUpdate,
    required ProfileAvatarUpdateDto avatarUpdate,
  }) => frb.setSelfProfile(
    nodeId: nodeId,
    nameUpdate: nameUpdate,
    avatarUpdate: avatarUpdate,
  );

  @override
  Future<SelfProfileDto> membersGetSelfProfile({
    required BigInt nodeId,
    required BigInt pid,
    String? spaceHex,
  }) => frb.membersGetSelfProfile(nodeId: nodeId, pid: pid, spaceHex: spaceHex);

  @override
  Future<SelfProfileDto> membersSetSelfProfile({
    required BigInt nodeId,
    required BigInt pid,
    required ProfileTextUpdateDto nameUpdate,
    required ProfileAvatarUpdateDto avatarUpdate,
  }) => frb.membersSetSelfProfile(
    nodeId: nodeId,
    pid: pid,
    nameUpdate: nameUpdate,
    avatarUpdate: avatarUpdate,
  );

  @override
  Future<SelfProfileDto> membersSetSpaceProfile({
    required BigInt nodeId,
    required BigInt pid,
    String? spaceHex,
    required ProfileTextUpdateDto nameUpdate,
    required ProfileAvatarUpdateDto avatarUpdate,
  }) => frb.membersSetSpaceProfile(
    nodeId: nodeId,
    pid: pid,
    spaceHex: spaceHex,
    nameUpdate: nameUpdate,
    avatarUpdate: avatarUpdate,
  );

  @override
  Future<String?> membersSetAlias({
    required BigInt nodeId,
    required BigInt pid,
    required String targetUserHex,
    String? alias,
  }) => frb.membersSetAlias(
    nodeId: nodeId,
    pid: pid,
    targetUserHex: targetUserHex,
    alias: alias,
  );

  @override
  Future<InvitationCreatedDto> membersCreateInvitation({
    required BigInt nodeId,
    required BigInt pid,
    required GrantableRoleDto role,
    required GrantAudienceSpecDto audience,
    BigInt? expiresAtUnixSecs,
    String? spaceHex,
  }) =>
      frb.membersCreateInvitation(
        nodeId: nodeId,
        pid: pid,
        role: role,
        audience: audience,
        expiresAtUnixSecs: expiresAtUnixSecs,
        spaceHex: spaceHex,
      );

  @override
  Future<List<SpaceGrantDto>> membersListGrants({
    required BigInt nodeId,
    required BigInt pid,
    String? spaceHex,
  }) =>
      frb.membersListGrants(nodeId: nodeId, pid: pid, spaceHex: spaceHex);

  @override
  Future<ManagementActionResultDto> membersRevokeGrant({
    required BigInt nodeId,
    required BigInt pid,
    required String grantIdHex,
    String? spaceHex,
  }) =>
      frb.membersRevokeGrant(
        nodeId: nodeId,
        pid: pid,
        grantIdHex: grantIdHex,
        spaceHex: spaceHex,
      );

  @override
  Future<ManagementActionResultDto> membersSetRole({
    required BigInt nodeId,
    required BigInt pid,
    required String userHex,
    required GrantableRoleDto role,
    String? spaceHex,
  }) =>
      frb.membersSetRole(
        nodeId: nodeId,
        pid: pid,
        userHex: userHex,
        role: role,
        spaceHex: spaceHex,
      );

  @override
  Future<ManagementActionResultDto> membersRemoveMember({
    required BigInt nodeId,
    required BigInt pid,
    required String userHex,
    String? spaceHex,
  }) =>
      frb.membersRemoveMember(
        nodeId: nodeId,
        pid: pid,
        userHex: userHex,
        spaceHex: spaceHex,
      );

  @override
  Future<ManagementActionResultDto> membersTransferOwnership({
    required BigInt nodeId,
    required BigInt pid,
    required String newOwnerHex,
    String? spaceHex,
  }) =>
      frb.membersTransferOwnership(
        nodeId: nodeId,
        pid: pid,
        newOwnerHex: newOwnerHex,
        spaceHex: spaceHex,
      );

  @override
  Future<void> procCheckSecurityAction({
    required BigInt nodeId,
    required BigInt pid,
    required SecurityActionGroupDto group,
  }) =>
      frb.procCheckSecurityAction(nodeId: nodeId, pid: pid, group: group);

  @override
  Future<AccountsWorkspaceDto> openAccountsWorkspace({
    required String rootDir,
    String? keyFile,
    String? bindAddr,
    required bool noRelay,
  }) =>
      frb.openAccountsWorkspace(
        rootDir: rootDir,
        keyFile: keyFile,
        bindAddr: bindAddr,
        noRelay: noRelay,
      );

  @override
  Future<AccountSessionDto> createAccountSlot({
    required String rootDir,
    String? keyFile,
    String? bindAddr,
    required bool noRelay,
    String? label,
  }) =>
      frb.createAccountSlot(
        rootDir: rootDir,
        keyFile: keyFile,
        bindAddr: bindAddr,
        noRelay: noRelay,
        label: label,
      );

  @override
  Future<AccountSessionDto> reopenAccount({
    required String rootDir,
    required String accountId,
    String? keyFile,
    String? bindAddr,
    required bool noRelay,
  }) =>
      frb.reopenAccount(
        rootDir: rootDir,
        accountId: accountId,
        keyFile: keyFile,
        bindAddr: bindAddr,
        noRelay: noRelay,
      );

  @override
  Future<String> setActiveAccount({
    required String rootDir,
    required String accountId,
  }) =>
      frb.setActiveAccount(rootDir: rootDir, accountId: accountId);

  @override
  Future<String?> renameAccount({
    required String rootDir,
    required String accountId,
    String? label,
  }) =>
      frb.renameAccount(rootDir: rootDir, accountId: accountId, label: label);

  @override
  Future<AccountsWorkspaceDto> removeAccount({
    required String rootDir,
    required String accountId,
    String? keyFile,
    String? bindAddr,
    required bool noRelay,
  }) =>
      frb.removeAccount(
        rootDir: rootDir,
        accountId: accountId,
        keyFile: keyFile,
        bindAddr: bindAddr,
        noRelay: noRelay,
      );

  @override
  Future<void> closeAccountsWorkspace({required String rootDir}) =>
      frb.closeAccountsWorkspace(rootDir: rootDir);

  @override
  Future<ClientPreferencesDto> updateClientPreferences({
    required String rootDir,
    required ClientPreferencesDto preferences,
  }) =>
      frb.updateClientPreferences(rootDir: rootDir, preferences: preferences);

  @override
  Future<ServiceConnectionInfoDto> srvConnect({
    required BigInt nodeId,
    required BigInt pid,
    required String serviceId,
    String? versionRange,
  }) =>
      frb.srvConnect(
        nodeId: nodeId,
        pid: pid,
        serviceId: serviceId,
        versionRange: versionRange,
      );

  @override
  Future<ServiceCallResponseDto> srvCall({
    required BigInt nodeId,
    required BigInt pid,
    required String connectionId,
    required String method,
    required String paramsJson,
    Uint8List? binaryPayload,
  }) =>
      frb.srvCall(
        nodeId: nodeId,
        pid: pid,
        connectionId: connectionId,
        method: method,
        paramsJson: paramsJson,
        binaryPayload: binaryPayload,
      );

  @override
  Future<void> srvDisconnect({
    required BigInt nodeId,
    required BigInt pid,
    required String connectionId,
  }) =>
      frb.srvDisconnect(
        nodeId: nodeId,
        pid: pid,
        connectionId: connectionId,
      );

  @override
  Future<HttpHostPolicyDecisionDto> procCheckHttpTarget({
    required BigInt nodeId,
    required BigInt pid,
    required String scheme,
    required String host,
    required int port,
  }) =>
      frb.procCheckHttpTarget(
        nodeId: nodeId,
        pid: pid,
        scheme: scheme,
        host: host,
        port: port,
      );

  @override
  Future<ApprovedHttpHostDto> procApproveHttpHost({
    required BigInt nodeId,
    required BigInt pid,
    required String host,
    required int port,
    required bool persist,
  }) =>
      frb.procApproveHttpHost(
        nodeId: nodeId,
        pid: pid,
        host: host,
        port: port,
        persist: persist,
      );

  @override
  Future<bool> revokeApprovedHttpHost({
    required BigInt nodeId,
    required String contextDomainHex,
    required String packageRefKey,
    required String unitId,
    required String host,
    required int port,
  }) =>
      frb.revokeApprovedHttpHost(
        nodeId: nodeId,
        contextDomainHex: contextDomainHex,
        packageRefKey: packageRefKey,
        unitId: unitId,
        host: host,
        port: port,
      );

  @override
  Future<List<ApprovedHttpHostDto>> listApprovedHttpHosts({
    required BigInt nodeId,
  }) =>
      frb.listApprovedHttpHosts(nodeId: nodeId);

  @override
  Future<BigInt> mergeAppDataConflicts({
    required BigInt nodeId,
    required String domainHex,
    required String domainLocalKey,
  }) =>
      frb.mergeAppDataConflicts(
        nodeId: nodeId,
        domainHex: domainHex,
        domainLocalKey: domainLocalKey,
      );

  @override
  Future<LaunchedProcessDto> procSpawnWorkbench({
    required BigInt nodeId,
    required TargetKindDto target,
  }) =>
      frb.procSpawnWorkbench(nodeId: nodeId, target: target);

  @override
  Future<String> procSessionSnapshotJson({
    required BigInt nodeId,
    required BigInt workbenchPid,
  }) =>
      frb.procSessionSnapshotJson(nodeId: nodeId, workbenchPid: workbenchPid);

  @override
  Future<LaunchedInstanceResultDto> procSpawnInstanceInDomain({
    required BigInt nodeId,
    required BigInt workbenchPid,
    String? targetSpaceHex,
    String? sourceSpaceHex,
    required String appId,
    required String launchOrigin,
    String? sourceSurface,
    String? focusGrant,
    BigInt? seatEpoch,
  }) =>
      frb.procSpawnInstanceInDomain(
        nodeId: nodeId,
        workbenchPid: workbenchPid,
        targetSpaceHex: targetSpaceHex,
        sourceSpaceHex: sourceSpaceHex,
        appId: appId,
        launchOrigin: launchOrigin,
        sourceSurface: sourceSurface,
        focusGrant: focusGrant,
        seatEpoch: seatEpoch,
      );

  @override
  Future<String?> procCloseInstance({
    required BigInt nodeId,
    required BigInt workbenchPid,
    required String instanceId,
  }) =>
      frb.procCloseInstance(
        nodeId: nodeId,
        workbenchPid: workbenchPid,
        instanceId: instanceId,
      );

  @override
  Future<bool> procSetSuspendable({
    required BigInt nodeId,
    required BigInt pid,
    required bool suspendable,
  }) =>
      frb.procSetSuspendable(
        nodeId: nodeId,
        pid: pid,
        suspendable: suspendable,
      );

  @override
  Future<String?> procReportSurfaceCrashed({
    required BigInt nodeId,
    required BigInt pid,
  }) =>
      frb.procReportSurfaceCrashed(nodeId: nodeId, pid: pid);

  @override
  Future<List<SpaceSummaryDto>> procListSpacesForPid({
    required BigInt nodeId,
    required BigInt pid,
  }) =>
      frb.procListSpacesForPid(nodeId: nodeId, pid: pid);

  @override
  Future<List<PackageSummaryDto>> procListInstalledInDomain({
    required BigInt nodeId,
    required BigInt pid,
    String? targetSpaceHex,
  }) =>
      frb.procListInstalledInDomain(
        nodeId: nodeId,
        pid: pid,
        targetSpaceHex: targetSpaceHex,
      );
}
