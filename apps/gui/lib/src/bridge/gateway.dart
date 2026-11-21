import 'dart:typed_data';

import '../rust/api.dart' as frb;
import '../rust/api/dto.dart';

abstract interface class ClientGateway {
  Future<PreparedEncryptedRecoveryCardDto> prepareEncryptedRecoveryCard({
    required String password,
    String? hint,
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

  Future<BigInt> openNode({
    required String dataDir,
    String? keyFile,
    String? bindAddr,
    required bool noRelay,
  });

  Future<void> closeNode({required BigInt nodeId});

  Future<NodeStatusDto> nodeStatus({required BigInt nodeId});

  Future<List<SpaceSummaryDto>> listSpaces({required BigInt nodeId});

  Future<SpaceSummaryDto> createSpace({
    required BigInt nodeId,
    required String name,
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

  Future<List<MemberDto>> domainMembers({
    required BigInt nodeId,
    required String domainHex,
  });

  Future<List<DirectoryEntryDto>> listDirectoryByRef({
    required BigInt nodeId,
    required String domainHex,
    required String resourceHex,
  });

  Future<DirectoryEntryDto> createDirectoryIn({
    required BigInt nodeId,
    required String domainHex,
    required String resourceHex,
    required String name,
  });

  Future<void> renameEntryIn({
    required BigInt nodeId,
    required String domainHex,
    required String resourceHex,
    required String entryHex,
    required String newName,
  });

  Future<void> removeEntryIn({
    required BigInt nodeId,
    required String domainHex,
    required String resourceHex,
    required String entryHex,
  });

  Future<FileSavedDto> writeFileIn({
    required BigInt nodeId,
    required String domainHex,
    required String resourceHex,
    required String name,
    required List<int> data,
  });

  Future<FileSavedDto> saveFileBytes({
    required BigInt nodeId,
    required String domainHex,
    required String resourceHex,
    required List<int> data,
  });

  Future<FileContentDto> readFileBytes({
    required BigInt nodeId,
    required String domainHex,
    required String resourceHex,
  });

  Future<List<FileVersionDto>> fileHistory({
    required BigInt nodeId,
    required String domainHex,
    required String resourceHex,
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

  Future<InvitationCreatedDto> createSpaceInvitation({
    required BigInt nodeId,
    required String spaceHex,
    required MemberRoleDto role,
    String? expectedUserHex,
    int? maxUses,
    BigInt? expiresAtUnixSecs,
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

  Future<List<SpaceGrantDto>> listSpaceGrants({
    required BigInt nodeId,
    required String spaceHex,
  });

  Future<ManagementActionResultDto> revokeSpaceGrant({
    required BigInt nodeId,
    required String spaceHex,
    required String grantIdHex,
  });

  Future<void> triggerSync({required BigInt nodeId});

  Future<BigInt> latestCursor({required BigInt nodeId});

  Stream<WatchBatchDto> watchEvents({
    required BigInt nodeId,
    required BigInt cursor,
  });

  Future<LockStateDto> lockNode({required BigInt nodeId});

  Future<Uint8List> readSysAsset({required String path});

  Future<LaunchedProcessDto> procSpawnDesktop({
    required BigInt nodeId,
    required String spaceHex,
    required TargetKindDto target,
  });

  Future<LaunchedProcessDto> procSpawnApp({
    required BigInt nodeId,
    required BigInt desktopPid,
    required String appId,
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

  Future<List<PackageSummaryDto>> pkgListInstalled({
    required BigInt nodeId,
    required BigInt pid,
  });

  Future<List<PackageSummaryDto>> pkgListCatalog({
    required BigInt nodeId,
    required BigInt pid,
  });

  Future<PackageSummaryDto> pkgInspectCatalog({
    required BigInt nodeId,
    required BigInt pid,
    required String appId,
  });

  Future<PackageInstallOutcomeDto> pkgInstallOrUpdate({
    required BigInt nodeId,
    required BigInt pid,
    required String appId,
    required List<AppMountSpecDto> approvedMounts,
    required List<String> approvedCapabilities,
    required BigInt installedAtMs,
  });

  Future<PackageUninstallOutcomeDto> pkgUninstall({
    required BigInt nodeId,
    required BigInt pid,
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
    BindingScopeDto? saveBindingScope,
    BindingMatchKindDto? saveBindingMatchKind,
  });

  Future<OpenTargetDto> sysCommitSaveAs({
    required BigInt nodeId,
    required BigInt callerPid,
    required String dirSubpath,
    required String fileName,
    required List<int> data,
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
  });

  Future<List<VfsDirEntryDto>> vfsReaddir({
    required BigInt nodeId,
    required BigInt pid,
    required String path,
  });

  Future<Uint8List> vfsRead({
    required BigInt nodeId,
    required BigInt pid,
    required String path,
  });

  Future<void> vfsWrite({
    required BigInt nodeId,
    required BigInt pid,
    required String path,
    required List<int> data,
  });

  Future<void> vfsMkdir({
    required BigInt nodeId,
    required BigInt pid,
    required String path,
  });

  Future<void> vfsRemove({
    required BigInt nodeId,
    required BigInt pid,
    required String path,
  });

  Future<void> vfsRename({
    required BigInt nodeId,
    required BigInt pid,
    required String from,
    required String to,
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

  Future<CrdtDocStateDto> crdtOpen({
    required BigInt nodeId,
    required BigInt pid,
    required String path,
  });

  Future<CrdtDocStateDto> crdtApplyEdit({
    required BigInt nodeId,
    required BigInt pid,
    required String path,
    required String editJson,
  });

  Future<CrdtShallowExportDto> crdtExportShallowSnapshot({
    required BigInt nodeId,
    required BigInt pid,
    required String path,
    required String destPath,
  });

  Future<CrdtShallowExportDto> crdtExportCleanSnapshot({
    required BigInt nodeId,
    required BigInt pid,
    required String path,
    required String destPath,
  });

  Future<ShellExecDto> shellExec({
    required BigInt nodeId,
    required BigInt pid,
    String? cwd,
    required String command,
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

  Future<List<MemberDto>> membersList({
    required BigInt nodeId,
    required BigInt pid,
  });

  Future<InvitationCreatedDto> membersCreateInvitation({
    required BigInt nodeId,
    required BigInt pid,
    required MemberRoleDto role,
    String? expectedUserHex,
    int? maxUses,
    BigInt? expiresAtUnixSecs,
  });

  Future<List<SpaceGrantDto>> membersListGrants({
    required BigInt nodeId,
    required BigInt pid,
  });

  Future<ManagementActionResultDto> membersRevokeGrant({
    required BigInt nodeId,
    required BigInt pid,
    required String grantIdHex,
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
}

class FrbClientGateway implements ClientGateway {
  const FrbClientGateway();

  @override
  Future<PreparedEncryptedRecoveryCardDto> prepareEncryptedRecoveryCard({
    required String password,
    String? hint,
  }) => frb.prepareEncryptedRecoveryCard(password: password, hint: hint);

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
  Future<BigInt> openNode({
    required String dataDir,
    String? keyFile,
    String? bindAddr,
    required bool noRelay,
  }) =>
      frb.openNode(
        dataDir: dataDir,
        keyFile: keyFile,
        bindAddr: bindAddr,
        noRelay: noRelay,
      );

  @override
  Future<void> closeNode({required BigInt nodeId}) =>
      frb.closeNode(nodeId: nodeId);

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
  Future<List<MemberDto>> domainMembers({
    required BigInt nodeId,
    required String domainHex,
  }) =>
      frb.domainMembers(nodeId: nodeId, domainHex: domainHex);

  @override
  Future<List<DirectoryEntryDto>> listDirectoryByRef({
    required BigInt nodeId,
    required String domainHex,
    required String resourceHex,
  }) =>
      frb.listDirectoryByRef(
        nodeId: nodeId,
        domainHex: domainHex,
        resourceHex: resourceHex,
      );

  @override
  Future<DirectoryEntryDto> createDirectoryIn({
    required BigInt nodeId,
    required String domainHex,
    required String resourceHex,
    required String name,
  }) =>
      frb.createDirectoryIn(
        nodeId: nodeId,
        domainHex: domainHex,
        resourceHex: resourceHex,
        name: name,
      );

  @override
  Future<void> renameEntryIn({
    required BigInt nodeId,
    required String domainHex,
    required String resourceHex,
    required String entryHex,
    required String newName,
  }) =>
      frb.renameEntryIn(
        nodeId: nodeId,
        domainHex: domainHex,
        resourceHex: resourceHex,
        entryHex: entryHex,
        newName: newName,
      );

  @override
  Future<void> removeEntryIn({
    required BigInt nodeId,
    required String domainHex,
    required String resourceHex,
    required String entryHex,
  }) =>
      frb.removeEntryIn(
        nodeId: nodeId,
        domainHex: domainHex,
        resourceHex: resourceHex,
        entryHex: entryHex,
      );

  @override
  Future<FileSavedDto> writeFileIn({
    required BigInt nodeId,
    required String domainHex,
    required String resourceHex,
    required String name,
    required List<int> data,
  }) =>
      frb.writeFileIn(
        nodeId: nodeId,
        domainHex: domainHex,
        resourceHex: resourceHex,
        name: name,
        data: data,
      );

  @override
  Future<FileSavedDto> saveFileBytes({
    required BigInt nodeId,
    required String domainHex,
    required String resourceHex,
    required List<int> data,
  }) =>
      frb.saveFileBytes(
        nodeId: nodeId,
        domainHex: domainHex,
        resourceHex: resourceHex,
        data: data,
      );

  @override
  Future<FileContentDto> readFileBytes({
    required BigInt nodeId,
    required String domainHex,
    required String resourceHex,
  }) =>
      frb.readFileBytes(
        nodeId: nodeId,
        domainHex: domainHex,
        resourceHex: resourceHex,
      );

  @override
  Future<List<FileVersionDto>> fileHistory({
    required BigInt nodeId,
    required String domainHex,
    required String resourceHex,
  }) =>
      frb.fileHistory(
        nodeId: nodeId,
        domainHex: domainHex,
        resourceHex: resourceHex,
      );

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
  Future<InvitationCreatedDto> createSpaceInvitation({
    required BigInt nodeId,
    required String spaceHex,
    required MemberRoleDto role,
    String? expectedUserHex,
    int? maxUses,
    BigInt? expiresAtUnixSecs,
  }) =>
      frb.createSpaceInvitation(
        nodeId: nodeId,
        spaceHex: spaceHex,
        role: role,
        expectedUserHex: expectedUserHex,
        maxUses: maxUses,
        expiresAtUnixSecs: expiresAtUnixSecs,
      );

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
  Future<List<SpaceGrantDto>> listSpaceGrants({
    required BigInt nodeId,
    required String spaceHex,
  }) =>
      frb.listSpaceGrants(nodeId: nodeId, spaceHex: spaceHex);

  @override
  Future<ManagementActionResultDto> revokeSpaceGrant({
    required BigInt nodeId,
    required String spaceHex,
    required String grantIdHex,
  }) =>
      frb.revokeSpaceGrant(
        nodeId: nodeId,
        spaceHex: spaceHex,
        grantIdHex: grantIdHex,
      );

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
  Future<LockStateDto> lockNode({required BigInt nodeId}) =>
      frb.lockNode(nodeId: nodeId);

  @override
  Future<Uint8List> readSysAsset({required String path}) =>
      frb.readSysAsset(path: path);

  @override
  Future<LaunchedProcessDto> procSpawnDesktop({
    required BigInt nodeId,
    required String spaceHex,
    required TargetKindDto target,
  }) =>
      frb.procSpawnDesktop(
        nodeId: nodeId,
        spaceHex: spaceHex,
        target: target,
      );

  @override
  Future<LaunchedProcessDto> procSpawnApp({
    required BigInt nodeId,
    required BigInt desktopPid,
    required String appId,
  }) =>
      frb.procSpawnApp(
        nodeId: nodeId,
        desktopPid: desktopPid,
        appId: appId,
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
  Future<List<PackageSummaryDto>> pkgListInstalled({
    required BigInt nodeId,
    required BigInt pid,
  }) =>
      frb.pkgListInstalled(nodeId: nodeId, pid: pid);

  @override
  Future<List<PackageSummaryDto>> pkgListCatalog({
    required BigInt nodeId,
    required BigInt pid,
  }) =>
      frb.pkgListCatalog(nodeId: nodeId, pid: pid);

  @override
  Future<PackageSummaryDto> pkgInspectCatalog({
    required BigInt nodeId,
    required BigInt pid,
    required String appId,
  }) =>
      frb.pkgInspectCatalog(
        nodeId: nodeId,
        pid: pid,
        appId: appId,
      );

  @override
  Future<PackageInstallOutcomeDto> pkgInstallOrUpdate({
    required BigInt nodeId,
    required BigInt pid,
    required String appId,
    required List<AppMountSpecDto> approvedMounts,
    required List<String> approvedCapabilities,
    required BigInt installedAtMs,
  }) =>
      frb.pkgInstallOrUpdate(
        nodeId: nodeId,
        pid: pid,
        appId: appId,
        approvedMounts: approvedMounts,
        approvedCapabilities: approvedCapabilities,
        installedAtMs: installedAtMs,
      );

  @override
  Future<PackageUninstallOutcomeDto> pkgUninstall({
    required BigInt nodeId,
    required BigInt pid,
    required String appId,
  }) =>
      frb.pkgUninstall(nodeId: nodeId, pid: pid, appId: appId);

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
    BindingScopeDto? saveBindingScope,
    BindingMatchKindDto? saveBindingMatchKind,
  }) =>
      frb.sysCommitOpen(
        nodeId: nodeId,
        callerPid: callerPid,
        desktopPid: desktopPid,
        path: path,
        action: action,
        targetAppId: targetAppId,
        saveBindingScope: saveBindingScope,
        saveBindingMatchKind: saveBindingMatchKind,
      );

  @override
  Future<OpenTargetDto> sysCommitSaveAs({
    required BigInt nodeId,
    required BigInt callerPid,
    required String dirSubpath,
    required String fileName,
    required List<int> data,
  }) =>
      frb.sysCommitSaveAs(
        nodeId: nodeId,
        callerPid: callerPid,
        dirSubpath: dirSubpath,
        fileName: fileName,
        data: data,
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
    String? targetUnitId,
  }) =>
      frb.bindingsSet(
        nodeId: nodeId,
        pid: pid,
        scope: scope,
        matchKind: matchKind,
        key: key,
        targetPackageId: targetPackageId,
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
  }) =>
      frb.vfsStat(nodeId: nodeId, pid: pid, path: path);

  @override
  Future<List<VfsDirEntryDto>> vfsReaddir({
    required BigInt nodeId,
    required BigInt pid,
    required String path,
  }) =>
      frb.vfsReaddir(nodeId: nodeId, pid: pid, path: path);

  @override
  Future<Uint8List> vfsRead({
    required BigInt nodeId,
    required BigInt pid,
    required String path,
  }) =>
      frb.vfsRead(nodeId: nodeId, pid: pid, path: path);

  @override
  Future<void> vfsWrite({
    required BigInt nodeId,
    required BigInt pid,
    required String path,
    required List<int> data,
  }) =>
      frb.vfsWrite(nodeId: nodeId, pid: pid, path: path, data: data);

  @override
  Future<void> vfsMkdir({
    required BigInt nodeId,
    required BigInt pid,
    required String path,
  }) =>
      frb.vfsMkdir(nodeId: nodeId, pid: pid, path: path);

  @override
  Future<void> vfsRemove({
    required BigInt nodeId,
    required BigInt pid,
    required String path,
  }) =>
      frb.vfsRemove(nodeId: nodeId, pid: pid, path: path);

  @override
  Future<void> vfsRename({
    required BigInt nodeId,
    required BigInt pid,
    required String from,
    required String to,
  }) =>
      frb.vfsRename(nodeId: nodeId, pid: pid, from: from, to: to);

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
  Future<CrdtDocStateDto> crdtOpen({
    required BigInt nodeId,
    required BigInt pid,
    required String path,
  }) =>
      frb.crdtOpen(nodeId: nodeId, pid: pid, path: path);

  @override
  Future<CrdtDocStateDto> crdtApplyEdit({
    required BigInt nodeId,
    required BigInt pid,
    required String path,
    required String editJson,
  }) =>
      frb.crdtApplyEdit(
        nodeId: nodeId,
        pid: pid,
        path: path,
        editJson: editJson,
      );

  @override
  Future<CrdtShallowExportDto> crdtExportShallowSnapshot({
    required BigInt nodeId,
    required BigInt pid,
    required String path,
    required String destPath,
  }) =>
      frb.crdtExportShallowSnapshot(
        nodeId: nodeId,
        pid: pid,
        path: path,
        destPath: destPath,
      );

  @override
  Future<CrdtShallowExportDto> crdtExportCleanSnapshot({
    required BigInt nodeId,
    required BigInt pid,
    required String path,
    required String destPath,
  }) =>
      frb.crdtExportCleanSnapshot(
        nodeId: nodeId,
        pid: pid,
        path: path,
        destPath: destPath,
      );

  @override
  Future<ShellExecDto> shellExec({
    required BigInt nodeId,
    required BigInt pid,
    String? cwd,
    required String command,
  }) =>
      frb.shellExec(
        nodeId: nodeId,
        pid: pid,
        cwd: cwd,
        command: command,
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
  Future<List<MemberDto>> membersList({
    required BigInt nodeId,
    required BigInt pid,
  }) =>
      frb.membersList(nodeId: nodeId, pid: pid);

  @override
  Future<InvitationCreatedDto> membersCreateInvitation({
    required BigInt nodeId,
    required BigInt pid,
    required MemberRoleDto role,
    String? expectedUserHex,
    int? maxUses,
    BigInt? expiresAtUnixSecs,
  }) =>
      frb.membersCreateInvitation(
        nodeId: nodeId,
        pid: pid,
        role: role,
        expectedUserHex: expectedUserHex,
        maxUses: maxUses,
        expiresAtUnixSecs: expiresAtUnixSecs,
      );

  @override
  Future<List<SpaceGrantDto>> membersListGrants({
    required BigInt nodeId,
    required BigInt pid,
  }) =>
      frb.membersListGrants(nodeId: nodeId, pid: pid);

  @override
  Future<ManagementActionResultDto> membersRevokeGrant({
    required BigInt nodeId,
    required BigInt pid,
    required String grantIdHex,
  }) =>
      frb.membersRevokeGrant(
        nodeId: nodeId,
        pid: pid,
        grantIdHex: grantIdHex,
      );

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
}
