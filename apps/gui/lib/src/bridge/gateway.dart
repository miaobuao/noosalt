import 'dart:typed_data';

import '../rust/api.dart' as frb;
import '../rust/api/dto.dart';

abstract interface class ClientGateway {
  Future<PreparedRecoveryCardDto> prepareRecoveryCard();

  Future<void> exportRecoveryCardFile({
    required String targetPath,
    required String disallowedDataDir,
    required Uint8List cardBytes,
  });

  Future<NodeInitDto> initNode({
    required String dataDir,
    String? keyFile,
    String? recoveryOut,
    Uint8List? confirmedRecoveryCard,
  });

  Future<NodeInitDto> initializeNodeIdentity({
    required BigInt nodeId,
    required Uint8List confirmedRecoveryCard,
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
  });

  Future<InvitationClaimedDto> claimInvitation({
    required BigInt nodeId,
    required String bundleHex,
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
    required bool forceBuiltin,
  });

  Future<LaunchedProcessDto> procSpawnApp({
    required BigInt nodeId,
    required BigInt desktopPid,
    required String appId,
  });

  Future<List<ProcessSummaryDto>> procList({
    required BigInt nodeId,
    required String spaceHex,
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
    required String spaceHex,
  });

  Future<List<PackageSummaryDto>> pkgListCatalog({
    required BigInt nodeId,
    required String spaceHex,
  });

  Future<PackageSummaryDto> pkgInspectCatalog({
    required BigInt nodeId,
    required String spaceHex,
    required String appId,
  });

  Future<PackageInstallOutcomeDto> pkgInstallOrUpdate({
    required BigInt nodeId,
    required String spaceHex,
    required String appId,
    required List<AppMountSpecDto> approvedMounts,
    required List<String> approvedCapabilities,
    required BigInt installedAtMs,
  });

  Future<PackageUninstallOutcomeDto> pkgUninstall({
    required BigInt nodeId,
    required String spaceHex,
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
    OpenPrefScopeDto? savePrefScope,
    OpenPrefMatchKindDto? savePrefMatchKind,
  });

  Future<OpenTargetDto> sysCommitSaveAs({
    required BigInt nodeId,
    required BigInt callerPid,
    required String dirSubpath,
    required String fileName,
    required List<int> data,
  });

  Future<List<OpenPrefEntryDto>> prefsListOpenWith({
    required BigInt nodeId,
    required String spaceHex,
  });

  Future<void> prefsClearOpenWith({
    required BigInt nodeId,
    required String spaceHex,
    required OpenPrefScopeDto scope,
    required OpenPrefMatchKindDto matchKind,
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

  Future<ShellExecDto> shellExec({
    required BigInt nodeId,
    required BigInt pid,
    String? cwd,
    required String command,
  });
}

class FrbClientGateway implements ClientGateway {
  const FrbClientGateway();

  @override
  Future<PreparedRecoveryCardDto> prepareRecoveryCard() =>
      Future.sync(() => frb.prepareRecoveryCard());

  @override
  Future<void> exportRecoveryCardFile({
    required String targetPath,
    required String disallowedDataDir,
    required Uint8List cardBytes,
  }) =>
      frb.exportRecoveryCardFile(
        targetPath: targetPath,
        disallowedDataDir: disallowedDataDir,
        cardBytes: cardBytes,
      );

  @override
  Future<NodeInitDto> initNode({
    required String dataDir,
    String? keyFile,
    String? recoveryOut,
    Uint8List? confirmedRecoveryCard,
  }) =>
      frb.initNode(
        dataDir: dataDir,
        keyFile: keyFile,
        recoveryOut: recoveryOut,
        confirmedRecoveryCard: confirmedRecoveryCard,
      );

  @override
  Future<NodeInitDto> initializeNodeIdentity({
    required BigInt nodeId,
    required Uint8List confirmedRecoveryCard,
  }) =>
      frb.initializeNodeIdentity(
        nodeId: nodeId,
        confirmedRecoveryCard: confirmedRecoveryCard,
      );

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
  }) =>
      frb.createSpaceInvitation(
        nodeId: nodeId,
        spaceHex: spaceHex,
        role: role,
        expectedUserHex: expectedUserHex,
      );

  @override
  Future<InvitationClaimedDto> claimInvitation({
    required BigInt nodeId,
    required String bundleHex,
  }) =>
      frb.claimInvitation(nodeId: nodeId, bundleHex: bundleHex);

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
    required bool forceBuiltin,
  }) =>
      frb.procSpawnDesktop(
        nodeId: nodeId,
        spaceHex: spaceHex,
        forceBuiltin: forceBuiltin,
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
    required String spaceHex,
  }) =>
      frb.procList(nodeId: nodeId, spaceHex: spaceHex);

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
    required String spaceHex,
  }) =>
      frb.pkgListInstalled(nodeId: nodeId, spaceHex: spaceHex);

  @override
  Future<List<PackageSummaryDto>> pkgListCatalog({
    required BigInt nodeId,
    required String spaceHex,
  }) =>
      frb.pkgListCatalog(nodeId: nodeId, spaceHex: spaceHex);

  @override
  Future<PackageSummaryDto> pkgInspectCatalog({
    required BigInt nodeId,
    required String spaceHex,
    required String appId,
  }) =>
      frb.pkgInspectCatalog(
        nodeId: nodeId,
        spaceHex: spaceHex,
        appId: appId,
      );

  @override
  Future<PackageInstallOutcomeDto> pkgInstallOrUpdate({
    required BigInt nodeId,
    required String spaceHex,
    required String appId,
    required List<AppMountSpecDto> approvedMounts,
    required List<String> approvedCapabilities,
    required BigInt installedAtMs,
  }) =>
      frb.pkgInstallOrUpdate(
        nodeId: nodeId,
        spaceHex: spaceHex,
        appId: appId,
        approvedMounts: approvedMounts,
        approvedCapabilities: approvedCapabilities,
        installedAtMs: installedAtMs,
      );

  @override
  Future<PackageUninstallOutcomeDto> pkgUninstall({
    required BigInt nodeId,
    required String spaceHex,
    required String appId,
  }) =>
      frb.pkgUninstall(nodeId: nodeId, spaceHex: spaceHex, appId: appId);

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
    OpenPrefScopeDto? savePrefScope,
    OpenPrefMatchKindDto? savePrefMatchKind,
  }) =>
      frb.sysCommitOpen(
        nodeId: nodeId,
        callerPid: callerPid,
        desktopPid: desktopPid,
        path: path,
        action: action,
        targetAppId: targetAppId,
        savePrefScope: savePrefScope,
        savePrefMatchKind: savePrefMatchKind,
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
  Future<List<OpenPrefEntryDto>> prefsListOpenWith({
    required BigInt nodeId,
    required String spaceHex,
  }) =>
      frb.prefsListOpenWith(nodeId: nodeId, spaceHex: spaceHex);

  @override
  Future<void> prefsClearOpenWith({
    required BigInt nodeId,
    required String spaceHex,
    required OpenPrefScopeDto scope,
    required OpenPrefMatchKindDto matchKind,
    required String key,
  }) =>
      frb.prefsClearOpenWith(
        nodeId: nodeId,
        spaceHex: spaceHex,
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
}
