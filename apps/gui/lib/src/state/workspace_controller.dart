import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:flutter/foundation.dart' show listEquals;
import 'package:flutter/widgets.dart';

import '../bridge/gateway.dart';
import '../rust/api/dto.dart';
import '../ui/navigation/workspace_route.dart';

enum InspectorTab { content, history }

class DirectoryCrumb {
  final String name;
  final String domainHex;
  final String resourceHex;

  const DirectoryCrumb({
    required this.name,
    required this.domainHex,
    required this.resourceHex,
  });

  @override
  bool operator ==(Object other) =>
      identical(this, other) ||
      other is DirectoryCrumb &&
          runtimeType == other.runtimeType &&
          name == other.name &&
          domainHex == other.domainHex &&
          resourceHex == other.resourceHex;

  @override
  int get hashCode => Object.hash(name, domainHex, resourceHex);
}

class WorkspaceController extends ChangeNotifier {
  final ClientGateway gateway;
  final String dataDir;
  final String? keyFile;
  final String? bindAddr;
  final bool noRelay;
  final Locale? localeOverride;

  BigInt? _nodeId;
  NodeStatusDto? status;
  List<SpaceSummaryDto> spaces = const [];
  SpaceSummaryDto? selectedSpace;
  List<DirectoryCrumb> breadcrumbs = const [];
  List<DirectoryEntryDto> entries = const [];
  DirectoryEntryDto? selectedEntry;
  FileContentDto? openedFile;
  List<FileVersionDto> fileVersions = const [];
  List<MemberDto> members = const [];
  List<ApproverPairingDto> pairings = const [];
  EnrolleePairingDto? enrolleePairing;
  InspectorTab inspectorTab = InspectorTab.content;

  bool initializing = true;
  bool syncingPulse = false;
  bool desktopAutoSelectedOnce = false;
  bool hasUnsavedEdits = false;
  bool remoteFileUpdateAvailable = false;
  bool remoteFileRemoved = false;
  int reloadGeneration = 0;
  ClientErrorCodeDto? errorCode;
  String? errorDetail;
  WorkspaceRoutePath? _pendingRoute;

  int _busyCount = 0;
  int _spaceLoadSeq = 0;
  int _fileLoadSeq = 0;
  int _fileSaveSeq = 0;
  bool _disposed = false;

  StreamSubscription<WatchBatchDto>? _watchSub;
  Timer? _pulseTimer;
  bool _watchRefreshRunning = false;
  bool _watchRefreshPending = false;

  WorkspaceController({
    required this.gateway,
    required this.dataDir,
    this.keyFile,
    this.bindAddr,
    this.noRelay = false,
    this.localeOverride,
  });

  bool get busy => _busyCount > 0;
  bool get hasError => errorCode != null || errorDetail != null;
  bool get isOnboarded => status?.userHex != null;
  BigInt? get nodeId => _nodeId;

  String? get currentDirDomainHex {
    if (breadcrumbs.isNotEmpty) {
      return breadcrumbs.last.domainHex;
    }
    return selectedSpace?.domainHex;
  }

  String? get currentDirResourceHex {
    if (breadcrumbs.isNotEmpty) {
      return breadcrumbs.last.resourceHex;
    }
    return selectedSpace?.rootResourceHex;
  }

  bool get canEditSelectedSpace {
    final r = selectedSpace?.role;
    return r != null && r != MemberRoleDto.viewer;
  }

  List<MemberRoleDto> get invitableRolesForSelectedSpace {
    return switch (selectedSpace?.role) {
      MemberRoleDto.owner => const [
        MemberRoleDto.manager,
        MemberRoleDto.editor,
        MemberRoleDto.viewer,
      ],
      MemberRoleDto.manager => const [
        MemberRoleDto.editor,
        MemberRoleDto.viewer,
      ],
      _ => const [],
    };
  }

  bool get canInviteToSelectedSpace => invitableRolesForSelectedSpace.isNotEmpty;

  int get pendingPairingsCount => pairings
      .where(
        (p) =>
            p.phase == ApproverPairingPhaseDto.challenged ||
            p.phase == ApproverPairingPhaseDto.verified,
      )
      .length;

  WorkspaceRoutePath get currentRoutePath {
    if ((initializing || !isOnboarded) && _pendingRoute != null) {
      return _pendingRoute!;
    }
    final space = selectedSpace;
    if (space == null) {
      return const WorkspaceRoutePath.root();
    }
    return WorkspaceRoutePath(
      spaceHex: space.spaceHex,
      crumbs: List<DirectoryCrumb>.unmodifiable(breadcrumbs),
      fileEntryHex: selectedEntry?.entryHex,
    );
  }

  void _safeNotify() {
    if (!_disposed) {
      notifyListeners();
    }
  }

  void setInspectorTab(InspectorTab tab) {
    if (inspectorTab == tab) {
      return;
    }
    inspectorTab = tab;
    _safeNotify();
  }

  void setHasUnsavedEdits(bool value) {
    if (hasUnsavedEdits == value) {
      return;
    }
    hasUnsavedEdits = value;
    _safeNotify();
  }

  void clearError() {
    if (errorCode != null || errorDetail != null) {
      errorCode = null;
      errorDetail = null;
      _safeNotify();
    }
  }

  void _captureError(Object error) {
    if (error is ClientErrorDto) {
      errorCode = error.code;
      errorDetail = error.message;
    } else {
      errorCode = ClientErrorCodeDto.internal;
      errorDetail = error.toString();
    }
  }

  Future<void> bootstrap() async {
    initializing = true;
    errorCode = null;
    errorDetail = null;
    _safeNotify();
    try {
      final openedId = await gateway.openNode(
        dataDir: dataDir,
        keyFile: keyFile,
        bindAddr: bindAddr,
        noRelay: noRelay,
      );
      if (_disposed) {
        await gateway.closeNode(nodeId: openedId);
        return;
      }
      _nodeId = openedId;
      BigInt startCursor = BigInt.zero;
      try {
        startCursor = await gateway.latestCursor(nodeId: openedId);
      } catch (_) {}
      if (_disposed || _nodeId != openedId) {
        return;
      }
      await refreshAll();
      if (_disposed || _nodeId != openedId) {
        return;
      }
      await _startWatchFromCursor(openedId, startCursor);
    } catch (e) {
      _captureError(e);
    } finally {
      initializing = false;
      _safeNotify();
    }
  }

  Future<PreparedRecoveryCardDto?> prepareRecoveryCard() async {
    errorCode = null;
    errorDetail = null;
    _safeNotify();
    try {
      return await gateway.prepareRecoveryCard();
    } catch (e) {
      _captureError(e);
      _safeNotify();
      return null;
    }
  }

  Future<bool> exportRecoveryCardFile(
    String targetPath,
    Uint8List cardBytes,
  ) async {
    await gateway.exportRecoveryCardFile(
      targetPath: targetPath,
      disallowedDataDir: dataDir,
      cardBytes: cardBytes,
    );
    return true;
  }

  Future<bool> createIdentityWithConfirmedCard(
    Uint8List confirmedCardBytes,
  ) async {
    var created = false;
    await _runBusy(() async {
      try {
        final activeNodeId = _nodeId;
        if (activeNodeId != null) {
          await gateway.initializeNodeIdentity(
            nodeId: activeNodeId,
            confirmedRecoveryCard: confirmedCardBytes,
          );
          if (_disposed || _nodeId != activeNodeId) {
            return;
          }
          await refreshAll();
          if (_disposed || _nodeId != activeNodeId) {
            return;
          }
          created = true;
          return;
        }
        await gateway.initNode(
          dataDir: dataDir,
          keyFile: keyFile,
          confirmedRecoveryCard: confirmedCardBytes,
        );
        if (_disposed) {
          return;
        }
        final openedId = await gateway.openNode(
          dataDir: dataDir,
          keyFile: keyFile,
          bindAddr: bindAddr,
          noRelay: noRelay,
        );
        if (_disposed) {
          await gateway.closeNode(nodeId: openedId);
          return;
        }
        _nodeId = openedId;
        BigInt startCursor = BigInt.zero;
        try {
          startCursor = await gateway.latestCursor(nodeId: openedId);
        } catch (_) {}
        if (_disposed || _nodeId != openedId) {
          return;
        }
        await refreshAll();
        if (_disposed || _nodeId != openedId) {
          return;
        }
        await _startWatchFromCursor(openedId, startCursor);
        created = true;
      } finally {
        confirmedCardBytes.fillRange(0, confirmedCardBytes.length, 0);
      }
    });
    return created;
  }

  Future<void> pairAsEnrollee(String bundleHex) async {
    final id = _nodeId;
    if (id == null) {
      return;
    }
    await _runBusy(() async {
      enrolleePairing = await gateway.joinPairing(
        nodeId: id,
        bundleHex: bundleHex.trim(),
      );
      await refreshAll();
    });
  }

  Future<void> resetEnrolleePairing() async {
    final id = _nodeId;
    if (id == null) {
      return;
    }
    await _runBusy(() async {
      await gateway.resetEnrolleePairing(nodeId: id);
      await refreshAll();
    });
  }

  Future<void> refreshAll({bool background = false}) async {
    final id = _nodeId;
    if (id == null || _disposed) {
      return;
    }
    final nextStatus = await gateway.nodeStatus(nodeId: id);
    if (_disposed || _nodeId != id) {
      return;
    }
    status = nextStatus;
    if (nextStatus.userHex == null) {
      enrolleePairing = await gateway.enrolleePairingStatus(nodeId: id);
      spaces = const [];
      selectedSpace = null;
      breadcrumbs = const [];
      entries = const [];
      members = const [];
      pairings = const [];
      _clearOpenedFileState();
      return;
    }
    enrolleePairing = null;
    final nextSpaces = await gateway.listSpaces(nodeId: id);
    final nextPairings = await gateway.listPairings(nodeId: id);
    if (_disposed || _nodeId != id) {
      return;
    }
    spaces = nextSpaces;
    pairings = nextPairings;

    if (selectedSpace != null) {
      final matching =
          spaces.where((s) => s.spaceHex == selectedSpace!.spaceHex);
      selectedSpace = matching.isNotEmpty ? matching.first : null;
    }

    if (_pendingRoute != null) {
      final route = _pendingRoute!;
      _pendingRoute = null;
      await _applyResolvedRoute(route);
      return;
    }

    if (selectedSpace != null) {
      await _refreshCurrentSpaceContents(background: background);
    } else {
      entries = const [];
      members = const [];
      breadcrumbs = const [];
      _clearOpenedFileState();
    }
  }

  Future<void> applyRoute(WorkspaceRoutePath route) async {
    if (initializing || _nodeId == null || !isOnboarded) {
      _pendingRoute = route;
      return;
    }
    if (route == currentRoutePath) {
      return;
    }
    desktopAutoSelectedOnce = true;
    await _runBusy(() => _applyResolvedRoute(route));
  }

  Future<void> _applyResolvedRoute(WorkspaceRoutePath route) async {
    final targetSpaceHex = route.spaceHex;
    if (targetSpaceHex == null || targetSpaceHex.isEmpty) {
      selectedSpace = null;
      breadcrumbs = const [];
      _clearOpenedFileState();
      entries = const [];
      members = const [];
      return;
    }
    final matchingSpace = spaces.where((s) => s.spaceHex == targetSpaceHex);
    if (matchingSpace.isEmpty) {
      selectedSpace = null;
      breadcrumbs = const [];
      _clearOpenedFileState();
      entries = const [];
      members = const [];
      return;
    }

    final targetSpace = matchingSpace.first;
    final sameSpace = selectedSpace?.spaceHex == targetSpace.spaceHex;
    final sameDir = listEquals(breadcrumbs, route.crumbs);
    selectedSpace = targetSpace;

    if (!sameSpace || !sameDir) {
      breadcrumbs = List<DirectoryCrumb>.from(route.crumbs);
      _clearOpenedFileState();
      try {
        await _refreshCurrentSpaceContents();
      } catch (_) {
        breadcrumbs = const [];
        await _refreshCurrentSpaceContents();
      }
    }

    final targetFileHex = route.fileEntryHex;
    if (targetFileHex == null || targetFileHex.isEmpty) {
      _clearOpenedFileState();
      return;
    }
    if (selectedEntry?.entryHex == targetFileHex && openedFile != null) {
      return;
    }
    final matchingFiles = entries.where(
      (e) => e.entryHex == targetFileHex && e.kind == EntryKindDto.file,
    );
    if (matchingFiles.isEmpty) {
      _clearOpenedFileState();
      return;
    }
    selectedEntry = matchingFiles.first;
    hasUnsavedEdits = false;
    remoteFileUpdateAvailable = false;
    remoteFileRemoved = false;
    _fileSaveSeq++;
    await _loadFileDetails(matchingFiles.first);
  }

  void clearSelectedSpace() {
    if (selectedSpace == null &&
        selectedEntry == null &&
        breadcrumbs.isEmpty) {
      return;
    }
    desktopAutoSelectedOnce = true;
    selectedSpace = null;
    breadcrumbs = const [];
    _clearOpenedFileState();
    entries = const [];
    members = const [];
    _safeNotify();
  }

  void closeOpenedEntry() {
    if (selectedEntry == null &&
        openedFile == null &&
        fileVersions.isEmpty &&
        !hasUnsavedEdits &&
        !remoteFileUpdateAvailable &&
        !remoteFileRemoved) {
      return;
    }
    _clearOpenedFileState();
    _safeNotify();
  }

  void _clearOpenedFileState() {
    selectedEntry = null;
    openedFile = null;
    fileVersions = const [];
    hasUnsavedEdits = false;
    remoteFileUpdateAvailable = false;
    remoteFileRemoved = false;
    _fileLoadSeq++;
    _fileSaveSeq++;
  }

  Future<void> _refreshCurrentSpaceContents({bool background = false}) async {
    final id = _nodeId;
    final sp = selectedSpace;
    final domainHex = currentDirDomainHex;
    final resourceHex = currentDirResourceHex;
    if (id == null ||
        sp == null ||
        domainHex == null ||
        resourceHex == null ||
        _disposed) {
      return;
    }
    final seq = ++_spaceLoadSeq;
    final nextEntries = await gateway.listDirectoryByRef(
      nodeId: id,
      domainHex: domainHex,
      resourceHex: resourceHex,
    );
    final nextMembers = await gateway.domainMembers(
      nodeId: id,
      domainHex: sp.domainHex,
    );
    if (_disposed || seq != _spaceLoadSeq || selectedSpace?.spaceHex != sp.spaceHex) {
      return;
    }
    entries = nextEntries;
    members = nextMembers;

    if (selectedEntry != null) {
      final stillThere =
          entries.where((e) => e.entryHex == selectedEntry!.entryHex);
      if (stillThere.isEmpty) {
        if (background && hasUnsavedEdits && openedFile != null) {
          remoteFileRemoved = true;
          remoteFileUpdateAvailable = true;
        } else {
          _clearOpenedFileState();
        }
      } else {
        remoteFileRemoved = false;
        selectedEntry = stillThere.first;
        if (selectedEntry!.kind == EntryKindDto.file) {
          await _loadFileDetails(
            selectedEntry!,
            backgroundRefresh: background,
          );
        }
      }
    }
  }

  Future<void> selectSpace(SpaceSummaryDto space) async {
    selectedSpace = space;
    breadcrumbs = const [];
    _clearOpenedFileState();
    await _runBusy(() => _refreshCurrentSpaceContents());
  }

  Future<void> navigateBreadcrumb(int depth) async {
    if (selectedSpace == null) {
      return;
    }
    breadcrumbs = breadcrumbs.sublist(0, depth.clamp(0, breadcrumbs.length));
    _clearOpenedFileState();
    await _runBusy(() => _refreshCurrentSpaceContents());
  }

  Future<void> openEntry(DirectoryEntryDto entry) async {
    if (entry.kind == EntryKindDto.directory) {
      breadcrumbs = [
        ...breadcrumbs,
        DirectoryCrumb(
          name: entry.name,
          domainHex: entry.domainHex,
          resourceHex: entry.resourceHex,
        ),
      ];
      _clearOpenedFileState();
      await _runBusy(() => _refreshCurrentSpaceContents());
      return;
    }
    if (entry.kind == EntryKindDto.unknown) {
      return;
    }
    selectedEntry = entry;
    hasUnsavedEdits = false;
    remoteFileUpdateAvailable = false;
    remoteFileRemoved = false;
    _fileSaveSeq++;
    await _runBusy(() => _loadFileDetails(entry));
  }

  Future<void> reloadOpenedFile() async {
    final entry = selectedEntry;
    if (entry == null || entry.kind != EntryKindDto.file) {
      return;
    }
    reloadGeneration++;
    hasUnsavedEdits = false;
    remoteFileUpdateAvailable = false;
    remoteFileRemoved = false;
    _fileSaveSeq++;
    await _runBusy(() => _loadFileDetails(entry));
  }

  Future<void> _loadFileDetails(
    DirectoryEntryDto entry, {
    bool backgroundRefresh = false,
  }) async {
    final id = _nodeId;
    if (id == null || _disposed) {
      return;
    }
    final seq = ++_fileLoadSeq;
    FileContentDto? nextOpened;
    try {
      nextOpened = await gateway.readFileBytes(
        nodeId: id,
        domainHex: entry.domainHex,
        resourceHex: entry.resourceHex,
      );
    } on ClientErrorDto catch (e) {
      if (e.code == ClientErrorCodeDto.missingObject) {
        nextOpened = null;
      } else {
        rethrow;
      }
    }
    final nextVersions = await gateway.fileHistory(
      nodeId: id,
      domainHex: entry.domainHex,
      resourceHex: entry.resourceHex,
    );
    if (_disposed ||
        seq != _fileLoadSeq ||
        selectedEntry?.entryHex != entry.entryHex) {
      return;
    }

    if (backgroundRefresh && hasUnsavedEdits && openedFile != null) {
      fileVersions = nextVersions;
      if (nextOpened == null) {
        if (nextVersions.isNotEmpty &&
            nextVersions.last.versionHex != openedFile!.versionHex) {
          remoteFileUpdateAvailable = true;
        }
        return;
      }
      if (nextOpened.versionHex != openedFile!.versionHex) {
        remoteFileUpdateAvailable = true;
      }
      return;
    }

    openedFile = nextOpened;
    fileVersions = nextVersions;
    remoteFileUpdateAvailable = false;
  }

  Future<void> createSpace(String name) async {
    final id = _nodeId;
    if (id == null) {
      return;
    }
    await _runBusy(() async {
      final created = await gateway.createSpace(nodeId: id, name: name.trim());
      selectedSpace = created;
      breadcrumbs = const [];
      _clearOpenedFileState();
      await refreshAll();
    });
  }

  Future<void> createFolder(String name) async {
    final id = _nodeId;
    final domainHex = currentDirDomainHex;
    final resourceHex = currentDirResourceHex;
    if (id == null || domainHex == null || resourceHex == null) {
      return;
    }
    await _runBusy(() async {
      await gateway.createDirectoryIn(
        nodeId: id,
        domainHex: domainHex,
        resourceHex: resourceHex,
        name: name.trim(),
      );
      await _refreshCurrentSpaceContents();
    });
  }

  Future<void> createFile(String name, List<int> bytes) async {
    final id = _nodeId;
    final domainHex = currentDirDomainHex;
    final resourceHex = currentDirResourceHex;
    if (id == null || domainHex == null || resourceHex == null) {
      return;
    }
    await _runBusy(() async {
      final trimmed = name.trim();
      final saved = await gateway.writeFileIn(
        nodeId: id,
        domainHex: domainHex,
        resourceHex: resourceHex,
        name: trimmed,
        data: bytes,
      );
      await _refreshCurrentSpaceContents();
      var created = entries.where(
        (e) =>
            e.domainHex == saved.domainHex &&
            e.resourceHex == saved.resourceHex,
      );
      if (created.isEmpty) {
        created = entries.where((e) => e.name == trimmed);
      }
      if (created.isNotEmpty) {
        selectedEntry = created.first;
        hasUnsavedEdits = false;
        remoteFileUpdateAvailable = false;
        remoteFileRemoved = false;
        _fileSaveSeq++;
        await _loadFileDetails(created.first);
      }
    });
  }

  Future<void> importFilesBatch(
    List<({String name, List<int> bytes})> items,
  ) async {
    final id = _nodeId;
    final domainHex = currentDirDomainHex;
    final resourceHex = currentDirResourceHex;
    if (id == null || domainHex == null || resourceHex == null || items.isEmpty) {
      return;
    }
    await _runBusy(() async {
      FileSavedDto? lastSaved;
      String? lastName;
      for (final item in items) {
        final trimmed = item.name.trim();
        if (trimmed.isEmpty) {
          continue;
        }
        lastSaved = await gateway.writeFileIn(
          nodeId: id,
          domainHex: domainHex,
          resourceHex: resourceHex,
          name: trimmed,
          data: item.bytes,
        );
        lastName = trimmed;
      }
      await _refreshCurrentSpaceContents();
      if (lastSaved != null || lastName != null) {
        var created = lastSaved == null
            ? const Iterable<DirectoryEntryDto>.empty()
            : entries.where(
                (e) =>
                    e.domainHex == lastSaved!.domainHex &&
                    e.resourceHex == lastSaved.resourceHex,
              );
        if (created.isEmpty && lastName != null) {
          created = entries.where((e) => e.name == lastName);
        }
        if (created.isNotEmpty) {
          selectedEntry = created.first;
          hasUnsavedEdits = false;
          remoteFileUpdateAvailable = false;
          remoteFileRemoved = false;
          _fileSaveSeq++;
          await _loadFileDetails(created.first);
        }
      }
    });
  }

  Future<void> saveOpenedTextFile(String text) async {
    final id = _nodeId;
    final entry = selectedEntry;
    if (id == null || entry == null || entry.kind != EntryKindDto.file) {
      return;
    }
    final saveSeq = ++_fileSaveSeq;
    final expectedEntryHex = entry.entryHex;
    final expectedDomainHex = entry.domainHex;
    final expectedResourceHex = entry.resourceHex;
    await _runBusy(() async {
      await gateway.saveFileBytes(
        nodeId: id,
        domainHex: expectedDomainHex,
        resourceHex: expectedResourceHex,
        data: utf8.encode(text),
      );
      if (_disposed ||
          saveSeq != _fileSaveSeq ||
          selectedEntry?.entryHex != expectedEntryHex ||
          selectedEntry?.resourceHex != expectedResourceHex) {
        return;
      }
      remoteFileUpdateAvailable = false;
      remoteFileRemoved = false;
      await _loadFileDetails(entry);
    });
  }

  Future<void> renameEntry(DirectoryEntryDto entry, String newName) async {
    final id = _nodeId;
    final domainHex = currentDirDomainHex;
    final resourceHex = currentDirResourceHex;
    if (id == null || domainHex == null || resourceHex == null) {
      return;
    }
    await _runBusy(() async {
      await gateway.renameEntryIn(
        nodeId: id,
        domainHex: domainHex,
        resourceHex: resourceHex,
        entryHex: entry.entryHex,
        newName: newName.trim(),
      );
      await _refreshCurrentSpaceContents();
    });
  }

  Future<void> removeEntry(DirectoryEntryDto entry) async {
    final id = _nodeId;
    final domainHex = currentDirDomainHex;
    final resourceHex = currentDirResourceHex;
    if (id == null || domainHex == null || resourceHex == null) {
      return;
    }
    await _runBusy(() async {
      await gateway.removeEntryIn(
        nodeId: id,
        domainHex: domainHex,
        resourceHex: resourceHex,
        entryHex: entry.entryHex,
      );
      if (selectedEntry?.entryHex == entry.entryHex) {
        _clearOpenedFileState();
      }
      await _refreshCurrentSpaceContents();
    });
  }

  Future<PairingOfferDto?> createPairingOffer() async {
    final id = _nodeId;
    if (id == null) {
      return null;
    }
    return _runBusyResult(() async {
      final offer = await gateway.createPairingOffer(nodeId: id);
      pairings = await gateway.listPairings(nodeId: id);
      return offer;
    });
  }

  Future<void> approvePairing(String ceremonyHex) async {
    final id = _nodeId;
    if (id == null) {
      return;
    }
    await _runBusy(() async {
      await gateway.approvePairing(nodeId: id, ceremonyHex: ceremonyHex);
      await refreshAll();
    });
  }

  Future<void> rejectPairing(String ceremonyHex) async {
    final id = _nodeId;
    if (id == null) {
      return;
    }
    await _runBusy(() async {
      await gateway.rejectPairing(nodeId: id, ceremonyHex: ceremonyHex);
      await refreshAll();
    });
  }

  Future<void> dismissPairing(String ceremonyHex) async {
    final id = _nodeId;
    if (id == null) {
      return;
    }
    await _runBusy(() async {
      await gateway.dismissPairing(nodeId: id, ceremonyHex: ceremonyHex);
      pairings = await gateway.listPairings(nodeId: id);
    });
  }

  Future<InvitationCreatedDto?> createInvitation(
    MemberRoleDto role,
    String? expectedUserHex,
  ) async {
    final id = _nodeId;
    final sp = selectedSpace;
    if (id == null || sp == null) {
      return null;
    }
    return _runBusyResult(
      () => gateway.createSpaceInvitation(
        nodeId: id,
        spaceHex: sp.spaceHex,
        role: role,
        expectedUserHex: expectedUserHex,
      ),
    );
  }

  Future<SpaceSummaryDto?> claimInvitation(String bundleHex) async {
    final id = _nodeId;
    if (id == null) {
      return null;
    }
    return _runBusyResult<SpaceSummaryDto?>(() async {
      final beforeHexes = spaces.map((s) => s.spaceHex).toSet();
      final claimed = await gateway.claimInvitation(
        nodeId: id,
        bundleHex: bundleHex.trim(),
      );
      if (claimed.phase == InvitationPhaseDto.rejected) {
        errorCode = ClientErrorCodeDto.permissionDenied;
        errorDetail = claimed.phase.name;
        return null;
      }
      await refreshAll();
      SpaceSummaryDto? joined;
      final byDomain = spaces.where((s) => s.domainHex == claimed.domainHex);
      if (byDomain.isNotEmpty) {
        joined = byDomain.first;
      } else {
        final added = spaces.where((s) => !beforeHexes.contains(s.spaceHex));
        if (added.isNotEmpty) {
          joined = added.first;
        }
      }
      if (joined != null) {
        selectedSpace = joined;
        breadcrumbs = const [];
        _clearOpenedFileState();
        await _refreshCurrentSpaceContents();
      }
      return joined;
    });
  }

  Future<void> triggerSync() async {
    final id = _nodeId;
    if (id == null) {
      return;
    }
    _triggerPulse();
    await _runBusy(() async {
      await gateway.triggerSync(nodeId: id);
      await refreshAll();
    });
  }

  void _triggerPulse() {
    if (_disposed) {
      return;
    }
    syncingPulse = true;
    _safeNotify();
    _pulseTimer?.cancel();
    _pulseTimer = Timer(const Duration(milliseconds: 1200), () {
      syncingPulse = false;
      _safeNotify();
    });
  }

  void _detachWatchSub() {
    final cancelFuture = _watchSub?.cancel();
    _watchSub = null;
    if (cancelFuture != null) {
      unawaited(cancelFuture.catchError((_) {}));
    }
  }

  Future<void> _startWatchFromCursor(BigInt id, BigInt cursor) async {
    if (_disposed || _nodeId != id) {
      return;
    }
    _detachWatchSub();
    if (_disposed || _nodeId != id) {
      return;
    }
    _watchSub = gateway
        .watchEvents(nodeId: id, cursor: cursor)
        .listen(
      (batch) {
        if (_disposed || _nodeId != id) {
          return;
        }
        final fault = batch.fault;
        if (fault != null) {
          errorCode = fault.code;
          errorDetail = fault.message;
          _pulseTimer?.cancel();
          syncingPulse = false;
          _watchRefreshPending = false;
          _detachWatchSub();
          _safeNotify();
          return;
        }
        if (batch.events.isNotEmpty || batch.lagged) {
          _triggerPulse();
          _scheduleWatchRefresh();
        }
      },
      onError: (Object error) {
        if (_disposed || _nodeId != id) {
          return;
        }
        _captureError(error);
        _pulseTimer?.cancel();
        syncingPulse = false;
        _watchRefreshPending = false;
        _watchSub = null;
        _safeNotify();
      },
    );
  }

  void _scheduleWatchRefresh() {
    if (_disposed) {
      return;
    }
    if (_watchRefreshRunning) {
      _watchRefreshPending = true;
      return;
    }
    _watchRefreshRunning = true;
    unawaited(() async {
      try {
        do {
          _watchRefreshPending = false;
          if (_nodeId == null || _disposed) {
            break;
          }
          try {
            await refreshAll(background: true);
          } catch (_) {
            // Transient mid-transfer sync states converge on subsequent events.
          }
          _safeNotify();
        } while (_watchRefreshPending && _nodeId != null && !_disposed);
      } finally {
        _watchRefreshRunning = false;
      }
    }());
  }

  Future<void> _runBusy(Future<void> Function() action) async {
    _busyCount++;
    errorCode = null;
    errorDetail = null;
    _safeNotify();
    try {
      await action();
    } catch (e) {
      _captureError(e);
    } finally {
      _busyCount--;
      _safeNotify();
    }
  }

  Future<T?> _runBusyResult<T>(Future<T> Function() action) async {
    _busyCount++;
    errorCode = null;
    errorDetail = null;
    _safeNotify();
    try {
      return await action();
    } catch (e) {
      _captureError(e);
      return null;
    } finally {
      _busyCount--;
      _safeNotify();
    }
  }

  Future<void> disposeNode() async {
    _pulseTimer?.cancel();
    _watchRefreshPending = false;
    final id = _nodeId;
    _nodeId = null;
    try {
      if (id != null) {
        await gateway.closeNode(nodeId: id);
      }
    } finally {
      _detachWatchSub();
    }
  }

  @override
  void dispose() {
    _disposed = true;
    _pulseTimer?.cancel();
    _watchRefreshPending = false;
    unawaited(disposeNode());
    super.dispose();
  }
}
