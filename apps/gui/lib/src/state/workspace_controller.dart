import 'dart:async';
import 'dart:typed_data';

import 'package:flutter/material.dart';

import '../bridge/gateway.dart';
import '../rust/api/dto.dart';
import '../ui/navigation/workspace_route.dart';
import 'account_session.dart';

List<MemberRoleDto> invitableRolesForRole(MemberRoleDto role) {
  return switch (role) {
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

String roleLabel(MemberRoleDto role) {
  return switch (role) {
    MemberRoleDto.owner => 'Owner',
    MemberRoleDto.manager => 'Manager',
    MemberRoleDto.editor => 'Editor',
    MemberRoleDto.viewer => 'Viewer',
  };
}

String shortHex(String hex, {int head = 8, int tail = 6}) {
  if (hex.length <= head + tail + 3) {
    return hex;
  }
  return '${hex.substring(0, head)}...${hex.substring(hex.length - tail)}';
}

class WorkspaceController extends ChangeNotifier {
  final ClientGateway gateway;
  final String dataDir;
  final String? keyFile;
  final String? bindAddr;
  final bool noRelay;
  final Locale? localeOverride;
  final Duration watchReconnectBaseDelay;
  final ValueNotifier<int> rootModalDepth = ValueNotifier<int>(0);

  final List<AccountSession> _sessions = <AccountSession>[];
  String? _activeAccountId;
  ClientPreferencesDto _preferences = const ClientPreferencesDto(
    themeMode: ClientThemeModeDto.system,
    locale: ClientLocaleDto.system,
  );
  int _prefsEpoch = 0;
  Future<void> _prefsWriteQueue = Future<void>.value();

  bool initializing = true;
  ClientErrorCodeDto? _globalErrorCode;
  String? _globalErrorDetail;

  int _busyCount = 0;
  bool _disposed = false;

  WorkspaceController({
    required this.gateway,
    required this.dataDir,
    this.keyFile,
    this.bindAddr,
    this.noRelay = false,
    this.localeOverride,
    this.watchReconnectBaseDelay = const Duration(milliseconds: 500),
  });

  List<AccountSession> get accounts => List<AccountSession>.unmodifiable(_sessions);

  String? get activeAccountId => _activeAccountId;

  ClientPreferencesDto get preferences => _preferences;

  ThemeMode get themeMode => switch (_preferences.themeMode) {
        ClientThemeModeDto.system => ThemeMode.system,
        ClientThemeModeDto.light => ThemeMode.light,
        ClientThemeModeDto.dark => ThemeMode.dark,
      };

  Locale? get effectiveLocale {
    final prefLocale = switch (_preferences.locale) {
      ClientLocaleDto.system => null,
      ClientLocaleDto.enUs => const Locale('en'),
      ClientLocaleDto.zhCn => const Locale('zh'),
    };
    return prefLocale ?? localeOverride;
  }

  bool get hasOtherAccounts => _sessions.length > 1;

  AccountSession? get activeAccount {
    final targetId = _activeAccountId;
    if (targetId != null) {
      for (final session in _sessions) {
        if (session.accountId == targetId) {
          return session;
        }
      }
    }
    return _sessions.isNotEmpty ? _sessions.first : null;
  }

  AccountSession? sessionForNode(BigInt nodeId) {
    for (final session in _sessions) {
      if (session.nodeId == nodeId) {
        return session;
      }
    }
    return null;
  }

  AccountSession? findOtherAccountByUserHex(String userHex) {
    final needle = userHex.trim().toLowerCase();
    if (needle.isEmpty) {
      return null;
    }
    for (final session in _sessions) {
      if (session.accountId == _activeAccountId) {
        continue;
      }
      final u = session.effectiveUserHex?.toLowerCase();
      if (u == needle) {
        return session;
      }
    }
    return null;
  }

  NodeStatusDto? statusForNode(BigInt nodeId) => sessionForNode(nodeId)?.status;

  int spaceEventSeqForNode(BigInt nodeId) =>
      sessionForNode(nodeId)?.spaceEventSeq ?? 0;

  int packagesEventSeqForNode(BigInt nodeId) =>
      sessionForNode(nodeId)?.packagesEventSeq ?? 0;

  int get otherAccountsPendingPairingsCount {
    var total = 0;
    for (final session in _sessions) {
      if (session.accountId != _activeAccountId) {
        total += session.pendingApproverPairingsCount;
      }
    }
    return total;
  }

  bool get busy => _busyCount > 0;

  bool get hasError =>
      (activeAccount?.hasOpenError ?? false) ||
      activeAccount?.errorCode != null ||
      activeAccount?.errorDetail != null ||
      _globalErrorCode != null ||
      _globalErrorDetail != null;

  ClientErrorCodeDto? get errorCode =>
      activeAccount?.openErrorCode ?? activeAccount?.errorCode ?? _globalErrorCode;

  String? get errorDetail =>
      activeAccount?.openError ?? activeAccount?.errorDetail ?? _globalErrorDetail;

  bool get isOnboarded => activeAccount?.isInitialized ?? false;

  BigInt? get nodeId => activeAccount?.nodeId;

  NodeStatusDto? get status => activeAccount?.status;

  List<SpaceSummaryDto> get spaces => activeAccount?.spaces ?? const [];

  List<PendingInvitationDto> get pendingInvitations =>
      activeAccount?.pendingInvitations ?? const [];

  Map<String, DomainSyncProgressDto> get domainSyncProgress =>
      activeAccount?.domainSyncProgress ?? const {};

  SpaceSummaryDto? get selectedSpace => activeAccount?.selectedSpace;

  List<ApproverPairingDto> get pairings => activeAccount?.pairings ?? const [];

  List<DeviceInfoDto> get devices => activeAccount?.devices ?? const [];

  EnrolleePairingDto? get enrolleePairing => activeAccount?.enrolleePairing;

  bool get syncingPulse => activeAccount?.syncingPulse ?? false;

  bool get desktopAutoSelectedOnce =>
      activeAccount?.desktopAutoSelectedOnce ?? false;

  set desktopAutoSelectedOnce(bool value) {
    final session = activeAccount;
    if (session != null) {
      session.desktopAutoSelectedOnce = value;
    }
  }

  int get spaceEventSeq => activeAccount?.spaceEventSeq ?? 0;

  int get packagesEventSeq => activeAccount?.packagesEventSeq ?? 0;

  bool get canEditSelectedSpace {
    final r = selectedSpace?.role;
    return r != null && r != MemberRoleDto.viewer;
  }

  int get pendingPairingsCount =>
      activeAccount?.pendingApproverPairingsCount ?? 0;

  WorkspaceRoutePath get currentRoutePath {
    final session = activeAccount;
    if ((initializing || !isOnboarded) && session?.pendingRoute != null) {
      return session!.pendingRoute!;
    }
    final space = selectedSpace;
    if (space == null) {
      return const WorkspaceRoutePath.root();
    }
    return WorkspaceRoutePath(spaceHex: space.spaceHex);
  }

  void _safeNotify() {
    if (!_disposed) {
      notifyListeners();
    }
  }

  void clearError() {
    final session = activeAccount;
    final hadSessionErr =
        session != null && (session.errorCode != null || session.errorDetail != null);
    final hadGlobalErr = _globalErrorCode != null || _globalErrorDetail != null;
    if (hadSessionErr || hadGlobalErr) {
      session?.errorCode = null;
      session?.errorDetail = null;
      _globalErrorCode = null;
      _globalErrorDetail = null;
      _safeNotify();
    }
  }

  (ClientErrorCodeDto, String) _extractError(Object error) {
    if (error is ClientErrorDto) {
      return (error.code, error.message);
    }
    return (ClientErrorCodeDto.internal, error.toString());
  }

  void _captureError(Object error, {AccountSession? session}) {
    final (code, message) = _extractError(error);
    if (session != null) {
      session.errorCode = code;
      session.errorDetail = message;
    } else {
      _globalErrorCode = code;
      _globalErrorDetail = message;
    }
  }

  Future<void> bootstrap() => openAccountsWorkspace();

  Future<void> openAccountsWorkspace() async {
    initializing = true;
    _globalErrorCode = null;
    _globalErrorDetail = null;
    _safeNotify();

    try {
      final workspace = await gateway.openAccountsWorkspace(
        rootDir: dataDir,
        keyFile: keyFile,
        bindAddr: bindAddr,
        noRelay: noRelay,
      );
      if (_disposed) {
        unawaited(gateway.closeAccountsWorkspace(rootDir: dataDir));
        return;
      }
      _syncSessionsFromWorkspace(workspace);
      await Future.wait([
        for (final session in _sessions)
          if (session.nodeId != null) _refreshSession(session),
      ]);
      if (_disposed) {
        return;
      }
      await Future.wait([
        for (final session in _sessions)
          if (session.nodeId != null) _attachSessionWatch(session),
      ]);
    } catch (e) {
      _captureError(e);
    } finally {
      initializing = false;
      _safeNotify();
    }
  }

  void _syncSessionsFromWorkspace(
    AccountsWorkspaceDto workspace, {
    bool preserveExistingOpenErrors = false,
  }) {
    final existingById = {for (final s in _sessions) s.accountId: s};
    final nextList = <AccountSession>[];
    for (final dto in workspace.accounts) {
      final existing = existingById.remove(dto.accountId);
      if (existing != null) {
        existing.mergeDto(
          dto,
          preserveExistingOpenError: preserveExistingOpenErrors,
        );
        nextList.add(existing);
      } else {
        nextList.add(AccountSession.fromDto(dto));
      }
    }
    for (final stale in existingById.values) {
      stale.dispose();
    }
    _sessions
      ..clear()
      ..addAll(nextList);
    _activeAccountId = workspace.activeAccountId;
    _preferences = workspace.preferences;
  }

  Future<void> updateClientPreferences({
    ClientThemeModeDto? themeMode,
    ClientLocaleDto? locale,
  }) async {
    final next = ClientPreferencesDto(
      themeMode: themeMode ?? _preferences.themeMode,
      locale: locale ?? _preferences.locale,
    );
    if (_disposed || next == _preferences) {
      return;
    }
    final previous = _preferences;
    final epoch = ++_prefsEpoch;
    _preferences = next;
    _globalErrorCode = null;
    _globalErrorDetail = null;
    _safeNotify();

    final prevWrite = _prefsWriteQueue;
    final writeDone = Completer<void>();
    _prefsWriteQueue = writeDone.future;
    try {
      await prevWrite;
      if (_disposed || epoch != _prefsEpoch) {
        return;
      }
      final saved = await gateway.updateClientPreferences(
        rootDir: dataDir,
        preferences: next,
      );
      if (!_disposed && epoch == _prefsEpoch && saved != _preferences) {
        _preferences = saved;
        _safeNotify();
      }
    } catch (e) {
      if (!_disposed && epoch == _prefsEpoch) {
        _preferences = previous;
        _captureError(e);
        _safeNotify();
      }
    } finally {
      writeDone.complete();
    }
  }

  Future<void> _attachSessionWatch(AccountSession session) async {
    final id = session.nodeId;
    if (id == null || _disposed || session.disposed) {
      return;
    }
    session.watchReconnectTimer?.cancel();
    session.watchReconnectTimer = null;
    final cursor = await gateway.latestCursor(nodeId: id);
    if (_disposed || session.disposed || session.nodeId != id) {
      return;
    }
    await _startWatchFromCursor(session, id, cursor);
  }

  Future<void> switchAccount(String targetAccountId) async {
    if (_disposed || _activeAccountId == targetAccountId) {
      return;
    }
    AccountSession? target;
    for (final s in _sessions) {
      if (s.accountId == targetAccountId) {
        target = s;
        break;
      }
    }
    if (target == null) {
      return;
    }
    final previous = activeAccount;
    _activeAccountId = targetAccountId;
    _globalErrorCode = null;
    _globalErrorDetail = null;
    target.errorCode = null;
    target.errorDetail = null;
    _safeNotify();

    var persisted = true;
    try {
      await gateway.setActiveAccount(
        rootDir: dataDir,
        accountId: targetAccountId,
      );
    } catch (e) {
      persisted = false;
      _captureError(e, session: target);
      _safeNotify();
    }

    if (persisted &&
        previous != null &&
        previous.accountId != targetAccountId &&
        previous.isBlankUnused &&
        _sessions.length > 1) {
      await removeAccount(previous.accountId);
    } else if (target.nodeId != null && !_disposed && !target.disposed) {
      unawaited(() async {
        try {
          await _refreshSession(target!, background: true);
          _safeNotify();
        } catch (_) {}
      }());
    }
  }

  Future<AccountSession?> startAddAccount({String? label}) async {
    return _runBusyResult<AccountSession>(() async {
      final dto = await gateway.createAccountSlot(
        rootDir: dataDir,
        keyFile: keyFile,
        bindAddr: bindAddr,
        noRelay: noRelay,
        label: label,
      );
      if (_disposed) {
        return AccountSession.fromDto(dto);
      }
      final existingIdx = _sessions.indexWhere((s) => s.accountId == dto.accountId);
      final AccountSession created;
      if (existingIdx != -1) {
        created = _sessions[existingIdx]..mergeDto(dto);
      } else {
        created = AccountSession.fromDto(dto);
        _sessions.add(created);
      }
      if (created.nodeId != null) {
        await _refreshSession(created);
        await _attachSessionWatch(created);
      }
      await switchAccount(created.accountId);
      return created;
    });
  }

  Future<String?> renameAccount(String accountId, String? label) async {
    return _runBusyResult<String?>(() async {
      final normalized = await gateway.renameAccount(
        rootDir: dataDir,
        accountId: accountId,
        label: label,
      );
      for (final s in _sessions) {
        if (s.accountId == accountId) {
          s.label = normalized;
          break;
        }
      }
      return normalized;
    });
  }

  Future<void> retryOpenAccount(String accountId) async {
    await _runBusy(() async {
      final dto = await gateway.reopenAccount(
        rootDir: dataDir,
        accountId: accountId,
        keyFile: keyFile,
        bindAddr: bindAddr,
        noRelay: noRelay,
      );
      if (_disposed) {
        return;
      }
      AccountSession? target;
      for (final s in _sessions) {
        if (s.accountId == accountId) {
          target = s;
          break;
        }
      }
      if (target == null) {
        target = AccountSession.fromDto(dto);
        _sessions.add(target);
      } else {
        target.mergeDto(dto);
      }
      if (target.nodeId != null) {
        await _refreshSession(target);
        await _attachSessionWatch(target);
      }
    });
  }

  Future<void> removeAccount(String accountId) async {
    AccountSession? target;
    for (final s in _sessions) {
      if (s.accountId == accountId) {
        target = s;
        break;
      }
    }
    target?.cancelTimersAndWatch();

    await _runBusy(() async {
      final workspace = await gateway.removeAccount(
        rootDir: dataDir,
        accountId: accountId,
        keyFile: keyFile,
        bindAddr: bindAddr,
        noRelay: noRelay,
      );
      if (_disposed) {
        return;
      }
      final prevIds = _sessions.map((s) => s.accountId).toSet();
      _syncSessionsFromWorkspace(
        workspace,
        preserveExistingOpenErrors: true,
      );
      final newOpened = [
        for (final s in _sessions)
          if (!prevIds.contains(s.accountId) && s.nodeId != null) s,
      ];
      if (newOpened.isNotEmpty) {
        await Future.wait([
          for (final s in newOpened) _refreshSession(s),
        ]);
        if (!_disposed) {
          await Future.wait([
            for (final s in newOpened) _attachSessionWatch(s),
          ]);
        }
      }
    });
  }

  Future<void> closeAccountsWorkspace() async {
    for (final session in _sessions) {
      session.dispose();
    }
    _sessions.clear();
    _activeAccountId = null;
    try {
      await gateway.closeAccountsWorkspace(rootDir: dataDir);
    } catch (_) {}
  }

  Future<PreparedEncryptedRecoveryCardDto?> prepareEncryptedRecoveryCard({
    required String password,
    String? hint,
  }) async {
    final session = activeAccount;
    session?.errorCode = null;
    session?.errorDetail = null;
    _globalErrorCode = null;
    _globalErrorDetail = null;
    _safeNotify();
    try {
      return await gateway.prepareEncryptedRecoveryCard(
        password: password,
        hint: hint,
      );
    } catch (e) {
      _captureError(e, session: session);
      _safeNotify();
      return null;
    }
  }

  Future<void> discardPreparedRecoveryCard(String preparationId) async {
    if (preparationId.isEmpty) {
      return;
    }
    try {
      await gateway.discardPreparedRecoveryCard(preparationId: preparationId);
    } catch (_) {}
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

  Future<bool> initializeIdentityFromPrepared(String preparationId) async {
    final session = activeAccount;
    final activeNodeId = session?.nodeId;
    if (session == null || activeNodeId == null) {
      return false;
    }
    var created = false;
    await _runSessionBusy(session, () async {
      await gateway.initializeNodeIdentityFromPrepared(
        nodeId: activeNodeId,
        preparationId: preparationId,
      );
      if (_disposed || session.disposed || session.nodeId != activeNodeId) {
        return;
      }
      await _refreshSession(session);
      if (_disposed || session.disposed || session.nodeId != activeNodeId) {
        return;
      }
      created = true;
    });
    return created;
  }

  Future<RecoveryCardPreviewDto> inspectRecoveryCard(List<int> cardInput) {
    return gateway.inspectRecoveryCard(cardInput: cardInput);
  }

  Future<BundlePreviewDto> inspectRecoveryAssistBundle(String bundleHex) {
    return gateway.inspectRecoveryAssistBundle(bundleHex: bundleHex);
  }

  Future<BundlePreviewDto> inspectPairingBundle(String bundleHex) {
    return gateway.inspectPairingBundle(bundleHex: bundleHex);
  }

  Future<bool> recoverIdentity({
    required List<int> cardInput,
    required String password,
    required String assistBundleHex,
  }) async {
    final session = activeAccount;
    final activeNodeId = session?.nodeId;
    if (session == null || activeNodeId == null) {
      return false;
    }
    var recovered = false;
    await _runSessionBusy(session, () async {
      await gateway.recoverNodeIdentity(
        nodeId: activeNodeId,
        cardInput: cardInput,
        password: password,
        assistBundleHex: assistBundleHex,
      );
      if (_disposed || session.disposed || session.nodeId != activeNodeId) {
        return;
      }
      await _refreshSession(session);
      if (_disposed || session.disposed || session.nodeId != activeNodeId) {
        return;
      }
      recovered = true;
    });
    return recovered;
  }

  Future<String?> createRecoveryAssistBundle() async {
    final session = activeAccount;
    final id = session?.nodeId;
    if (session == null || id == null) {
      return null;
    }
    return _runBusyResult(
      () => gateway.createRecoveryAssistBundle(nodeId: id),
      session: session,
    );
  }

  Future<void> refreshDevices() async {
    final session = activeAccount;
    final id = session?.nodeId;
    if (session == null || id == null) {
      return;
    }
    await _runSessionBusy(session, () async {
      final list = await gateway.listDevices(nodeId: id);
      if (_disposed || session.disposed || session.nodeId != id) {
        return;
      }
      session.devices = list;
    });
  }

  Future<ManagementActionResultDto?> requestManagementHandover() async {
    final session = activeAccount;
    final id = session?.nodeId;
    if (session == null || id == null) {
      return null;
    }
    return _runBusyResult(() async {
      final result = await gateway.requestManagementHandover(nodeId: id);
      await _refreshSession(session);
      return result;
    }, session: session);
  }

  Future<ManagementActionResultDto?> retireDevice(String deviceHex) async {
    final session = activeAccount;
    final id = session?.nodeId;
    if (session == null || id == null) {
      return null;
    }
    return _runBusyResult(() async {
      final result = await gateway.retireDevice(
        nodeId: id,
        deviceHex: deviceHex,
      );
      await _refreshSession(session);
      return result;
    }, session: session);
  }

  Future<void> pairAsEnrollee(String bundleHex) async {
    final session = activeAccount;
    final id = session?.nodeId;
    if (session == null || id == null) {
      return;
    }
    await _runSessionBusy(session, () async {
      session.enrolleePairing = await gateway.joinPairing(
        nodeId: id,
        bundleHex: bundleHex.trim(),
      );
      await _refreshSession(session);
    });
  }

  Future<void> resetEnrolleePairing() async {
    final session = activeAccount;
    final id = session?.nodeId;
    if (session == null || id == null) {
      return;
    }
    await _runSessionBusy(session, () async {
      await gateway.resetEnrolleePairing(nodeId: id);
      await _refreshSession(session);
    });
  }

  Future<void> refreshAll({bool background = false}) async {
    final session = activeAccount;
    if (session == null) {
      return;
    }
    await _refreshSession(session, background: background);
  }

  Future<void> _refreshSession(
    AccountSession session, {
    bool background = false,
  }) async {
    final id = session.nodeId;
    if (id == null || _disposed || session.disposed) {
      return;
    }
    final nextStatus = await gateway.nodeStatus(nodeId: id);
    if (_disposed || session.disposed || session.nodeId != id) {
      return;
    }
    session.status = nextStatus;
    if (nextStatus.userHex != null) {
      session.userHex = nextStatus.userHex;
    }
    if (nextStatus.deviceHex != null) {
      session.deviceHex = nextStatus.deviceHex;
    }
    if (nextStatus.userHex == null) {
      session.enrolleePairing = await gateway.enrolleePairingStatus(nodeId: id);
      session.spaces = const [];
      session.pendingInvitations = const [];
      session.domainSyncProgress = const {};
      session.pendingAutoSelectDomainHex = null;
      session.selectedSpace = null;
      session.pairings = const [];
      session.devices = const [];
      return;
    }
    session.enrolleePairing = null;
    final spacesFuture = gateway.listSpaces(nodeId: id);
    final pairingsFuture = gateway.listPairings(nodeId: id);
    final devicesFuture = gateway.listDevices(nodeId: id);
    final pendingFuture = gateway.listPendingInvitations(nodeId: id);
    final progressFuture = gateway.listDomainSyncProgress(nodeId: id);
    await Future.wait<void>([
      spacesFuture,
      pairingsFuture,
      devicesFuture,
      pendingFuture,
      progressFuture,
    ]);
    final nextSpaces = await spacesFuture;
    final nextPairings = await pairingsFuture;
    final nextDevices = await devicesFuture;
    final nextPending = await pendingFuture;
    final nextProgress = await progressFuture;
    if (_disposed || session.disposed || session.nodeId != id) {
      return;
    }
    session.spaces = nextSpaces;
    session.pairings = nextPairings;
    session.devices = nextDevices;

    final nextDomainHexes = nextSpaces.map((s) => s.domainHex).toSet();
    session.pendingInvitations = nextPending
        .where(
          (p) =>
              p.phase != InvitationPhaseDto.rejected &&
              !nextDomainHexes.contains(p.domainHex),
        )
        .toList(growable: false);
    session.domainSyncProgress = {
      for (final p in nextProgress) p.domainHex: p,
    };

    if (session.selectedSpace != null) {
      final matching = nextSpaces.where(
        (s) => s.spaceHex == session.selectedSpace!.spaceHex,
      );
      session.selectedSpace = matching.isNotEmpty ? matching.first : null;
    }

    if (session.pendingRoute != null) {
      final route = session.pendingRoute!;
      session.pendingRoute = null;
      await _applyResolvedRoute(session, route);
      return;
    }

    if (session.pendingAutoSelectDomainHex != null &&
        nextDomainHexes.contains(session.pendingAutoSelectDomainHex)) {
      final targetDomain = session.pendingAutoSelectDomainHex!;
      session.pendingAutoSelectDomainHex = null;
      session.selectedSpace =
          nextSpaces.firstWhere((s) => s.domainHex == targetDomain);
    }
  }

  Future<void> applyRoute(WorkspaceRoutePath route) async {
    final session = activeAccount;
    if (session == null ||
        initializing ||
        session.nodeId == null ||
        !session.isInitialized) {
      session?.pendingRoute = route;
      return;
    }
    if (route == currentRoutePath) {
      return;
    }
    session.desktopAutoSelectedOnce = true;
    await _runSessionBusy(
      session,
      () => _applyResolvedRoute(session, route),
    );
  }

  Future<void> _applyResolvedRoute(
    AccountSession session,
    WorkspaceRoutePath route,
  ) async {
    final targetSpaceHex = route.spaceHex;
    if (targetSpaceHex == null || targetSpaceHex.isEmpty) {
      session.selectedSpace = null;
      return;
    }
    final matchingSpace =
        session.spaces.where((s) => s.spaceHex == targetSpaceHex);
    session.selectedSpace =
        matchingSpace.isNotEmpty ? matchingSpace.first : null;
  }

  void clearSelectedSpace() {
    final session = activeAccount;
    if (session == null) {
      return;
    }
    session.pendingAutoSelectDomainHex = null;
    if (session.selectedSpace == null) {
      return;
    }
    session.desktopAutoSelectedOnce = true;
    session.selectedSpace = null;
    _safeNotify();
  }

  Future<void> selectSpace(SpaceSummaryDto space) async {
    final session = activeAccount;
    if (session == null) {
      return;
    }
    session.pendingAutoSelectDomainHex = null;
    session.errorCode = null;
    session.errorDetail = null;
    session.selectedSpace = space;
    _safeNotify();
  }

  Future<void> createSpace(String name) async {
    final session = activeAccount;
    final id = session?.nodeId;
    if (session == null || id == null) {
      return;
    }
    await _runSessionBusy(session, () async {
      final created = await gateway.createSpace(nodeId: id, name: name.trim());
      session.selectedSpace = created;
      await _refreshSession(session);
    });
  }

  void _replaceSpaceSummary(AccountSession session, SpaceSummaryDto updated) {
    session.spaces = [
      for (final s in session.spaces)
        if (s.spaceHex == updated.spaceHex) updated else s,
    ];
    if (session.selectedSpace?.spaceHex == updated.spaceHex) {
      session.selectedSpace = updated;
    }
    session.spaceEventSeq++;
  }

  Future<SpaceSummaryDto?> setSpaceIcon(
    String spaceHex,
    String fileName,
    Uint8List bytes,
  ) async {
    final session = activeAccount;
    final id = session?.nodeId;
    if (session == null || id == null) {
      return null;
    }
    return _runBusyResult<SpaceSummaryDto>(() async {
      final updated = await gateway.setSpaceIcon(
        nodeId: id,
        spaceHex: spaceHex,
        fileName: fileName,
        bytes: bytes,
      );
      if (!_disposed && !session.disposed && session.nodeId == id) {
        _replaceSpaceSummary(session, updated);
      }
      return updated;
    }, session: session);
  }

  Future<SpaceSummaryDto?> clearSpaceIcon(String spaceHex) async {
    final session = activeAccount;
    final id = session?.nodeId;
    if (session == null || id == null) {
      return null;
    }
    return _runBusyResult<SpaceSummaryDto>(() async {
      final updated = await gateway.clearSpaceIcon(
        nodeId: id,
        spaceHex: spaceHex,
      );
      if (!_disposed && !session.disposed && session.nodeId == id) {
        _replaceSpaceSummary(session, updated);
      }
      return updated;
    }, session: session);
  }

  Future<PairingOfferDto?> createPairingOffer() async {
    final session = activeAccount;
    final id = session?.nodeId;
    if (session == null || id == null) {
      return null;
    }
    return _runBusyResult(() async {
      final offer = await gateway.createPairingOffer(nodeId: id);
      session.pairings = await gateway.listPairings(nodeId: id);
      return offer;
    }, session: session);
  }

  Future<void> approvePairing(String ceremonyHex) async {
    final session = activeAccount;
    final id = session?.nodeId;
    if (session == null || id == null) {
      return;
    }
    await _runSessionBusy(session, () async {
      await gateway.approvePairing(nodeId: id, ceremonyHex: ceremonyHex);
      await _refreshSession(session);
    });
  }

  Future<void> rejectPairing(String ceremonyHex) async {
    final session = activeAccount;
    final id = session?.nodeId;
    if (session == null || id == null) {
      return;
    }
    await _runSessionBusy(session, () async {
      await gateway.rejectPairing(nodeId: id, ceremonyHex: ceremonyHex);
      await _refreshSession(session);
    });
  }

  Future<void> dismissPairing(String ceremonyHex) async {
    final session = activeAccount;
    final id = session?.nodeId;
    if (session == null || id == null) {
      return;
    }
    await _runSessionBusy(session, () async {
      await gateway.dismissPairing(nodeId: id, ceremonyHex: ceremonyHex);
      session.pairings = await gateway.listPairings(nodeId: id);
    });
  }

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

  Future<void> triggerSync() async {
    final session = activeAccount;
    final id = session?.nodeId;
    if (session == null || id == null) {
      return;
    }
    _triggerPulse(session);
    await _runSessionBusy(session, () async {
      await gateway.triggerSync(nodeId: id);
      await _refreshSession(session);
      session.spaceEventSeq++;
    });
  }

  bool _isActiveSession(AccountSession session) =>
      session.accountId == _activeAccountId;

  void _triggerPulse(AccountSession session) {
    if (_disposed || session.disposed || !_isActiveSession(session)) {
      return;
    }
    session.syncingPulse = true;
    session.pulseTimer?.cancel();
    session.pulseTimer = Timer(const Duration(milliseconds: 1400), () {
      if (_disposed || session.disposed) {
        return;
      }
      session.syncingPulse = false;
      if (_isActiveSession(session)) {
        _safeNotify();
      }
    });
    _safeNotify();
  }

  Future<void> _refreshSyncProgressOnly(
    AccountSession session,
    BigInt id,
  ) async {
    try {
      final nextProgress = await gateway.listDomainSyncProgress(nodeId: id);
      if (_disposed || session.disposed || session.nodeId != id) {
        return;
      }
      session.domainSyncProgress = {
        for (final p in nextProgress) p.domainHex: p,
      };
      if (_isActiveSession(session)) {
        _safeNotify();
      }
    } catch (_) {
      // Transient progress poll failures resolve on next sync event.
    }
  }

  bool _batchTouchesSpaceData(WatchBatchDto batch) {
    if (batch.lagged) return true;
    for (final ev in batch.events) {
      if (ev.kind == WatchEventKindDto.spaceChanged ||
          ev.kind == WatchEventKindDto.resourceUpdated ||
          ev.kind == WatchEventKindDto.domainConverged ||
          ev.kind == WatchEventKindDto.invitationUpdated ||
          ev.kind == WatchEventKindDto.peerSynced ||
          ev.kind == WatchEventKindDto.operationUpdated ||
          ev.kind == WatchEventKindDto.realtimeDelta) {
        return true;
      }
    }
    return false;
  }

  void _scheduleWatchReconnect(AccountSession session, BigInt id) {
    if (_disposed || session.disposed || session.nodeId != id) {
      return;
    }
    if (session.watchReconnectTimer?.isActive ?? false) {
      return;
    }
    final attempt = session.watchReconnectAttempts;
    session.watchReconnectAttempts = attempt + 1;
    final shift = attempt > 6 ? 6 : attempt;
    final baseMs = watchReconnectBaseDelay.inMilliseconds;
    final rawMs = baseMs * (1 << shift);
    final delayMs = rawMs > 30000 ? 30000 : rawMs;
    session.watchReconnectTimer = Timer(Duration(milliseconds: delayMs), () {
      session.watchReconnectTimer = null;
      if (_disposed || session.disposed || session.nodeId != id) {
        return;
      }
      unawaited(() async {
        try {
          await _attachSessionWatch(session);
          if (!_disposed && !session.disposed && session.nodeId == id) {
            _scheduleWatchRefresh(session, id);
          }
        } catch (_) {
          if (!_disposed && !session.disposed && session.nodeId == id) {
            _scheduleWatchReconnect(session, id);
          }
        }
      }());
    });
  }

  Future<void> _startWatchFromCursor(
    AccountSession session,
    BigInt id,
    BigInt cursor,
  ) async {
    if (_disposed || session.disposed || session.nodeId != id) {
      return;
    }
    session.watchReconnectTimer?.cancel();
    session.watchReconnectTimer = null;
    final oldSub = session.watchSub;
    session.watchSub = null;
    if (oldSub != null) {
      await oldSub.cancel();
    }
    if (_disposed || session.disposed || session.nodeId != id) {
      return;
    }
    session.watchSub = gateway.watchEvents(nodeId: id, cursor: cursor).listen(
      (batch) {
        if (_disposed || session.disposed || session.nodeId != id) {
          return;
        }
        final fault = batch.fault;
        if (fault != null) {
          session.errorCode = fault.code;
          session.errorDetail = fault.message;
          session.pulseTimer?.cancel();
          session.syncingPulse = false;
          session.watchRefreshPending = false;
          final s = session.watchSub;
          session.watchSub = null;
          if (s != null) {
            unawaited(s.cancel());
          }
          if (_isActiveSession(session)) {
            _safeNotify();
          }
          return;
        }
        session.watchReconnectAttempts = 0;
        if (batch.events.isNotEmpty || batch.lagged) {
          final isActive = _isActiveSession(session);
          final progressOnly = !batch.lagged &&
              batch.events.every(
                (ev) => ev.kind == WatchEventKindDto.domainSyncProgress,
              );
          if (progressOnly) {
            if (!isActive) {
              return;
            }
            _triggerPulse(session);
            unawaited(_refreshSyncProgressOnly(session, id));
          } else {
            if (isActive) {
              _triggerPulse(session);
            }
            if (_batchTouchesSpaceData(batch)) {
              session.pendingSpaceNotify = true;
            }
            _scheduleWatchRefresh(session, id);
          }
        }
      },
      onError: (Object error) {
        if (_disposed || session.disposed || session.nodeId != id) {
          return;
        }
        _captureError(error, session: session);
        session.pulseTimer?.cancel();
        session.syncingPulse = false;
        session.watchRefreshPending = false;
        session.watchSub = null;
        if (_isActiveSession(session)) {
          _safeNotify();
        }
        _scheduleWatchReconnect(session, id);
      },
      onDone: () {
        if (_disposed || session.disposed || session.nodeId != id) {
          return;
        }
        session.watchSub = null;
        _scheduleWatchReconnect(session, id);
      },
      cancelOnError: true,
    );
  }

  void _scheduleWatchRefresh(AccountSession session, BigInt id) {
    if (_disposed || session.disposed) {
      return;
    }
    if (session.watchRefreshRunning) {
      session.watchRefreshPending = true;
      return;
    }
    session.watchRefreshRunning = true;
    unawaited(() async {
      try {
        do {
          session.watchRefreshPending = false;
          if (session.nodeId != id || session.disposed || _disposed) {
            break;
          }
          final beforeBadgeCount = session.pendingApproverPairingsCount;
          try {
            await _refreshSession(session, background: true);
          } catch (_) {
            // Transient mid-transfer sync states converge on subsequent events.
          }
          if (session.pendingSpaceNotify) {
            session.pendingSpaceNotify = false;
            session.spaceEventSeq++;
          }
          if (_isActiveSession(session) ||
              session.pendingApproverPairingsCount != beforeBadgeCount) {
            _safeNotify();
          }
        } while (session.watchRefreshPending &&
            session.nodeId == id &&
            !session.disposed &&
            !_disposed);
      } finally {
        session.watchRefreshRunning = false;
      }
    }());
  }

  Future<void> _runBusy(Future<void> Function() action) async {
    _busyCount++;
    _globalErrorCode = null;
    _globalErrorDetail = null;
    activeAccount?.errorCode = null;
    activeAccount?.errorDetail = null;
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

  Future<void> _runSessionBusy(
    AccountSession session,
    Future<void> Function() action,
  ) async {
    _busyCount++;
    session.errorCode = null;
    session.errorDetail = null;
    _globalErrorCode = null;
    _globalErrorDetail = null;
    _safeNotify();
    try {
      await action();
    } catch (e) {
      _captureError(e, session: session);
    } finally {
      _busyCount--;
      _safeNotify();
    }
  }

  Future<T?> _runBusyResult<T>(
    Future<T> Function() action, {
    AccountSession? session,
  }) async {
    _busyCount++;
    session?.errorCode = null;
    session?.errorDetail = null;
    _globalErrorCode = null;
    _globalErrorDetail = null;
    _safeNotify();
    try {
      return await action();
    } catch (e) {
      _captureError(e, session: session);
      return null;
    } finally {
      _busyCount--;
      _safeNotify();
    }
  }

  BigInt _requireActiveNodeId() {
    final id = activeAccount?.nodeId;
    if (id == null) {
      throw StateError('Workspace node is not open.');
    }
    return id;
  }

  Future<Uint8List> readSysAsset(String path) => gateway.readSysAsset(path: path);

  Future<LaunchedProcessDto> procSpawnDesktop(
    String spaceHex, {
    TargetKindDto? target,
    bool forceBuiltin = false,
    BigInt? nodeId,
  }) =>
      gateway.procSpawnDesktop(
        nodeId: nodeId ?? _requireActiveNodeId(),
        spaceHex: spaceHex,
        target: target ??
            (forceBuiltin
                ? TargetKindDto.spaceRescue
                : TargetKindDto.spaceGraphical),
      );

  Future<LaunchedProcessDto> procSpawnApp({
    required BigInt desktopPid,
    required String appId,
    BigInt? nodeId,
  }) =>
      gateway.procSpawnApp(
        nodeId: nodeId ?? _requireActiveNodeId(),
        desktopPid: desktopPid,
        appId: appId,
      );

  Future<List<ProcessSummaryDto>> procList(
    BigInt pid, {
    BigInt? nodeId,
  }) =>
      gateway.procList(
        nodeId: nodeId ?? _requireActiveNodeId(),
        pid: pid,
      );

  Future<List<BigInt>> procKill(BigInt pid, {BigInt? nodeId}) async {
    final resolvedNodeId = nodeId ?? _requireActiveNodeId();
    return gateway.procKill(nodeId: resolvedNodeId, pid: pid);
  }

  Future<List<VfsMountDto>> procGrantMount({
    required BigInt pid,
    required String mountPoint,
    required String spaceSubpath,
    required bool writable,
    BigInt? nodeId,
  }) =>
      gateway.procGrantMount(
        nodeId: nodeId ?? _requireActiveNodeId(),
        pid: pid,
        mountPoint: mountPoint,
        spaceSubpath: spaceSubpath,
        writable: writable,
      );

  Future<List<PackageSummaryDto>> pkgListInstalled(
    BigInt pid, {
    BigInt? nodeId,
  }) =>
      gateway.pkgListInstalled(
        nodeId: nodeId ?? _requireActiveNodeId(),
        pid: pid,
      );

  Future<List<PackageSummaryDto>> pkgListCatalog(
    BigInt pid, {
    BigInt? nodeId,
  }) =>
      gateway.pkgListCatalog(
        nodeId: nodeId ?? _requireActiveNodeId(),
        pid: pid,
      );

  Future<PackageSummaryDto> pkgInspectCatalog(
    BigInt pid,
    String appId, {
    BigInt? nodeId,
  }) =>
      gateway.pkgInspectCatalog(
        nodeId: nodeId ?? _requireActiveNodeId(),
        pid: pid,
        appId: appId,
      );

  Future<PackageInstallOutcomeDto> pkgInstallOrUpdate({
    required BigInt pid,
    required String appId,
    required List<AppMountSpecDto> approvedMounts,
    List<String> approvedCapabilities = const [],
    required int installedAtMs,
    BigInt? nodeId,
  }) async {
    final resolvedNodeId = nodeId ?? _requireActiveNodeId();
    final outcome = await gateway.pkgInstallOrUpdate(
      nodeId: resolvedNodeId,
      pid: pid,
      appId: appId,
      approvedMounts: approvedMounts,
      approvedCapabilities: approvedCapabilities,
      installedAtMs: BigInt.from(installedAtMs),
    );
    sessionForNode(resolvedNodeId)?.packagesEventSeq++;
    _safeNotify();
    return outcome;
  }

  Future<PackageUninstallOutcomeDto> pkgUninstall(
    BigInt pid,
    String appId, {
    BigInt? nodeId,
  }) async {
    final resolvedNodeId = nodeId ?? _requireActiveNodeId();
    final outcome = await gateway.pkgUninstall(
      nodeId: resolvedNodeId,
      pid: pid,
      appId: appId,
    );
    sessionForNode(resolvedNodeId)?.packagesEventSeq++;
    _safeNotify();
    return outcome;
  }

  Future<OpenResolutionDto> sysResolveOpen({
    required BigInt callerPid,
    required String path,
    required String action,
    bool forceChooser = false,
    BigInt? nodeId,
  }) =>
      gateway.sysResolveOpen(
        nodeId: nodeId ?? _requireActiveNodeId(),
        callerPid: callerPid,
        path: path,
        action: action,
        forceChooser: forceChooser,
      );

  Future<CommittedOpenDto> sysCommitOpen({
    required BigInt callerPid,
    required BigInt desktopPid,
    required String path,
    required String action,
    required String targetAppId,
    BindingScopeDto? saveBindingScope,
    BindingMatchKindDto? saveBindingMatchKind,
    BigInt? nodeId,
  }) =>
      gateway.sysCommitOpen(
        nodeId: nodeId ?? _requireActiveNodeId(),
        callerPid: callerPid,
        desktopPid: desktopPid,
        path: path,
        action: action,
        targetAppId: targetAppId,
        saveBindingScope: saveBindingScope,
        saveBindingMatchKind: saveBindingMatchKind,
      );

  Future<OpenTargetDto> sysCommitSaveAs({
    required BigInt callerPid,
    required String dirSubpath,
    required String fileName,
    required List<int> data,
    BigInt? nodeId,
  }) =>
      gateway.sysCommitSaveAs(
        nodeId: nodeId ?? _requireActiveNodeId(),
        callerPid: callerPid,
        dirSubpath: dirSubpath,
        fileName: fileName,
        data: data,
      );

  Future<List<BindingEntryDto>> bindingsList(
    BigInt pid, {
    BigInt? nodeId,
  }) =>
      gateway.bindingsList(
        nodeId: nodeId ?? _requireActiveNodeId(),
        pid: pid,
      );

  Future<void> bindingsSet({
    required BigInt pid,
    required BindingScopeDto scope,
    required BindingMatchKindDto matchKind,
    required String key,
    required String targetPackageId,
    String? targetUnitId,
    BigInt? nodeId,
  }) async {
    final resolvedNodeId = nodeId ?? _requireActiveNodeId();
    await gateway.bindingsSet(
      nodeId: resolvedNodeId,
      pid: pid,
      scope: scope,
      matchKind: matchKind,
      key: key,
      targetPackageId: targetPackageId,
      targetUnitId: targetUnitId,
    );
    sessionForNode(resolvedNodeId)?.packagesEventSeq++;
    _safeNotify();
  }

  Future<void> bindingsClear({
    required BigInt pid,
    required BindingScopeDto scope,
    required BindingMatchKindDto matchKind,
    required String key,
    BigInt? nodeId,
  }) async {
    final resolvedNodeId = nodeId ?? _requireActiveNodeId();
    await gateway.bindingsClear(
      nodeId: resolvedNodeId,
      pid: pid,
      scope: scope,
      matchKind: matchKind,
      key: key,
    );
    sessionForNode(resolvedNodeId)?.packagesEventSeq++;
    _safeNotify();
  }

  Future<VfsStatDto> vfsStat(
    BigInt pid,
    String path, {
    BigInt? nodeId,
  }) =>
      gateway.vfsStat(
        nodeId: nodeId ?? _requireActiveNodeId(),
        pid: pid,
        path: path,
      );

  Future<List<VfsDirEntryDto>> vfsReaddir(
    BigInt pid,
    String path, {
    BigInt? nodeId,
  }) =>
      gateway.vfsReaddir(
        nodeId: nodeId ?? _requireActiveNodeId(),
        pid: pid,
        path: path,
      );

  Future<Uint8List> vfsRead(
    BigInt pid,
    String path, {
    BigInt? nodeId,
  }) =>
      gateway.vfsRead(
        nodeId: nodeId ?? _requireActiveNodeId(),
        pid: pid,
        path: path,
      );

  Future<void> vfsWrite(
    BigInt pid,
    String path,
    List<int> data, {
    BigInt? nodeId,
  }) =>
      gateway.vfsWrite(
        nodeId: nodeId ?? _requireActiveNodeId(),
        pid: pid,
        path: path,
        data: data,
      );

  Future<void> vfsMkdir(
    BigInt pid,
    String path, {
    BigInt? nodeId,
  }) =>
      gateway.vfsMkdir(
        nodeId: nodeId ?? _requireActiveNodeId(),
        pid: pid,
        path: path,
      );

  Future<void> vfsRemove(
    BigInt pid,
    String path, {
    BigInt? nodeId,
  }) =>
      gateway.vfsRemove(
        nodeId: nodeId ?? _requireActiveNodeId(),
        pid: pid,
        path: path,
      );

  Future<void> vfsRename(
    BigInt pid,
    String from,
    String to, {
    BigInt? nodeId,
  }) =>
      gateway.vfsRename(
        nodeId: nodeId ?? _requireActiveNodeId(),
        pid: pid,
        from: from,
        to: to,
      );

  Future<BigInt> vfsOpen(
    BigInt pid,
    String path, {
    bool writable = false,
    BigInt? nodeId,
  }) =>
      gateway.vfsOpen(
        nodeId: nodeId ?? _requireActiveNodeId(),
        pid: pid,
        path: path,
        writable: writable,
      );

  Future<VfsReadChunkDto> vfsReadRange(
    BigInt pid,
    BigInt handleId,
    BigInt offset,
    BigInt len, {
    BigInt? nodeId,
  }) =>
      gateway.vfsReadRange(
        nodeId: nodeId ?? _requireActiveNodeId(),
        pid: pid,
        handleId: handleId,
        offset: offset,
        len: len,
      );

  Future<String?> vfsWriteCas(
    BigInt pid,
    String path,
    List<int> data, {
    String? expectedVersionHex,
    BigInt? nodeId,
  }) =>
      gateway.vfsWriteCas(
        nodeId: nodeId ?? _requireActiveNodeId(),
        pid: pid,
        path: path,
        data: data,
        expectedVersionHex: expectedVersionHex,
      );

  Future<void> vfsClose(
    BigInt pid,
    BigInt handleId, {
    BigInt? nodeId,
  }) =>
      gateway.vfsClose(
        nodeId: nodeId ?? _requireActiveNodeId(),
        pid: pid,
        handleId: handleId,
      );

  Future<List<VfsFileTipDto>> vfsReadTips(
    BigInt pid,
    String path, {
    BigInt? nodeId,
  }) =>
      gateway.vfsReadTips(
        nodeId: nodeId ?? _requireActiveNodeId(),
        pid: pid,
        path: path,
      );

  Future<String?> vfsMergeWrite(
    BigInt pid,
    String path,
    List<String> parentVersionHexes,
    List<int> data, {
    BigInt? nodeId,
  }) =>
      gateway.vfsMergeWrite(
        nodeId: nodeId ?? _requireActiveNodeId(),
        pid: pid,
        path: path,
        parentVersionHexes: parentVersionHexes,
        data: data,
      );

  Future<List<VfsMountDto>> vfsListMounts(
    BigInt pid, {
    BigInt? nodeId,
  }) =>
      gateway.vfsListMounts(
        nodeId: nodeId ?? _requireActiveNodeId(),
        pid: pid,
      );

  Future<List<FileVersionDto>> vfsFileHistory(
    BigInt pid,
    String path, {
    BigInt? nodeId,
  }) =>
      gateway.vfsFileHistory(
        nodeId: nodeId ?? _requireActiveNodeId(),
        pid: pid,
        path: path,
      );

  Future<CrdtDocStateDto> crdtOpen(
    BigInt pid,
    String path, {
    BigInt? nodeId,
  }) =>
      gateway.crdtOpen(
        nodeId: nodeId ?? _requireActiveNodeId(),
        pid: pid,
        path: path,
      );

  Future<CrdtDocStateDto> crdtApplyEdit(
    BigInt pid,
    String path,
    String editJson, {
    BigInt? nodeId,
  }) =>
      gateway.crdtApplyEdit(
        nodeId: nodeId ?? _requireActiveNodeId(),
        pid: pid,
        path: path,
        editJson: editJson,
      );

  Future<CrdtShallowExportDto> crdtExportShallowSnapshot(
    BigInt pid,
    String path,
    String destPath, {
    BigInt? nodeId,
  }) =>
      gateway.crdtExportShallowSnapshot(
        nodeId: nodeId ?? _requireActiveNodeId(),
        pid: pid,
        path: path,
        destPath: destPath,
      );

  Future<CrdtShallowExportDto> crdtExportCleanSnapshot(
    BigInt pid,
    String path,
    String destPath, {
    BigInt? nodeId,
  }) =>
      gateway.crdtExportCleanSnapshot(
        nodeId: nodeId ?? _requireActiveNodeId(),
        pid: pid,
        path: path,
        destPath: destPath,
      );

  Future<ShellExecDto> shellExec(
    BigInt pid,
    String command, {
    String? cwd,
    BigInt? nodeId,
  }) =>
      gateway.shellExec(
        nodeId: nodeId ?? _requireActiveNodeId(),
        pid: pid,
        cwd: cwd,
        command: command,
      );

  Future<ShellPtyOpenDto> shellPtyOpen(
    BigInt pid, {
    String? initialCwd,
    int rows = 24,
    int cols = 80,
    BigInt? nodeId,
  }) =>
      gateway.shellPtyOpen(
        nodeId: nodeId ?? _requireActiveNodeId(),
        pid: pid,
        initialCwd: initialCwd,
        rows: rows,
        cols: cols,
      );

  Future<ShellPtyPollDto> shellPtyWrite(
    BigInt pid,
    BigInt ptyId,
    List<int> input, {
    BigInt? nodeId,
  }) =>
      gateway.shellPtyWrite(
        nodeId: nodeId ?? _requireActiveNodeId(),
        pid: pid,
        ptyId: ptyId,
        input: input,
      );

  Future<void> shellPtyResize(
    BigInt pid,
    BigInt ptyId,
    int rows,
    int cols, {
    BigInt? nodeId,
  }) =>
      gateway.shellPtyResize(
        nodeId: nodeId ?? _requireActiveNodeId(),
        pid: pid,
        ptyId: ptyId,
        rows: rows,
        cols: cols,
      );

  Future<List<ShellCommandRecordDto>> shellPtyTranscript(
    BigInt pid,
    BigInt ptyId, {
    BigInt? nodeId,
  }) =>
      gateway.shellPtyTranscript(
        nodeId: nodeId ?? _requireActiveNodeId(),
        pid: pid,
        ptyId: ptyId,
      );

  Future<void> shellPtyClose(
    BigInt pid,
    BigInt ptyId, {
    BigInt? nodeId,
  }) =>
      gateway.shellPtyClose(
        nodeId: nodeId ?? _requireActiveNodeId(),
        pid: pid,
        ptyId: ptyId,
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

  Future<void> disposeNode() async {
    await closeAccountsWorkspace();
  }

  @override
  void dispose() {
    _disposed = true;
    for (final session in _sessions) {
      session.dispose();
    }
    _sessions.clear();
    _activeAccountId = null;
    rootModalDepth.dispose();
    unawaited(gateway.closeAccountsWorkspace(rootDir: dataDir));
    super.dispose();
  }
}
