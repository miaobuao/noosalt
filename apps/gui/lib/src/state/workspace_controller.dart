import 'dart:async';
import 'dart:typed_data';

import 'package:flutter/material.dart';

import '../bridge/gateway.dart';
import '../rust/api/dto.dart';
import '../ui/navigation/workspace_route.dart';
import 'account_session.dart';

part 'workspace_controller_accounts.dart';
part 'workspace_controller_spaces.dart';
part 'workspace_controller_files.dart';
part 'workspace_controller_members.dart';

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

abstract class _WorkspaceControllerBase extends ChangeNotifier {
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
  final Map<BigInt, Set<void Function(ServiceEventDto)>>
      _serviceEventListeners = <BigInt, Set<void Function(ServiceEventDto)>>{};

  _WorkspaceControllerBase({
    required this.gateway,
    required this.dataDir,
    this.keyFile,
    this.bindAddr,
    this.noRelay = false,
    this.localeOverride,
    this.watchReconnectBaseDelay = const Duration(milliseconds: 500),
  });

  List<AccountSession> get accounts =>
      List<AccountSession>.unmodifiable(_sessions);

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

  VoidCallback addServiceEventListener(
    BigInt nodeId,
    void Function(ServiceEventDto) listener,
  ) {
    final listeners = _serviceEventListeners.putIfAbsent(
      nodeId,
      () => <void Function(ServiceEventDto)>{},
    );
    listeners.add(listener);
    return () {
      final current = _serviceEventListeners[nodeId];
      current?.remove(listener);
      if (current != null && current.isEmpty) {
        _serviceEventListeners.remove(nodeId);
      }
    };
  }

  void clearError() {
    final session = activeAccount;
    final hadSessionErr = session != null &&
        (session.errorCode != null || session.errorDetail != null);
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

  Future<void> _applyResolvedRoute(
    AccountSession session,
    WorkspaceRoutePath route,
  );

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

  bool _eventsTouchSpaceData(bool lagged, List<WatchEventDto> events) {
    if (lagged) return true;
    for (final ev in events) {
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
        if (batch.serviceEvents.isNotEmpty) {
          final listeners = _serviceEventListeners[id];
          if (listeners != null && listeners.isNotEmpty) {
            for (final ev in batch.serviceEvents) {
              for (final listener in List<void Function(ServiceEventDto)>.of(
                listeners,
              )) {
                listener(ev);
              }
            }
          }
        }
        final nonEphemeralEvents = batch.events
            .where((ev) => ev.kind != WatchEventKindDto.memberChannelMessage)
            .toList(growable: false);
        if (nonEphemeralEvents.isNotEmpty || batch.lagged) {
          final isActive = _isActiveSession(session);
          final progressOnly = !batch.lagged &&
              nonEphemeralEvents.every(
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
            if (_eventsTouchSpaceData(batch.lagged, nonEphemeralEvents)) {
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

  @override
  void dispose() {
    _disposed = true;
    _serviceEventListeners.clear();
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

class WorkspaceController extends _WorkspaceControllerBase
    with
        _WorkspaceControllerAccounts,
        _WorkspaceControllerSpaces,
        _WorkspaceControllerFiles,
        _WorkspaceControllerMembers {
  WorkspaceController({
    required super.gateway,
    required super.dataDir,
    super.keyFile,
    super.bindAddr,
    super.noRelay,
    super.localeOverride,
    super.watchReconnectBaseDelay,
  });
}
