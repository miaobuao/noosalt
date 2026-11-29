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

List<GrantableRoleDto> invitableRolesForRole(MemberRoleDto? role) {
  return switch (role) {
    MemberRoleDto.owner => const [
      GrantableRoleDto.manager,
      GrantableRoleDto.editor,
      GrantableRoleDto.viewer,
    ],
    MemberRoleDto.manager => const [
      GrantableRoleDto.editor,
      GrantableRoleDto.viewer,
    ],
    MemberRoleDto.editor || MemberRoleDto.viewer || null => const [],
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
    uiScaleMode: ClientUiScaleModeDto.auto,
    uiScalePct: 100,
    surfacePrefs: <String, String>{},
  );
  final Map<String, HostAssetInfoDto> _hostAssets = <String, HostAssetInfoDto>{};
  int _prefsEpoch = 0;
  Future<void> _prefsWriteQueue = Future<void>.value();

  bool initializing = true;
  ClientErrorDto? _globalError;

  int _busyCount = 0;
  bool _disposed = false;
  final Map<BigInt, Set<void Function(ServiceEventDto)>>
      _serviceEventListeners = <BigInt, Set<void Function(ServiceEventDto)>>{};
  final Map<BigInt, Set<void Function(ServiceBusDirectiveDto)>>
      _serviceDirectiveListeners =
      <BigInt, Set<void Function(ServiceBusDirectiveDto)>>{};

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

  ClientUiScaleModeDto get uiScaleMode => _preferences.uiScaleMode;

  int get uiScalePct => _preferences.uiScalePct;

  Map<String, String> get surfacePrefs =>
      Map<String, String>.unmodifiable(_preferences.surfacePrefs);

  Map<String, HostAssetInfoDto> get hostAssets =>
      Map<String, HostAssetInfoDto>.unmodifiable(_hostAssets);

  HostAssetInfoDto? cachedHostAsset(String slot) => _hostAssets[slot];

  void updateCachedHostAsset(String slot, HostAssetInfoDto? info) {
    final prev = _hostAssets[slot];
    if (info == prev) return;
    if (info == null) {
      _hostAssets.remove(slot);
    } else {
      _hostAssets[info.slot] = info;
    }
    _safeNotify();
  }

  void notifySpaceMutated({BigInt? nodeId}) {
    final targetNodeId = nodeId ?? this.nodeId;
    if (targetNodeId == null) return;
    final session = sessionForNode(targetNodeId);
    if (session != null) {
      session.spaceEventSeq++;
      _safeNotify();
    }
  }

  void notifyPackagesMutated({BigInt? nodeId}) {
    final targetNodeId = nodeId ?? this.nodeId;
    if (targetNodeId == null) return;
    final session = sessionForNode(targetNodeId);
    if (session != null) {
      session.packagesEventSeq++;
      _safeNotify();
    }
  }

  SafeRasterImageDto? get activeSelfAvatar {
    final acct = activeAccount;
    if (acct == null ||
        acct.status?.identityState != NodeIdentityStateDto.unlocked) {
      return null;
    }
    return acct.selfAvatar;
  }

  void clearActiveSelfAvatar() {
    final acct = activeAccount;
    if (acct != null && acct.selfAvatar != null) {
      acct.selfAvatar = null;
      _safeNotify();
    }
  }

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

  ClientErrorDto? get activeError =>
      activeAccount?.openError ?? activeAccount?.error ?? _globalError;

  bool get hasError => activeError != null;

  ClientErrorCodeDto? get errorCode => activeError?.code;

  String? get errorDetail => activeError?.message;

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

  int get pendingPairingsCount =>
      activeAccount?.pendingApproverPairingsCount ?? 0;

  WorkspaceRoutePath get currentRoutePath => const WorkspaceRootRoute();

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

  VoidCallback addServiceDirectiveListener(
    BigInt nodeId,
    void Function(ServiceBusDirectiveDto) listener,
  ) {
    final listeners = _serviceDirectiveListeners.putIfAbsent(
      nodeId,
      () => <void Function(ServiceBusDirectiveDto)>{},
    );
    listeners.add(listener);
    return () {
      final current = _serviceDirectiveListeners[nodeId];
      current?.remove(listener);
      if (current != null && current.isEmpty) {
        _serviceDirectiveListeners.remove(nodeId);
      }
    };
  }

  void clearError() {
    final session = activeAccount;
    final hadSessionErr = session?.error != null;
    final hadGlobalErr = _globalError != null;
    if (hadSessionErr || hadGlobalErr) {
      session?.error = null;
      _globalError = null;
      _safeNotify();
    }
  }

  ClientErrorDto _toClientError(Object error) {
    if (error is ClientErrorDto) {
      return error;
    }
    return ClientErrorDto(
      code: ClientErrorCodeDto.internal,
      message: error.toString(),
    );
  }

  void _captureError(Object error, {AccountSession? session}) {
    final clientError = _toClientError(error);
    if (session != null) {
      session.error = clientError;
    } else {
      _globalError = clientError;
    }
  }

  Future<void> _applyResolvedRoute(
    AccountSession session,
    WorkspaceRoutePath route,
  );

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
    if (nextStatus.identityState == NodeIdentityStateDto.unlocked &&
        nextStatus.userHex != null &&
        nextStatus.deviceHex != null) {
      session.identity = AccountIdentityDto(
        userHex: nextStatus.userHex!,
        deviceHex: nextStatus.deviceHex!,
      );
    }
    if (nextStatus.identityState != NodeIdentityStateDto.unlocked ||
        nextStatus.userHex == null) {
      session.enrolleePairing = await gateway.enrolleePairingStatus(nodeId: id);
      session.spaces = const [];
      session.pendingInvitations = const [];
      session.domainSyncProgress = const {};
      session.pendingAutoSelectDomainHex = null;
      session.selectedSpace = null;
      session.selfAvatar = null;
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

    if (session.label == null) {
      try {
        final profile = await gateway.getSelfProfile(nodeId: id);
        final syncedName = profile.defaultDisplayName?.trim();
        if (syncedName != null &&
            syncedName.isNotEmpty &&
            !_disposed &&
            !session.disposed &&
            session.nodeId == id &&
            session.label == null) {
          final normalized = await gateway.renameAccount(
            rootDir: dataDir,
            accountId: session.accountId,
            label: syncedName,
          );
          session.label = normalized;
        }
      } catch (_) {
        // Personal Space may not have synced member profile yet.
      }
    }

    try {
      final avatar = await gateway.getSelfAvatarBytes(nodeId: id);
      if (!_disposed && !session.disposed && session.nodeId == id) {
        session.selfAvatar = avatar;
      }
    } catch (_) {
      // Personal Space avatar is optional or may still be syncing.
    }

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

  Future<void> _attachSessionWatch(
    AccountSession session, {
    int reconnectAttempts = 0,
  }) async {
    final id = session.nodeId;
    if (id == null || _disposed || session.disposed) {
      return;
    }
    session.cancelWatchLink();
    final cursor = await gateway.latestCursor(nodeId: id);
    if (_disposed || session.disposed || session.nodeId != id) {
      return;
    }
    await _startWatchFromCursor(
      session,
      id,
      cursor,
      reconnectAttempts: reconnectAttempts,
    );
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

  bool _eventsTouchSpaceData(bool lagged, List<WatchEventDto> events) {
    if (lagged) return true;
    for (final ev in events) {
      if (ev.kind == WatchEventKindDto.spaceChanged ||
          ev.kind == WatchEventKindDto.resourceUpdated ||
          ev.kind == WatchEventKindDto.domainConverged ||
          ev.kind == WatchEventKindDto.invitationUpdated) {
        return true;
      }
    }
    return false;
  }

  void _scheduleWatchReconnect(AccountSession session, BigInt id) {
    if (_disposed || session.disposed || session.nodeId != id) {
      return;
    }
    if (session.watchLink is WatchReconnecting) {
      return;
    }
    final attempt = session.currentReconnectAttempts;
    final nextAttempts = attempt + 1;
    final shift = attempt > 6 ? 6 : attempt;
    final baseMs = watchReconnectBaseDelay.inMilliseconds;
    final rawMs = baseMs * (1 << shift);
    final delayMs = rawMs > 30000 ? 30000 : rawMs;
    session.cancelWatchLink();
    final timer = Timer(Duration(milliseconds: delayMs), () {
      if (_disposed || session.disposed || session.nodeId != id) {
        return;
      }
      session.watchLink = const WatchIdle();
      unawaited(() async {
        try {
          await _attachSessionWatch(session, reconnectAttempts: nextAttempts);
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
    session.watchLink = WatchReconnecting(
      timer,
      reconnectAttempts: nextAttempts,
    );
  }

  Future<void> _startWatchFromCursor(
    AccountSession session,
    BigInt id,
    BigInt cursor, {
    int reconnectAttempts = 0,
  }) async {
    if (_disposed || session.disposed || session.nodeId != id) {
      return;
    }
    final prevLink = session.watchLink;
    session.watchLink = const WatchIdle();
    switch (prevLink) {
      case WatchIdle():
        break;
      case WatchConnected(:final subscription):
        await subscription.cancel();
      case WatchReconnecting(:final timer):
        timer.cancel();
    }
    if (_disposed || session.disposed || session.nodeId != id) {
      return;
    }
    late final StreamSubscription<WatchBatchDto> sub;
    sub = gateway.watchEvents(nodeId: id, cursor: cursor).listen(
      (batch) {
        if (_disposed || session.disposed || session.nodeId != id) {
          return;
        }
        final fault = batch.fault;
        if (fault != null) {
          session.error = fault;
          session.pulseTimer?.cancel();
          session.syncingPulse = false;
          session.watchRefreshPending = false;
          session.cancelWatchLink();
          if (_isActiveSession(session)) {
            _safeNotify();
          }
          return;
        }
        if (session.watchLink case WatchConnected(
          :final subscription,
          :final reconnectAttempts,
        ) when identical(subscription, sub) && reconnectAttempts != 0) {
          session.watchLink = WatchConnected(subscription, reconnectAttempts: 0);
        }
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
        if (batch.serviceDirectives.isNotEmpty) {
          final listeners = _serviceDirectiveListeners[id];
          if (listeners != null && listeners.isNotEmpty) {
            for (final dir in batch.serviceDirectives) {
              for (final listener
                  in List<void Function(ServiceBusDirectiveDto)>.of(
                    listeners,
                  )) {
                listener(dir);
              }
            }
          }
        }
        final nonEphemeralEvents = batch.events;
        if (nonEphemeralEvents.isNotEmpty || batch.lagged) {
          final isActive = _isActiveSession(session);
          if (isActive) {
            _triggerPulse(session);
          }
          if (_eventsTouchSpaceData(batch.lagged, nonEphemeralEvents)) {
            session.pendingSpaceNotify = true;
          }
          _scheduleWatchRefresh(session, id);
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
        if (_isActiveSession(session)) {
          _safeNotify();
        }
        _scheduleWatchReconnect(session, id);
      },
      onDone: () {
        if (_disposed || session.disposed || session.nodeId != id) {
          return;
        }
        _scheduleWatchReconnect(session, id);
      },
      cancelOnError: true,
    );
    session.watchLink = WatchConnected(
      sub,
      reconnectAttempts: reconnectAttempts,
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
    _globalError = null;
    activeAccount?.error = null;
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
    session.error = null;
    _globalError = null;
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
    session?.error = null;
    _globalError = null;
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
