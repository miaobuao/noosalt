import 'dart:async';

import '../rust/api/dto.dart';
import '../ui/navigation/workspace_route.dart';

sealed class AccountNodePhase {
  const AccountNodePhase();
}

final class AccountNodeClosed extends AccountNodePhase {
  const AccountNodeClosed();
}

final class AccountNodeOpen extends AccountNodePhase {
  final BigInt nodeId;

  const AccountNodeOpen(this.nodeId);
}

final class AccountNodeOpenFailed extends AccountNodePhase {
  final ClientErrorDto error;

  const AccountNodeOpenFailed(this.error);
}

sealed class WatchLinkState {
  const WatchLinkState();
}

final class WatchIdle extends WatchLinkState {
  const WatchIdle();
}

final class WatchConnected extends WatchLinkState {
  final StreamSubscription<WatchBatchDto> subscription;
  final int reconnectAttempts;

  const WatchConnected(this.subscription, {this.reconnectAttempts = 0});
}

final class WatchReconnecting extends WatchLinkState {
  final Timer timer;
  final int reconnectAttempts;

  const WatchReconnecting(this.timer, {required this.reconnectAttempts});
}

class AccountSession {
  final String accountId;
  String? label;
  AccountIdentityDto? identity;
  final BigInt createdAtMs;

  AccountNodePhase nodePhase;

  NodeStatusDto? status;
  List<SpaceSummaryDto> spaces = const [];
  List<ApproverPairingDto> pairings = const [];
  List<DeviceInfoDto> devices = const [];
  EnrolleePairingDto? enrolleePairing;
  List<PendingInvitationDto> pendingInvitations = const [];
  Map<String, DomainSyncProgressDto> domainSyncProgress = const {};
  SpaceSummaryDto? selectedSpace;
  SafeRasterImageDto? selfAvatar;
  ClientErrorDto? error;

  bool syncingPulse = false;
  bool desktopAutoSelectedOnce = false;
  int spaceEventSeq = 0;
  int packagesEventSeq = 0;
  bool watchRefreshRunning = false;
  bool watchRefreshPending = false;
  bool pendingSpaceNotify = false;
  WorkspaceRoutePath? pendingRoute;
  String? pendingAutoSelectDomainHex;

  WatchLinkState watchLink = const WatchIdle();
  Timer? pulseTimer;
  bool disposed = false;

  AccountSession({
    required this.accountId,
    this.label,
    this.identity,
    required this.createdAtMs,
    required this.nodePhase,
  });

  static AccountNodePhase _phaseFromDto(AccountSessionDto dto) =>
      switch (dto.nodeState) {
        AccountNodeStateKindDto.open =>
          dto.nodeId != null
              ? AccountNodeOpen(dto.nodeId!)
              : const AccountNodeClosed(),
        AccountNodeStateKindDto.failed => AccountNodeOpenFailed(
          dto.openError ??
              const ClientErrorDto(
                code: ClientErrorCodeDto.internal,
                message: 'failed to open account',
              ),
        ),
        AccountNodeStateKindDto.closed => const AccountNodeClosed(),
      };

  factory AccountSession.fromDto(AccountSessionDto dto) {
    return AccountSession(
      accountId: dto.accountId,
      label: dto.label,
      identity: dto.identity,
      createdAtMs: dto.createdAtMs,
      nodePhase: _phaseFromDto(dto),
    );
  }

  BigInt? get nodeId => switch (nodePhase) {
    AccountNodeOpen(:final nodeId) => nodeId,
    AccountNodeClosed() || AccountNodeOpenFailed() => null,
  };

  ClientErrorDto? get openError => switch (nodePhase) {
    AccountNodeOpenFailed(:final error) => error,
    AccountNodeClosed() || AccountNodeOpen() => null,
  };

  bool get hasOpenError => nodePhase is AccountNodeOpenFailed;

  String? get effectiveUserHex => status?.userHex ?? identity?.userHex;

  String? get effectiveDeviceHex => status?.deviceHex ?? identity?.deviceHex;

  bool get isInitialized => effectiveUserHex != null;

  bool get isEnrolleePairingActive =>
      enrolleePairing != null &&
      enrolleePairing!.phase != EnrolleePairingPhaseDto.rejected;

  bool get isBlankUnused =>
      !isInitialized &&
      !isEnrolleePairingActive &&
      !hasOpenError &&
      pendingInvitations.isEmpty &&
      spaces.isEmpty;

  int get pendingApproverPairingsCount => pairings
      .where((p) => p.phase == ApproverPairingPhaseDto.verified)
      .length;

  SpaceSummaryDto? get effectiveSelectedSpace {
    final current = selectedSpace;
    if (current == null) {
      return null;
    }
    for (final space in spaces) {
      if (space.spaceHex == current.spaceHex) {
        return space;
      }
    }
    return null;
  }

  bool get isManagementHost {
    final devHex = effectiveDeviceHex;
    return devices.any(
      (d) =>
          (d.isLocal || (devHex != null && d.deviceHex == devHex)) &&
          d.status == DeviceStatusDto.managementHost,
    );
  }

  bool get isSoleActiveDevice {
    final active = devices
        .where((d) => d.status != DeviceStatusDto.retired)
        .toList();
    if (active.length != 1) {
      return false;
    }
    final devHex = effectiveDeviceHex;
    return active.first.isLocal ||
        (devHex != null && active.first.deviceHex == devHex);
  }

  void mergeDto(AccountSessionDto dto, {bool preserveExistingOpenError = false}) {
    label = dto.label;
    if (dto.identity != null) {
      identity = dto.identity;
    }
    final nextPhase = _phaseFromDto(dto);
    if (nextPhase is AccountNodeClosed &&
        preserveExistingOpenError &&
        nodePhase is AccountNodeOpenFailed) {
      return;
    }
    nodePhase = nextPhase;
  }

  int get currentReconnectAttempts => switch (watchLink) {
    WatchIdle() => 0,
    WatchConnected(:final reconnectAttempts) => reconnectAttempts,
    WatchReconnecting(:final reconnectAttempts) => reconnectAttempts,
  };

  void cancelWatchLink() {
    final prev = watchLink;
    watchLink = const WatchIdle();
    switch (prev) {
      case WatchIdle():
        break;
      case WatchConnected(:final subscription):
        unawaited(subscription.cancel());
      case WatchReconnecting(:final timer):
        timer.cancel();
    }
  }

  void cancelTimersAndWatch() {
    watchRefreshPending = false;
    cancelWatchLink();
    pulseTimer?.cancel();
    pulseTimer = null;
    syncingPulse = false;
  }

  void dispose() {
    disposed = true;
    selfAvatar = null;
    cancelTimersAndWatch();
  }
}
