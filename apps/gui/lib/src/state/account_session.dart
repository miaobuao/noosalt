import 'dart:async';

import '../rust/api/dto.dart';
import '../ui/navigation/workspace_route.dart';

class AccountSession {
  final String accountId;
  String? label;
  String? userHex;
  String? deviceHex;
  final BigInt createdAtMs;

  BigInt? nodeId;
  ClientErrorCodeDto? openErrorCode;
  String? openError;

  NodeStatusDto? status;
  List<SpaceSummaryDto> spaces = const [];
  String? selectedSpaceHex;
  List<ApproverPairingDto> pairings = const [];
  List<DeviceInfoDto> devices = const [];
  EnrolleePairingDto? enrolleePairing;
  List<PendingInvitationDto> pendingInvitations = const [];
  Map<String, DomainSyncProgressDto> domainSyncProgress = const {};
  SpaceSummaryDto? selectedSpace;
  ClientErrorCodeDto? errorCode;
  String? errorDetail;

  bool syncingPulse = false;
  bool desktopAutoSelectedOnce = false;
  int spaceEventSeq = 0;
  int packagesEventSeq = 0;
  bool watchRefreshRunning = false;
  bool watchRefreshPending = false;
  bool pendingSpaceNotify = false;
  WorkspaceRoutePath? pendingRoute;
  String? pendingAutoSelectDomainHex;

  StreamSubscription<WatchBatchDto>? watchSub;
  Timer? watchReconnectTimer;
  int watchReconnectAttempts = 0;
  Timer? pulseTimer;
  bool disposed = false;

  AccountSession({
    required this.accountId,
    this.label,
    this.userHex,
    this.deviceHex,
    required this.createdAtMs,
    this.nodeId,
    this.openErrorCode,
    this.openError,
  });

  factory AccountSession.fromDto(AccountSessionDto dto) {
    return AccountSession(
      accountId: dto.accountId,
      label: dto.label,
      userHex: dto.userHex,
      deviceHex: dto.deviceHex,
      createdAtMs: dto.createdAtMs,
      nodeId: dto.nodeId,
      openErrorCode: dto.openErrorCode,
      openError: dto.openError,
    );
  }

  String? get effectiveUserHex => status?.userHex ?? userHex;

  String? get effectiveDeviceHex => status?.deviceHex ?? deviceHex;

  bool get isInitialized => effectiveUserHex != null;

  bool get hasOpenError =>
      nodeId == null && (openErrorCode != null || openError != null);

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
      .where(
        (p) =>
            p.phase == ApproverPairingPhaseDto.challenged ||
            p.phase == ApproverPairingPhaseDto.verified,
      )
      .length;

  SpaceSummaryDto? get effectiveSelectedSpace {
    if (selectedSpace == null) {
      return null;
    }
    for (final space in spaces) {
      if (space.spaceHex == selectedSpace!.spaceHex) {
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
          d.isManagementHost &&
          !d.isRetired,
    );
  }

  bool get isSoleActiveDevice {
    final active = devices.where((d) => !d.isRetired).toList();
    if (active.length != 1) {
      return false;
    }
    final devHex = effectiveDeviceHex;
    return active.first.isLocal ||
        (devHex != null && active.first.deviceHex == devHex);
  }

  void mergeDto(AccountSessionDto dto, {bool preserveExistingOpenError = false}) {
    label = dto.label;
    if (dto.userHex != null) {
      userHex = dto.userHex;
    }
    if (dto.deviceHex != null) {
      deviceHex = dto.deviceHex;
    }
    if (dto.nodeId != null) {
      nodeId = dto.nodeId;
      openErrorCode = null;
      openError = null;
    } else if (dto.openErrorCode != null || dto.openError != null) {
      nodeId = null;
      openErrorCode = dto.openErrorCode;
      openError = dto.openError;
    } else if (!preserveExistingOpenError) {
      nodeId = null;
      openErrorCode = null;
      openError = null;
    }
  }

  void cancelTimersAndWatch() {
    watchRefreshPending = false;
    watchReconnectTimer?.cancel();
    watchReconnectTimer = null;
    watchReconnectAttempts = 0;
    pulseTimer?.cancel();
    pulseTimer = null;
    syncingPulse = false;
    unawaited(watchSub?.cancel());
    watchSub = null;
  }

  void dispose() {
    disposed = true;
    unawaited(watchSub?.cancel());
    watchSub = null;
    cancelTimersAndWatch();
  }
}
