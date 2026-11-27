/// Pure Wayland-inspired compositor control-plane state machine.
///
/// Enforces:
/// - Single active DE `controlEpoch` + monotonic `revision` + `viewportRevision` matching.
/// - External `Seat` focus observation (`activeTarget` + `seatInteractionEpoch`).
/// - Two classes of `FocusGrant` (`targeted` / `workbenchInteractive`) verified at consumption
///   time against `issuedEpoch == seatInteractionEpoch` (returning `StaleFocusGrant` on benign races).
/// - Strict `Dormant`/`Resuming` `focusEligible` delayed activation (secondary panes never steal focus).
/// - Atomic `commitFrame` forbidding `bottom + exclusive` and locking `overlay -> overlay` `sessionId/kind`.
/// - Deterministic `overlaySession` external termination & active `overlay -> bottom` focus recovery
///   (`preOverlayFocusTarget`, `host_modal` locks `"host"`, `lock`/account switch clears pending targets).
/// - Instance close `pendingDeadFocusRecovery` without interrupting active overlays.
/// - Two-level vertical back arbitration (`focusedApp -> workbench -> OS`).
/// - 30-second DE crash-loop circuit breaker (`>= 2` abnormal exits -> `SessionRescue`).
library;

enum SurfaceRole {
  toplevel,
  layer,
}

enum KeyboardInteractivity {
  none,
  onDemand,
  exclusive,
}

enum ShellLayer {
  bottom,
  overlay,
}

enum OverlaySessionKind {
  menu,
  drag,
}

enum OverlayEndReason {
  hostModal,
  lock,
  blur,
  escape,
  cancelled,
}

enum FocusGrantKind {
  targeted,
  workbenchInteractive,
}

enum SurfaceLifecycleState {
  running,
  suspending,
  dormant,
  resuming,
}

class CompositorRect {
  final double x;
  final double y;
  final double width;
  final double height;

  const CompositorRect({
    required this.x,
    required this.y,
    required this.width,
    required this.height,
  });
}

class CompositorSurfacePlacement {
  final String surfaceId;
  final CompositorRect rect;
  final bool visible;
  final CompositorRect? clipRect;

  const CompositorSurfacePlacement({
    required this.surfaceId,
    required this.rect,
    required this.visible,
    this.clipRect,
  });
}

sealed class FocusProposal {
  const FocusProposal();
}

final class PreserveFocusProposal extends FocusProposal {
  const PreserveFocusProposal();
}

final class WorkbenchChromeFocusProposal extends FocusProposal {
  final String? grantId;
  const WorkbenchChromeFocusProposal({this.grantId});
}

final class WorkbenchOverlayFocusProposal extends FocusProposal {
  const WorkbenchOverlayFocusProposal();
}

final class ActivateSurfaceProposal extends FocusProposal {
  final String targetSurfaceId;
  final String? grantId;
  final String? concludingSessionId;

  const ActivateSurfaceProposal({
    required this.targetSurfaceId,
    this.grantId,
    this.concludingSessionId,
  });
}

class OverlaySessionSpec {
  final String sessionId;
  final OverlaySessionKind kind;
  final String? grantId;

  const OverlaySessionSpec({
    required this.sessionId,
    required this.kind,
    this.grantId,
  });
}

class CompositorFrame {
  final int revision;
  final int viewportRevision;
  final List<CompositorSurfacePlacement> surfaces;
  final String? activeToplevel;
  final FocusProposal keyboardTarget;
  final ShellLayer shellLayer;
  final KeyboardInteractivity? shellKeyboard;
  final OverlaySessionSpec? overlaySession;

  const CompositorFrame({
    required this.revision,
    required this.viewportRevision,
    required this.surfaces,
    required this.activeToplevel,
    required this.keyboardTarget,
    required this.shellLayer,
    this.shellKeyboard,
    this.overlaySession,
  });
}

enum CommitFrameErrorCode {
  staleControlEpoch,
  staleRevision,
  staleViewportRevision,
  invalidShellKeyboard,
  invalidOverlaySession,
  unauthorizedFocusProposal,
  staleFocusGrant,
  targetNotVisible,
}

class CommitFrameException implements Exception {
  final CommitFrameErrorCode code;
  final String message;

  const CommitFrameException(this.code, this.message);

  @override
  String toString() => 'CommitFrameException($code: $message)';
}

class FocusGrantRecord {
  final String id;
  final FocusGrantKind kind;
  final String? targetSurfaceId;
  final int issuedEpoch;
  final int expiresAtMs;
  bool consumed = false;

  FocusGrantRecord({
    required this.id,
    required this.kind,
    this.targetSurfaceId,
    required this.issuedEpoch,
    required this.expiresAtMs,
  });
}

class ActiveOverlaySession {
  final String sessionId;
  final OverlaySessionKind kind;
  final int controlEpoch;

  const ActiveOverlaySession({
    required this.sessionId,
    required this.kind,
    required this.controlEpoch,
  });
}

class PendingDeadFocusRecovery {
  final String closedSurfaceId;
  final int epoch;

  const PendingDeadFocusRecovery({
    required this.closedSurfaceId,
    required this.epoch,
  });
}

class CommitFrameOutcome {
  final String seatTarget;
  final bool seatFocusChanged;
  final List<String> surfacesHidden;
  final List<({String surfaceId, bool focusEligible, int? seatEpoch})>
      dormantResumesRequested;
  final String? concludedDragSessionId;

  const CommitFrameOutcome({
    required this.seatTarget,
    required this.seatFocusChanged,
    required this.surfacesHidden,
    required this.dormantResumesRequested,
    this.concludedDragSessionId,
  });
}

class OverlayEndedOutcome {
  final String sessionId;
  final OverlayEndReason reason;
  final String seatTarget;
  final bool applyDomFocus;

  const OverlayEndedOutcome({
    required this.sessionId,
    required this.reason,
    required this.seatTarget,
    required this.applyDomFocus,
  });
}

enum BackDispatchTarget {
  focusedApp,
  workbench,
  systemOs,
}

class CompositorStateMachine {
  static const String seatWorkbench = 'workbench';
  static const String seatHost = 'host';
  static const int defaultGrantTtlMs = 15000;
  static const int crashLoopWindowMs = 30000;
  static const int crashLoopThreshold = 2;

  int _controlEpoch = 0;
  int _lastAcceptedRevision = -1;
  int _viewportRevision = 1;
  int _seatInteractionEpoch = 1;
  int _nextGrantNum = 1;

  String _seatTarget = seatWorkbench;
  ShellLayer _shellLayer = ShellLayer.bottom;
  ActiveOverlaySession? _overlaySession;
  String? _preOverlayFocusTarget;
  String? _postHostModalRestoreTarget;
  bool _hostModalActive = false;
  PendingDeadFocusRecovery? _pendingDeadFocusRecovery;

  final Map<String, FocusGrantRecord> _grants = {};
  final Map<String, SurfaceLifecycleState> _surfaceStates = {};
  final Map<String, bool> _surfaceVisible = {};
  final Map<String, bool> _appCanGoBack = {};
  bool _workbenchCanHandleBack = false;
  final List<int> _deCrashTimestampsMs = [];

  int get controlEpoch => _controlEpoch;
  int get viewportRevision => _viewportRevision;
  int get seatInteractionEpoch => _seatInteractionEpoch;
  String get seatTarget => _seatTarget;
  ShellLayer get shellLayer => _shellLayer;
  ActiveOverlaySession? get overlaySession => _overlaySession;
  String? get preOverlayFocusTarget => _preOverlayFocusTarget;
  PendingDeadFocusRecovery? get pendingDeadFocusRecovery =>
      _pendingDeadFocusRecovery;
  bool get hostModalActive => _hostModalActive;

  /// Advances DE control epoch atomically, clearing active overlay sessions and revision counter.
  int activateNewWorkbench() {
    _controlEpoch += 1;
    _lastAcceptedRevision = -1;
    _overlaySession = null;
    _shellLayer = ShellLayer.bottom;
    _workbenchCanHandleBack = false;
    _bumpSeatEpoch();
    return _controlEpoch;
  }

  /// Records an abnormal DE exit and returns `true` when the 30s crash-loop breaker trips (>= 2).
  bool recordWorkbenchCrash(int nowMs) {
    _deCrashTimestampsMs.removeWhere((t) => nowMs - t > crashLoopWindowMs);
    _deCrashTimestampsMs.add(nowMs);
    return _deCrashTimestampsMs.length >= crashLoopThreshold;
  }

  void clearCrashHistory() {
    _deCrashTimestampsMs.clear();
  }

  int bumpViewportRevision() {
    _viewportRevision += 1;
    return _viewportRevision;
  }

  void registerSurface(
    String surfaceId, {
    SurfaceLifecycleState state = SurfaceLifecycleState.running,
  }) {
    _surfaceStates[surfaceId] = state;
    _surfaceVisible.putIfAbsent(surfaceId, () => false);
  }

  void updateSurfaceState(String surfaceId, SurfaceLifecycleState state) {
    _surfaceStates[surfaceId] = state;
  }

  /// Handles `InstanceClosed(closedSurfaceId)` without disrupting an active overlay's focus.
  ({bool clearedDomFocus, String? newSeatTarget}) onInstanceClosed(
    String closedSurfaceId,
  ) {
    _surfaceStates.remove(closedSurfaceId);
    _surfaceVisible.remove(closedSurfaceId);
    _appCanGoBack.remove(closedSurfaceId);

    if (_seatTarget == closedSurfaceId) {
      _pendingDeadFocusRecovery = PendingDeadFocusRecovery(
        closedSurfaceId: closedSurfaceId,
        epoch: _seatInteractionEpoch,
      );
      _seatTarget = seatWorkbench;
      return (clearedDomFocus: true, newSeatTarget: seatWorkbench);
    }

    if (_overlaySession != null && _preOverlayFocusTarget == closedSurfaceId) {
      // Do NOT interrupt the active overlay's DOM focus; record dead recovery for overlay close.
      _pendingDeadFocusRecovery = PendingDeadFocusRecovery(
        closedSurfaceId: closedSurfaceId,
        epoch: _seatInteractionEpoch,
      );
      return (clearedDomFocus: false, newSeatTarget: null);
    }

    if (_postHostModalRestoreTarget == closedSurfaceId) {
      _postHostModalRestoreTarget = seatWorkbench;
    }

    return (clearedDomFocus: false, newSeatTarget: null);
  }

  /// External Stage `document.activeElement` observation (e.g. clicking another iframe or workbench Chrome).
  bool observeExternalFocus(String target) {
    if (_hostModalActive && target != seatHost) {
      return false;
    }
    if (_overlaySession != null && target != seatWorkbench) {
      return false;
    }
    if (target != seatWorkbench &&
        target != seatHost &&
        (_surfaceVisible[target] != true ||
            _surfaceStates[target] != SurfaceLifecycleState.running)) {
      return false;
    }
    if (_seatTarget == target) return false;
    _seatTarget = target;
    _bumpSeatEpoch();
    return true;
  }

  /// Foreground focus gate for interactive `HostOperation`s (`intent.open`, `wm.launch`, host modals).
  bool canInitiateHostOperation(String surfaceOrWorkbench) {
    if (_hostModalActive) return false;
    if (surfaceOrWorkbench == seatWorkbench) {
      return _seatTarget == seatWorkbench;
    }
    return _seatTarget == surfaceOrWorkbench &&
        _surfaceVisible[surfaceOrWorkbench] == true &&
        _surfaceStates[surfaceOrWorkbench] == SurfaceLifecycleState.running;
  }

  FocusGrantRecord issueTargetedGrant(
    String targetSurfaceId, {
    required int nowMs,
    int ttlMs = defaultGrantTtlMs,
  }) {
    final rec = FocusGrantRecord(
      id: 'fg-${_nextGrantNum++}',
      kind: FocusGrantKind.targeted,
      targetSurfaceId: targetSurfaceId,
      issuedEpoch: _seatInteractionEpoch,
      expiresAtMs: nowMs + ttlMs,
    );
    _grants[rec.id] = rec;
    return rec;
  }

  FocusGrantRecord issueWorkbenchInteractiveGrant({
    required int nowMs,
    int ttlMs = defaultGrantTtlMs,
  }) {
    _bumpSeatEpoch();
    final rec = FocusGrantRecord(
      id: 'fg-${_nextGrantNum++}',
      kind: FocusGrantKind.workbenchInteractive,
      issuedEpoch: _seatInteractionEpoch,
      expiresAtMs: nowMs + ttlMs,
    );
    _grants[rec.id] = rec;
    return rec;
  }

  /// Validates a `FocusGrantId` against `currentSeatInteractionEpoch` without mutating state.
  FocusGrantRecord _validateGrant(
    String grantId, {
    required int nowMs,
    required FocusGrantKind? requiredKind,
    String? expectedTargetSurfaceId,
  }) {
    final rec = _grants[grantId];
    if (rec == null || rec.consumed || nowMs > rec.expiresAtMs) {
      throw const CommitFrameException(
        CommitFrameErrorCode.staleFocusGrant,
        'Focus grant is missing, consumed, or expired',
      );
    }
    if (requiredKind != null && rec.kind != requiredKind) {
      throw const CommitFrameException(
        CommitFrameErrorCode.unauthorizedFocusProposal,
        'Focus grant kind does not match proposal',
      );
    }
    if (rec.kind == FocusGrantKind.targeted &&
        expectedTargetSurfaceId != null &&
        rec.targetSurfaceId != expectedTargetSurfaceId) {
      throw const CommitFrameException(
        CommitFrameErrorCode.unauthorizedFocusProposal,
        'Targeted focus grant bound to a different surface',
      );
    }
    if (rec.issuedEpoch != _seatInteractionEpoch) {
      throw const CommitFrameException(
        CommitFrameErrorCode.staleFocusGrant,
        'Seat interaction epoch advanced before grant consumption',
      );
    }
    return rec;
  }

  /// Atomically validates and commits a compositor control frame.
  CommitFrameOutcome commitFrame({
    required int controlEpoch,
    required CompositorFrame frame,
    required int nowMs,
  }) {
    if (controlEpoch != _controlEpoch) {
      throw const CommitFrameException(
        CommitFrameErrorCode.staleControlEpoch,
        'Frame belongs to a superseded controlEpoch',
      );
    }
    if (frame.revision <= _lastAcceptedRevision) {
      throw const CommitFrameException(
        CommitFrameErrorCode.staleRevision,
        'Frame revision must strictly increase within controlEpoch',
      );
    }
    if (frame.viewportRevision != _viewportRevision) {
      throw const CommitFrameException(
        CommitFrameErrorCode.staleViewportRevision,
        'Frame is based on a stale viewportRevision',
      );
    }

    // Hard ban: shellLayer="bottom" MUST NEVER claim shellKeyboard="exclusive".
    final effectiveKeyboard = frame.shellKeyboard ??
        (frame.shellLayer == ShellLayer.overlay
            ? KeyboardInteractivity.exclusive
            : KeyboardInteractivity.onDemand);
    if (frame.shellLayer == ShellLayer.bottom &&
        effectiveKeyboard == KeyboardInteractivity.exclusive) {
      throw const CommitFrameException(
        CommitFrameErrorCode.invalidShellKeyboard,
        'shellLayer=bottom cannot request exclusive keyboard interactivity',
      );
    }

    // Validate overlaySession transitions before mutating state!
    final wasOverlay = _shellLayer == ShellLayer.overlay;
    final wantsOverlay = frame.shellLayer == ShellLayer.overlay;
    if (_hostModalActive &&
        (wantsOverlay || frame.keyboardTarget is! PreserveFocusProposal)) {
      throw const CommitFrameException(
        CommitFrameErrorCode.unauthorizedFocusProposal,
        'Host modal holds exclusive focus; cannot open overlay or change focus',
      );
    }

    String? concludedDragId;
    final grantsToConsume = <FocusGrantRecord>[];

    if (wantsOverlay) {
      final spec = frame.overlaySession;
      if (spec == null || spec.sessionId.trim().isEmpty) {
        throw const CommitFrameException(
          CommitFrameErrorCode.invalidOverlaySession,
          'shellLayer=overlay requires a non-empty overlaySession',
        );
      }
      if (wasOverlay) {
        final cur = _overlaySession;
        if (cur == null ||
            cur.sessionId != spec.sessionId ||
            cur.kind != spec.kind) {
          throw const CommitFrameException(
            CommitFrameErrorCode.invalidOverlaySession,
            'overlay -> overlay frames must keep sessionId and kind immutable',
          );
        }
      } else {
        // bottom -> overlay requires Seat already on workbench OR valid WorkbenchInteractive grant.
        if (_seatTarget != seatWorkbench) {
          if (spec.grantId == null) {
            throw const CommitFrameException(
              CommitFrameErrorCode.unauthorizedFocusProposal,
              'bottom -> overlay requires workbench Seat focus or WorkbenchInteractive grant',
            );
          }
          grantsToConsume.add(
            _validateGrant(
              spec.grantId!,
              nowMs: nowMs,
              requiredKind: FocusGrantKind.workbenchInteractive,
            ),
          );
        }
      }
    }

    final placementById = <String, CompositorSurfacePlacement>{
      for (final p in frame.surfaces) p.surfaceId: p,
    };

    // Validate keyboardTarget proposal BEFORE mutating anything!
    String nextSeatTarget = _seatTarget;
    var bumpEpoch = false;
    String? authorizedDormantTarget;

    switch (frame.keyboardTarget) {
      case WorkbenchOverlayFocusProposal():
        if (!wantsOverlay) {
          throw const CommitFrameException(
            CommitFrameErrorCode.invalidOverlaySession,
            'workbench overlay focus requires shellLayer=overlay',
          );
        }
        nextSeatTarget = seatWorkbench;
        if (_seatTarget != seatWorkbench) bumpEpoch = true;

      case WorkbenchChromeFocusProposal(:final grantId):
        if (_seatTarget != seatWorkbench) {
          if (grantId == null) {
            throw const CommitFrameException(
              CommitFrameErrorCode.unauthorizedFocusProposal,
              'Focusing workbench chrome from another surface requires a grant',
            );
          }
          grantsToConsume.add(
            _validateGrant(
              grantId,
              nowMs: nowMs,
              requiredKind: FocusGrantKind.workbenchInteractive,
            ),
          );
          nextSeatTarget = seatWorkbench;
          bumpEpoch = true;
        }

      case ActivateSurfaceProposal(
          :final targetSurfaceId,
          :final grantId,
          :final concludingSessionId,
        ):
        final placement = placementById[targetSurfaceId];
        if (placement == null || !placement.visible) {
          throw const CommitFrameException(
            CommitFrameErrorCode.targetNotVisible,
            'Cannot activate a surface that is not visible in this frame',
          );
        }
        final isConcludingDrag = wasOverlay &&
            !wantsOverlay &&
            _overlaySession?.kind == OverlaySessionKind.drag &&
            concludingSessionId != null &&
            concludingSessionId == _overlaySession?.sessionId;

        if (!isConcludingDrag && _seatTarget != seatWorkbench) {
          if (grantId == null) {
            throw const CommitFrameException(
              CommitFrameErrorCode.unauthorizedFocusProposal,
              'Activating another surface requires FocusGrant, workbench focus, or drag conclusion',
            );
          }
          final rec = _grants[grantId];
          if (rec == null) {
            throw const CommitFrameException(
              CommitFrameErrorCode.staleFocusGrant,
              'Unknown focus grant',
            );
          }
          if (rec.kind == FocusGrantKind.targeted) {
            grantsToConsume.add(
              _validateGrant(
                grantId,
                nowMs: nowMs,
                requiredKind: FocusGrantKind.targeted,
                expectedTargetSurfaceId: targetSurfaceId,
              ),
            );
          } else {
            grantsToConsume.add(
              _validateGrant(
                grantId,
                nowMs: nowMs,
                requiredKind: FocusGrantKind.workbenchInteractive,
              ),
            );
          }
        }
        if (isConcludingDrag) {
          concludedDragId = concludingSessionId;
        }
        final targetState =
            _surfaceStates[targetSurfaceId] ?? SurfaceLifecycleState.running;
        if (targetState == SurfaceLifecycleState.dormant ||
            targetState == SurfaceLifecycleState.resuming) {
          // Delayed activation: temporarily park Seat on workbench & mark ONLY targetSurfaceId focusEligible!
          authorizedDormantTarget = targetSurfaceId;
          nextSeatTarget = seatWorkbench;
          bumpEpoch = true;
        } else {
          nextSeatTarget = targetSurfaceId;
          if (_seatTarget != targetSurfaceId) bumpEpoch = true;
        }

      case PreserveFocusProposal():
        if (wasOverlay && !wantsOverlay) {
          // Active DE overlay -> bottom close: deterministic recovery from preOverlayFocusTarget!
          final pre = _preOverlayFocusTarget;
          final dead = _pendingDeadFocusRecovery;
          if (pre == seatWorkbench) {
            nextSeatTarget = seatWorkbench;
          } else if (pre != null &&
              _isRunningAndVisible(pre, placementById)) {
            nextSeatTarget = pre;
          } else if (dead != null &&
              dead.closedSurfaceId == pre &&
              dead.epoch == _seatInteractionEpoch) {
            final candidate = frame.activeToplevel;
            if (candidate != null &&
                _isRunningAndVisible(candidate, placementById)) {
              nextSeatTarget = candidate;
            } else {
              nextSeatTarget = seatWorkbench;
            }
            _pendingDeadFocusRecovery = null;
          } else {
            // Live preOverlayFocusTarget was hidden without authorization -> safe fallback ONLY to workbench!
            nextSeatTarget = seatWorkbench;
          }
          if (nextSeatTarget != _seatTarget) bumpEpoch = true;
        } else if (_pendingDeadFocusRecovery != null &&
            _pendingDeadFocusRecovery!.epoch == _seatInteractionEpoch &&
            !placementById.containsKey(
              _pendingDeadFocusRecovery!.closedSurfaceId,
            )) {
          final candidate = frame.activeToplevel;
          if (candidate != null &&
              _isRunningAndVisible(candidate, placementById)) {
            nextSeatTarget = candidate;
          } else {
            nextSeatTarget = seatWorkbench;
          }
          _pendingDeadFocusRecovery = null;
          if (nextSeatTarget != _seatTarget) bumpEpoch = true;
        } else if (_seatTarget != seatWorkbench && _seatTarget != seatHost) {
          final curPlacement = placementById[_seatTarget];
          if (curPlacement == null || !curPlacement.visible) {
            // Unilateral hide of live focused surface -> blur & safe fallback to workbench ONLY!
            nextSeatTarget = seatWorkbench;
            bumpEpoch = true;
          }
        }
    }

    // --- Commit point (all validations passed; consume grants atomically!) ---
    for (final rec in grantsToConsume) {
      rec.consumed = true;
    }
    final overlayGrantConsumed = grantsToConsume.isNotEmpty;
    _lastAcceptedRevision = frame.revision;
    if (!wasOverlay && wantsOverlay) {
      _preOverlayFocusTarget = _seatTarget;
      _overlaySession = ActiveOverlaySession(
        sessionId: frame.overlaySession!.sessionId,
        kind: frame.overlaySession!.kind,
        controlEpoch: _controlEpoch,
      );
      _shellLayer = ShellLayer.overlay;
      if (!overlayGrantConsumed) bumpEpoch = true;
    } else if (wasOverlay && !wantsOverlay) {
      _overlaySession = null;
      _preOverlayFocusTarget = null;
      _shellLayer = ShellLayer.bottom;
      bumpEpoch = true;
    }

    // Track hidden surfaces & dormant surfaces flipping visible -> strict focusEligible scoping!
    final hidden = <String>[];
    final dormantResumes =
        <({String surfaceId, bool focusEligible, int? seatEpoch})>[];
    final prevVisible = Map<String, bool>.from(_surfaceVisible);
    _surfaceVisible.clear();
    for (final p in frame.surfaces) {
      _surfaceVisible[p.surfaceId] = p.visible;
      if (!p.visible) {
        hidden.add(p.surfaceId);
      } else {
        final st = _surfaceStates[p.surfaceId];
        if (st == SurfaceLifecycleState.dormant ||
            st == SurfaceLifecycleState.resuming) {
          final isAuthorizedTarget = p.surfaceId == authorizedDormantTarget;
          dormantResumes.add((
            surfaceId: p.surfaceId,
            focusEligible: isAuthorizedTarget,
            seatEpoch: isAuthorizedTarget
                ? (_seatInteractionEpoch + (bumpEpoch ? 1 : 0))
                : null,
          ));
        }
      }
    }
    for (final prev in prevVisible.entries) {
      if (prev.value && _surfaceVisible[prev.key] != true) {
        if (!hidden.contains(prev.key)) hidden.add(prev.key);
      }
    }

    final seatChanged = nextSeatTarget != _seatTarget;
    _seatTarget = nextSeatTarget;
    if (bumpEpoch) {
      _bumpSeatEpoch();
    }

    return CommitFrameOutcome(
      seatTarget: _seatTarget,
      seatFocusChanged: seatChanged,
      surfacesHidden: hidden,
      dormantResumesRequested: dormantResumes,
      concludedDragSessionId: concludedDragId,
    );
  }

  /// Externally terminates an active `overlaySession` (Escape, host modal, OS blur, lock/account switch).
  OverlayEndedOutcome? terminateOverlayExternally(OverlayEndReason reason) {
    final active = _overlaySession;
    final prevPre = _preOverlayFocusTarget;
    _overlaySession = null;
    _preOverlayFocusTarget = null;
    _shellLayer = ShellLayer.bottom;

    if (reason == OverlayEndReason.lock) {
      _hostModalActive = false;
      _postHostModalRestoreTarget = null;
      _pendingDeadFocusRecovery = null;
      _seatTarget = seatHost;
      _bumpSeatEpoch();
      if (active == null) return null;
      return OverlayEndedOutcome(
        sessionId: active.sessionId,
        reason: reason,
        seatTarget: seatHost,
        applyDomFocus: false,
      );
    }

    if (reason == OverlayEndReason.hostModal) {
      _hostModalActive = true;
      _postHostModalRestoreTarget = prevPre ?? _seatTarget;
      _seatTarget = seatHost;
      _bumpSeatEpoch();
      if (active == null) return null;
      return OverlayEndedOutcome(
        sessionId: active.sessionId,
        reason: reason,
        seatTarget: seatHost,
        applyDomFocus: false,
      );
    }

    if (active == null) return null;

    final restored = (prevPre != null && _isCurrentlyRunningAndVisible(prevPre))
        ? prevPre
        : seatWorkbench;
    _seatTarget = restored;
    _bumpSeatEpoch();
    return OverlayEndedOutcome(
      sessionId: active.sessionId,
      reason: reason,
      seatTarget: restored,
      applyDomFocus: reason != OverlayEndReason.blur,
    );
  }

  /// Enters a trusted host modal (even when no overlaySession was active), locking Seat to `"host"`.
  void enterHostModal() {
    if (_overlaySession != null) {
      terminateOverlayExternally(OverlayEndReason.hostModal);
      return;
    }
    _hostModalActive = true;
    _postHostModalRestoreTarget = _seatTarget;
    _seatTarget = seatHost;
    _bumpSeatEpoch();
  }

  /// Exits a trusted host modal, safely restoring prior live visible focus (or `"workbench"`).
  String exitHostModal() {
    _hostModalActive = false;
    final candidate = _postHostModalRestoreTarget;
    _postHostModalRestoreTarget = null;
    if (candidate != null &&
        candidate != seatHost &&
        (candidate == seatWorkbench || _isCurrentlyRunningAndVisible(candidate))) {
      _seatTarget = candidate;
    } else {
      _seatTarget = seatWorkbench;
    }
    _bumpSeatEpoch();
    return _seatTarget;
  }

  /// Clears all pending focus recovery targets on lock or account switch.
  OverlayEndedOutcome? onLockOrAccountSwitch() {
    final ended = terminateOverlayExternally(OverlayEndReason.lock);
    _grants.clear();
    return ended;
  }

  void setAppCanGoBack(String surfaceId, bool canGoBack) {
    _appCanGoBack[surfaceId] = canGoBack;
  }

  void setWorkbenchCanHandleBack(bool canHandle) {
    _workbenchCanHandleBack = canHandle;
  }

  bool get effectiveCanInterceptBack {
    if (_hostModalActive) return true;
    if (_overlaySession != null) return true;
    if (_seatTarget != seatWorkbench &&
        _seatTarget != seatHost &&
        _appCanGoBack[_seatTarget] == true) {
      return true;
    }
    return _workbenchCanHandleBack;
  }

  /// Two-level vertical back arbitration: Focused App -> Session Workbench -> OS.
  BackDispatchTarget arbitrateSystemBack() {
    if (_seatTarget != seatWorkbench &&
        _seatTarget != seatHost &&
        _appCanGoBack[_seatTarget] == true) {
      return BackDispatchTarget.focusedApp;
    }
    if (_workbenchCanHandleBack) {
      return BackDispatchTarget.workbench;
    }
    return BackDispatchTarget.systemOs;
  }

  bool _isRunningAndVisible(
    String surfaceId,
    Map<String, CompositorSurfacePlacement> placements,
  ) {
    final p = placements[surfaceId];
    return p != null &&
        p.visible &&
        _surfaceStates[surfaceId] == SurfaceLifecycleState.running;
  }

  bool _isCurrentlyRunningAndVisible(String surfaceId) {
    return _surfaceVisible[surfaceId] == true &&
        _surfaceStates[surfaceId] == SurfaceLifecycleState.running;
  }

  void _bumpSeatEpoch() {
    _seatInteractionEpoch += 1;
  }
}
