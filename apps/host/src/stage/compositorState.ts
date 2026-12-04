import { HostClientError } from "../transport/types.ts";

export type ShellLayer = "bottom" | "overlay";
export type KeyboardInteractivity = "none" | "on_demand" | "exclusive";
export type OverlaySessionKind = "menu" | "drag";

export interface FocusGrant {
  id: string;
  kind: "targeted" | "wmInteractive";
  targetSurfaceId: string | null;
  issuedEpoch: number;
  expiresAtMs: number;
  consumed: boolean;
}

export interface OverlaySession {
  sessionId: string;
  kind: OverlaySessionKind;
  controlEpoch: number;
}

export interface CompositorFrameInput {
  controlEpoch: number;
  revision: number;
  viewportRevision: number;
  shellLayer: ShellLayer;
  focusPolicy: KeyboardInteractivity;
  overlaySession: { sessionId: string; kind: OverlaySessionKind; grantId?: string } | null;
  focusIntent: {
    kind?: string;
    target?: string;
    grantId?: string;
    concludingSessionId?: string;
  } | null;
  visibleSurfaceIds: Set<string>;
}

export interface CommitFrameResult {
  seatTarget: string;
  seatFocusChanged: boolean;
}

export class CompositorStateMachine {
  static readonly SEAT_WM = "wm";
  static readonly SEAT_HOST = "host";
  private static readonly GRANT_TTL_MS = 15_000;
  private static readonly MAX_TRACKED_GRANTS = 256;

  private controlEpoch = 0;
  private lastAcceptedRevision = -1;
  private viewportRevision = 1;
  private seatInteractionEpoch = 1;
  private nextGrantNum = 1;
  private seatTarget: string = CompositorStateMachine.SEAT_WM;
  private preOverlayFocusTarget: string = CompositorStateMachine.SEAT_WM;
  private overlaySession: OverlaySession | null = null;
  private hostModalActive = false;
  private readonly grants = new Map<string, FocusGrant>();
  private readonly knownSurfaces = new Set<string>([CompositorStateMachine.SEAT_WM]);
  private wmCrashTimestamps: number[] = [];

  recordWmCrash(nowMs = Date.now()): boolean {
    const windowMs = 30_000;
    this.wmCrashTimestamps = this.wmCrashTimestamps.filter((t) => nowMs - t <= windowMs);
    this.wmCrashTimestamps.push(nowMs);
    return this.wmCrashTimestamps.length >= 2;
  }

  private sweepExpiredGrants(nowMs: number): void {
    for (const [id, grant] of this.grants.entries()) {
      if (grant.expiresAtMs < nowMs) {
        this.grants.delete(id);
      }
    }
    while (this.grants.size > CompositorStateMachine.MAX_TRACKED_GRANTS) {
      const oldestKey = this.grants.keys().next().value;
      if (oldestKey === undefined) break;
      this.grants.delete(oldestKey);
    }
  }

  private validateGrant(
    grantId: string,
    expectedKind: FocusGrant["kind"],
    expectedTarget: string,
    nowMs: number,
  ): FocusGrant {
    const grant = this.grants.get(grantId);
    if (!grant) {
      throw new HostClientError("PermissionDenied", `unknown focus grant ${grantId}`);
    }
    if (grant.kind !== expectedKind || grant.targetSurfaceId !== expectedTarget) {
      throw new HostClientError(
        "PermissionDenied",
        `focus grant ${grantId} does not authorize ${expectedKind} activation for ${expectedTarget}`,
      );
    }
    if (grant.consumed) {
      throw new HostClientError("StaleFocusGrant", `focus grant ${grantId} was already consumed`);
    }
    if (grant.expiresAtMs < nowMs) {
      throw new HostClientError("StaleFocusGrant", `focus grant ${grantId} has expired`);
    }
    if (grant.issuedEpoch !== this.seatInteractionEpoch) {
      throw new HostClientError(
        "StaleFocusGrant",
        `focus grant ${grantId} epoch ${grant.issuedEpoch} does not match seat epoch ${this.seatInteractionEpoch}`,
      );
    }
    return grant;
  }

  getTrackedGrantCount(): number {
    return this.grants.size;
  }

  issueWmInteractiveGrant(nowMs = Date.now()): FocusGrant {
    this.sweepExpiredGrants(nowMs);
    const id = `fg-wm-${this.controlEpoch}-${this.nextGrantNum++}`;
    const grant: FocusGrant = {
      id,
      kind: "wmInteractive",
      targetSurfaceId: CompositorStateMachine.SEAT_WM,
      issuedEpoch: this.seatInteractionEpoch,
      expiresAtMs: nowMs + CompositorStateMachine.GRANT_TTL_MS,
      consumed: false,
    };
    this.grants.set(id, grant);
    return grant;
  }

  getControlEpoch(): number {
    return this.controlEpoch;
  }

  getViewportRevision(): number {
    return this.viewportRevision;
  }

  getSeatInteractionEpoch(): number {
    return this.seatInteractionEpoch;
  }

  getSeatTarget(): string {
    return this.seatTarget;
  }

  getOverlaySession(): OverlaySession | null {
    return this.overlaySession;
  }

  isHostModalActive(): boolean {
    return this.hostModalActive;
  }

  activateNewWm(): void {
    this.controlEpoch += 1;
    this.lastAcceptedRevision = -1;
    this.overlaySession = null;
    this.grants.clear();
    this.seatTarget = this.hostModalActive
      ? CompositorStateMachine.SEAT_HOST
      : CompositorStateMachine.SEAT_WM;
    this.preOverlayFocusTarget = CompositorStateMachine.SEAT_WM;
    this.seatInteractionEpoch += 1;
  }

  bumpViewportRevision(): void {
    this.viewportRevision += 1;
  }

  registerSurface(surfaceId: string): void {
    this.knownSurfaces.add(surfaceId);
  }

  unregisterSurface(surfaceId: string): boolean {
    this.knownSurfaces.delete(surfaceId);
    if (this.preOverlayFocusTarget === surfaceId) {
      this.preOverlayFocusTarget = CompositorStateMachine.SEAT_WM;
    }
    if (this.seatTarget === surfaceId) {
      this.seatTarget = this.hostModalActive
        ? CompositorStateMachine.SEAT_HOST
        : CompositorStateMachine.SEAT_WM;
      this.seatInteractionEpoch += 1;
      return true;
    }
    return false;
  }

  setHostModalActive(active: boolean): OverlaySession | null {
    this.hostModalActive = active;
    if (active) {
      const ended = this.overlaySession;
      this.overlaySession = null;
      this.seatTarget = CompositorStateMachine.SEAT_HOST;
      this.seatInteractionEpoch += 1;
      return ended;
    }
    if (this.seatTarget === CompositorStateMachine.SEAT_HOST) {
      this.seatTarget = this.knownSurfaces.has(this.preOverlayFocusTarget)
        ? this.preOverlayFocusTarget
        : CompositorStateMachine.SEAT_WM;
      this.seatInteractionEpoch += 1;
    }
    return null;
  }

  observeExternalFocus(surfaceId: string): boolean {
    if (this.hostModalActive || !this.knownSurfaces.has(surfaceId)) {
      return false;
    }
    if (this.seatTarget === surfaceId) return false;
    this.seatTarget = surfaceId;
    if (!this.overlaySession) {
      this.preOverlayFocusTarget = surfaceId;
    }
    this.seatInteractionEpoch += 1;
    return true;
  }

  issueTargetedGrant(surfaceId: string, nowMs = Date.now()): FocusGrant {
    this.sweepExpiredGrants(nowMs);
    const id = `fg-${this.controlEpoch}-${this.nextGrantNum++}`;
    const grant: FocusGrant = {
      id,
      kind: "targeted",
      targetSurfaceId: surfaceId,
      issuedEpoch: this.seatInteractionEpoch,
      expiresAtMs: nowMs + CompositorStateMachine.GRANT_TTL_MS,
      consumed: false,
    };
    this.grants.set(id, grant);
    return grant;
  }

  commitFrame(input: CompositorFrameInput, nowMs = Date.now()): CommitFrameResult {
    if (input.controlEpoch !== this.controlEpoch) {
      throw new HostClientError(
        "InvalidInput",
        `stale controlEpoch ${input.controlEpoch} (expected ${this.controlEpoch})`,
      );
    }
    if (input.revision <= this.lastAcceptedRevision) {
      throw new HostClientError(
        "InvalidInput",
        `stale revision ${input.revision} (last ${this.lastAcceptedRevision})`,
      );
    }
    if (input.shellLayer === "bottom" && input.focusPolicy === "exclusive") {
      throw new HostClientError("InvalidInput", "bottom shellLayer cannot use exclusive focus");
    }
    if (input.shellLayer === "bottom" && input.overlaySession !== null) {
      throw new HostClientError("InvalidInput", "bottom shellLayer cannot include an overlaySession");
    }

    const prevSeat = this.seatTarget;
    let nextSeat = this.seatTarget;
    let nextPreOverlay = this.preOverlayFocusTarget;
    let nextOverlaySession: OverlaySession | null = this.overlaySession;
    let grantToConsume: FocusGrant | null = null;

    if (input.shellLayer === "overlay") {
      if (
        !input.overlaySession ||
        typeof input.overlaySession.sessionId !== "string" ||
        !input.overlaySession.sessionId.trim() ||
        (input.overlaySession.kind !== "menu" && input.overlaySession.kind !== "drag")
      ) {
        throw new HostClientError(
          "InvalidInput",
          "overlay shellLayer requires a valid overlaySession",
        );
      }
      if (this.hostModalActive) {
        throw new HostClientError(
          "PermissionDenied",
          "cannot enter overlay while a host modal is active",
        );
      }
      if (this.overlaySession !== null) {
        if (
          input.overlaySession.sessionId !== this.overlaySession.sessionId ||
          input.overlaySession.kind !== this.overlaySession.kind
        ) {
          throw new HostClientError(
            "PermissionDenied",
            "overlay sessionId and kind are locked while an overlay session is active",
          );
        }
      } else {
        const rawOverlayGrantId =
          typeof input.overlaySession.grantId === "string" ? input.overlaySession.grantId.trim() : "";
        const fallbackIntentGrantId =
          input.focusIntent &&
          input.focusIntent.kind === "activate" &&
          input.focusIntent.target === CompositorStateMachine.SEAT_WM &&
          typeof input.focusIntent.grantId === "string"
            ? input.focusIntent.grantId.trim()
            : "";
        const overlayGrantId = rawOverlayGrantId || fallbackIntentGrantId;
        if (overlayGrantId) {
          grantToConsume = this.validateGrant(
            overlayGrantId,
            "wmInteractive",
            CompositorStateMachine.SEAT_WM,
            nowMs,
          );
        } else if (this.seatTarget !== CompositorStateMachine.SEAT_WM) {
          throw new HostClientError(
            "PermissionDenied",
            "entering overlay while another surface owns seat focus requires a valid wmInteractive focus grant",
          );
        }
        nextPreOverlay =
          this.seatTarget === CompositorStateMachine.SEAT_HOST
            ? CompositorStateMachine.SEAT_WM
            : this.seatTarget;
        nextOverlaySession = {
          sessionId: input.overlaySession.sessionId,
          kind: input.overlaySession.kind,
          controlEpoch: this.controlEpoch,
        };
      }
      nextSeat = CompositorStateMachine.SEAT_WM;
    } else {
      const wasOverlay = this.overlaySession !== null;
      nextOverlaySession = null;
      const intent = input.focusIntent;

      if (intent && intent.kind === "activate") {
        if (this.hostModalActive) {
          throw new HostClientError(
            "PermissionDenied",
            "cannot activate a surface while a host modal is active",
          );
        }
        const target = typeof intent.target === "string" ? intent.target : "";
        if (!target) {
          throw new HostClientError("InvalidInput", "activate focusIntent requires a target");
        }
        const grantId = typeof intent.grantId === "string" ? intent.grantId.trim() : "";
        if (target === CompositorStateMachine.SEAT_WM) {
          if (grantId) {
            grantToConsume = this.validateGrant(
              grantId,
              "wmInteractive",
              CompositorStateMachine.SEAT_WM,
              nowMs,
            );
          } else if (this.seatTarget !== CompositorStateMachine.SEAT_WM) {
            throw new HostClientError(
              "PermissionDenied",
              "activating workbench while another surface owns seat focus requires a wmInteractive focus grant",
            );
          }
          nextSeat = CompositorStateMachine.SEAT_WM;
          nextPreOverlay = CompositorStateMachine.SEAT_WM;
        } else {
          if (!this.knownSurfaces.has(target) || !input.visibleSurfaceIds.has(target)) {
            throw new HostClientError(
              "InvalidInput",
              `cannot activate hidden or unknown surface ${target}`,
            );
          }
          if (grantId) {
            grantToConsume = this.validateGrant(grantId, "targeted", target, nowMs);
          } else if (this.seatTarget !== CompositorStateMachine.SEAT_WM) {
            throw new HostClientError(
              "PermissionDenied",
              `activating surface ${target} without a targeted focus grant is denied`,
            );
          }
          nextSeat = target;
          nextPreOverlay = target;
        }
      } else if (wasOverlay && !this.hostModalActive) {
        const canRestore =
          this.preOverlayFocusTarget === CompositorStateMachine.SEAT_WM ||
          (this.knownSurfaces.has(this.preOverlayFocusTarget) &&
            input.visibleSurfaceIds.has(this.preOverlayFocusTarget));
        nextSeat = canRestore ? this.preOverlayFocusTarget : CompositorStateMachine.SEAT_WM;
        if (!canRestore) {
          nextPreOverlay = CompositorStateMachine.SEAT_WM;
        }
      } else if (
        !this.hostModalActive &&
        nextSeat !== CompositorStateMachine.SEAT_WM &&
        nextSeat !== CompositorStateMachine.SEAT_HOST &&
        !input.visibleSurfaceIds.has(nextSeat)
      ) {
        nextSeat = CompositorStateMachine.SEAT_WM;
        if (nextPreOverlay === prevSeat) {
          nextPreOverlay = CompositorStateMachine.SEAT_WM;
        }
      }
    }

    if (grantToConsume) {
      grantToConsume.consumed = true;
    }
    this.overlaySession = nextOverlaySession;
    this.seatTarget = nextSeat;
    this.preOverlayFocusTarget = nextPreOverlay;
    this.lastAcceptedRevision = input.revision;
    const seatFocusChanged = this.seatTarget !== prevSeat;
    if (seatFocusChanged) {
      this.seatInteractionEpoch += 1;
    }
    this.sweepExpiredGrants(nowMs);
    return { seatTarget: this.seatTarget, seatFocusChanged };
  }
}
