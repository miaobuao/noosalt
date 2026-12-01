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

  issueWmInteractiveGrant(nowMs = Date.now()): FocusGrant {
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

    const prevSeat = this.seatTarget;

    if (input.shellLayer === "overlay") {
      if (!this.overlaySession) {
        this.preOverlayFocusTarget =
          this.seatTarget === CompositorStateMachine.SEAT_HOST
            ? CompositorStateMachine.SEAT_WM
            : this.seatTarget;
      }
      if (input.overlaySession) {
        this.overlaySession = {
          sessionId: input.overlaySession.sessionId,
          kind: input.overlaySession.kind,
          controlEpoch: this.controlEpoch,
        };
      }
      if (!this.hostModalActive) {
        this.seatTarget = CompositorStateMachine.SEAT_WM;
      }
    } else {
      const wasOverlay = this.overlaySession !== null;
      this.overlaySession = null;
      const intent = input.focusIntent;
      if (!this.hostModalActive && intent && intent.kind === "activate" && intent.target) {
        const target = intent.target;
        if (target === CompositorStateMachine.SEAT_WM) {
          this.seatTarget = CompositorStateMachine.SEAT_WM;
          this.preOverlayFocusTarget = CompositorStateMachine.SEAT_WM;
        } else if (input.visibleSurfaceIds.has(target)) {
          if (intent.grantId) {
            const grant = this.grants.get(intent.grantId);
            if (grant && !grant.consumed && grant.expiresAtMs >= nowMs) {
              grant.consumed = true;
            }
          }
          this.seatTarget = target;
          this.preOverlayFocusTarget = target;
        }
      } else if (wasOverlay && !this.hostModalActive) {
        this.seatTarget = this.knownSurfaces.has(this.preOverlayFocusTarget)
          ? this.preOverlayFocusTarget
          : CompositorStateMachine.SEAT_WM;
      }
    }

    this.lastAcceptedRevision = input.revision;
    const seatFocusChanged = this.seatTarget !== prevSeat;
    if (seatFocusChanged) {
      this.seatInteractionEpoch += 1;
    }
    return { seatTarget: this.seatTarget, seatFocusChanged };
  }
}
