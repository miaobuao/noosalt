import {
  HostClientError,
  type LaunchedProcessInfo,
  type NativeSpawnedWorker,
} from "../transport/types.ts";

export type WorkerMountSpec =
  | { mode: "web"; process: LaunchedProcessInfo }
  | { mode: "tauri"; nativeWorker: NativeSpawnedWorker };

export const MAX_WORKERS_PER_DOMAIN = 2;
export const MAX_WORKERS_GLOBAL = 4;
export const SERVICE_WORKER_IDLE_TIMEOUT_MS = 300_000;
export const ONESHOT_WORKER_MAX_LIFETIME_MS = 120_000;
export const WORKER_READY_TIMEOUT_MS = 5_000;
const IDLE_SWEEP_INTERVAL_MS = 15_000;

export type WorkerUnitKind = "service" | "oneshot";

interface PoolSlot {
  pid: number;
  domainKey: string;
  kind: WorkerUnitKind;
  lastActivityAt: number;
  inFlightCalls: number;
  ready: boolean;
  readyTimer: number | null;
  lifetimeTimer: number | null;
}

export interface WorkerPoolCallbacks {
  mountWorker: (spec: WorkerMountSpec) => Promise<void>;
  unmountWorker: (pid: number, reason: string) => Promise<void>;
  killProcess: (pid: number) => Promise<void>;
}

export class WorkerPoolRuntime {
  private readonly slots = new Map<number, PoolSlot>();
  private readonly sweepTimer: number;
  private disposed = false;

  constructor(private readonly callbacks: WorkerPoolCallbacks) {
    this.sweepTimer = window.setInterval(() => {
      void this.sweepIdleWorkers();
    }, IDLE_SWEEP_INTERVAL_MS);
  }

  hasWorker(pid: number): boolean {
    return this.slots.has(pid);
  }

  activePids(): number[] {
    return Array.from(this.slots.keys());
  }

  async spawnWorker(
    spec: WorkerMountSpec,
    domainKey: string,
    kind: WorkerUnitKind,
  ): Promise<void> {
    if (this.disposed) {
      throw new HostClientError("Cancelled", "worker pool disposed");
    }
    const pid = spec.mode === "tauri" ? spec.nativeWorker.process.pid : spec.process.pid;
    if (this.slots.has(pid)) {
      return;
    }

    await this.ensureCapacity(domainKey);

    const slot: PoolSlot = {
      pid,
      domainKey,
      kind,
      lastActivityAt: Date.now(),
      inFlightCalls: 0,
      ready: false,
      readyTimer: null,
      lifetimeTimer: null,
    };

    slot.readyTimer = window.setTimeout(() => {
      if (!this.disposed && !slot.ready && this.slots.has(slot.pid)) {
        void this.terminateWorker(slot.pid, "ready_timeout");
      }
    }, WORKER_READY_TIMEOUT_MS);

    if (kind === "oneshot") {
      slot.lifetimeTimer = window.setTimeout(() => {
        if (!this.disposed && this.slots.has(slot.pid)) {
          void this.terminateWorker(slot.pid, "oneshot_lifetime_exceeded");
        }
      }, ONESHOT_WORKER_MAX_LIFETIME_MS);
    }

    this.slots.set(pid, slot);
    try {
      await this.callbacks.mountWorker(spec);
    } catch (err) {
      this.clearSlotTimers(slot);
      this.slots.delete(pid);
      throw err;
    }
  }

  markReady(pid: number): void {
    const slot = this.slots.get(pid);
    if (!slot) return;
    slot.ready = true;
    slot.lastActivityAt = Date.now();
    if (slot.readyTimer !== null) {
      clearTimeout(slot.readyTimer);
      slot.readyTimer = null;
    }
  }

  beginCall(pid: number): void {
    const slot = this.slots.get(pid);
    if (!slot) return;
    slot.inFlightCalls += 1;
    slot.lastActivityAt = Date.now();
  }

  endCall(pid: number): void {
    const slot = this.slots.get(pid);
    if (!slot) return;
    slot.inFlightCalls = Math.max(0, slot.inFlightCalls - 1);
    slot.lastActivityAt = Date.now();
  }

  async terminateWorker(pid: number, reason: string): Promise<void> {
    const slot = this.slots.get(pid);
    if (slot) {
      this.clearSlotTimers(slot);
      this.slots.delete(pid);
    }
    await this.callbacks.unmountWorker(pid, reason).catch(() => {});
    await this.callbacks.killProcess(pid).catch(() => {});
  }

  async dispose(): Promise<void> {
    if (this.disposed) return;
    this.disposed = true;
    clearInterval(this.sweepTimer);
    const pids = Array.from(this.slots.keys());
    for (const pid of pids) {
      const slot = this.slots.get(pid);
      if (slot) this.clearSlotTimers(slot);
      this.slots.delete(pid);
      await this.callbacks.unmountWorker(pid, "pool_disposed").catch(() => {});
    }
  }

  private clearSlotTimers(slot: PoolSlot): void {
    if (slot.readyTimer !== null) {
      clearTimeout(slot.readyTimer);
      slot.readyTimer = null;
    }
    if (slot.lifetimeTimer !== null) {
      clearTimeout(slot.lifetimeTimer);
      slot.lifetimeTimer = null;
    }
  }

  private async ensureCapacity(domainKey: string): Promise<void> {
    const domainSlots = Array.from(this.slots.values()).filter((s) => s.domainKey === domainKey);
    if (domainSlots.length >= MAX_WORKERS_PER_DOMAIN) {
      const victim = domainSlots
        .filter((s) => s.inFlightCalls === 0)
        .sort((a, b) => a.lastActivityAt - b.lastActivityAt)[0];
      if (!victim) {
        throw new HostClientError(
          "ResourceExhausted",
          `domain worker limit (${MAX_WORKERS_PER_DOMAIN}) reached with all workers busy`,
        );
      }
      await this.terminateWorker(victim.pid, "domain_lru_eviction");
    }

    if (this.slots.size >= MAX_WORKERS_GLOBAL) {
      const victim = Array.from(this.slots.values())
        .filter((s) => s.inFlightCalls === 0)
        .sort((a, b) => a.lastActivityAt - b.lastActivityAt)[0];
      if (!victim) {
        throw new HostClientError(
          "ResourceExhausted",
          `global worker limit (${MAX_WORKERS_GLOBAL}) reached with all workers busy`,
        );
      }
      await this.terminateWorker(victim.pid, "global_lru_eviction");
    }
  }

  private async sweepIdleWorkers(): Promise<void> {
    if (this.disposed) return;
    const now = Date.now();
    for (const slot of Array.from(this.slots.values())) {
      if (
        slot.kind === "service" &&
        slot.inFlightCalls === 0 &&
        now - slot.lastActivityAt >= SERVICE_WORKER_IDLE_TIMEOUT_MS
      ) {
        await this.terminateWorker(slot.pid, "idle_timeout");
      }
    }
  }
}
