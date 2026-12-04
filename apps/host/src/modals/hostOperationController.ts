import { HostClientError } from "../transport/types.ts";

export interface HostOperationOwner {
  nodeId: number | null;
  pid: number | null;
}

interface ActiveOperation {
  id: number;
  kind: string;
  owner: HostOperationOwner;
  cancel: () => void;
}

/**
 * Coordinates single-concurrency interactive host modals and binds each active
 * operation to its originating `(nodeId, pid)` so overlapping prompts fail closed
 * and process death or account transitions atomically cancel pending prompts.
 */
export class HostOperationController {
  private nextId = 1;
  private active: ActiveOperation | null = null;

  hasActive(): boolean {
    return this.active !== null;
  }

  getActiveOwner(): HostOperationOwner | null {
    return this.active ? { ...this.active.owner } : null;
  }

  getActiveKind(): string | null {
    return this.active ? this.active.kind : null;
  }

  runModal<T>(spec: {
    kind: string;
    owner?: HostOperationOwner;
    open: (resolve: (value: T) => void) => void;
    closeUi: () => void;
    cancelValue: T;
  }): Promise<T> {
    if (this.active !== null) {
      return Promise.reject(
        new HostClientError(
          "Conflict",
          `host modal operation already active (${this.active.kind})`,
        ),
      );
    }

    const opId = this.nextId++;
    const owner: HostOperationOwner = {
      nodeId: spec.owner?.nodeId ?? null,
      pid: spec.owner?.pid ?? null,
    };

    return new Promise<T>((resolvePromise) => {
      let settled = false;

      const finish = (value: T) => {
        if (settled) return;
        settled = true;
        if (this.active?.id === opId) {
          this.active = null;
        }
        try {
          spec.closeUi();
        } finally {
          resolvePromise(value);
        }
      };

      const cancel = () => {
        finish(spec.cancelValue);
      };

      this.active = {
        id: opId,
        kind: spec.kind,
        owner,
        cancel,
      };

      try {
        spec.open(finish);
      } catch (err) {
        if (!settled) {
          settled = true;
          if (this.active?.id === opId) {
            this.active = null;
          }
          try {
            spec.closeUi();
          } catch {
            // Best-effort UI cleanup on open error.
          }
        }
        throw err;
      }
    });
  }

  async runAsync<T>(spec: {
    kind: string;
    owner?: HostOperationOwner;
    cancelValue: T;
    task: () => Promise<T>;
  }): Promise<T> {
    if (this.active !== null) {
      throw new HostClientError(
        "Conflict",
        `host modal operation already active (${this.active.kind})`,
      );
    }

    const opId = this.nextId++;
    const owner: HostOperationOwner = {
      nodeId: spec.owner?.nodeId ?? null,
      pid: spec.owner?.pid ?? null,
    };

    let cancelled = false;
    let cancelResolve: ((val: T) => void) | null = null;
    const cancelPromise = new Promise<T>((resolve) => {
      cancelResolve = resolve;
    });

    this.active = {
      id: opId,
      kind: spec.kind,
      owner,
      cancel: () => {
        if (cancelled) return;
        cancelled = true;
        if (this.active?.id === opId) {
          this.active = null;
        }
        cancelResolve?.(spec.cancelValue);
      },
    };

    try {
      const result = await Promise.race([spec.task(), cancelPromise]);
      return cancelled ? spec.cancelValue : result;
    } finally {
      if (this.active?.id === opId) {
        this.active = null;
      }
    }
  }

  cancelForPid(nodeId: number, pid: number): boolean {
    if (!this.active) return false;
    if (this.active.owner.nodeId === nodeId && this.active.owner.pid === pid) {
      this.active.cancel();
      return true;
    }
    return false;
  }

  cancelForNode(nodeId: number): boolean {
    if (!this.active) return false;
    if (this.active.owner.nodeId === nodeId) {
      this.active.cancel();
      return true;
    }
    return false;
  }

  cancelAll(): boolean {
    if (!this.active) return false;
    this.active.cancel();
    return true;
  }
}
