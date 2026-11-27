import type { SpaceKernelApi } from "./types.ts";

export interface JsonPrefsStoreOptions<T> {
  path: string;
  defaultValue: () => T;
  normalize: (raw: unknown) => T;
  delayMs?: number;
}

export interface JsonPrefsStore<T> {
  load: (api: SpaceKernelApi) => Promise<T>;
  scheduleSave: (api: SpaceKernelApi, next: T) => void;
  flush: (api: SpaceKernelApi) => Promise<void>;
  dispose: () => void;
}

/**
 * Create a debounced, schema-normalized JSON preferences store backed by `/var`.
 */
export function createJsonPrefsStore<T>(
  options: JsonPrefsStoreOptions<T>,
): JsonPrefsStore<T> {
  const delayMs = options.delayMs ?? 160;
  let timer: ReturnType<typeof setTimeout> | null = null;
  let pending: T | null = null;

  async function writeSnapshot(api: SpaceKernelApi, snapshot: T): Promise<void> {
    try {
      await api.vfs.writeText(options.path, JSON.stringify(snapshot, null, 2));
    } catch {
      // Ignore transient /var errors while host mounts settle or tear down.
    }
  }

  return {
    async load(api: SpaceKernelApi): Promise<T> {
      try {
        const rawText = await api.vfs.readText(options.path);
        if (!rawText.trim()) return options.defaultValue();
        return options.normalize(JSON.parse(rawText));
      } catch {
        return options.defaultValue();
      }
    },

    scheduleSave(api: SpaceKernelApi, next: T): void {
      pending = options.normalize(next);
      if (timer !== null) clearTimeout(timer);
      timer = setTimeout(() => {
        timer = null;
        const snapshot = pending;
        pending = null;
        if (snapshot !== null) {
          void writeSnapshot(api, snapshot);
        }
      }, delayMs);
    },

    async flush(api: SpaceKernelApi): Promise<void> {
      if (timer !== null) {
        clearTimeout(timer);
        timer = null;
      }
      const snapshot = pending;
      pending = null;
      if (snapshot !== null) {
        await writeSnapshot(api, snapshot);
      }
    },

    dispose(): void {
      if (timer !== null) {
        clearTimeout(timer);
        timer = null;
      }
      pending = null;
    },
  };
}
