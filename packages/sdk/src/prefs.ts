import type { SpaceKernelApi } from "./types.ts";
import {
  isNotFoundVfsError,
  isPlainJsonObject,
  isVersionTooNewError,
  parseVersionedJson,
  serializeVersionedJson,
} from "./versionedJson.ts";

export interface JsonPrefsStoreOptions<T extends object> {
  path: string;
  defaultValue: () => T;
  normalize: (raw: unknown) => T;
  knownKeys?: ReadonlySet<string>;
  documentName?: string;
  delayMs?: number;
}

export interface JsonPrefsStore<T> {
  load: (api: SpaceKernelApi) => Promise<T>;
  scheduleSave: (api: SpaceKernelApi, next: T) => void;
  flush: (api: SpaceKernelApi) => Promise<void>;
  dispose: () => void;
}

/**
 * Create a debounced, `VersionedJson` (`schema_version: 1`) preferences store backed by `/var`.
 * Preserves unknown additive v1 fields across saves and refuses to overwrite files created by
 * newer schema versions (`schema_version > 1`) or after non-`NotFound` read errors.
 */
export function createJsonPrefsStore<T extends object>(
  options: JsonPrefsStoreOptions<T>,
): JsonPrefsStore<T> {
  const delayMs = options.delayMs ?? 160;
  const docName = options.documentName ?? options.path;
  const knownKeys =
    options.knownKeys ?? new Set(Object.keys(options.defaultValue()));
  let timer: ReturnType<typeof setTimeout> | null = null;
  let pending: T | null = null;
  let preservedUnknown: Record<string, unknown> = {};
  let writeBlocked = false;

  async function writeSnapshot(api: SpaceKernelApi, snapshot: T): Promise<void> {
    if (writeBlocked) {
      return;
    }
    try {
      const text = serializeVersionedJson(
        snapshot as Record<string, unknown>,
        preservedUnknown,
        true,
      );
      await api.vfs.writeText(options.path, text);
    } catch {
      // Ignore transient /var errors while host mounts settle or tear down.
    }
  }

  return {
    async load(api: SpaceKernelApi): Promise<T> {
      let rawText: string;
      try {
        rawText = await api.vfs.readText(options.path);
      } catch (err) {
        if (isNotFoundVfsError(err)) {
          writeBlocked = false;
          preservedUnknown = {};
          return options.defaultValue();
        }
        // Refuse silent overwrite after non-NotFound I/O error!
        writeBlocked = true;
        return options.defaultValue();
      }
      if (!rawText.trim()) {
        writeBlocked = false;
        preservedUnknown = {};
        return options.defaultValue();
      }
      try {
        const envelope = parseVersionedJson(rawText, {
          documentName: docName,
          knownKeys,
          validate: (obj) => options.normalize(obj),
        });
        writeBlocked = false;
        preservedUnknown = envelope.unknownFields;
        return envelope.data;
      } catch (err) {
        if (isVersionTooNewError(err)) {
          writeBlocked = true;
          return options.defaultValue();
        }
        // Corrupt/unparseable local prefs: keep read-only protection if JSON object had unknown version,
        // otherwise recover to defaults.
        try {
          const parsed: unknown = JSON.parse(rawText);
          if (isPlainJsonObject(parsed) && typeof parsed.schema_version === "number" && parsed.schema_version > 1) {
            writeBlocked = true;
          }
        } catch {
          // Malformed JSON syntax in local /var prefs recovers to defaults.
        }
        return options.defaultValue();
      }
    },

    scheduleSave(api: SpaceKernelApi, next: T): void {
      if (writeBlocked) return;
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
      if (snapshot !== null && !writeBlocked) {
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
