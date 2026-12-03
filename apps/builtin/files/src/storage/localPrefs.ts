import { createJsonPrefsStore, spacekernel } from "@spacekernel/sdk";
import type { FilesSortDir, FilesSortKey } from "../ops/fileOps.ts";

const FILES_PREFS_PATH = "/var/files-prefs.json";

export type FilesViewMode = "grid" | "list";

export interface FilesLocalPrefs {
  schema_version: 1;
  desktopViewMode: FilesViewMode;
  sortKey: FilesSortKey;
  sortDir: FilesSortDir;
}

export function defaultFilesPrefs(): FilesLocalPrefs {
  return {
    schema_version: 1,
    desktopViewMode: "grid",
    sortKey: "name",
    sortDir: "asc",
  };
}

export function normalizeFilesPrefs(raw: unknown): FilesLocalPrefs {
  const defaults = defaultFilesPrefs();
  if (!raw || typeof raw !== "object") return defaults;
  const obj = raw as Record<string, unknown>;
  if (obj.schema_version !== 1) return defaults;
  const desktopViewMode: FilesViewMode =
    obj.desktopViewMode === "list" || obj.desktopViewMode === "grid"
      ? obj.desktopViewMode
      : "grid";
  const sortKey: FilesSortKey =
    obj.sortKey === "name" || obj.sortKey === "size" || obj.sortKey === "kind"
      ? obj.sortKey
      : "name";
  const sortDir: FilesSortDir =
    obj.sortDir === "asc" || obj.sortDir === "desc" ? obj.sortDir : "asc";
  return {
    schema_version: 1,
    desktopViewMode,
    sortKey,
    sortDir,
  };
}

const filesStore = createJsonPrefsStore<FilesLocalPrefs>({
  path: FILES_PREFS_PATH,
  defaultValue: defaultFilesPrefs,
  normalize: normalizeFilesPrefs,
  delayMs: 150,
});

export async function loadFilesPrefs(): Promise<FilesLocalPrefs> {
  return filesStore.load(spacekernel);
}

export function createFilesPrefsSaver() {
  return {
    schedule(next: FilesLocalPrefs) {
      filesStore.scheduleSave(spacekernel, next);
    },
    dispose() {
      filesStore.dispose();
    },
  };
}
