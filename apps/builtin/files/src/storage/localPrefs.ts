import { createJsonPrefsStore, spacekernel } from "@spacekernel/sdk";

const FILES_PREFS_PATH = "/var/files-prefs.json";

export type FilesViewMode = "grid" | "list";

export interface FilesLocalPrefs {
  schema_version: 1;
  desktopViewMode: FilesViewMode;
}

function defaultFilesPrefs(): FilesLocalPrefs {
  return {
    schema_version: 1,
    desktopViewMode: "grid",
  };
}

function normalizeFilesPrefs(raw: unknown): FilesLocalPrefs {
  const defaults = defaultFilesPrefs();
  if (!raw || typeof raw !== "object") return defaults;
  const obj = raw as Record<string, unknown>;
  if (obj.schema_version !== 1) return defaults;
  const desktopViewMode: FilesViewMode =
    obj.desktopViewMode === "list" || obj.desktopViewMode === "grid"
      ? obj.desktopViewMode
      : "grid";
  return {
    schema_version: 1,
    desktopViewMode,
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
