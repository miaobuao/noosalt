import { createJsonPrefsStore, noosalt } from "@noosalt/sdk";
import type { LayoutMode } from "../workspaceModel";

const DESKTOP_STATE_PATH = "/var/desktop-state.json";

export interface WorkspaceLocalPrefs {
  schemaVersion: 1;
  layoutMode: LayoutMode;
  splitRatio: number;
  sidebarCollapsed: boolean;
  unpinnedAppIds: string[];
}

function defaultWorkspacePrefs(): WorkspaceLocalPrefs {
  return {
    schemaVersion: 1,
    layoutMode: "single",
    splitRatio: 0.5,
    sidebarCollapsed: false,
    unpinnedAppIds: [],
  };
}

function normalizeWorkspacePrefs(raw: unknown): WorkspaceLocalPrefs {
  const defaults = defaultWorkspacePrefs();
  if (!raw || typeof raw !== "object") return defaults;
  const obj = raw as Record<string, unknown>;
  if (obj.schemaVersion !== 1) return defaults;

  const layoutMode: LayoutMode =
    obj.layoutMode === "split" ? "split" : "single";

  const splitRatio =
    typeof obj.splitRatio === "number" && Number.isFinite(obj.splitRatio)
      ? Math.min(0.75, Math.max(0.25, Number(obj.splitRatio.toFixed(4))))
      : 0.5;

  const sidebarCollapsed = obj.sidebarCollapsed === true;

  const unpinnedAppIds = Array.isArray(obj.unpinnedAppIds)
    ? Array.from(
        new Set(
          obj.unpinnedAppIds.filter(
            (id): id is string => typeof id === "string" && id.length > 0,
          ),
        ),
      )
    : [];

  return {
    schemaVersion: 1,
    layoutMode,
    splitRatio,
    sidebarCollapsed,
    unpinnedAppIds,
  };
}

const workspaceStore = createJsonPrefsStore<WorkspaceLocalPrefs>({
  path: DESKTOP_STATE_PATH,
  defaultValue: defaultWorkspacePrefs,
  normalize: normalizeWorkspacePrefs,
  delayMs: 180,
});

export async function loadWorkspacePrefs(): Promise<WorkspaceLocalPrefs> {
  return workspaceStore.load(noosalt);
}

export function createWorkspacePrefsSaver() {
  return {
    schedule(next: WorkspaceLocalPrefs) {
      workspaceStore.scheduleSave(noosalt, next);
    },
    dispose() {
      workspaceStore.dispose();
    },
  };
}
