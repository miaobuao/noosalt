import { createJsonPrefsStore, noosalt } from "@noosalt/sdk";
import type { LayoutMode, WindowRect } from "../windowModel";

const DESKTOP_STATE_PATH = "/var/desktop-state.json";

export interface DesktopLocalPrefs {
  schemaVersion: 1;
  layoutMode: LayoutMode;
  splitRatio: number;
  unpinnedAppIds: string[];
  windowRects: Record<string, WindowRect>;
}

function defaultDesktopPrefs(): DesktopLocalPrefs {
  return {
    schemaVersion: 1,
    layoutMode: "single",
    splitRatio: 0.5,
    unpinnedAppIds: [],
    windowRects: {},
  };
}

function sanitizeWindowRect(raw: unknown): WindowRect | null {
  if (!raw || typeof raw !== "object") return null;
  const r = raw as Record<string, unknown>;
  if (
    typeof r.x !== "number" ||
    !Number.isFinite(r.x) ||
    typeof r.y !== "number" ||
    !Number.isFinite(r.y) ||
    typeof r.w !== "number" ||
    !Number.isFinite(r.w) ||
    r.w < 240 ||
    typeof r.h !== "number" ||
    !Number.isFinite(r.h) ||
    r.h < 180
  ) {
    return null;
  }
  return {
    x: Math.round(r.x),
    y: Math.round(r.y),
    w: Math.round(r.w),
    h: Math.round(r.h),
  };
}

function normalizeDesktopPrefs(raw: unknown): DesktopLocalPrefs {
  const defaults = defaultDesktopPrefs();
  if (!raw || typeof raw !== "object") return defaults;
  const obj = raw as Record<string, unknown>;
  if (obj.schemaVersion !== 1) return defaults;

  const layoutMode: LayoutMode =
    obj.layoutMode === "single" ||
    obj.layoutMode === "split" ||
    obj.layoutMode === "float"
      ? obj.layoutMode
      : "single";

  const splitRatio =
    typeof obj.splitRatio === "number" && Number.isFinite(obj.splitRatio)
      ? Math.min(0.75, Math.max(0.25, Number(obj.splitRatio.toFixed(4))))
      : 0.5;

  const unpinnedAppIds = Array.isArray(obj.unpinnedAppIds)
    ? Array.from(
        new Set(
          obj.unpinnedAppIds.filter(
            (id): id is string => typeof id === "string" && id.length > 0,
          ),
        ),
      )
    : [];

  const windowRects: Record<string, WindowRect> = {};
  if (obj.windowRects && typeof obj.windowRects === "object") {
    for (const [appId, rectVal] of Object.entries(
      obj.windowRects as Record<string, unknown>,
    )) {
      if (!appId) continue;
      const rect = sanitizeWindowRect(rectVal);
      if (rect) windowRects[appId] = rect;
    }
  }

  return {
    schemaVersion: 1,
    layoutMode,
    splitRatio,
    unpinnedAppIds,
    windowRects,
  };
}

const desktopStore = createJsonPrefsStore<DesktopLocalPrefs>({
  path: DESKTOP_STATE_PATH,
  defaultValue: defaultDesktopPrefs,
  normalize: normalizeDesktopPrefs,
  delayMs: 180,
});

export async function loadDesktopPrefs(): Promise<DesktopLocalPrefs> {
  return desktopStore.load(noosalt);
}

export function createDesktopPrefsSaver() {
  return {
    schedule(next: DesktopLocalPrefs) {
      desktopStore.scheduleSave(noosalt, next);
    },
    dispose() {
      desktopStore.dispose();
    },
  };
}
