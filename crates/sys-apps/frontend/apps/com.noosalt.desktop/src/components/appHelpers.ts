import {
  PKG_APP_STORE,
  PKG_DESKTOP,
  PKG_FILES,
  PKG_MEMBERS,
  PKG_TERMINAL,
  PKG_TEXT_EDITOR,
  type PackageSummary,
  type VfsMountInfo,
} from "@noosalt/sdk";
import type { DesktopDict } from "../locales";
import type { DesktopWindowModel } from "../windowModel";

const SYSTEM_APP_ORDER: Record<string, number> = {
  [PKG_FILES]: 0,
  [PKG_TEXT_EDITOR]: 1,
  [PKG_TERMINAL]: 2,
  [PKG_MEMBERS]: 3,
  [PKG_APP_STORE]: 4,
};

const BUILTIN_DEFAULT_NAMES = new Set([
  "Files",
  "Text Editor",
  "Terminal",
  "Members",
  "App Store",
  "Desktop",
]);

export function displayAppName(
  app: { appId: string; name: string; builtIn: boolean },
  dict: DesktopDict,
): string {
  if (!app.builtIn && app.name && !BUILTIN_DEFAULT_NAMES.has(app.name)) {
    return app.name;
  }
  return dict.appNames[app.appId] || app.name || app.appId;
}

export function splitPackagesByGroup(installed: PackageSummary[]): {
  builtins: PackageSummary[];
  customApps: PackageSummary[];
} {
  const visible = installed.filter((a) => a.appId !== PKG_DESKTOP);
  const builtins = visible
    .filter((a) => a.builtIn)
    .slice()
    .sort((a, b) => {
      const oa = Object.prototype.hasOwnProperty.call(SYSTEM_APP_ORDER, a.appId)
        ? SYSTEM_APP_ORDER[a.appId]
        : 99;
      const ob = Object.prototype.hasOwnProperty.call(SYSTEM_APP_ORDER, b.appId)
        ? SYSTEM_APP_ORDER[b.appId]
        : 99;
      if (oa !== ob) return oa - ob;
      return a.appId.localeCompare(b.appId);
    });
  const customApps = visible.filter((a) => !a.builtIn);
  return { builtins, customApps };
}

export function formatWindowTitle(
  win: DesktopWindowModel,
  dict: DesktopDict,
): string {
  const launch = win.launch();
  const target = win.target();
  const appTitle = displayAppName(launch, dict);
  if (target && target.name) {
    return `${target.name} · ${appTitle}`;
  }
  return appTitle;
}

export function formatShortWindowLabel(
  win: DesktopWindowModel,
  dict: DesktopDict,
): string {
  const target = win.target();
  if (target && target.name) {
    return target.name;
  }
  return displayAppName(win.launch(), dict);
}

export function countMountedDirs(mounts: VfsMountInfo[]): number {
  return (mounts || []).filter(
    (m) =>
      String(m.mountPoint || "").startsWith("/space") ||
      String(m.mountPoint || "").startsWith("/open"),
  ).length;
}

export function formatPermSummary(
  mounts: VfsMountInfo[],
  dict: DesktopDict,
): string {
  const count = countMountedDirs(mounts);
  return count === 1 ? dict.permOne : dict.permMany(count);
}

export function formatMountsTooltip(mounts: VfsMountInfo[]): string {
  return (mounts || [])
    .map((m) => `${m.mountPoint}${m.writable ? " (rw)" : " (ro)"}`)
    .join("\n");
}
