import {
  PKG_APP_STORE,
  PKG_DESKTOP,
  PKG_FILES,
  PKG_MARKDOWN,
  PKG_MEMBERS,
  PKG_TERMINAL,
  PKG_TEXT_EDITOR,
  type MemberRole,
  type PackageSummary,
  type VfsMountInfo,
} from "@noosalt/sdk";
import type { DesktopDict } from "../locales";
import type { WorkspacePaneModel } from "../workspaceModel";

/** Primary Space-First channel order inside the Workspace sidebar. */
const WORKSPACE_CHANNEL_ORDER: Record<string, number> = {
  [PKG_FILES]: 0,
  [PKG_MEMBERS]: 1,
  [PKG_APP_STORE]: 2,
  [PKG_TERMINAL]: 3,
};

const BUILTIN_DEFAULT_NAMES = new Set([
  "Files",
  "Markdown",
  "Text Editor",
  "Terminal",
  "Members",
  "App Store",
  "Desktop",
]);

export function packageIdentityKey(app: {
  appId: string;
  sourceSpaceHex?: string | null;
}): string {
  return app.sourceSpaceHex ? `${app.sourceSpaceHex}:${app.appId}` : app.appId;
}

export function displayAppName(
  app: { appId: string; name: string; builtIn: boolean },
  dict: DesktopDict,
): string {
  if (!app.builtIn && app.name && !BUILTIN_DEFAULT_NAMES.has(app.name)) {
    return app.name;
  }
  return dict.appNames[app.appId] || app.name || app.appId;
}

export function formatRoleLabel(
  role: MemberRole | undefined,
  dict: DesktopDict,
): string {
  if (!role) return "";
  return dict.roles[role] || role;
}

export function filterSpaceInstalledPackages(
  installed: PackageSummary[],
  isPersonalSpace: boolean,
): PackageSummary[] {
  if (!isPersonalSpace) return installed;
  return installed.filter((app) => app.appId !== PKG_MEMBERS);
}

export function splitWorkspacePackages(
  installed: PackageSummary[],
  currentSpaceHex: string,
): {
  workspaceBuiltins: PackageSummary[];
  spaceApps: PackageSummary[];
  globalTools: PackageSummary[];
} {
  const visible = installed.filter((a) => a.appId !== PKG_DESKTOP);

  const workspaceBuiltins = visible
    .filter((a) => a.builtIn && a.appId in WORKSPACE_CHANNEL_ORDER)
    .slice()
    .sort((a, b) => {
      const oa = WORKSPACE_CHANNEL_ORDER[a.appId] ?? 99;
      const ob = WORKSPACE_CHANNEL_ORDER[b.appId] ?? 99;
      return oa - ob;
    });

  const spaceApps = visible
    .filter(
      (a) =>
        !a.builtIn &&
        Boolean(a.sourceSpaceHex) &&
        a.sourceSpaceHex === currentSpaceHex,
    )
    .slice()
    .sort((a, b) => a.name.localeCompare(b.name));

  const globalTools = visible
    .filter(
      (a) =>
        (a.builtIn && !(a.appId in WORKSPACE_CHANNEL_ORDER)) ||
        (!a.builtIn && (!a.sourceSpaceHex || a.sourceSpaceHex !== currentSpaceHex)),
    )
    .slice()
    .sort((a, b) => {
      if (a.builtIn !== b.builtIn) return a.builtIn ? 1 : -1;
      return a.name.localeCompare(b.name);
    });

  return { workspaceBuiltins, spaceApps, globalTools };
}

export function isDocumentOrExtraPane(
  pane: WorkspacePaneModel,
  allPanes: WorkspacePaneModel[],
): boolean {
  if (pane.target() !== null) return true;
  if (pane.appId === PKG_TEXT_EDITOR || pane.appId === PKG_MARKDOWN) return true;
  const sameAppCount = allPanes.filter(
    (p) =>
      p.appId === pane.appId &&
      (p.launch().sourceSpaceHex ?? null) ===
        (pane.launch().sourceSpaceHex ?? null),
  ).length;
  return sameAppCount > 1;
}

export function formatPaneTitle(
  pane: WorkspacePaneModel,
  dict: DesktopDict,
): string {
  const launch = pane.launch();
  const target = pane.target();
  const appTitle = displayAppName(launch, dict);
  if (target && target.name) {
    return `${target.name} · ${appTitle}`;
  }
  return appTitle;
}

export function formatShortPaneLabel(
  pane: WorkspacePaneModel,
  dict: DesktopDict,
): string {
  const target = pane.target();
  if (target && target.name) {
    return target.name;
  }
  return displayAppName(pane.launch(), dict);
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
