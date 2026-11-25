import {
  PKG_AGENT,
  PKG_APP_STORE,
  PKG_CHAT,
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
import { compareDisplayNames } from "./appSorting";

export { compareDisplayNames };

/** Primary Space-First channel order inside the Workspace sidebar. */
const WORKSPACE_CHANNEL_ORDER: Record<string, number> = {
  [PKG_FILES]: 0,
  [PKG_CHAT]: 1,
  [PKG_MEMBERS]: 2,
  [PKG_APP_STORE]: 3,
  [PKG_TERMINAL]: 4,
};

const BUILTIN_DEFAULT_NAMES = new Set([
  "Files",
  "Chat",
  "Markdown",
  "Text Editor",
  "Terminal",
  "Members",
  "App Store",
  "Desktop",
  "Agent",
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
  dict?: DesktopDict,
): {
  workspaceBuiltins: PackageSummary[];
  spaceApps: PackageSummary[];
} {
  const visible = installed.filter(
    (a) => a.appId !== PKG_DESKTOP && a.appId !== PKG_AGENT,
  );

  const isWorkspaceChannel = (app: PackageSummary) =>
    app.builtIn && app.appId in WORKSPACE_CHANNEL_ORDER;

  const workspaceBuiltins = visible
    .filter(isWorkspaceChannel)
    .slice()
    .sort((a, b) => {
      const oa = WORKSPACE_CHANNEL_ORDER[a.appId] ?? 99;
      const ob = WORKSPACE_CHANNEL_ORDER[b.appId] ?? 99;
      return oa - ob;
    });

  const labelFor = (app: PackageSummary) =>
    dict ? displayAppName(app, dict) : app.name || app.appId;

  const spaceApps = visible
    .filter((a) => !isWorkspaceChannel(a))
    .slice()
    .sort(
      (a, b) =>
        compareDisplayNames(labelFor(a), labelFor(b)) ||
        a.appId.localeCompare(b.appId, "en"),
    );

  return { workspaceBuiltins, spaceApps };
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
