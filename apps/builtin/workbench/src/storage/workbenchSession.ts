import {
  isVersionTooNewError,
  parseVersionedJson,
  parseVersionedJsonObject,
  serializeVersionedJson,
  type InstanceRecord,
  type PackageSummary,
} from "@spacekernel/sdk";
import {
  closeSurface,
  collectLeaves,
  createEmptySpaceState,
} from "../layout/bspTree.ts";
import {
  clampPinnedPaneWidth,
  createEmptyPinnedPane,
  type GlobalPinnedPaneState,
} from "../layout/pinnedPane.ts";
import {
  MAX_SPLIT_RATIO,
  MIN_SPLIT_RATIO,
  type LayoutNode,
  type SpaceWorkspaceState,
  type SurfaceId,
} from "../layout/types.ts";

const WORKBENCH_SESSION_KNOWN_KEYS = new Set([
  "schema_version",
  "workspace",
  "pinnedPane",
  "windows",
  "activeSurfaceId",
]);

export interface PersistedWindowDescriptor {
  appId: string;
  domainKind: "home" | "space";
  domainId: string;
  sourceSpaceHex?: string | null;
  targetPath?: string | null;
}

export interface PersistedWorkbenchSession {
  schema_version: 1;
  workspace: SpaceWorkspaceState;
  pinnedPane: GlobalPinnedPaneState;
  windows: Record<SurfaceId, PersistedWindowDescriptor>;
  activeSurfaceId: SurfaceId | null;
}

export interface ParsedPersistedSessionEnvelope {
  session: PersistedWorkbenchSession;
  unknownFields: Record<string, unknown>;
}

export function collectReferencedSurfaceIds(
  workspace: SpaceWorkspaceState,
  pinnedPane: GlobalPinnedPaneState,
): SurfaceId[] {
  const ordered: SurfaceId[] = [];
  const seen = new Set<SurfaceId>();
  const add = (sid: SurfaceId) => {
    if (!sid || seen.has(sid)) return;
    seen.add(sid);
    ordered.push(sid);
  };
  for (const leaf of collectLeaves(workspace.root)) {
    for (const sid of leaf.tabs) add(sid);
  }
  for (const entry of workspace.navStack) {
    add(entry.surfaceId);
  }
  for (const sid of pinnedPane.tabs) {
    add(sid);
  }
  return ordered;
}

export function buildPersistedSession(
  workspace: SpaceWorkspaceState,
  pinnedPane: GlobalPinnedPaneState,
  instancesBySurface: ReadonlyMap<SurfaceId, InstanceRecord>,
  activeSurfaceId: SurfaceId | null,
): PersistedWorkbenchSession {
  const referenced = collectReferencedSurfaceIds(workspace, pinnedPane);
  const windows: Record<SurfaceId, PersistedWindowDescriptor> = {};
  for (const sid of referenced) {
    const inst = instancesBySurface.get(sid);
    if (!inst || inst.role !== "window") continue;
    windows[sid] = {
      appId: inst.appId,
      domainKind: inst.domainKind === "space" ? "space" : "home",
      domainId: inst.domainId,
      ...(inst.sourceSpaceHex ? { sourceSpaceHex: inst.sourceSpaceHex } : {}),
      ...(inst.activeTarget?.displayPath
        ? { targetPath: inst.activeTarget.displayPath }
        : {}),
    };
  }
  return {
    schema_version: 1,
    workspace,
    pinnedPane,
    windows,
    activeSurfaceId: activeSurfaceId && windows[activeSurfaceId] ? activeSurfaceId : null,
  };
}

function sanitizeLayoutNode(raw: unknown): LayoutNode | null {
  if (!raw || typeof raw !== "object") return null;
  const obj = raw as Record<string, unknown>;
  if (obj.kind === "leaf") {
    const id = typeof obj.id === "string" && obj.id ? obj.id : null;
    const rawTabs = Array.isArray(obj.tabs)
      ? obj.tabs.filter((x): x is string => typeof x === "string" && x.length > 0)
      : [];
    const tabs = Array.from(new Set(rawTabs));
    if (!id || tabs.length === 0) return null;
    const activeTab =
      typeof obj.activeTab === "string" && tabs.includes(obj.activeTab)
        ? obj.activeTab
        : tabs[0]!;
    return {
      kind: "leaf",
      id,
      tabs,
      activeTab,
      ...(typeof obj.linkedTargetLeafId === "string" && obj.linkedTargetLeafId
        ? { linkedTargetLeafId: obj.linkedTargetLeafId }
        : {}),
    };
  }
  if (obj.kind === "split") {
    const id = typeof obj.id === "string" && obj.id ? obj.id : null;
    const axis =
      obj.axis === "horizontal" || obj.axis === "vertical" ? obj.axis : null;
    if (!id || !axis) return null;
    const first = sanitizeLayoutNode(obj.first);
    const second = sanitizeLayoutNode(obj.second);
    if (!first && !second) return null;
    if (!first) return second;
    if (!second) return first;
    const rawRatio = typeof obj.ratio === "number" && Number.isFinite(obj.ratio)
      ? obj.ratio
      : 0.5;
    const ratio = Math.min(MAX_SPLIT_RATIO, Math.max(MIN_SPLIT_RATIO, rawRatio));
    return {
      kind: "split",
      id,
      axis,
      ratio,
      first,
      second,
    };
  }
  return null;
}

function validatePersistedSessionObject(
  obj: Record<string, unknown>,
  viewportWidth: number,
): PersistedWorkbenchSession {
  const rawWs =
    obj.workspace && typeof obj.workspace === "object"
      ? (obj.workspace as Record<string, unknown>)
      : null;
  const spaceId =
    rawWs && typeof rawWs.spaceId === "string" && rawWs.spaceId
      ? rawWs.spaceId
      : "global";
  const root = rawWs ? sanitizeLayoutNode(rawWs.root) : null;
  const leafIds = new Set(collectLeaves(root).map((l) => l.id));
  const rawMru =
    rawWs && Array.isArray(rawWs.leafMru)
      ? rawWs.leafMru.filter(
          (id): id is string => typeof id === "string" && leafIds.has(id),
        )
      : [];
  for (const id of leafIds) {
    if (!rawMru.includes(id)) rawMru.push(id);
  }

  const navStack =
    rawWs && Array.isArray(rawWs.navStack)
      ? rawWs.navStack
          .filter(
            (e): e is { entryId: string; surfaceId: string; parentEntryId?: string | null } =>
              Boolean(
                e &&
                  typeof e === "object" &&
                  typeof (e as Record<string, unknown>).entryId === "string" &&
                  typeof (e as Record<string, unknown>).surfaceId === "string",
              ),
          )
          .map((e) => ({
            entryId: e.entryId,
            surfaceId: e.surfaceId,
            parentEntryId:
              typeof e.parentEntryId === "string" ? e.parentEntryId : null,
          }))
      : [];
  const activeNavEntryId =
    rawWs &&
    typeof rawWs.activeNavEntryId === "string" &&
    navStack.some((e) => e.entryId === rawWs.activeNavEntryId)
      ? rawWs.activeNavEntryId
      : null;

  const workspace: SpaceWorkspaceState = {
    ...createEmptySpaceState(spaceId),
    root,
    leafMru: rawMru,
    navStack,
    activeNavEntryId,
  };

  const rawPane =
    obj.pinnedPane && typeof obj.pinnedPane === "object"
      ? (obj.pinnedPane as Record<string, unknown>)
      : null;
  const paneTabs = rawPane && Array.isArray(rawPane.tabs)
    ? Array.from(
        new Set(
          rawPane.tabs.filter(
            (x): x is string => typeof x === "string" && x.length > 0,
          ),
        ),
      )
    : [];
  const pinnedPane: GlobalPinnedPaneState = rawPane
    ? {
        open: Boolean(rawPane.open) && paneTabs.length > 0,
        widthPx: clampPinnedPaneWidth(
          Number(rawPane.widthPx ?? 360),
          viewportWidth,
        ),
        tabs: paneTabs,
        activeTab:
          typeof rawPane.activeTab === "string" &&
          paneTabs.includes(rawPane.activeTab)
            ? rawPane.activeTab
            : paneTabs[0] ?? null,
      }
    : createEmptyPinnedPane();

  const windows: Record<SurfaceId, PersistedWindowDescriptor> = {};
  if (obj.windows && typeof obj.windows === "object") {
    for (const [sid, val] of Object.entries(obj.windows as Record<string, unknown>)) {
      if (!sid || !val || typeof val !== "object") continue;
      const rec = val as Record<string, unknown>;
      const appId = typeof rec.appId === "string" ? rec.appId.trim() : "";
      if (!appId) continue;
      const domainKind = rec.domainKind === "space" ? "space" : "home";
      const domainId = typeof rec.domainId === "string" ? rec.domainId.trim() : "";
      const sourceSpaceHex =
        typeof rec.sourceSpaceHex === "string" && rec.sourceSpaceHex.trim()
          ? rec.sourceSpaceHex.trim()
          : null;
      const targetPath =
        typeof rec.targetPath === "string" && rec.targetPath.trim()
          ? rec.targetPath.trim()
          : null;
      windows[sid] = {
        appId,
        domainKind,
        domainId,
        ...(sourceSpaceHex ? { sourceSpaceHex } : {}),
        ...(targetPath ? { targetPath } : {}),
      };
    }
  }

  const activeSurfaceId =
    typeof obj.activeSurfaceId === "string" && obj.activeSurfaceId
      ? obj.activeSurfaceId
      : null;

  return {
    schema_version: 1,
    workspace,
    pinnedPane,
    windows,
    activeSurfaceId,
  };
}

export function parsePersistedSessionEnvelope(
  rawText: string,
  viewportWidth = 1280,
): ParsedPersistedSessionEnvelope | null {
  try {
    const env = parseVersionedJson(rawText, {
      documentName: "workbench session",
      knownKeys: WORKBENCH_SESSION_KNOWN_KEYS,
      validate: (obj) => validatePersistedSessionObject(obj, viewportWidth),
    });
    return { session: env.data, unknownFields: env.unknownFields };
  } catch (err) {
    if (isVersionTooNewError(err)) {
      throw err;
    }
    return null;
  }
}

export function serializePersistedSession(
  session: PersistedWorkbenchSession,
  unknownFields?: Readonly<Record<string, unknown>>,
): string {
  return serializeVersionedJson(
    session as unknown as Record<string, unknown>,
    unknownFields,
  );
}

export function parsePersistedSession(
  raw: unknown,
  viewportWidth = 1280,
): PersistedWorkbenchSession | null {
  try {
    return parseVersionedJsonObject(raw, {
      documentName: "workbench session",
      knownKeys: WORKBENCH_SESSION_KNOWN_KEYS,
      validate: (obj) => validatePersistedSessionObject(obj, viewportWidth),
    }).data;
  } catch (err) {
    if (isVersionTooNewError(err)) {
      throw err;
    }
    return null;
  }
}

function remapLayoutNode(
  node: LayoutNode | null,
  remap: ReadonlyMap<SurfaceId, SurfaceId>,
  claimed: Set<SurfaceId>,
): LayoutNode | null {
  if (!node) return null;
  if (node.kind === "leaf") {
    const nextTabs: SurfaceId[] = [];
    for (const oldSid of node.tabs) {
      const mapped = remap.get(oldSid);
      if (mapped && !claimed.has(mapped)) {
        claimed.add(mapped);
        nextTabs.push(mapped);
      }
    }
    if (nextTabs.length === 0) return null;
    const mappedActive = remap.get(node.activeTab);
    const activeTab =
      mappedActive && nextTabs.includes(mappedActive)
        ? mappedActive
        : nextTabs[0]!;
    return {
      ...node,
      tabs: nextTabs,
      activeTab,
    };
  }
  const first = remapLayoutNode(node.first, remap, claimed);
  const second = remapLayoutNode(node.second, remap, claimed);
  if (!first && !second) return null;
  if (!first) return second;
  if (!second) return first;
  return {
    ...node,
    first,
    second,
  };
}

export function remapPersistedSession(
  session: PersistedWorkbenchSession,
  surfaceRemap: ReadonlyMap<SurfaceId, SurfaceId>,
  compactHost: boolean,
): {
  workspace: SpaceWorkspaceState;
  pinnedPane: GlobalPinnedPaneState;
  activeSurfaceId: SurfaceId | null;
} {
  const claimedInPinned = new Set<SurfaceId>();
  const pinnedTabs: SurfaceId[] = [];
  for (const oldSid of session.pinnedPane.tabs) {
    const mapped = surfaceRemap.get(oldSid);
    if (mapped && !claimedInPinned.has(mapped)) {
      claimedInPinned.add(mapped);
      pinnedTabs.push(mapped);
    }
  }
  const mappedPinnedActive = session.pinnedPane.activeTab
    ? surfaceRemap.get(session.pinnedPane.activeTab) ?? null
    : null;
  const pinnedPane: GlobalPinnedPaneState = {
    open: session.pinnedPane.open && pinnedTabs.length > 0,
    widthPx: session.pinnedPane.widthPx,
    tabs: pinnedTabs,
    activeTab:
      mappedPinnedActive && pinnedTabs.includes(mappedPinnedActive)
        ? mappedPinnedActive
        : pinnedTabs[0] ?? null,
  };

  const claimedInTree = new Set<SurfaceId>(claimedInPinned);
  const nextRoot = remapLayoutNode(
    session.workspace.root,
    surfaceRemap,
    claimedInTree,
  );
  const validLeafIds = new Set(collectLeaves(nextRoot).map((l) => l.id));
  const nextMru = session.workspace.leafMru.filter((id) => validLeafIds.has(id));
  for (const id of validLeafIds) {
    if (!nextMru.includes(id)) nextMru.push(id);
  }

  const nextNavStack = session.workspace.navStack
    .map((entry) => {
      const mapped = surfaceRemap.get(entry.surfaceId);
      if (!mapped) return null;
      return { ...entry, surfaceId: mapped };
    })
    .filter((e): e is NonNullable<typeof e> => e !== null);
  const nextActiveNav =
    session.workspace.activeNavEntryId &&
    nextNavStack.some((e) => e.entryId === session.workspace.activeNavEntryId)
      ? session.workspace.activeNavEntryId
      : nextNavStack[nextNavStack.length - 1]?.entryId ?? null;

  let workspace: SpaceWorkspaceState = {
    ...session.workspace,
    root: nextRoot,
    leafMru: nextMru,
    navStack: nextNavStack,
    activeNavEntryId: nextActiveNav,
  };

  // Ensure any stale surface IDs are cleanly stripped via closeSurface if needed.
  const allLiveMapped = new Set<SurfaceId>(surfaceRemap.values());
  for (const leaf of collectLeaves(workspace.root)) {
    for (const sid of leaf.tabs) {
      if (!allLiveMapped.has(sid)) {
        workspace = closeSurface(workspace, sid, compactHost).state;
      }
    }
  }

  const mappedActive = session.activeSurfaceId
    ? surfaceRemap.get(session.activeSurfaceId) ?? null
    : null;
  return {
    workspace,
    pinnedPane,
    activeSurfaceId:
      mappedActive && allLiveMapped.has(mappedActive) ? mappedActive : null,
  };
}

export function groupInstalledPackagesByDomain<
  T extends Pick<PackageSummary, "appId" | "sourceSpaceHex">,
>(
  packages: readonly T[],
  fallbackDomainHex: string,
): Record<string, T[]> {
  const out: Record<string, T[]> = {};
  const fallbackKey = fallbackDomainHex.trim().toLowerCase() || "global";
  for (const pkg of packages) {
    const src = pkg.sourceSpaceHex?.trim().toLowerCase();
    const key = src && src.length > 0 ? src : fallbackKey;
    const bucket = out[key];
    if (bucket) {
      bucket.push(pkg);
    } else {
      out[key] = [pkg];
    }
  }
  return out;
}

export function resolveRestoredWindowDomainHex(
  desc: Pick<PersistedWindowDescriptor, "domainId">,
  joinedSpaces: ReadonlyArray<{ spaceHex: string }>,
  fallbackHomeHex: string | null,
): string | null {
  const saved = desc.domainId?.trim().toLowerCase();
  if (saved) {
    const match = joinedSpaces.find((s) => s.spaceHex.trim().toLowerCase() === saved);
    if (match) return match.spaceHex;
  }
  return fallbackHomeHex;
}

export function findReusableWindowInstance<
  T extends Pick<InstanceRecord, "appId" | "domainId" | "sourceSpaceHex">,
>(
  instances: readonly T[],
  appId: string,
  requestedSpaceHex: string | null,
  sourceSpaceHex?: string | null,
): T | undefined {
  const normalizedSpace = requestedSpaceHex?.trim().toLowerCase() || null;
  const normalizedSource = sourceSpaceHex?.trim().toLowerCase() || null;
  return instances.find((inst) => {
    if (inst.appId !== appId) return false;
    if (normalizedSpace && inst.domainId.trim().toLowerCase() !== normalizedSpace) {
      return false;
    }
    if (
      normalizedSource &&
      (inst.sourceSpaceHex ?? "").trim().toLowerCase() !== normalizedSource
    ) {
      return false;
    }
    return true;
  });
}
