/**
 * Self-contained E2EE Agent Workspace store backed directly by Space Kernel VFS
 * (`/data/config/workspaces.json` in Personal Space, falling back to `/var/config/workspaces.json`).
 *
 * Uses `vfs.readTips` + `vfs.mergeWrite` for deterministic multi-device merge
 * (last-writer-wins per workspace id by `updatedAtMs` + tombstone preservation).
 * Fails closed if a persisted file declares a schema `version` newer than v1.
 */
import type { SpaceKernelApi } from "@spacekernel/sdk";
import {
  SCRATCH_WORKSPACE_ID,
  type AgentWorkspace,
  type WorkspaceFolderRef,
} from "../domain/types.ts";
import { readMergedSpaceFile, writeMergedSpaceFile } from "../storage/spaceSyncedFile.ts";
import { generateUuid } from "../utils/id.ts";

export const WORKSPACES_SCHEMA_VERSION = 1 as const;

type StoredSyncRecord<T extends { id: string; updatedAtMs: number }> =
  | (T & { removed?: false })
  | { id: string; updatedAtMs: number; removed: true };

interface WorkspacesDocumentV1 {
  version: typeof WORKSPACES_SCHEMA_VERSION;
  items: StoredSyncRecord<AgentWorkspace>[];
}

export class WorkspaceStoreVersionError extends Error {
  readonly foundVersion: number;
  constructor(foundVersion: number) {
    super(
      `Workspaces store version ${foundVersion} is newer than supported version ${WORKSPACES_SCHEMA_VERSION}.`,
    );
    this.name = "WorkspaceStoreVersionError";
    this.foundVersion = foundVersion;
  }
}

export function workspaceConfigDir(hasHomeMount: boolean): string {
  return hasHomeMount ? "/data/config" : "/var/config";
}

export function workspaceConfigPath(hasHomeMount: boolean): string {
  return `${workspaceConfigDir(hasHomeMount)}/workspaces.json`;
}

function isPlainRecord(raw: unknown): raw is Record<string, unknown> {
  return Boolean(raw && typeof raw === "object" && !Array.isArray(raw));
}

export function normalizeSpaceSubpath(raw: string): string {
  const trimmed = raw.trim().replaceAll("\\", "/");
  if (!trimmed || trimmed === "/") return "/";
  const parts = trimmed.split("/").filter((seg) => seg.length > 0 && seg !== "." && seg !== "..");
  return parts.length === 0 ? "/" : `/${parts.join("/")}`;
}

export function sanitizeSlug(raw: string, fallback = "folder"): string {
  const ascii = raw
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 32);
  return ascii || fallback;
}

/**
 * Generates a deterministic, single-segment directory path under `/data/scratch/`
 * (or `/var/scratch/` in local-only mode) for an unattached (scratch) conversation,
 * mirroring T3 Code's per-thread scratch directories.
 */
export function buildScratchDirPath(
  threadId: string,
  tsMs = Date.now(),
  base: "data" | "var" = "data",
): string {
  const date = new Date(Number.isFinite(tsMs) ? tsMs : Date.now());
  const yyyy = String(date.getUTCFullYear());
  const mm = String(date.getUTCMonth() + 1).padStart(2, "0");
  const dd = String(date.getUTCDate()).padStart(2, "0");
  const suffix = sanitizeSlug(threadId.replace(/^thr_/, "").slice(0, 12), "chat");
  return `/${base}/scratch/${yyyy}-${mm}-${dd}-${suffix}`;
}

export function isScratchDirPath(raw: string | null | undefined): boolean {
  if (!raw) return false;
  return normalizeScratchPath(raw) !== null;
}

/**
 * Allocates a unique single-segment `/ctx/<slug>` mount point for a workspace
 * folder, avoiding collisions with existing process mounts or workspace folders.
 */
export function allocateCtxMountPoint(
  label: string,
  existingMountPoints: Iterable<string>,
  fallbackSeed = "folder",
): string {
  const used = new Set<string>();
  for (const mp of existingMountPoints) {
    used.add(mp.replace(/\/+$/, ""));
  }
  const baseSlug = sanitizeSlug(label, sanitizeSlug(fallbackSeed, "folder"));
  const primary = `/ctx/${baseSlug}`;
  if (!used.has(primary)) return primary;
  for (let i = 2; i < 1000; i += 1) {
    const candidate = `/ctx/${baseSlug}-${i}`;
    if (!used.has(candidate)) return candidate;
  }
  return `/ctx/${baseSlug}-${generateUuid().slice(0, 6)}`;
}

export function normalizeScratchPath(raw: string): string | null {
  const trimmed = raw.trim().replace(/\/+$/, "");
  for (const prefix of ["/data/scratch/", "/var/scratch/"]) {
    if (trimmed.startsWith(prefix)) {
      const rest = trimmed.slice(prefix.length);
      if (!rest || rest.includes("/") || rest === "." || rest === "..") return null;
      return `${prefix}${rest}`;
    }
  }
  return null;
}

function normalizeCtxMountPoint(raw: string): string | null {
  const trimmed = raw.trim().replace(/\/+$/, "");
  if (!trimmed.startsWith("/ctx/")) return null;
  const rest = trimmed.slice("/ctx/".length);
  if (!rest || rest.includes("/") || rest === "." || rest === "..") return null;
  return `/ctx/${rest}`;
}

function sanitizeFolderRef(raw: unknown): WorkspaceFolderRef | null {
  if (!isPlainRecord(raw)) return null;
  const id = typeof raw.id === "string" && raw.id.trim() ? raw.id.trim() : `fld_${generateUuid()}`;
  const label = typeof raw.label === "string" && raw.label.trim() ? raw.label.trim() : "";

  if (raw.kind === "scratch") {
    const scratchPath =
      typeof raw.scratchPath === "string" ? normalizeScratchPath(raw.scratchPath) : null;
    if (!scratchPath) return null;
    const tail = scratchPath.split("/").filter(Boolean).pop() ?? "scratch";
    return {
      kind: "scratch",
      id,
      label: label || tail,
      scratchPath,
    };
  }

  if (raw.kind === "space") {
    const spaceHex = typeof raw.spaceHex === "string" ? raw.spaceHex.trim().toLowerCase() : "";
    const mountPoint =
      typeof raw.mountPoint === "string" ? normalizeCtxMountPoint(raw.mountPoint) : null;
    if (!spaceHex || !mountPoint) return null;
    const spaceSubpath =
      typeof raw.spaceSubpath === "string" ? normalizeSpaceSubpath(raw.spaceSubpath) : "/";
    return {
      kind: "space",
      id,
      label: label || mountPoint.slice("/ctx/".length),
      spaceHex,
      spaceSubpath,
      mountPoint,
      writable: raw.writable === true,
    };
  }

  return null;
}

function sanitizeWorkspaceRecord(raw: unknown): StoredSyncRecord<AgentWorkspace> | null {
  if (!isPlainRecord(raw)) return null;
  const id = typeof raw.id === "string" ? raw.id.trim() : "";
  if (!id || id === SCRATCH_WORKSPACE_ID) return null;
  const updatedAtMs =
    typeof raw.updatedAtMs === "number" && Number.isFinite(raw.updatedAtMs)
      ? raw.updatedAtMs
      : 0;
  if (raw.removed === true) {
    return { id, updatedAtMs, removed: true };
  }
  const name = typeof raw.name === "string" && raw.name.trim() ? raw.name.trim() : "Workspace";
  const foldersRaw = Array.isArray(raw.folders) ? raw.folders : [];
  const folders: WorkspaceFolderRef[] = [];
  const seenPaths = new Set<string>();
  for (const item of foldersRaw) {
    const clean = sanitizeFolderRef(item);
    if (!clean) continue;
    const key = clean.kind === "space" ? clean.mountPoint : clean.scratchPath;
    if (seenPaths.has(key)) continue;
    seenPaths.add(key);
    folders.push(clean);
  }
  const primaryFolderId =
    typeof raw.primaryFolderId === "string" && folders.some((f) => f.id === raw.primaryFolderId)
      ? raw.primaryFolderId
      : folders[0]?.id;
  const createdAt =
    typeof raw.createdAt === "number" && Number.isFinite(raw.createdAt)
      ? raw.createdAt
      : updatedAtMs || Date.now();

  const defaultPolicy: Partial<AgentWorkspace["defaultPolicy"]> & {
    runtimeMode?: "read-only" | "approval-required" | "auto";
    interactionMode?: "default" | "plan";
  } | undefined = isPlainRecord(raw.defaultPolicy)
    ? {
        ...(raw.defaultPolicy.runtimeMode === "read-only" ||
        raw.defaultPolicy.runtimeMode === "approval-required" ||
        raw.defaultPolicy.runtimeMode === "auto"
          ? { runtimeMode: raw.defaultPolicy.runtimeMode }
          : {}),
        ...(raw.defaultPolicy.interactionMode === "default" ||
        raw.defaultPolicy.interactionMode === "plan"
          ? { interactionMode: raw.defaultPolicy.interactionMode }
          : {}),
      }
    : undefined;

  return {
    id,
    name,
    folders,
    ...(primaryFolderId ? { primaryFolderId } : {}),
    ...(defaultPolicy && Object.keys(defaultPolicy).length > 0 ? { defaultPolicy } : {}),
    ...(typeof raw.defaultProviderId === "string" && raw.defaultProviderId.trim()
      ? { defaultProviderId: raw.defaultProviderId.trim() }
      : {}),
    ...(typeof raw.defaultModelId === "string" && raw.defaultModelId.trim()
      ? { defaultModelId: raw.defaultModelId.trim() }
      : {}),
    ...(raw.pinned === true ? { pinned: true } : {}),
    ...(raw.archived === true ? { archived: true } : {}),
    createdAt,
    updatedAtMs: updatedAtMs || createdAt,
  };
}

function parseWorkspacesDoc(rawText: string): WorkspacesDocumentV1 {
  const trimmed = rawText.trim();
  if (!trimmed) {
    return { version: WORKSPACES_SCHEMA_VERSION, items: [] };
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    return { version: WORKSPACES_SCHEMA_VERSION, items: [] };
  }
  if (!isPlainRecord(parsed)) {
    return { version: WORKSPACES_SCHEMA_VERSION, items: [] };
  }
  if (typeof parsed.version === "number" && parsed.version > WORKSPACES_SCHEMA_VERSION) {
    throw new WorkspaceStoreVersionError(parsed.version);
  }
  const rawItems = Array.isArray(parsed.items) ? parsed.items : [];
  const items: StoredSyncRecord<AgentWorkspace>[] = [];
  for (const item of rawItems) {
    const clean = sanitizeWorkspaceRecord(item);
    if (clean) items.push(clean);
  }
  return { version: WORKSPACES_SCHEMA_VERSION, items };
}

function mergeWorkspacesDocs(docs: WorkspacesDocumentV1[]): WorkspacesDocumentV1 {
  const byId = new Map<string, StoredSyncRecord<AgentWorkspace>>();
  for (const doc of docs) {
    for (const rec of doc.items) {
      const prev = byId.get(rec.id);
      if (!prev) {
        byId.set(rec.id, rec);
        continue;
      }
      if (rec.updatedAtMs > prev.updatedAtMs) {
        byId.set(rec.id, rec);
      } else if (rec.updatedAtMs === prev.updatedAtMs && rec.removed === true) {
        byId.set(rec.id, rec);
      }
    }
  }
  const items = Array.from(byId.values()).sort((a, b) => a.id.localeCompare(b.id));
  return { version: WORKSPACES_SCHEMA_VERSION, items };
}

function serializeWorkspacesDoc(doc: WorkspacesDocumentV1): string {
  return JSON.stringify(doc, null, 2);
}

function extractLiveWorkspaces(doc: WorkspacesDocumentV1): AgentWorkspace[] {
  const live: AgentWorkspace[] = [];
  for (const item of doc.items) {
    if (item.removed === true) continue;
    const { removed: _drop, ...ws } = item;
    live.push(ws);
  }
  return live.sort((a, b) => {
    if (Boolean(a.pinned) !== Boolean(b.pinned)) return a.pinned ? -1 : 1;
    return a.createdAt - b.createdAt || a.name.localeCompare(b.name);
  });
}

export type WorkspaceStoreVfs = Pick<
  SpaceKernelApi["vfs"],
  "mkdir" | "readText" | "writeText" | "readTips" | "readVersionText" | "mergeWrite"
>;

export async function loadWorkspaces(
  vfs: WorkspaceStoreVfs,
  hasHomeMount: boolean,
): Promise<AgentWorkspace[]> {
  const path = workspaceConfigPath(hasHomeMount);
  let versionError: WorkspaceStoreVersionError | null = null;
  const parseChecked = (raw: string): WorkspacesDocumentV1 => {
    try {
      return parseWorkspacesDoc(raw);
    } catch (err) {
      if (err instanceof WorkspaceStoreVersionError) {
        versionError = err;
      }
      throw err;
    }
  };
  const res = await readMergedSpaceFile<WorkspacesDocumentV1>({
    vfs,
    path,
    useTips: hasHomeMount,
    parse: parseChecked,
    merge: mergeWorkspacesDocs,
    serialize: serializeWorkspacesDoc,
  });
  if (versionError) throw versionError;
  return res.exists ? extractLiveWorkspaces(res.value) : [];
}

async function readWorkspacesDocWithTips(
  vfs: WorkspaceStoreVfs,
  hasHomeMount: boolean,
): Promise<{ doc: WorkspacesDocumentV1; tips: string[]; dir: string; path: string }> {
  const dir = workspaceConfigDir(hasHomeMount);
  const path = workspaceConfigPath(hasHomeMount);
  let versionError: WorkspaceStoreVersionError | null = null;
  const parseChecked = (raw: string): WorkspacesDocumentV1 => {
    try {
      return parseWorkspacesDoc(raw);
    } catch (err) {
      if (err instanceof WorkspaceStoreVersionError) {
        versionError = err;
      }
      throw err;
    }
  };
  const res = await readMergedSpaceFile<WorkspacesDocumentV1>({
    vfs,
    path,
    useTips: hasHomeMount,
    parse: parseChecked,
    merge: mergeWorkspacesDocs,
    serialize: serializeWorkspacesDoc,
  });
  if (versionError) throw versionError;
  return {
    doc: res.exists ? res.value : { version: WORKSPACES_SCHEMA_VERSION, items: [] },
    tips: res.exists ? res.tipHexes : [],
    dir,
    path,
  };
}

export async function upsertWorkspaceRecord(
  vfs: WorkspaceStoreVfs,
  hasHomeMount: boolean,
  workspace: AgentWorkspace,
): Promise<AgentWorkspace[]> {
  const { doc, tips, dir, path } = await readWorkspacesDocWithTips(vfs, hasHomeMount);
  const clean = sanitizeWorkspaceRecord({
    ...workspace,
    updatedAtMs: Math.max(Date.now(), workspace.updatedAtMs || 0),
  });
  if (!clean || clean.removed) {
    throw new Error("Invalid workspace record");
  }
  const nextDoc = mergeWorkspacesDocs([
    doc,
    { version: WORKSPACES_SCHEMA_VERSION, items: [clean] },
  ]);
  const written = await writeMergedSpaceFile<WorkspacesDocumentV1>({
    vfs,
    dir,
    path,
    useTips: hasHomeMount,
    localValue: nextDoc,
    knownTipHexes: tips,
    parse: parseWorkspacesDoc,
    merge: mergeWorkspacesDocs,
    serialize: serializeWorkspacesDoc,
  });
  return extractLiveWorkspaces(written.value);
}

export async function removeWorkspaceRecord(
  vfs: WorkspaceStoreVfs,
  hasHomeMount: boolean,
  workspaceId: string,
): Promise<AgentWorkspace[]> {
  if (!workspaceId || workspaceId === SCRATCH_WORKSPACE_ID) {
    return loadWorkspaces(vfs, hasHomeMount);
  }
  const { doc, tips, dir, path } = await readWorkspacesDocWithTips(vfs, hasHomeMount);
  const existing = doc.items.find((i) => i.id === workspaceId);
  const nextUpdatedAt = Math.max(Date.now(), (existing?.updatedAtMs ?? 0) + 1);
  const nextDoc = mergeWorkspacesDocs([
    doc,
    {
      version: WORKSPACES_SCHEMA_VERSION,
      items: [{ id: workspaceId, updatedAtMs: nextUpdatedAt, removed: true }],
    },
  ]);
  const written = await writeMergedSpaceFile<WorkspacesDocumentV1>({
    vfs,
    dir,
    path,
    useTips: hasHomeMount,
    localValue: nextDoc,
    knownTipHexes: tips,
    parse: parseWorkspacesDoc,
    merge: mergeWorkspacesDocs,
    serialize: serializeWorkspacesDoc,
  });
  return extractLiveWorkspaces(written.value);
}
