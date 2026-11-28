import type { SpaceKernelApi, VfsMountInfo } from "@spacekernel/sdk";
import {
  allocateCtxMountPoint,
  isScratchDirPath,
  loadWorkspaces,
  normalizeSpaceSubpath,
  removeWorkspaceRecord,
  upsertWorkspaceRecord,
  type WorkspaceStoreVfs,
} from "../../config/workspaceStore.ts";
import {
  discoverWorkspaceProjectInstructions,
  formatResolvedWorkspaceSection,
  formatWorkspaceInstructionsSection,
  formatWorkspaceMountsSection,
  MAX_TOTAL_PROJECT_INSTRUCTIONS_BYTES,
  type InstructionDiscoveryRoot,
  type ProjectInstructionFile,
} from "../../context/workspaceContext.ts";
import {
  SCRATCH_WORKSPACE_ID,
  type AgentWorkspace,
  type ResolvedThreadWorkspace,
  type ResolvedWorkspaceFolder,
  type ThreadPolicy,
  type WorkspaceFolderRef,
} from "../../domain/types.ts";
import type { Plugin } from "../../kernel/kernel.ts";
import { TOKENS } from "../../kernel/tokens.ts";
import { generateUuid } from "../../utils/id.ts";

export interface WorkspaceSnapshot {
  mounts: VfsMountInfo[];
  spaceNamesByHex: Record<string, string>;
  activeSpaceName?: string;
  projectInstructions: ProjectInstructionFile[];
}

export interface CreateWorkspaceInput {
  name: string;
  folders: WorkspaceFolderRef[];
  primaryFolderId?: string;
  defaultPolicy?: Partial<ThreadPolicy>;
  defaultProviderId?: string;
  defaultModelId?: string;
  pinned?: boolean;
}

export interface UpdateWorkspaceInput {
  name?: string;
  folders?: WorkspaceFolderRef[];
  primaryFolderId?: string;
  defaultPolicy?: Partial<ThreadPolicy> | null;
  defaultProviderId?: string | null;
  defaultModelId?: string | null;
  pinned?: boolean;
  archived?: boolean;
}

export interface WorkspaceService {
  getSnapshot(): WorkspaceSnapshot;
  getMounts(): VfsMountInfo[];
  hasScratchMount(): boolean;
  getProjectInstructions(workspaceId?: string, scratchDir?: string | null): ProjectInstructionFile[];
  hasWritableCtxMount(): boolean;
  listWorkspaces(opts?: { includeArchived?: boolean }): AgentWorkspace[];
  getWorkspace(workspaceId: string): AgentWorkspace | null;
  reloadWorkspaces(): Promise<AgentWorkspace[]>;
  createWorkspace(input: CreateWorkspaceInput): Promise<AgentWorkspace>;
  updateWorkspace(workspaceId: string, patch: UpdateWorkspaceInput): Promise<AgentWorkspace>;
  deleteWorkspace(workspaceId: string): Promise<void>;
  allocateMountPoint(label: string, fallbackSeed?: string): string;
  isMountPointReferencedByOtherWorkspace(mountPoint: string, excludeWorkspaceId?: string): boolean;
  resolveThreadWorkspace(
    workspaceId?: string | null,
    scratchDir?: string | null,
  ): ResolvedThreadWorkspace;
  ensureScratchDir(scratchDir: string | null | undefined): Promise<boolean>;
  updateSnapshot(partial: Partial<WorkspaceSnapshot>, reason?: string): void;
  refreshFromVfs(): Promise<WorkspaceSnapshot>;
}

export type WorkspacePluginApi = {
  vfs: Pick<SpaceKernelApi["vfs"], "mounts" | "readdir" | "readText"> &
    Partial<WorkspaceStoreVfs>;
};

function formatMountSourceLabel(
  source: string,
  spaceNamesByHex: Readonly<Record<string, string>>,
): string {
  const spaceHex = source.startsWith("space:") ? source.split(":")[1] : undefined;
  if (spaceHex && spaceNamesByHex[spaceHex]) {
    return `${spaceNamesByHex[spaceHex]} (${source})`;
  }
  if (source === "workspace") return "App Workspace";
  return source;
}

function parseSpaceMountSubpath(source: string): { spaceHex: string; subpath: string } | null {
  if (!source.startsWith("space:")) return null;
  const rest = source.slice("space:".length);
  const colonIdx = rest.indexOf(":");
  if (colonIdx <= 0) {
    return { spaceHex: rest.toLowerCase(), subpath: "/" };
  }
  return {
    spaceHex: rest.slice(0, colonIdx).toLowerCase(),
    subpath: normalizeSpaceSubpath(rest.slice(colonIdx + 1)),
  };
}

function matchLiveMount(
  folder: Extract<WorkspaceFolderRef, { kind: "space" }>,
  ctxMounts: ReadonlyArray<VfsMountInfo>,
): VfsMountInfo | null {
  const exactMp = ctxMounts.find((m) => m.mountPoint === folder.mountPoint);
  if (exactMp) return exactMp;
  const targetSubpath = normalizeSpaceSubpath(folder.spaceSubpath);
  for (const m of ctxMounts) {
    const parsed = parseSpaceMountSubpath(m.source);
    if (
      parsed &&
      parsed.spaceHex === folder.spaceHex.toLowerCase() &&
      parsed.subpath === targetSubpath
    ) {
      return m;
    }
  }
  return null;
}

/**
 * Authoritative workspace runtime service owning:
 * - Persisted named multi-folder Workspaces (`/data/config/workspaces.json`)
 * - Live process `/ctx/*` and `/scratch` mounts & Space display names
 * - Per-thread workspace resolution (named workspace or automatic per-thread scratch workspace)
 * - Scoped multi-folder `AGENTS.md`/`CLAUDE.md` discovery into `ContextRegistry`
 */
export function createWorkspacePlugin(api: WorkspacePluginApi): Plugin {
  return {
    id: "core:workspace",
    name: "Workspace Registry, Mounts & Project Instructions",
    async setup(kernel) {
      const bus = kernel.require(TOKENS.eventBus);
      const contextRegistry = kernel.require(TOKENS.context);
      const config = kernel.optional(TOKENS.config);

      let snapshot: WorkspaceSnapshot = {
        mounts: [],
        spaceNamesByHex: {},
        activeSpaceName: undefined,
        projectInstructions: [],
      };
      let workspaces: AgentWorkspace[] = [];
      const instructionCacheByKey = new Map<string, ProjectInstructionFile[]>();
      const ensuredScratchDirs = new Set<string>();

      const hasWritableStoreVfs = (): boolean =>
        typeof api.vfs.writeText === "function" &&
        typeof api.vfs.mkdir === "function" &&
        typeof api.vfs.readTips === "function" &&
        typeof api.vfs.readVersionText === "function" &&
        typeof api.vfs.mergeWrite === "function";

      const hasHomeMount = (): boolean => {
        if (config) return config.hasHomeMount();
        return snapshot.mounts.some((m) => m.mountPoint === "/data");
      };

      const hasWritableMount = (mp: string): boolean =>
        snapshot.mounts.some((m) => m.mountPoint === mp && m.writable);

      const hasScratchMount = (): boolean =>
        hasWritableMount("/data") || hasWritableMount("/var");

      const isScratchPathMounted = (scratchPath: string): boolean => {
        if (scratchPath.startsWith("/data/scratch/")) return hasWritableMount("/data");
        if (scratchPath.startsWith("/var/scratch/")) return hasWritableMount("/var");
        return false;
      };

      const getCtxMounts = (): VfsMountInfo[] =>
        snapshot.mounts
          .filter((m) => m.mountPoint.startsWith("/ctx/"))
          .slice()
          .sort((a, b) => a.mountPoint.localeCompare(b.mountPoint));

      const emitWorkspacesChanged = (reason: string) => {
        instructionCacheByKey.clear();
        bus.emit("workspaces:changed", { workspaces: [...workspaces] });
        contextRegistry.markDirty(reason, {
          layer: "instruction",
          sectionKey: "workspace.instructions",
        });
        contextRegistry.markDirty(reason, {
          layer: "runtime_fact",
          sectionKey: "workspace.mounts",
        });
      };

      const resolveThreadWorkspace = (
        rawWorkspaceId?: string | null,
        rawScratchDir?: string | null,
      ): ResolvedThreadWorkspace => {
        const ctxMounts = getCtxMounts();
        const wsId = rawWorkspaceId?.trim() || SCRATCH_WORKSPACE_ID;
        const matchedWs =
          wsId !== SCRATCH_WORKSPACE_ID
            ? workspaces.find((w) => w.id === wsId) ?? null
            : null;

        if (!matchedWs) {
          const folders: ResolvedWorkspaceFolder[] = [];
          const cleanScratch = rawScratchDir?.trim().replace(/\/+$/, "") || null;
          if (cleanScratch && isScratchDirPath(cleanScratch)) {
            const mounted = isScratchPathMounted(cleanScratch);
            folders.push({
              id: "scratch-root",
              kind: "scratch",
              label: "Scratch",
              path: cleanScratch,
              primary: true,
              mounted,
              writable: mounted,
              desiredWritable: true,
              sourceLabel: "Automatic Scratch Workspace",
            });
          }
          const mountedRoots = folders.filter((f) => f.mounted).map((f) => f.path);
          return {
            workspaceId: SCRATCH_WORKSPACE_ID,
            isScratch: true,
            name: "Scratch",
            folders,
            primaryRoot: mountedRoots[0] ?? null,
            mountedRoots,
            missingSpaceFolders: [],
            otherNamespaceMounts: ctxMounts.map((m) => ({
              mountPoint: m.mountPoint,
              writable: m.writable,
              sourceLabel: formatMountSourceLabel(m.source, snapshot.spaceNamesByHex),
            })),
          };
        }

        const primaryId =
          matchedWs.primaryFolderId &&
          matchedWs.folders.some((f) => f.id === matchedWs.primaryFolderId)
            ? matchedWs.primaryFolderId
            : matchedWs.folders[0]?.id;

        const referencedCtxMountPoints = new Set<string>();
        const resolvedFolders: ResolvedWorkspaceFolder[] = matchedWs.folders.map((folder) => {
          const isPrimary = folder.id === primaryId;
          if (folder.kind === "scratch") {
            const mounted = isScratchPathMounted(folder.scratchPath);
            return {
              id: folder.id,
              kind: "scratch",
              label: folder.label,
              path: folder.scratchPath,
              primary: isPrimary,
              mounted,
              writable: mounted,
              desiredWritable: true,
              sourceLabel: "Scratch Folder",
            };
          }
          const live = matchLiveMount(folder, ctxMounts);
          const effectivePath = live?.mountPoint ?? folder.mountPoint;
          if (live) referencedCtxMountPoints.add(live.mountPoint);
          const spaceName = snapshot.spaceNamesByHex[folder.spaceHex];
          const sourceLabel = spaceName
            ? `${spaceName}${folder.spaceSubpath !== "/" ? `:${folder.spaceSubpath}` : ""}`
            : `space:${folder.spaceHex.slice(0, 8)}${folder.spaceSubpath !== "/" ? `:${folder.spaceSubpath}` : ""}`;
          return {
            id: folder.id,
            kind: "space",
            label: folder.label,
            path: effectivePath,
            primary: isPrimary,
            mounted: live !== null,
            writable: live ? live.writable : false,
            desiredWritable: folder.writable,
            sourceLabel,
            spaceHex: folder.spaceHex,
            spaceSubpath: folder.spaceSubpath,
          };
        });

        // Order primary folder first, preserving relative order of remaining folders.
        const orderedFolders = [
          ...resolvedFolders.filter((f) => f.primary),
          ...resolvedFolders.filter((f) => !f.primary),
        ];
        const mountedFolders = orderedFolders.filter((f) => f.mounted);
        const primaryMounted =
          mountedFolders.find((f) => f.primary) ?? mountedFolders[0] ?? null;

        const otherNamespaceMounts = ctxMounts
          .filter((m) => !referencedCtxMountPoints.has(m.mountPoint))
          .map((m) => ({
            mountPoint: m.mountPoint,
            writable: m.writable,
            sourceLabel: formatMountSourceLabel(m.source, snapshot.spaceNamesByHex),
          }));

        return {
          workspaceId: matchedWs.id,
          isScratch: false,
          name: matchedWs.name,
          folders: orderedFolders,
          primaryRoot: primaryMounted?.path ?? null,
          mountedRoots: mountedFolders.map((f) => f.path),
          missingSpaceFolders: orderedFolders.filter(
            (f) => f.kind === "space" && !f.mounted,
          ),
          otherNamespaceMounts,
        };
      };

      const discoverInstructionsForThread = async (
        workspaceId?: string | null,
        scratchDir?: string | null,
      ): Promise<ProjectInstructionFile[]> => {
        const resolved = resolveThreadWorkspace(workspaceId, scratchDir);
        const roots: InstructionDiscoveryRoot[] = resolved.folders
          .filter((f) => f.mounted)
          .map((f) => ({ path: f.path, primary: f.primary }));

        // Fallback for minimal environments/tests where threads have no workspace folders
        // or scratch mount but global `/ctx/*` mounts exist (preserves existing behavior).
        if (roots.length === 0 && resolved.isScratch && !scratchDir) {
          return snapshot.projectInstructions;
        }
        if (roots.length === 0) {
          return [];
        }

        const cacheKey = roots
          .map((r) => `${r.primary ? "*" : ""}${r.path}`)
          .join("|");
        const cached = instructionCacheByKey.get(cacheKey);
        if (cached) return cached;

        const discovered = await discoverWorkspaceProjectInstructions(api, roots);
        instructionCacheByKey.set(cacheKey, discovered);
        return discovered;
      };

      const reloadWorkspaces = async (): Promise<AgentWorkspace[]> => {
        if (!hasWritableStoreVfs()) {
          return workspaces;
        }
        try {
          workspaces = await loadWorkspaces(api.vfs as WorkspaceStoreVfs, hasHomeMount());
          emitWorkspacesChanged("workspace:reloaded");
        } catch {
          // Keep last known workspaces on transient storage error
        }
        return [...workspaces];
      };

      try {
        const initialMounts = await api.vfs.mounts();
        const initialInstructions = await discoverWorkspaceProjectInstructions(
          api,
          initialMounts,
        );
        snapshot = {
          mounts: initialMounts,
          spaceNamesByHex: {},
          activeSpaceName: undefined,
          projectInstructions: initialInstructions,
        };
      } catch {
        // Test or minimal VFS environment without mounts()
      }

      if (hasWritableStoreVfs()) {
        try {
          workspaces = await loadWorkspaces(api.vfs as WorkspaceStoreVfs, hasHomeMount());
        } catch {
          workspaces = [];
        }
      }

      let globalInstructionsDigest = formatWorkspaceInstructionsSection(snapshot.projectInstructions) ?? "";
      let globalMountsDigest = formatWorkspaceMountsSection(snapshot.mounts, {}, undefined);

      const unregInstructions = contextRegistry.registerSection({
        key: "workspace.instructions",
        layer: "instruction",
        ownerPluginId: "core:workspace",
        priority: 10,
        maxBytes: MAX_TOTAL_PROJECT_INSTRUCTIONS_BYTES,
        render: async (ctx) => {
          const docs = await discoverInstructionsForThread(ctx.workspaceId, ctx.scratchDir);
          return formatWorkspaceInstructionsSection(docs);
        },
      });

      const unregMounts = contextRegistry.registerSection({
        key: "workspace.mounts",
        layer: "runtime_fact",
        ownerPluginId: "core:workspace",
        priority: 10,
        render: (ctx) => {
          const resolved = resolveThreadWorkspace(ctx.workspaceId, ctx.scratchDir);
          if (
            resolved.isScratch &&
            resolved.folders.length === 0 &&
            resolved.otherNamespaceMounts.length > 0 &&
            !ctx.scratchDir
          ) {
            return formatWorkspaceMountsSection(
              snapshot.mounts,
              snapshot.spaceNamesByHex,
              snapshot.activeSpaceName,
            );
          }
          return formatResolvedWorkspaceSection(resolved, snapshot.activeSpaceName);
        },
      });

      kernel.onDispose(() => {
        unregInstructions();
        unregMounts();
      });

      const service: WorkspaceService = {
        getSnapshot() {
          return snapshot;
        },

        getMounts() {
          return snapshot.mounts;
        },

        hasScratchMount,

        getProjectInstructions(workspaceId, scratchDir) {
          if (!workspaceId && !scratchDir) {
            return snapshot.projectInstructions;
          }
          const resolved = resolveThreadWorkspace(workspaceId, scratchDir);
          const cacheKey = resolved.folders
            .filter((f) => f.mounted)
            .map((f) => `${f.primary ? "*" : ""}${f.path}`)
            .join("|");
          return instructionCacheByKey.get(cacheKey) ?? snapshot.projectInstructions;
        },

        hasWritableCtxMount() {
          return (
            hasScratchMount() ||
            snapshot.mounts.some((m) => m.mountPoint.startsWith("/ctx/") && m.writable)
          );
        },

        listWorkspaces(opts) {
          const includeArchived = opts?.includeArchived ?? false;
          return workspaces
            .filter((w) => includeArchived || !w.archived)
            .map((w) => ({ ...w, folders: w.folders.map((f) => ({ ...f })) }));
        },

        getWorkspace(workspaceId) {
          if (!workspaceId || workspaceId === SCRATCH_WORKSPACE_ID) return null;
          const found = workspaces.find((w) => w.id === workspaceId);
          return found ? { ...found, folders: found.folders.map((f) => ({ ...f })) } : null;
        },

        reloadWorkspaces,

        async createWorkspace(input) {
          const now = Date.now();
          const cleanName = input.name.trim() || "Workspace";
          const folders = input.folders.map((f) => ({
            ...f,
            id: f.id?.trim() || `fld_${generateUuid()}`,
          }));
          const primaryFolderId =
            input.primaryFolderId && folders.some((f) => f.id === input.primaryFolderId)
              ? input.primaryFolderId
              : folders[0]?.id;
          const ws: AgentWorkspace = {
            id: `ws_${generateUuid()}`,
            name: cleanName,
            folders,
            ...(primaryFolderId ? { primaryFolderId } : {}),
            ...(input.defaultPolicy ? { defaultPolicy: input.defaultPolicy } : {}),
            ...(input.defaultProviderId ? { defaultProviderId: input.defaultProviderId } : {}),
            ...(input.defaultModelId ? { defaultModelId: input.defaultModelId } : {}),
            ...(input.pinned ? { pinned: true } : {}),
            createdAt: now,
            updatedAtMs: now,
          };
          if (hasWritableStoreVfs()) {
            workspaces = await upsertWorkspaceRecord(
              api.vfs as WorkspaceStoreVfs,
              hasHomeMount(),
              ws,
            );
          } else {
            workspaces = [...workspaces, ws];
          }
          emitWorkspacesChanged("workspace:created");
          return workspaces.find((w) => w.id === ws.id) ?? ws;
        },

        async updateWorkspace(workspaceId, patch) {
          const existing = workspaces.find((w) => w.id === workspaceId);
          if (!existing) {
            throw new Error(`Workspace "${workspaceId}" not found.`);
          }
          const folders = patch.folders
            ? patch.folders.map((f) => ({
                ...f,
                id: f.id?.trim() || `fld_${generateUuid()}`,
              }))
            : existing.folders;
          const candidatePrimary =
            patch.primaryFolderId !== undefined
              ? patch.primaryFolderId
              : existing.primaryFolderId;
          const primaryFolderId =
            candidatePrimary && folders.some((f) => f.id === candidatePrimary)
              ? candidatePrimary
              : folders[0]?.id;

          const updated: AgentWorkspace = {
            ...existing,
            name: patch.name !== undefined ? patch.name.trim() || existing.name : existing.name,
            folders,
            ...(primaryFolderId ? { primaryFolderId } : { primaryFolderId: undefined }),
            ...(patch.defaultPolicy === null
              ? { defaultPolicy: undefined }
              : patch.defaultPolicy !== undefined
                ? { defaultPolicy: patch.defaultPolicy }
                : {}),
            ...(patch.defaultProviderId === null
              ? { defaultProviderId: undefined }
              : patch.defaultProviderId !== undefined
                ? { defaultProviderId: patch.defaultProviderId }
                : {}),
            ...(patch.defaultModelId === null
              ? { defaultModelId: undefined }
              : patch.defaultModelId !== undefined
                ? { defaultModelId: patch.defaultModelId }
                : {}),
            ...(patch.pinned !== undefined ? { pinned: patch.pinned } : {}),
            ...(patch.archived !== undefined ? { archived: patch.archived } : {}),
            updatedAtMs: Math.max(Date.now(), existing.updatedAtMs + 1),
          };
          if (hasWritableStoreVfs()) {
            workspaces = await upsertWorkspaceRecord(
              api.vfs as WorkspaceStoreVfs,
              hasHomeMount(),
              updated,
            );
          } else {
            workspaces = workspaces.map((w) => (w.id === workspaceId ? updated : w));
          }
          emitWorkspacesChanged("workspace:updated");
          return workspaces.find((w) => w.id === workspaceId) ?? updated;
        },

        async deleteWorkspace(workspaceId) {
          if (workspaceId === SCRATCH_WORKSPACE_ID) return;
          if (hasWritableStoreVfs()) {
            workspaces = await removeWorkspaceRecord(
              api.vfs as WorkspaceStoreVfs,
              hasHomeMount(),
              workspaceId,
            );
          } else {
            workspaces = workspaces.filter((w) => w.id !== workspaceId);
          }
          emitWorkspacesChanged("workspace:deleted");
        },

        allocateMountPoint(label, fallbackSeed) {
          const used = new Set<string>();
          for (const m of snapshot.mounts) {
            if (m.mountPoint.startsWith("/ctx/")) used.add(m.mountPoint);
          }
          for (const ws of workspaces) {
            for (const f of ws.folders) {
              if (f.kind === "space") used.add(f.mountPoint);
            }
          }
          return allocateCtxMountPoint(label, used, fallbackSeed);
        },

        isMountPointReferencedByOtherWorkspace(mountPoint, excludeWorkspaceId) {
          const clean = mountPoint.replace(/\/+$/, "");
          return workspaces.some(
            (ws) =>
              ws.id !== excludeWorkspaceId &&
              !ws.archived &&
              ws.folders.some(
                (f) => f.kind === "space" && f.mountPoint.replace(/\/+$/, "") === clean,
              ),
          );
        },

        resolveThreadWorkspace,

        async ensureScratchDir(scratchDir) {
          const clean = scratchDir?.trim().replace(/\/+$/, "");
          if (!clean || !isScratchDirPath(clean) || !isScratchPathMounted(clean)) {
            return false;
          }
          if (ensuredScratchDirs.has(clean)) return true;
          if (typeof api.vfs.mkdir !== "function") return false;
          const parent = clean.startsWith("/data/scratch/") ? "/data/scratch" : "/var/scratch";
          try {
            await api.vfs.mkdir(parent);
          } catch {
            // Parent already exists
          }
          try {
            await api.vfs.mkdir(clean);
            ensuredScratchDirs.add(clean);
            return true;
          } catch (err) {
            const msg = err instanceof Error ? err.message.toLowerCase() : String(err).toLowerCase();
            if (msg.includes("already") || msg.includes("exists")) {
              ensuredScratchDirs.add(clean);
              return true;
            }
            return false;
          }
        },

        updateSnapshot(partial, reason = "workspace:updated") {
          snapshot = {
            mounts: partial.mounts ?? snapshot.mounts,
            spaceNamesByHex: partial.spaceNamesByHex ?? snapshot.spaceNamesByHex,
            activeSpaceName:
              "activeSpaceName" in partial
                ? partial.activeSpaceName
                : snapshot.activeSpaceName,
            projectInstructions:
              partial.projectInstructions ?? snapshot.projectInstructions,
          };
          instructionCacheByKey.clear();

          const nextInstructionsDigest =
            formatWorkspaceInstructionsSection(snapshot.projectInstructions) ?? "";
          if (nextInstructionsDigest !== globalInstructionsDigest) {
            globalInstructionsDigest = nextInstructionsDigest;
            contextRegistry.markDirty(reason, {
              layer: "instruction",
              sectionKey: "workspace.instructions",
            });
          }

          const nextMountsDigest = formatWorkspaceMountsSection(
            snapshot.mounts,
            snapshot.spaceNamesByHex,
            snapshot.activeSpaceName,
          );
          if (nextMountsDigest !== globalMountsDigest) {
            globalMountsDigest = nextMountsDigest;
            contextRegistry.markDirty(reason, {
              layer: "runtime_fact",
              sectionKey: "workspace.mounts",
            });
          }
        },

        async refreshFromVfs() {
          const mounts = await api.vfs.mounts();
          const projectInstructions = await discoverWorkspaceProjectInstructions(
            api,
            mounts,
          );
          instructionCacheByKey.clear();
          this.updateSnapshot(
            { mounts, projectInstructions },
            "workspace:refreshed",
          );
          return snapshot;
        },
      };

      kernel.provide(TOKENS.workspace, service);
    },
  };
}
