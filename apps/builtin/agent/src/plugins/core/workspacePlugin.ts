import type { SpaceKernelApi, VfsMountInfo } from "@spacekernel/sdk";
import {
  discoverWorkspaceProjectInstructions,
  formatWorkspaceInstructionsSection,
  formatWorkspaceMountsSection,
  MAX_PROJECT_INSTRUCTIONS_BYTES,
  type ProjectInstructionFile,
} from "../../context/workspaceContext.ts";
import type { Plugin } from "../../kernel/kernel.ts";
import { TOKENS } from "../../kernel/tokens.ts";

export interface WorkspaceSnapshot {
  mounts: VfsMountInfo[];
  spaceNamesByHex: Record<string, string>;
  activeSpaceName?: string;
  projectInstructions: ProjectInstructionFile[];
}

export interface WorkspaceService {
  getSnapshot(): WorkspaceSnapshot;
  getMounts(): VfsMountInfo[];
  getProjectInstructions(): ProjectInstructionFile[];
  hasWritableCtxMount(): boolean;
  updateSnapshot(partial: Partial<WorkspaceSnapshot>, reason?: string): void;
  refreshFromVfs(): Promise<WorkspaceSnapshot>;
}

function normalizeMountsDigest(
  mounts: ReadonlyArray<VfsMountInfo>,
  spaceNamesByHex: Readonly<Record<string, string>>,
  activeSpaceName?: string,
): string {
  return formatWorkspaceMountsSection(mounts, spaceNamesByHex, activeSpaceName);
}

function normalizeInstructionsDigest(
  files: ReadonlyArray<ProjectInstructionFile>,
): string {
  return formatWorkspaceInstructionsSection(files) ?? "";
}

/**
 * Authoritative workspace runtime service owning `/ctx/*` mounts, active Space
 * labels, and `AGENTS.md`/`CLAUDE.md` discovery. Publishes cleanly into the
 * dual-layer `ContextRegistry` (`workspace.instructions` vs `workspace.mounts`).
 */
export function createWorkspacePlugin(
  api: Pick<SpaceKernelApi, "vfs">,
): Plugin {
  return {
    id: "core:workspace",
    name: "Workspace Mounts & Project Instructions",
    async setup(kernel) {
      const contextRegistry = kernel.require(TOKENS.context);

      let snapshot: WorkspaceSnapshot = {
        mounts: [],
        spaceNamesByHex: {},
        activeSpaceName: undefined,
        projectInstructions: [],
      };
      let instructionsDigest = "";
      let mountsDigest = normalizeMountsDigest([], {}, undefined);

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
        instructionsDigest = normalizeInstructionsDigest(initialInstructions);
        mountsDigest = normalizeMountsDigest(initialMounts, {}, undefined);
      } catch {
        // Test or minimal VFS environment without mounts()
      }

      const unregInstructions = contextRegistry.registerSection({
        key: "workspace.instructions",
        layer: "instruction",
        ownerPluginId: "core:workspace",
        priority: 10,
        maxBytes: MAX_PROJECT_INSTRUCTIONS_BYTES * 2,
        render: () => formatWorkspaceInstructionsSection(snapshot.projectInstructions),
      });

      const unregMounts = contextRegistry.registerSection({
        key: "workspace.mounts",
        layer: "runtime_fact",
        ownerPluginId: "core:workspace",
        priority: 10,
        render: () =>
          formatWorkspaceMountsSection(
            snapshot.mounts,
            snapshot.spaceNamesByHex,
            snapshot.activeSpaceName,
          ),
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

        getProjectInstructions() {
          return snapshot.projectInstructions;
        },

        hasWritableCtxMount() {
          return snapshot.mounts.some(
            (m) => m.mountPoint.startsWith("/ctx/") && m.writable,
          );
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

          const nextInstructionsDigest = normalizeInstructionsDigest(
            snapshot.projectInstructions,
          );
          if (nextInstructionsDigest !== instructionsDigest) {
            instructionsDigest = nextInstructionsDigest;
            contextRegistry.markDirty(reason, {
              layer: "instruction",
              sectionKey: "workspace.instructions",
            });
          }

          const nextMountsDigest = normalizeMountsDigest(
            snapshot.mounts,
            snapshot.spaceNamesByHex,
            snapshot.activeSpaceName,
          );
          if (nextMountsDigest !== mountsDigest) {
            mountsDigest = nextMountsDigest;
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
