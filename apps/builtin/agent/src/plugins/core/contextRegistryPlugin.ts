import type { Tool } from "@earendil-works/pi-ai";
import { toToolDeclaration } from "@earendil-works/pi-ai/utils/transcript";
import { compareCodeUnits } from "@spacekernel/sdk";
import type {
  ActivePlanSummary,
  ContextBaselineSnapshot,
  ContextLayer,
  ContextSectionRegistration,
  ThreadOrigin,
  ThreadPolicy,
} from "../../domain/types.ts";
import type { Plugin } from "../../kernel/kernel.ts";
import { TOKENS } from "../../kernel/tokens.ts";
import { formatSize, truncateHead } from "../../utils/truncate.ts";

export interface ContextResolutionInput {
  threadId: string;
  origin: ThreadOrigin;
  policy: ThreadPolicy;
  activePlan: ActivePlanSummary | null;
  workspaceId?: string;
  scratchDir?: string | null;
}

export interface ResolvedContextLayers {
  instruction: Record<string, string>;
  runtime_fact: Record<string, string>;
}

export interface ContextRegistryService {
  registerSection(spec: ContextSectionRegistration): () => void;
  unregisterSection(key: string, ownerPluginId?: string): void;
  listSections(): Array<{ key: string; layer: ContextLayer; ownerPluginId: string; priority: number }>;
  markDirty(
    reason: string,
    opts?: { threadId?: string; layer?: ContextLayer; sectionKey?: string },
  ): void;
  resolveSections(input: ContextResolutionInput): Promise<ResolvedContextLayers>;
  diffSections(
    prevSections: Readonly<Record<string, string>>,
    nextSections: Readonly<Record<string, string>>,
  ): Record<string, string | null> | null;
  buildBaselineSnapshot(
    input: ContextResolutionInput,
    initialTools: ReadonlyArray<Tool>,
    systemPrompt: string,
  ): Promise<{
    baseline: ContextBaselineSnapshot;
    runtimeFacts: Record<string, string>;
  }>;
}

function isIntegerLikeKey(key: string): boolean {
  return /^(?:0|[1-9]\d*)$/.test(key);
}

export function createContextRegistryPlugin(): Plugin {
  return {
    id: "core:context",
    name: "Dual-Layer Context Section Registry",
    setup(kernel) {
      const bus = kernel.require(TOKENS.eventBus);
      const sections = new Map<string, ContextSectionRegistration>();

      const service: ContextRegistryService = {
        registerSection(spec) {
          const key = spec.key.trim();
          if (!key) {
            throw new Error("Context section key cannot be empty.");
          }
          if (isIntegerLikeKey(key)) {
            throw new Error(`Context section key "${key}" must not be integer-like.`);
          }
          const existing = sections.get(key);
          if (existing && existing.ownerPluginId !== spec.ownerPluginId) {
            throw new Error(
              `Context section "${key}" is owned by "${existing.ownerPluginId}" (cannot be overwritten by "${spec.ownerPluginId}").`,
            );
          }
          sections.set(key, { ...spec, key });
          bus.emit("context:dirty", {
            reason: `section:registered:${key}`,
            layer: spec.layer,
            sectionKey: key,
          });
          return () => {
            const current = sections.get(key);
            if (current && current.ownerPluginId === spec.ownerPluginId) {
              sections.delete(key);
              bus.emit("context:dirty", {
                reason: `section:retired:${key}`,
                layer: spec.layer,
                sectionKey: key,
              });
            }
          };
        },

        unregisterSection(key, ownerPluginId) {
          const existing = sections.get(key);
          if (!existing) return;
          if (ownerPluginId !== undefined && existing.ownerPluginId !== ownerPluginId) {
            throw new Error(
              `Plugin "${ownerPluginId}" cannot unregister context section "${key}" owned by "${existing.ownerPluginId}".`,
            );
          }
          sections.delete(key);
          bus.emit("context:dirty", {
            reason: `section:retired:${key}`,
            layer: existing.layer,
            sectionKey: key,
          });
        },

        listSections() {
          return [...sections.values()]
            .sort((a, b) =>
              a.priority !== b.priority
                ? a.priority - b.priority
                : compareCodeUnits(a.key, b.key),
            )
            .map((s) => ({
              key: s.key,
              layer: s.layer,
              ownerPluginId: s.ownerPluginId,
              priority: s.priority,
            }));
        },

        markDirty(reason, opts) {
          bus.emit("context:dirty", {
            reason,
            threadId: opts?.threadId,
            layer: opts?.layer,
            sectionKey: opts?.sectionKey,
          });
        },

        async resolveSections(input) {
          const instruction: Record<string, string> = {};
          const runtime_fact: Record<string, string> = {};

          const ordered = [...sections.values()].sort((a, b) =>
            a.priority !== b.priority
              ? a.priority - b.priority
              : compareCodeUnits(a.key, b.key),
          );

          for (const spec of ordered) {
            let rendered: string | null = null;
            try {
              rendered = await spec.render(input);
            } catch (err) {
              console.warn(`[contextRegistry] section "${spec.key}" render failed:`, err);
              continue;
            }
            if (!rendered || !rendered.trim()) continue;
            let text = rendered.trim();
            if (typeof spec.maxBytes === "number" && spec.maxBytes > 0) {
              const clipped = truncateHead(text, {
                maxLines: 500,
                maxBytes: spec.maxBytes,
              });
              if (clipped.truncated) {
                text = `${clipped.content}\n\n[Truncated section "${spec.key}" to ${formatSize(spec.maxBytes)}]`;
              }
            }
            if (spec.layer === "instruction") {
              instruction[spec.key] = text;
            } else {
              runtime_fact[spec.key] = text;
            }
          }

          return { instruction, runtime_fact };
        },

        diffSections(prevSections, nextSections) {
          const patches: Record<string, string | null> = {};
          let changed = false;

          const allKeys = new Set([
            ...Object.keys(prevSections),
            ...Object.keys(nextSections),
          ]);
          const sortedKeys = [...allKeys].sort(compareCodeUnits);

          for (const key of sortedKeys) {
            const prevVal = prevSections[key];
            const nextVal = nextSections[key];
            if (nextVal === undefined) {
              if (prevVal !== undefined) {
                patches[key] = null;
                changed = true;
              }
            } else if (prevVal !== nextVal) {
              patches[key] = nextVal;
              changed = true;
            }
          }

          return changed ? patches : null;
        },

        async buildBaselineSnapshot(input, initialTools, systemPrompt) {
          const resolved = await this.resolveSections(input);
          return {
            baseline: {
              systemPrompt,
              sections: resolved.instruction,
              tools: initialTools.map(toToolDeclaration),
            },
            runtimeFacts: resolved.runtime_fact,
          };
        },
      };

      kernel.provide(TOKENS.context, service);
    },
  };
}
