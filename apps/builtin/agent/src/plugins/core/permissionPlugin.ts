import {
  extractAgentHomeSubpath,
  isAnyScratchPath,
} from "../../config/homeRoot.ts";
import type {
  ApprovalResolution,
  PlanApprovalResolution,
  RequestResponseCapability,
  RuntimeRequestKind,
  RuntimeRequestPayloadByKind,
  RuntimeRequestRecord,
  RuntimeRequestResolution,
  RuntimeRequestResolutionByKind,
  ThreadOriginKind,
  ThreadPolicy,
  ToolEffect,
  UserInputResolution,
} from "../../domain/types.ts";
export {
  assertAgentPolicyTransition,
  assertCanDriveThread,
  assertChildPolicy,
  assertPeerCreatePolicy,
  assertPolicyWithinCeiling,
  INTERACTION_MODE_RANK,
  isInteractionModeBroader,
  isRuntimeModeBroader,
  RUNTIME_MODE_RANK,
  type CallerAuthority,
} from "../../domain/policy.ts";
import { isSpaceKernelError } from "@spacekernel/sdk";
import type { Plugin } from "../../kernel/kernel.ts";
import { TOKENS } from "../../kernel/tokens.ts";
import { generateUuid } from "../../utils/id.ts";

export interface PolicyGateInput {
  threadId: string;
  originKind: ThreadOriginKind;
  policy: ThreadPolicy;
  toolCallId: string;
  parentToolCallId?: string;
  toolName: string;
  effect: ToolEffect;
  readOnlyHint?: boolean;
  supportsReadOnlySandbox?: boolean;
  allowSubagent?: boolean;
  args: Record<string, unknown>;
  diffPreview?: { diff: string; addedLines: number; removedLines: number };
}

export type PolicyGateOutcome =
  | { allowed: true }
  | { allowed: false; code: string; reason: string; feedback?: string };

export type OpenRequestInput<K extends RuntimeRequestKind = RuntimeRequestKind> =
  K extends RuntimeRequestKind
    ? {
        threadId: string;
        kind: K;
        payload: RuntimeRequestPayloadByKind[K];
        /** Maximum ms to hold open synchronously before downgrading to offline `message` capability. `null` waits indefinitely (tool approval). */
        syncWaitMs?: number | null;
      }
    : never;

export type OpenRequestOutcome<
  R extends RuntimeRequestResolution = RuntimeRequestResolution,
> =
  | {
      requestId: string;
      resolved: true;
      resolution: R;
    }
  | {
      requestId: string;
      resolved: false;
    };

export interface PermissionService {
  setSyncWaitTimeoutMs(ms: number): void;
  getSyncWaitTimeoutMs(): number;
  getPendingPolicyIntent(threadId: string): Partial<ThreadPolicy> | null;
  stagePolicyChange(
    threadId: string,
    patch: Partial<ThreadPolicy>,
    opts?: { immediate?: boolean },
  ): Promise<ThreadPolicy>;
  commitPendingPolicyIntents(threadId: string): Promise<ThreadPolicy | null>;
  isToolSessionApproved(threadId: string, toolName: string): boolean;
  listPendingRequests(threadId?: string): RuntimeRequestRecord[];
  openRequest<K extends RuntimeRequestKind>(
    input: OpenRequestInput<K>,
  ): Promise<OpenRequestOutcome<RuntimeRequestResolutionByKind[K]>>;
  resolveRequest(
    requestId: string,
    resolution: RuntimeRequestResolution,
  ): Promise<RuntimeRequestRecord | null>;
  cancelPendingForThread(threadId: string, reason?: string): Promise<void>;
  checkPolicyGate(input: PolicyGateInput): Promise<PolicyGateOutcome>;
}

function isApprovalResolution(res: RuntimeRequestResolution): res is ApprovalResolution {
  return (
    res.decision === "approve_once" ||
    res.decision === "approve_session" ||
    res.decision === "decline" ||
    res.decision === "cancel"
  );
}

function isUserInputResolution(res: RuntimeRequestResolution): res is UserInputResolution {
  return res.decision === "answered" || res.decision === "cancel";
}

function isPlanApprovalResolution(
  res: RuntimeRequestResolution,
): res is PlanApprovalResolution {
  return (
    res.decision === "approve_plan" ||
    res.decision === "revise_plan" ||
    res.decision === "cancel"
  );
}

export const permissionPlugin: Plugin = {
  id: "core:permissions",
  name: "Unified PolicyGate & Durable Request Manager",
  setup(kernel) {
    const bus = kernel.require(TOKENS.eventBus);
    const threads = kernel.require(TOKENS.threads);
    const contextRegistry = kernel.require(TOKENS.context);
    const workspace = kernel.optional(TOKENS.workspace);

    let defaultSyncWaitMs = 1500;
    const pendingPolicyIntents = new Map<string, Partial<ThreadPolicy>>();
    const sessionApprovedTools = new Map<string, Set<string>>();

    interface LiveWaiter {
      requestId: string;
      threadId: string;
      resolve: (res: RuntimeRequestResolution) => void;
    }
    const liveWaiters = new Map<string, LiveWaiter>();

    const unregPolicySection = contextRegistry.registerSection({
      key: "thread.policy",
      layer: "runtime_fact",
      ownerPluginId: "core:permissions",
      priority: 20,
      render: ({ policy }) => {
        const lines = [
          `runtimeMode: ${policy.runtimeMode}`,
          `interactionMode: ${policy.interactionMode}`,
          `maxDelegationDepth: ${policy.maxDelegationDepth}`,
        ];
        if (policy.interactionMode === "plan") {
          lines.push(
            "PLAN MODE ACTIVE: Explore read-only only. Mutating workspace files or external writes are blocked, and bash runs in a read-only VFS sandbox (all writes denied) until the user approves your plan via propose_plan.",
          );
        }
        return lines.join("\n");
      },
    });

    const unsubThreadDelete = bus.on("thread:changed", ({ threadId, kind }) => {
      if (kind !== "deleted") return;
      pendingPolicyIntents.delete(threadId);
      sessionApprovedTools.delete(threadId);
      for (const [reqId, waiter] of Array.from(liveWaiters.entries())) {
        if (waiter.threadId === threadId) {
          waiter.resolve({ decision: "cancel" });
          liveWaiters.delete(reqId);
        }
      }
    });

    kernel.onDispose(() => {
      unsubThreadDelete();
      for (const waiter of liveWaiters.values()) {
        waiter.resolve({ decision: "cancel" });
      }
      liveWaiters.clear();
      pendingPolicyIntents.clear();
      sessionApprovedTools.clear();
      unregPolicySection();
    });

    const isMutatingEffect = (effect: ToolEffect, readOnlyHint?: boolean): boolean => {
      if (effect === "write" || effect === "exec") return true;
      if (effect === "external") return !readOnlyHint;
      return false;
    };

    const isSensitivePersistenceWrite = (
      effect: ToolEffect,
      args: Record<string, unknown>,
    ): boolean => {
      if (effect !== "write") return false;
      const rawPath = typeof args.path === "string" ? args.path.trim() : "";
      if (!rawPath) return false;
      const normalized = `/${rawPath.replace(/^\/+/, "").split("/").filter(Boolean).join("/")}`;
      const home = extractAgentHomeSubpath(normalized);
      if (!home) return false;
      return (
        home.subpath === "/extensions" ||
        home.subpath.startsWith("/extensions/") ||
        home.subpath === "/skills" ||
        home.subpath.startsWith("/skills/")
      );
    };

    const isOutsideWorkspaceWrite = (
      threadId: string,
      effect: ToolEffect,
      args: Record<string, unknown>,
    ): boolean => {
      if (effect !== "write" || !workspace) return false;
      const rawPath = typeof args.path === "string" ? args.path.trim() : "";
      if (!rawPath) return false;
      const threadState = threads.getCachedState(threadId);
      if (!threadState) return false;
      const resolved = workspace.resolveThreadWorkspace(
        threadState.workspaceId,
        threadState.scratchDir,
      );
      if (resolved.mountedRoots.length === 0) return false;
      const absPath = rawPath.startsWith("/")
        ? `/${rawPath.replace(/^\/+/, "").split("/").filter(Boolean).join("/")}`
        : resolved.primaryRoot
          ? `${resolved.primaryRoot.replace(/\/+$/, "")}/${rawPath.split("/").filter(Boolean).join("/")}`
          : `/${rawPath.split("/").filter(Boolean).join("/")}`;
      if (!absPath.startsWith("/open/") && !isAnyScratchPath(absPath)) {
        return false;
      }
      return !resolved.mountedRoots.some((root) => {
        const cleanRoot = root.replace(/\/+$/, "");
        return absPath === cleanRoot || absPath.startsWith(`${cleanRoot}/`);
      });
    };

    const service: PermissionService = {
      setSyncWaitTimeoutMs(ms) {
        defaultSyncWaitMs = Math.max(0, ms);
      },

      getSyncWaitTimeoutMs() {
        return defaultSyncWaitMs;
      },

      getPendingPolicyIntent(threadId) {
        return pendingPolicyIntents.get(threadId) ?? null;
      },

      async stagePolicyChange(threadId, patch, opts) {
        const current = await threads.get(threadId);
        const isActiveRun =
          current.status === "running" || current.status === "queued";

        if (isActiveRun && opts?.immediate !== true) {
          const prevIntent = pendingPolicyIntents.get(threadId) ?? {};
          const mergedIntent = { ...prevIntent, ...patch };
          const previewPolicy: ThreadPolicy = {
            ...current.policy,
            ...mergedIntent,
          };
          const differsFromCurrent =
            previewPolicy.runtimeMode !== current.policy.runtimeMode ||
            previewPolicy.interactionMode !== current.policy.interactionMode ||
            previewPolicy.maxDelegationDepth !== current.policy.maxDelegationDepth;
          if (!differsFromCurrent) {
            pendingPolicyIntents.delete(threadId);
            bus.emit("policy:changed", {
              threadId,
              policy: current.policy,
              staged: false,
            });
            return current.policy;
          }
          pendingPolicyIntents.set(threadId, mergedIntent);
          bus.emit("policy:changed", {
            threadId,
            policy: previewPolicy,
            staged: true,
          });
          return previewPolicy;
        }

        const prevPending = pendingPolicyIntents.get(threadId);
        pendingPolicyIntents.delete(threadId);
        const nextPolicy: ThreadPolicy = {
          ...current.policy,
          ...prevPending,
          ...patch,
        };
        await threads.patchMeta(threadId, { policy: nextPolicy });
        contextRegistry.markDirty("policy:updated", {
          threadId,
          layer: "runtime_fact",
          sectionKey: "thread.policy",
        });
        bus.emit("policy:changed", {
          threadId,
          policy: nextPolicy,
          staged: false,
        });
        return nextPolicy;
      },

      async commitPendingPolicyIntents(threadId) {
        const intent = pendingPolicyIntents.get(threadId);
        if (!intent) return null;
        pendingPolicyIntents.delete(threadId);
        const current = await threads.get(threadId);
        const nextPolicy: ThreadPolicy = { ...current.policy, ...intent };
        await threads.patchMeta(threadId, { policy: nextPolicy });
        contextRegistry.markDirty("policy:committed", {
          threadId,
          layer: "runtime_fact",
          sectionKey: "thread.policy",
        });
        bus.emit("policy:changed", {
          threadId,
          policy: nextPolicy,
          staged: false,
        });
        return nextPolicy;
      },

      isToolSessionApproved(threadId, toolName) {
        return sessionApprovedTools.get(threadId)?.has(toolName) ?? false;
      },

      listPendingRequests(threadId) {
        return threads.listPendingRequests(threadId);
      },

      async openRequest<K extends RuntimeRequestKind>(
        input: OpenRequestInput<K>,
      ): Promise<OpenRequestOutcome<RuntimeRequestResolutionByKind[K]>> {
        const requestId = `req_${generateUuid()}`;
        const initialCap: RequestResponseCapability = "live";
        const buildOpenedEvent = (cap: RequestResponseCapability) => {
          if (input.kind === "approval") {
            return {
              type: "request.opened" as const,
              requestId,
              kind: "approval" as const,
              payload: input.payload,
              responseCapability: cap,
            };
          }
          if (input.kind === "user_input") {
            return {
              type: "request.opened" as const,
              requestId,
              kind: "user_input" as const,
              payload: input.payload,
              responseCapability: cap,
            };
          }
          return {
            type: "request.opened" as const,
            requestId,
            kind: "plan_approval" as const,
            payload: input.payload,
            responseCapability: cap,
          };
        };

        await threads.append(input.threadId, buildOpenedEvent(initialCap));

        const waitMs =
          input.kind === "approval"
            ? input.syncWaitMs ?? null
            : input.syncWaitMs !== undefined
              ? input.syncWaitMs
              : defaultSyncWaitMs;

        if (waitMs === 0) {
          await threads.append(input.threadId, buildOpenedEvent("message"));
          return { requestId, resolved: false };
        }

        return await new Promise<OpenRequestOutcome<RuntimeRequestResolutionByKind[K]>>(
          (resolveOutcome) => {
            let settled = false;
            let timer: ReturnType<typeof setTimeout> | undefined;

            liveWaiters.set(requestId, {
              requestId,
              threadId: input.threadId,
              resolve: (resolution) => {
                if (settled) return;
                settled = true;
                if (timer !== undefined) clearTimeout(timer);
                liveWaiters.delete(requestId);
                resolveOutcome({
                  requestId,
                  resolved: true,
                  resolution: resolution as RuntimeRequestResolutionByKind[K],
                });
              },
            });

            if (waitMs !== null && waitMs > 0) {
              timer = setTimeout(async () => {
                if (settled) return;
                settled = true;
                liveWaiters.delete(requestId);
                try {
                  await threads.append(input.threadId, buildOpenedEvent("message"));
                } catch {
                  // Thread might be deleted
                }
                resolveOutcome({ requestId, resolved: false });
              }, waitMs);
            }
          },
        );
      },

      async resolveRequest(requestId, resolution) {
        const pending = threads.listPendingRequests().find((r) => r.requestId === requestId);
        if (!pending) return null;

        if (pending.kind === "approval" && !isApprovalResolution(resolution)) {
          throw new Error(
            `Invalid resolution decision "${resolution.decision}" for approval request "${requestId}".`,
          );
        }
        if (pending.kind === "user_input" && !isUserInputResolution(resolution)) {
          throw new Error(
            `Invalid resolution decision "${resolution.decision}" for user_input request "${requestId}".`,
          );
        }
        if (pending.kind === "plan_approval" && !isPlanApprovalResolution(resolution)) {
          throw new Error(
            `Invalid resolution decision "${resolution.decision}" for plan_approval request "${requestId}".`,
          );
        }

        const { state } = await threads.append(
          pending.threadId,
          resolution.decision === "cancel"
            ? {
                type: "request.resolved",
                requestId,
                status: "cancelled",
                resolution,
              }
            : {
                type: "request.resolved",
                requestId,
                status: "resolved",
                resolution,
              },
        );

        if (
          pending.kind === "approval" &&
          resolution.decision === "approve_session" &&
          !isSensitivePersistenceWrite("write", pending.payload.args)
        ) {
          let approved = sessionApprovedTools.get(pending.threadId);
          if (!approved) {
            approved = new Set();
            sessionApprovedTools.set(pending.threadId, approved);
          }
          approved.add(pending.payload.toolName);
        }

        const updatedRecord =
          state.requests.find((r) => r.requestId === requestId) ?? null;

        const waiter = liveWaiters.get(requestId);
        const hadLiveWaiter = Boolean(waiter);

        if (pending.kind === "approval" && isApprovalResolution(resolution)) {
          await bus.runHook("request_resolved", {
            request: pending,
            resolution,
            threadState: state,
            hadLiveWaiter,
          });
        } else if (pending.kind === "user_input" && isUserInputResolution(resolution)) {
          await bus.runHook("request_resolved", {
            request: pending,
            resolution,
            threadState: state,
            hadLiveWaiter,
          });
        } else if (
          pending.kind === "plan_approval" &&
          isPlanApprovalResolution(resolution)
        ) {
          await bus.runHook("request_resolved", {
            request: pending,
            resolution,
            threadState: state,
            hadLiveWaiter,
          });
        }

        if (waiter) {
          waiter.resolve(resolution);
          return updatedRecord;
        }

        // Offline / timed-out resumption via clean request_resume message
        if (pending.responseCapability === "message" && resolution.decision !== "cancel") {
          const delegation = kernel.optional(TOKENS.delegation);
          if (delegation && typeof delegation.resumeFromRequest === "function") {
            void delegation
              .resumeFromRequest(pending.threadId, pending, resolution)
              .catch((err) => {
                bus.emit("ui:notify", {
                  level: "error",
                  message: err instanceof Error ? err.message : String(err),
                  ...(isSpaceKernelError(err)
                    ? { data: { errorCode: err.code } }
                    : {}),
                });
              });
          }
        }

        return updatedRecord;
      },

      async cancelPendingForThread(threadId, _reason) {
        const pending = threads
          .listPendingRequests(threadId)
          .filter((r) => r.kind === "approval" || liveWaiters.has(r.requestId));
        for (const req of pending) {
          const waiter = liveWaiters.get(req.requestId);
          if (waiter) {
            waiter.resolve({ decision: "cancel" });
          }
          await threads.append(threadId, {
            type: "request.resolved",
            requestId: req.requestId,
            status: "cancelled",
            resolution: { decision: "cancel" },
          });
        }
      },

      async checkPolicyGate(input) {
        if (input.originKind === "subagent" && input.allowSubagent === false) {
          return {
            allowed: false,
            code: "DELEGATED_CALLER",
            reason: `Subagent threads cannot invoke "${input.toolName}" (${input.originKind} caller). Report findings or return control to the parent thread instead.`,
          };
        }

        if (!isMutatingEffect(input.effect, input.readOnlyHint)) {
          return { allowed: true };
        }

        if (
          input.supportsReadOnlySandbox &&
          (input.policy.interactionMode === "plan" ||
            input.policy.runtimeMode === "read-only")
        ) {
          return { allowed: true };
        }

        if (input.policy.interactionMode === "plan") {
          return {
            allowed: false,
            code: "PLAN_MODE_READONLY",
            reason: `Blocked "${input.toolName}": thread is currently in plan interactionMode. Complete read-only exploration and call propose_plan to request approval before mutating files or running commands.`,
          };
        }

        if (input.policy.runtimeMode === "read-only") {
          return {
            allowed: false,
            code: "READ_ONLY_MODE",
            reason: `Blocked "${input.toolName}": thread runtimeMode is read-only.`,
          };
        }

        const requiresExplicitApproval =
          isSensitivePersistenceWrite(input.effect, input.args) ||
          isOutsideWorkspaceWrite(input.threadId, input.effect, input.args);

        if (!requiresExplicitApproval && input.policy.runtimeMode === "auto") {
          return { allowed: true };
        }

        if (
          !requiresExplicitApproval &&
          this.isToolSessionApproved(input.threadId, input.toolName)
        ) {
          return { allowed: true };
        }

        const outcome = await this.openRequest({
          threadId: input.threadId,
          kind: "approval",
          payload: {
            toolCallId: input.toolCallId,
            ...(input.parentToolCallId ? { parentToolCallId: input.parentToolCallId } : {}),
            toolName: input.toolName,
            args: input.args,
            ...(input.diffPreview ? { diffPreview: input.diffPreview } : {}),
          },
          syncWaitMs: null,
        });

        if (!outcome.resolved) {
          return {
            allowed: false,
            code: "CANCELLED",
            reason: `Tool "${input.toolName}" cancelled before execution.`,
          };
        }

        const { decision } = outcome.resolution;
        if (decision === "approve_once" || decision === "approve_session") {
          return { allowed: true };
        }
        const feedback = outcome.resolution.feedback?.trim();
        if (decision === "cancel") {
          return {
            allowed: false,
            code: "CANCELLED",
            reason: `Tool "${input.toolName}" cancelled before execution.`,
          };
        }
        return {
          allowed: false,
          code: "USER_DECLINED",
          reason: feedback
            ? `User declined tool "${input.toolName}": ${feedback}`
            : `User declined execution of tool "${input.toolName}".`,
          ...(feedback ? { feedback } : {}),
        };
      },
    };

    kernel.provide(TOKENS.permissions, service);
  },
};
