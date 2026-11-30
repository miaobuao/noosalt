import { arr, bool, obj, opt, str } from "@earendil-works/pi-schema";
import type { SpaceKernelApi } from "@spacekernel/sdk";
import type { InteractionMode, UserInputQuestion } from "../../../domain/types.ts";
import type { Plugin } from "../../../kernel/kernel.ts";
import { TOKENS } from "../../../kernel/tokens.ts";
import { resolveHomeBase } from "../../../config/homeRoot.ts";
import { generateUuid } from "../../../utils/id.ts";

export interface PlanService {
  setInteractionMode(threadId: string, mode: InteractionMode): Promise<void>;
  togglePlanMode(threadId: string): Promise<InteractionMode>;
  readPlanMarkdown(path: string): Promise<string | null>;
}

const askUserParamsSchema = obj({
  questions: arr(
    obj({
      id: str({ description: "Stable identifier for this question" }),
      question: str({ description: "Question prompt shown to the user" }),
      options: arr(
        obj({
          label: str({ description: "Choice label" }),
          description: opt(str({ description: "Optional short explanation" })),
        }),
      ),
      multiSelect: opt(bool({ description: "Allow selecting multiple options" })),
      allowCustom: opt(bool({ description: "Allow custom free-text response" })),
    }),
  ),
});

const proposePlanParamsSchema = obj({
  title: str({ description: "Short clear title of the implementation plan" }),
  markdown: str({ description: "Full step-by-step plan written in Markdown" }),
});

function sanitizeId(raw: string): string {
  return raw.replace(/[^a-zA-Z0-9._-]/g, "_") || "thread";
}

export function createPlanPlugin(
  vfs: Pick<SpaceKernelApi["vfs"], "mkdir" | "writeText" | "readText">,
): Plugin {
  return {
    id: "feature:plan",
    name: "Plan Mode, propose_plan & Two-Stage ask_user",
    setup(kernel) {
      const bus = kernel.require(TOKENS.eventBus);
      const config = kernel.require(TOKENS.config);
      const threads = kernel.require(TOKENS.threads);
      const permissions = kernel.require(TOKENS.permissions);
      const contextRegistry = kernel.require(TOKENS.context);
      const tools = kernel.require(TOKENS.tools);

      const unregPlanSection = contextRegistry.registerSection({
        key: "plan.active",
        layer: "runtime_fact",
        ownerPluginId: "feature:plan",
        priority: 30,
        render: ({ activePlan }) => {
          if (!activePlan) return null;
          return `Active Plan: "${activePlan.title}" [status: ${activePlan.status}] — saved at ${activePlan.path}. Use read("${activePlan.path}") to inspect full details after compaction.`;
        },
      });

      const unregProposePlan = tools.registerTool({
        id: "feature:plan:propose_plan",
        name: "propose_plan",
        description:
          "Save a Markdown implementation plan to disk and request user approval to exit plan mode.",
        namespace: "control",
        effect: "control",
        exposure: "direct",
        readOnlyHint: true,
        allowSubagent: false,
        pluginId: "feature:plan",
        create: (ctx) => ({
          name: "propose_plan",
          label: "Propose Plan",
          description:
            "Persist a structured Markdown implementation plan to VFS and request user approval. When approved, interactionMode commits to default on the next step boundary.",
          parameters: proposePlanParamsSchema,
          execute: async (_callId, rawParams) => {
            const params = rawParams as { title: string; markdown: string };
            const title = String(params.title ?? "").trim() || "Implementation Plan";
            const markdown = String(params.markdown ?? "").trim();
            if (!markdown) {
              throw new Error("propose_plan requires non-empty markdown content.");
            }

            const planId = `plan_${generateUuid().slice(0, 8)}`;
            const baseRoot = config.hasHomeMount()
              ? resolveHomeBase(config.getHomeRoot())
              : "/var";
            const rootDir = `${baseRoot}/plans`;
            const threadDir = `${rootDir}/${sanitizeId(ctx.threadId)}`;
            const planPath = `${threadDir}/${planId}.md`;

            if (baseRoot === "/var") {
              await vfs.mkdir("/var").catch(() => {});
            }
            await vfs.mkdir(rootDir).catch(() => {});
            await vfs.mkdir(threadDir).catch(() => {});
            await vfs.writeText(planPath, markdown);

            const now = Date.now();
            await threads.patchMeta(ctx.threadId, {
              activePlan: {
                planId,
                title,
                path: planPath,
                status: "proposed",
                updatedAt: now,
              },
            });
            contextRegistry.markDirty("plan:proposed", {
              threadId: ctx.threadId,
              layer: "runtime_fact",
              sectionKey: "plan.active",
            });

            const outcome = await permissions.openRequest({
              threadId: ctx.threadId,
              kind: "plan_approval",
              payload: {
                planId,
                title,
                path: planPath,
                markdown,
                toolCallId: ctx.toolCallId ?? _callId,
              },
            });

            if (outcome.resolved) {
              if (outcome.resolution.decision === "approve_plan") {
                await threads.patchMeta(ctx.threadId, {
                  activePlan: {
                    planId,
                    title,
                    path: planPath,
                    status: "approved",
                    updatedAt: Date.now(),
                  },
                });
                // Commit at next-step boundary so parallel sibling tools in current batch stay read-only!
                await permissions.stagePolicyChange(ctx.threadId, {
                  interactionMode: "default",
                });
                contextRegistry.markDirty("plan:approved", {
                  threadId: ctx.threadId,
                  layer: "runtime_fact",
                  sectionKey: "plan.active",
                });
                return {
                  content: [
                    {
                      type: "text",
                      text: JSON.stringify({
                        planId,
                        path: planPath,
                        status: "approved",
                        message:
                          "Plan approved. Interaction mode will commit to default at the next turn boundary.",
                      }),
                    },
                  ],
                  details: { planId, path: planPath, status: "approved" },
                };
              }

              return {
                content: [
                  {
                    type: "text",
                    text: JSON.stringify({
                      planId,
                      path: planPath,
                      status:
                        outcome.resolution.decision === "cancel"
                          ? "cancelled"
                          : "revision_requested",
                      feedback: outcome.resolution.feedback ?? "",
                    }),
                  },
                ],
                details: {
                  planId,
                  path: planPath,
                  status: outcome.resolution.decision,
                  feedback: outcome.resolution.feedback,
                },
              };
            }

            return {
              content: [
                {
                  type: "text",
                  text: JSON.stringify({
                    planId,
                    path: planPath,
                    requestId: outcome.requestId,
                    status: "pending_approval",
                    message:
                      "Plan persisted and awaiting user approval. End your turn now and wait for user approval or feedback.",
                  }),
                },
              ],
              details: {
                planId,
                path: planPath,
                requestId: outcome.requestId,
                status: "pending_approval",
                terminateTurn: true,
              },
            };
          },
        }),
      });

      const unregAskUser = tools.registerTool({
        id: "feature:plan:ask_user",
        name: "ask_user",
        description:
          "Ask the user structured clarifying questions (supports immediate response or pausing cleanly until the user answers).",
        namespace: "control",
        effect: "control",
        exposure: "direct",
        readOnlyHint: true,
        allowSubagent: false,
        pluginId: "feature:plan",
        create: (ctx) => ({
          name: "ask_user",
          label: "Ask User",
          description:
            "Present one or more structured multiple-choice or free-text questions to the user.",
          parameters: askUserParamsSchema,
          execute: async (_callId, rawParams) => {
            const params = rawParams as { questions: UserInputQuestion[] };
            const questions = Array.isArray(params.questions)
              ? params.questions
              : [];
            if (questions.length === 0) {
              throw new Error("ask_user requires at least one question.");
            }

            const outcome = await permissions.openRequest({
              threadId: ctx.threadId,
              kind: "user_input",
              payload: {
                toolCallId: ctx.toolCallId ?? _callId,
                questions,
              },
            });

            if (outcome.resolved) {
              const answers =
                outcome.resolution.decision === "answered"
                  ? outcome.resolution.answers
                  : {};
              return {
                content: [
                  {
                    type: "text",
                    text: JSON.stringify({
                      status: outcome.resolution.decision,
                      answers,
                      feedback: outcome.resolution.feedback,
                    }),
                  },
                ],
                details: {
                  requestId: outcome.requestId,
                  status: outcome.resolution.decision,
                  answers,
                },
              };
            }

            return {
              content: [
                {
                  type: "text",
                  text: JSON.stringify({
                    status: "pending_user_input",
                    requestId: outcome.requestId,
                    message:
                      "Questions presented to the user. End your turn cleanly and await user response.",
                  }),
                },
              ],
              details: {
                requestId: outcome.requestId,
                status: "pending_user_input",
                terminateTurn: true,
              },
            };
          },
        }),
      });

      const unregPlanCmd = tools.registerCommand({
        name: "/plan",
        usage: "/plan [on|off|status]",
        description: "Toggle Plan mode or check active plan status",
        pluginId: "feature:plan",
        handler: async (args, { threadId }) => {
          const arg = args.trim().toLowerCase();
          const thread = await threads.get(threadId);
          const pendingIntent = permissions.getPendingPolicyIntent(threadId);
          const effectiveMode: InteractionMode =
            pendingIntent?.interactionMode ?? thread.policy.interactionMode;
          let nextMode: InteractionMode;
          if (arg === "on" || arg === "plan") {
            nextMode = "plan";
          } else if (arg === "off" || arg === "default") {
            nextMode = "default";
          } else if (arg === "status") {
            bus.emit("ui:notify", {
              level: "info",
              code: "cmd.plan.status",
              data: {
                mode: effectiveMode,
                staged: Boolean(pendingIntent?.interactionMode),
                activePlan: thread.activePlan
                  ? {
                      title: thread.activePlan.title,
                      status: thread.activePlan.status,
                      path: thread.activePlan.path,
                    }
                  : null,
              },
              message: `Interaction mode: ${effectiveMode}${thread.activePlan ? ` · Active plan: ${thread.activePlan.title} (${thread.activePlan.status})` : ""}`,
            });
            return;
          } else {
            nextMode = effectiveMode === "plan" ? "default" : "plan";
          }
          await permissions.stagePolicyChange(threadId, {
            interactionMode: nextMode,
          });
          const isStaged = Boolean(permissions.getPendingPolicyIntent(threadId)?.interactionMode);
          bus.emit("ui:notify", {
            level: "info",
            code: "cmd.plan.toggled",
            data: { mode: nextMode, staged: isStaged },
            message:
              nextMode === "plan"
                ? isStaged
                  ? "Plan mode staged for the next turn."
                  : "Plan mode enabled (read-only exploration before editing)."
                : isStaged
                  ? "Exiting Plan mode on the next turn."
                  : "Switched back to default execution mode.",
          });
        },
      });

      const offRequestResolved = bus.hook(
        "request_resolved",
        async (payload) => {
          if (
            payload.hadLiveWaiter ||
            payload.request.kind !== "plan_approval" ||
            payload.resolution.decision !== "approve_plan"
          ) {
            return;
          }
          const { request, threadState } = payload;
          await threads.patchMeta(request.threadId, {
            activePlan: {
              planId: request.payload.planId,
              title: request.payload.title,
              path: request.payload.path,
              status: "approved",
              updatedAt: Date.now(),
            },
            policy: {
              ...threadState.policy,
              interactionMode: "default",
            },
          });
          contextRegistry.markDirty("plan:approved_offline", {
            threadId: request.threadId,
            layer: "runtime_fact",
            sectionKey: "plan.active",
          });
        },
      );

      const service: PlanService = {
        async setInteractionMode(threadId, mode) {
          await permissions.stagePolicyChange(threadId, { interactionMode: mode });
        },

        async togglePlanMode(threadId) {
          const state = await threads.get(threadId);
          const nextMode: InteractionMode =
            state.policy.interactionMode === "plan" ? "default" : "plan";
          await permissions.stagePolicyChange(threadId, { interactionMode: nextMode });
          return nextMode;
        },

        async readPlanMarkdown(path) {
          try {
            return await vfs.readText(path);
          } catch {
            return null;
          }
        },
      };

      kernel.provide(TOKENS.plan, service);

      return () => {
        offRequestResolved();
        unregPlanSection();
        unregProposePlan();
        unregAskUser();
        unregPlanCmd();
      };
    },
  };
}
