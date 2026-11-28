import mitt from "mitt";
import type { AgentMessage } from "@earendil-works/pi-agent-core";
import type { AssistantMessage, ImageContent } from "@earendil-works/pi-ai";
import type {
  AgentWorkspace,
  ApprovalRequestRecord,
  ApprovalResolution,
  ContextLayer,
  McpServerProfile,
  PlanApprovalRequestRecord,
  PlanApprovalResolution,
  ProviderSummary,
  RuntimeRequestRecord,
  ThreadOrigin,
  ThreadOriginKind,
  ThreadPolicy,
  ThreadShell,
  ThreadState,
  ToolEffect,
  UserInputRequestRecord,
  UserInputResolution,
  UserItemSource,
} from "../../domain/types.ts";
import type { Plugin } from "../../kernel/kernel.ts";
import { TOKENS } from "../../kernel/tokens.ts";

export type AppEvents = {
  "thread:changed":
    | {
        threadId: string;
        kind: "deleted";
      }
    | {
        threadId: string;
        kind: "created" | "event" | "updated" | "reloaded";
        shell: ThreadShell;
        state: ThreadState;
      };
  "thread:switched": { threadId: string; prevThreadId: string | null };
  "threads:list": { shells: ThreadShell[] };
  "requests:changed": { requests: RuntimeRequestRecord[] };
  "context:dirty": {
    threadId?: string;
    reason: string;
    layer?: ContextLayer;
    sectionKey?: string;
  };
  "tools:catalog_changed": { reason: string; pluginId?: string };
  "policy:changed": { threadId: string; policy: ThreadPolicy; staged?: boolean };
  "config:changed": { summary: ProviderSummary };
  "workspaces:changed": { workspaces: AgentWorkspace[] };
  "skills:changed": { count: number };
  "extensions:changed": { count: number };
  "mcp:changed": { servers: McpServerProfile[] };
  "agent:session_start": { threadId: string; runId: string };
  "agent:turn_start": { threadId: string; runId: string; turnIndex: number };
  "agent:message_start": { threadId: string; message: AgentMessage };
  "agent:message_update": { threadId: string; message: AssistantMessage };
  "agent:message_end": { threadId: string; message: AgentMessage };
  "agent:turn_end": { threadId: string; runId: string; toolResultsCount: number; message?: AssistantMessage };
  "agent:end": { threadId: string };
  "session:compact": { threadId: string; summary: string; tokensBefore: number };
  "ext:channel": { channel: string; data: unknown };
  "ui:status": { threadId?: string; key: string; text: string | null };
  "ui:notify": {
    level: "info" | "warn" | "error";
    message: string;
    code?: string;
    data?: Record<string, unknown>;
  };
  "codemode:mode_changed": { mode: "on" | "off" };
};

export interface InputHookPayload {
  threadId: string;
  text: string;
  images?: ImageContent[];
  source: UserItemSource;
}

export type InputHookResult =
  | { action: "continue" }
  | { action: "transform"; text: string; images?: ImageContent[] }
  | { action: "handled" }
  | void;

export interface BeforeAgentStartHookPayload {
  threadId: string;
  origin: ThreadOrigin;
  policy: ThreadPolicy;
  prompt: string;
}

export type BeforeAgentStartHookResult = {
  systemSectionPatches?: Record<string, string | null>;
  customMessage?: {
    customType: string;
    content: string;
    display: boolean;
    details?: unknown;
  };
} | void;

export interface ContextHookMessage {
  id: string;
  role: "user" | "assistant" | "toolResult" | "custom";
  text: string;
  message: AgentMessage;
}

export interface ContextHookPayload {
  threadId: string;
  messages: ContextHookMessage[];
}

export type ContextHookResult = {
  edits?: Array<{
    targetId: string;
    replacement: { content: string } | null;
    reason?: string;
  }>;
} | void;

export interface ToolCallHookPayload {
  threadId: string;
  toolCallId: string;
  parentToolCallId?: string;
  toolName: string;
  args: Record<string, unknown>;
  effect: ToolEffect;
  originKind: ThreadOriginKind;
  policy: ThreadPolicy;
}

export type ToolCallHookResult =
  | {
      block: true;
      reason?: string;
    }
  | {
      block?: false;
      args?: Record<string, unknown>;
    }
  | void;

export interface ToolResultHookPayload {
  threadId: string;
  toolCallId: string;
  parentToolCallId?: string;
  toolName: string;
  effect: ToolEffect;
  contentText: string;
  isError: boolean;
  details?: unknown;
}

export type ToolResultHookResult = {
  contentText?: string;
  isError?: boolean;
  details?: unknown;
} | void;

export type RequestResolvedHookPayload =
  | {
      request: ApprovalRequestRecord;
      resolution: ApprovalResolution;
      threadState: ThreadState;
      hadLiveWaiter: boolean;
    }
  | {
      request: UserInputRequestRecord;
      resolution: UserInputResolution;
      threadState: ThreadState;
      hadLiveWaiter: boolean;
    }
  | {
      request: PlanApprovalRequestRecord;
      resolution: PlanApprovalResolution;
      threadState: ThreadState;
      hadLiveWaiter: boolean;
    };

export interface HookMap {
  input: (payload: InputHookPayload) => Promise<InputHookResult> | InputHookResult;
  before_agent_start: (
    payload: BeforeAgentStartHookPayload,
  ) => Promise<BeforeAgentStartHookResult> | BeforeAgentStartHookResult;
  context: (payload: ContextHookPayload) => Promise<ContextHookResult> | ContextHookResult;
  tool_call: (payload: ToolCallHookPayload) => Promise<ToolCallHookResult> | ToolCallHookResult;
  tool_result: (
    payload: ToolResultHookPayload,
  ) => Promise<ToolResultHookResult> | ToolResultHookResult;
  request_resolved: (payload: RequestResolvedHookPayload) => Promise<void> | void;
}

export interface EventBusService {
  emit<K extends keyof AppEvents>(event: K, payload: AppEvents[K]): void;
  on<K extends keyof AppEvents>(event: K, fn: (payload: AppEvents[K]) => void): () => void;
  hook<K extends keyof HookMap>(name: K, fn: HookMap[K]): () => void;
  runHook<K extends keyof HookMap>(
    name: K,
    ...args: Parameters<HookMap[K]>
  ): Promise<Array<Awaited<ReturnType<HookMap[K]>>>>;
  dispose(): void;
}

export function createEventBusService(): EventBusService {
  const emitter = mitt<AppEvents>();
  const hooks = new Map<keyof HookMap, Array<(...args: unknown[]) => unknown>>();

  return {
    emit(event, payload) {
      emitter.emit(event, payload);
    },

    on(event, fn) {
      const wrapped = (payload: AppEvents[typeof event]) => {
        try {
          fn(payload);
        } catch (err) {
          console.error(`[eventBus] listener error on "${String(event)}":`, err);
        }
      };
      emitter.on(event, wrapped);
      return () => emitter.off(event, wrapped);
    },

    hook(name, fn) {
      let list = hooks.get(name);
      if (!list) {
        list = [];
        hooks.set(name, list);
      }
      const wrapped = fn as (...args: unknown[]) => unknown;
      list.push(wrapped);
      return () => {
        const current = hooks.get(name);
        if (!current) return;
        const idx = current.indexOf(wrapped);
        if (idx >= 0) current.splice(idx, 1);
      };
    },

    async runHook<K extends keyof HookMap>(
      name: K,
      ...args: Parameters<HookMap[K]>
    ): Promise<Array<Awaited<ReturnType<HookMap[K]>>>> {
      const list = [...(hooks.get(name) ?? [])];
      const results: Array<Awaited<ReturnType<HookMap[K]>>> = [];
      for (const fn of list) {
        try {
          const out = await fn(...args);
          results.push(out as Awaited<ReturnType<HookMap[K]>>);
        } catch (err) {
          console.error(`[eventBus] hook error on "${String(name)}":`, err);
        }
      }
      return results;
    },

    dispose() {
      emitter.all.clear();
      hooks.clear();
    },
  };
}

export const eventBusPlugin: Plugin = {
  id: "core:eventBus",
  name: "Typed Event Bus & Hook Registry",
  setup(kernel) {
    const service = createEventBusService();
    kernel.provide(TOKENS.eventBus, service);
    kernel.onDispose(() => service.dispose());
  },
};
