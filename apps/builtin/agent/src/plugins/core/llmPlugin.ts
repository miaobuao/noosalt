import type { StreamFn } from "@earendil-works/pi-agent-core";
import {
  createAssistantMessageEventStream,
  type Api,
  type AssistantMessage,
  type AssistantMessageEventStream,
  type Model,
  type SimpleStreamOptions,
  type TranscriptContext,
} from "@earendil-works/pi-ai";
import { streamSimple as streamAnthropic } from "@earendil-works/pi-ai/api/anthropic-messages";
import { streamSimple as streamGoogle } from "@earendil-works/pi-ai/api/google-generative-ai";
import { streamSimple as streamOpenAiCompletions } from "@earendil-works/pi-ai/api/openai-completions";
import { streamSimple as streamOpenAiResponses } from "@earendil-works/pi-ai/api/openai-responses";
import type { SpaceKernelApi } from "@spacekernel/sdk";
import type {
  AgentThinkingLevel,
  LlmApiKind,
  LlmProviderProfile,
  WireModelCompat,
} from "../../domain/types.ts";
import type { Plugin } from "../../kernel/kernel.ts";
import { TOKENS } from "../../kernel/tokens.ts";
import {
  buildPiModel,
  resolveModelCompat,
  thinkingLevelToBudgetTokens,
} from "../../llm/modelCatalog.ts";

const NO_KEY_SENTINEL = "spacekernel-local-no-key";

function headersInitToRecord(initHeaders?: HeadersInit): Record<string, string> {
  const out: Record<string, string> = {};
  if (!initHeaders) return out;
  if (initHeaders instanceof Headers) {
    initHeaders.forEach((v, k) => {
      out[k] = v;
    });
    return out;
  }
  if (Array.isArray(initHeaders)) {
    for (const [k, v] of initHeaders) {
      out[k] = v;
    }
    return out;
  }
  for (const [k, v] of Object.entries(initHeaders)) {
    if (typeof v === "string") out[k] = v;
  }
  return out;
}

function normalizeProxyRequestBody(rawBody: BodyInit | null | undefined): unknown {
  if (rawBody === undefined || rawBody === null) return undefined;
  if (typeof rawBody === "string") {
    try {
      return JSON.parse(rawBody);
    } catch {
      return rawBody;
    }
  }
  return rawBody;
}

function looksLikeSseHead(chunk: Uint8Array): boolean {
  const head = new TextDecoder().decode(chunk.subarray(0, Math.min(256, chunk.byteLength))).trimStart();
  return head.startsWith("data:") || head.startsWith("event:") || head.startsWith(":");
}

/**
 * Bridges `SpaceKernelApi["http"]` (single `stream()` RPC resolving with `{ status, contentType }` at EOF)
 * into a standard Web `fetch` implementation for `@earendil-works/pi-ai` SDK adapters:
 * - SSE responses resolve immediately upon receiving the first SSE chunk so tokens stream live for TTFT & tok/s.
 * - Non-SSE / HTTP error responses buffer to completion and return exact `{ status, headers }` so SDKs parse 4xx/5xx accurately.
 */
export function createSpaceKernelFetch(http: Pick<SpaceKernelApi["http"], "stream">): typeof fetch {
  return async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    const reqUrl =
      typeof input === "string"
        ? input
        : input instanceof URL
          ? input.toString()
          : input.url;
    const method = ((init?.method ?? (input instanceof Request ? input.method : "GET")) || "GET").toUpperCase() as
      | "GET"
      | "POST"
      | "PUT"
      | "PATCH"
      | "DELETE"
      | "HEAD";

    const rawHeaders = headersInitToRecord(
      init?.headers ?? (input instanceof Request ? input.headers : undefined),
    );
    const cleanHeaders: Record<string, string> = {};
    for (const [k, v] of Object.entries(rawHeaders)) {
      const lower = k.toLowerCase();
      // Browser/SDK managed headers or sentinel key markers must not pollute local proxy requests
      if (lower === "content-length") continue;
      if (lower === "authorization" && v.includes(NO_KEY_SENTINEL)) continue;
      if (lower === "x-api-key" && v === NO_KEY_SENTINEL) continue;
      if (lower === "x-goog-api-key" && v === NO_KEY_SENTINEL) continue;
      cleanHeaders[k] = v;
    }

    const body = normalizeProxyRequestBody(init?.body);
    const signal = init?.signal ?? undefined;

    return await new Promise<Response>((resolveResponse, rejectResponse) => {
      let mode: "pending" | "sse" = "pending";
      let resolved = false;
      const bufferedChunks: Uint8Array[] = [];
      let bufferedTotal = 0;
      let streamController: ReadableStreamDefaultController<Uint8Array> | null = null;

      const startLiveSse = (firstChunk: Uint8Array) => {
        mode = "sse";
        const bodyStream = new ReadableStream<Uint8Array>({
          start(controller) {
            streamController = controller;
            controller.enqueue(firstChunk);
          },
        });
        resolved = true;
        resolveResponse(
          new Response(bodyStream, {
            status: 200,
            headers: { "content-type": "text/event-stream; charset=utf-8" },
          }),
        );
      };

      void http
        .stream(
          { url: reqUrl, method, headers: cleanHeaders, body },
          (chunk) => {
            if (chunk.byteLength === 0) return;
            if (mode === "sse") {
              streamController?.enqueue(chunk);
              return;
            }
            if (bufferedTotal === 0 && looksLikeSseHead(chunk)) {
              startLiveSse(chunk);
              return;
            }
            bufferedChunks.push(chunk);
            bufferedTotal += chunk.byteLength;
          },
          { signal },
        )
        .then((meta) => {
          if (mode === "sse") {
            if (meta.status >= 400) {
              streamController?.error(new Error(`HTTP ${meta.status}`));
            } else {
              try {
                streamController?.close();
              } catch {
                // Ignore if reader already cancelled
              }
            }
            return;
          }
          const combined = new Uint8Array(bufferedTotal);
          let offset = 0;
          for (const c of bufferedChunks) {
            combined.set(c, offset);
            offset += c.byteLength;
          }
          resolved = true;
          resolveResponse(
            new Response(combined, {
              status: meta.status || 200,
              headers: {
                "content-type": meta.contentType || "application/json",
              },
            }),
          );
        })
        .catch((err) => {
          const errObj = err instanceof Error ? err : new Error(String(err));
          if (mode === "sse") {
            try {
              streamController?.error(errObj);
            } catch {
              // Ignore
            }
          } else if (!resolved) {
            rejectResponse(errObj);
          }
        });
    });
  };
}

export function normalizeSdkBaseUrl(apiKind: LlmApiKind, rawBaseUrl: string): string {
  const clean = rawBaseUrl.trim().replace(/\/+$/, "");
  if (!clean) return clean;
  if (apiKind === "anthropic_messages") {
    return clean.replace(/\/v1\/messages$/, "").replace(/\/v1$/, "");
  }
  if (apiKind === "open_ai_responses") {
    return clean.replace(/\/responses$/, "");
  }
  if (apiKind === "open_ai_completions") {
    return clean.replace(/\/chat\/completions$/, "");
  }
  return clean;
}

export { normalizeCanonicalJson } from "../../utils/canonicalJson.ts";

export interface LlmService {
  createStreamFn(
    getProvider: () => LlmProviderProfile | null,
    getThreadId?: () => string | undefined,
    getThinkingLevel?: () => AgentThinkingLevel,
  ): StreamFn;
  buildModel(provider: LlmProviderProfile, modelId: string): Model<Api>;
  getModelCompat(
    provider: Pick<LlmProviderProfile, "id" | "apiKind" | "baseUrl">,
    modelId: string,
  ): WireModelCompat;
}

function makeErrorStream(model: Model<Api>, message: string): AssistantMessageEventStream {
  const stream = createAssistantMessageEventStream();
  const errMsg: AssistantMessage = {
    role: "assistant",
    content: [{ type: "text", text: "" }],
    api: model.api,
    provider: model.provider,
    model: model.id,
    usage: {
      input: 0,
      output: 0,
      cacheRead: 0,
      cacheWrite: 0,
      totalTokens: 0,
      cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0, total: 0 },
    },
    stopReason: "error",
    errorMessage: message,
    timestamp: Date.now(),
  };
  queueMicrotask(() => {
    stream.push({ type: "error", reason: "error", error: errMsg });
  });
  return stream;
}

export function createLlmService(http: Pick<SpaceKernelApi["http"], "stream">): LlmService {
  const spaceKernelFetch = createSpaceKernelFetch(http);

  const buildModel = (provider: LlmProviderProfile, modelId: string): Model<Api> => {
    const base = buildPiModel(provider, modelId);
    const normalizedBaseUrl = normalizeSdkBaseUrl(provider.apiKind, provider.baseUrl);
    return {
      ...base,
      baseUrl: normalizedBaseUrl,
    };
  };

  const createStreamFn = (
    getProvider: () => LlmProviderProfile | null,
    getThreadId?: () => string | undefined,
    getThinkingLevel?: () => AgentThinkingLevel,
  ): StreamFn => {
    return (
      model: Model<Api>,
      context: TranscriptContext,
      options?: SimpleStreamOptions,
    ): AssistantMessageEventStream => {
      const provider = getProvider();
      if (!provider) {
        return makeErrorStream(
          model,
          "No AI provider selected. Configure one in Agent Settings -> AI Models.",
        );
      }

      const sdkModel = buildModel(provider, model.id);
      const apiKey = options?.apiKey?.trim() || provider.apiKey.trim() || NO_KEY_SENTINEL;
      const lvl = getThinkingLevel?.() ?? "off";
      const reasoning = options?.reasoning ?? (lvl === "off" ? undefined : lvl);
      const sessionId = options?.sessionId ?? getThreadId?.();

      const mergedOpts: SimpleStreamOptions = {
        ...options,
        apiKey,
        fetch: options?.fetch ?? spaceKernelFetch,
        maxRetries: options?.maxRetries ?? 0,
        sessionId,
        ...(reasoning ? { reasoning } : {}),
      };

      if (sdkModel.api === "anthropic-messages") {
        const budget = thinkingLevelToBudgetTokens(lvl);
        return streamAnthropic(
          sdkModel as Model<"anthropic-messages">,
          context,
          {
            ...mergedOpts,
            ...(budget > 0 && !mergedOpts.thinkingBudgets
              ? { thinkingBudgets: { minimal: 1024, low: 4096, medium: 10240, high: 24576 } }
              : {}),
          },
        );
      }
      if (sdkModel.api === "google-generative-ai") {
        return streamGoogle(
          sdkModel as Model<"google-generative-ai">,
          context,
          mergedOpts,
        );
      }
      if (sdkModel.api === "openai-responses") {
        return streamOpenAiResponses(
          sdkModel as Model<"openai-responses">,
          context,
          mergedOpts,
        );
      }
      return streamOpenAiCompletions(
        sdkModel as Model<"openai-completions">,
        context,
        mergedOpts,
      );
    };
  };

  return {
    createStreamFn,
    buildModel,
    getModelCompat: (provider, modelId) => resolveModelCompat(provider, modelId),
  };
}

export function createLlmPlugin(http: Pick<SpaceKernelApi["http"], "stream">): Plugin {
  return {
    id: "core:llm",
    name: "pi-ai SDK LLM Gateway Plugin",
    setup(kernel) {
      kernel.provide(TOKENS.llm, createLlmService(http));
    },
  };
}
