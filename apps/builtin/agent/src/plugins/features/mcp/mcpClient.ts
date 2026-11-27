/**
 * Remote Streamable-HTTP MCP client powered by `@modelcontextprotocol/client`
 * over `@spacekernel/sdk` (`api.http.fetch`), with CSP-safe `@earendil-works/pi-schema`
 * output validation.
 */
import { compile as compileJsonSchema, type JsonSchema } from "@earendil-works/pi-schema";
import {
  Client,
  StreamableHTTPClientTransport,
  type FetchLike,
  type JsonSchemaType,
  type JsonSchemaValidator,
  type jsonSchemaValidator,
} from "@modelcontextprotocol/client";
import {
  isSpaceKernelError,
  type HttpRequest,
  type SpaceKernelApi,
  type SpaceKernelErrorCode,
} from "@spacekernel/sdk";
import type { McpServerProfile } from "../../../config/agentConfigStore.ts";

export interface McpToolAnnotations {
  readOnlyHint?: boolean;
  destructiveHint?: boolean;
  idempotentHint?: boolean;
  openWorldHint?: boolean;
}

export interface McpRemoteToolInfo {
  name: string;
  description?: string;
  inputSchema?: Record<string, unknown>;
  annotations?: McpToolAnnotations;
}

export type McpListToolsResult =
  | {
      ok: true;
      latencyMs: number;
      tools: McpRemoteToolInfo[];
    }
  | {
      ok: false;
      latencyMs: number;
      error: string;
      errorCode?: SpaceKernelErrorCode;
    };

export type McpCallToolResult =
  | {
      ok: true;
      isError: boolean;
      content: unknown[];
    }
  | {
      ok: false;
      error: string;
      errorCode?: SpaceKernelErrorCode;
    };

const piSchemaMcpValidator: jsonSchemaValidator = {
  getValidator<T>(schema: JsonSchemaType): JsonSchemaValidator<T> {
    const compiled = compileJsonSchema(schema as unknown as JsonSchema, {
      unresolvedRefs: "reject",
    });
    return (input: unknown) => {
      const res = compiled.validate(input);
      if (res.ok) {
        return { valid: true, data: res.value as T, errorMessage: undefined };
      }
      return {
        valid: false,
        data: undefined,
        errorMessage: res.errors.map((e) => `${e.path || "$"}: ${e.message}`).join("; "),
      };
    };
  },
};

function buildCustomHeaders(server: McpServerProfile): Record<string, string> {
  const out: Record<string, string> = {};
  for (const h of server.headers ?? []) {
    const k = h.key.trim();
    const v = h.value.trim();
    if (k && v) out[k] = v;
  }
  return out;
}

function createMcpHttpFetch(
  http: SpaceKernelApi["http"],
  server: McpServerProfile,
  fallbackSignal?: AbortSignal,
): FetchLike {
  const customHeaders = buildCustomHeaders(server);
  return async (input: string | URL, init?: RequestInit): Promise<Response> => {
    const headers: Record<string, string> = {};
    if (init?.headers) {
      new Headers(init.headers).forEach((v, k) => {
        headers[k] = v;
      });
    }
    for (const [k, v] of Object.entries(customHeaders)) {
      if (!(k.toLowerCase() in headers) && !(k in headers)) {
        headers[k] = v;
      }
    }

    let body: unknown = init?.body;
    if (typeof body === "string") {
      try {
        body = JSON.parse(body);
      } catch {
        // Keep raw text body when non-JSON
      }
    }

    const method = ((init?.method ?? "POST").toUpperCase()) as NonNullable<HttpRequest["method"]>;
    const res = await http.fetch(
      {
        url: typeof input === "string" ? input : input.toString(),
        method,
        headers,
        ...(body !== undefined ? { body } : {}),
      },
      { signal: init?.signal ?? fallbackSignal },
    );

    const text = res.text();
    const resHeaders = res.contentType ? { "content-type": res.contentType } : undefined;
    const isNullBodyStatus =
      res.status === 204 ||
      res.status === 205 ||
      res.status === 304 ||
      (res.status === 202 && text === "");
    return new Response(isNullBodyStatus ? null : text, {
      status: res.status,
      ...(resHeaders ? { headers: resHeaders } : {}),
    });
  };
}

async function withMcpClient<T>(
  http: SpaceKernelApi["http"],
  server: McpServerProfile,
  signal: AbortSignal | undefined,
  fn: (client: Client) => Promise<T>,
): Promise<T> {
  const customHeaders = buildCustomHeaders(server);
  const transport = new StreamableHTTPClientTransport(new URL(server.url), {
    fetch: createMcpHttpFetch(http, server, signal),
    ...(Object.keys(customHeaders).length > 0
      ? { requestInit: { headers: customHeaders } }
      : {}),
  });
  const client = new Client(
    { name: "spacekernel-agent", version: "1.0.0" },
    { jsonSchemaValidator: piSchemaMcpValidator },
  );
  try {
    await client.connect(transport, signal ? { signal } : undefined);
    return await fn(client);
  } finally {
    await client.close().catch(() => {});
  }
}

export async function mcpListRemoteTools(
  http: SpaceKernelApi["http"],
  server: McpServerProfile,
  signal?: AbortSignal,
): Promise<McpListToolsResult> {
  const started = performance.now();
  try {
    const res = await withMcpClient(http, server, signal, (client) =>
      client.listTools(undefined, signal ? { signal } : undefined),
    );
    const tools: McpRemoteToolInfo[] = [];
    for (const item of res.tools ?? []) {
      if (!item.name?.trim()) continue;
      const ann = item.annotations;
      tools.push({
        name: item.name.trim(),
        description: item.description,
        inputSchema: item.inputSchema as Record<string, unknown> | undefined,
        ...(ann
          ? {
              annotations: {
                ...(typeof ann.readOnlyHint === "boolean"
                  ? { readOnlyHint: ann.readOnlyHint }
                  : {}),
                ...(typeof ann.destructiveHint === "boolean"
                  ? { destructiveHint: ann.destructiveHint }
                  : {}),
                ...(typeof ann.idempotentHint === "boolean"
                  ? { idempotentHint: ann.idempotentHint }
                  : {}),
                ...(typeof ann.openWorldHint === "boolean"
                  ? { openWorldHint: ann.openWorldHint }
                  : {}),
              },
            }
          : {}),
      });
    }
    return {
      ok: true,
      latencyMs: Math.max(1, Math.round(performance.now() - started)),
      tools,
    };
  } catch (err) {
    return {
      ok: false,
      latencyMs: Math.max(1, Math.round(performance.now() - started)),
      error: err instanceof Error ? err.message : String(err),
      ...(isSpaceKernelError(err) ? { errorCode: err.code } : {}),
    };
  }
}

export async function mcpCallRemoteTool(
  http: SpaceKernelApi["http"],
  server: McpServerProfile,
  toolName: string,
  args: Record<string, unknown>,
  signal?: AbortSignal,
): Promise<McpCallToolResult> {
  try {
    const res = await withMcpClient(http, server, signal, (client) =>
      client.callTool(
        { name: toolName, arguments: args },
        signal ? { signal } : undefined,
      ),
    );
    const content = Array.isArray(res.content)
      ? res.content
      : [{ type: "text", text: JSON.stringify(res, null, 2) }];
    return {
      ok: true,
      isError: res.isError === true,
      content,
    };
  } catch (err) {
    return {
      ok: false,
      error: err instanceof Error ? err.message : String(err),
      ...(isSpaceKernelError(err) ? { errorCode: err.code } : {}),
    };
  }
}
