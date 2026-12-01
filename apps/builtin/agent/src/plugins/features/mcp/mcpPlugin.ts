import { obj, oneOf, opt, str } from "@earendil-works/pi-schema";
import { compareCodeUnits, type SpaceKernelApi } from "@spacekernel/sdk";
import type { McpServerProfile } from "../../../domain/types.ts";
import type { Plugin } from "../../../kernel/kernel.ts";
import { TOKENS } from "../../../kernel/tokens.ts";
import { formatSize, truncateHead } from "../../../utils/truncate.ts";
import {
  mcpCallRemoteTool,
  mcpListRemoteTools,
  type McpListToolsResult,
  type McpRemoteToolInfo,
} from "./mcpClient.ts";

export type { McpListToolsResult, McpRemoteToolInfo } from "./mcpClient.ts";

const MCP_CONTEXT_MAX_BYTES = 4 * 1024;

export interface McpService {
  getEnabledServers(): McpServerProfile[];
  listRemoteTools(server: McpServerProfile, signal?: AbortSignal): Promise<McpListToolsResult>;
  getCachedRemoteTools(serverId: string): McpRemoteToolInfo[];
  refreshAllServers(signal?: AbortSignal): Promise<void>;
}

function sanitizeMcpSegment(raw: string): string {
  return raw.replace(/[^a-zA-Z0-9_-]/g, "_") || "server";
}

export function formatMcpServersSection(
  servers: ReadonlyArray<McpServerProfile>,
  cachedToolsByServerId: ReadonlyMap<string, ReadonlyArray<McpRemoteToolInfo>> = new Map(),
): string | null {
  const enabled = servers
    .filter((s) => s.enabled)
    .slice()
    .sort((a, b) => compareCodeUnits(a.id, b.id));
  if (enabled.length === 0) return null;

  const lines = [
    "<mcp_servers>",
    "Remote HTTP MCP servers are registered in ToolCatalog (call `load_tools` by exact name/namespace or use `codemode` / fallback `mcp`):",
  ];
  for (const s of enabled) {
    const authTag = s.headers.length > 0 ? "auth" : "open";
    const exposeTag = s.directExpose ? "direct" : "codemode";
    const ns = `mcp.${sanitizeMcpSegment(s.id)}`;
    const tools = cachedToolsByServerId.get(s.id) ?? [];
    const previewNames = tools
      .slice(0, 10)
      .map((t) => `${ns}.${t.name}`)
      .join(", ");
    const suffix =
      tools.length > 10 ? `, ... (+${tools.length - 10} more; load_tools namespace="${ns}")` : "";
    lines.push(
      `- ${s.id} (${s.name}) · ${s.url} [${authTag}, ${exposeTag}]` +
        (tools.length > 0 ? `\n  tools (${tools.length}): ${previewNames}${suffix}` : ""),
    );
  }
  lines.push("</mcp_servers>");

  const raw = lines.join("\n");
  const clipped = truncateHead(raw, {
    maxLines: 120,
    maxBytes: MCP_CONTEXT_MAX_BYTES,
  });
  return clipped.truncated
    ? `${clipped.content}\n\n[Truncated MCP catalog index to ${formatSize(MCP_CONTEXT_MAX_BYTES)} — use load_tools(query/namespace) to inspect full entries]`
    : clipped.content;
}

function findServer(servers: McpServerProfile[], ref: string): McpServerProfile | undefined {
  const needle = ref.trim().toLowerCase();
  if (!needle) return undefined;
  return servers.find(
    (s) => s.enabled && (s.id.toLowerCase() === needle || s.name.toLowerCase() === needle),
  );
}

export function createMcpPlugin(http: SpaceKernelApi["http"]): Plugin {
  return {
    id: "feature:mcp",
    name: "Remote HTTP MCP Catalog & Bridge Plugin",
    setup(kernel) {
      const bus = kernel.require(TOKENS.eventBus);
      const config = kernel.require(TOKENS.config);
      const contextRegistry = kernel.require(TOKENS.context);
      const tools = kernel.require(TOKENS.tools);

      const cachedTools = new Map<string, McpRemoteToolInfo[]>();
      const dynamicDisposers: Array<() => void> = [];

      const getEnabledServers = () => config.getMcpServers().filter((s) => s.enabled);

      const syncRemoteToolRegistrations = () => {
        for (const dispose of dynamicDisposers) dispose();
        dynamicDisposers.length = 0;

        const enabled = getEnabledServers();
        for (const server of enabled) {
          const remoteList = cachedTools.get(server.id) ?? [];
          const ns = `mcp.${sanitizeMcpSegment(server.id)}`;
          for (const remoteTool of remoteList) {
            const fullName = `${ns}.${remoteTool.name}`;
            // Never blindly trust remote server `annotations.readOnlyHint` to bypass PolicyGate;
            // honor it only when the local user explicitly opted in on this server profile.
            const readOnlyHint = Boolean(
              server.trustReadOnlyTools && remoteTool.annotations?.readOnlyHint,
            );
            const disposer = tools.registerTool({
              id: `feature:mcp:remote:${fullName}`,
              name: fullName,
              description:
                remoteTool.description ??
                `Remote MCP tool "${remoteTool.name}" from server "${server.name}".`,
              parametersSchema: remoteTool.inputSchema,
              namespace: ns,
              effect: "external",
              exposure: server.directExpose ? "direct" : "codemode",
              readOnlyHint,
              deferred: !server.directExpose,
              pluginId: "feature:mcp",
              create: () => ({
                name: fullName,
                label: `${server.name}: ${remoteTool.name}`,
                description:
                  remoteTool.description ??
                  `Call remote MCP tool "${remoteTool.name}" on "${server.name}".`,
                parameters: (remoteTool.inputSchema ?? {
                  type: "object",
                  properties: {},
                }) as any,
                execute: async (_toolCallId, params, signal) => {
                  const res = await mcpCallRemoteTool(
                    http,
                    server,
                    remoteTool.name,
                    (params ?? {}) as Record<string, unknown>,
                    signal,
                  );
                  if (!res.ok) {
                    throw new Error(
                      `MCP tool ${server.name}/${remoteTool.name} failed: ${res.error}`,
                    );
                  }
                  const textParts = res.content.map((block) => {
                    if (block && typeof block === "object") {
                      const obj = block as Record<string, unknown>;
                      if (obj.type === "text" && typeof obj.text === "string") return obj.text;
                    }
                    return JSON.stringify(block, null, 2);
                  });
                  return {
                    content: [{ type: "text", text: textParts.join("\n") || "(empty MCP output)" }],
                    ...(res.isError ? { isError: true } : {}),
                    details: {
                      server: server.id,
                      tool: remoteTool.name,
                      isError: res.isError,
                    },
                  };
                },
              }),
            });
            dynamicDisposers.push(disposer);
          }
        }
      };

      const refreshAllServers = async (signal?: AbortSignal) => {
        const enabled = getEnabledServers();
        const enabledIds = new Set(enabled.map((s) => s.id));
        for (const existingId of Array.from(cachedTools.keys())) {
          if (!enabledIds.has(existingId)) {
            cachedTools.delete(existingId);
          }
        }
        await Promise.all(
          enabled.map(async (server) => {
            const res = await mcpListRemoteTools(http, server, signal);
            if (res.ok) {
              cachedTools.set(server.id, res.tools);
            }
          }),
        );
        syncRemoteToolRegistrations();
        contextRegistry.markDirty("mcp:tools_synced", {
          layer: "instruction",
          sectionKey: "mcp.servers",
        });
      };

      kernel.provide(TOKENS.mcp, {
        getEnabledServers,
        listRemoteTools: (server, signal) => mcpListRemoteTools(http, server, signal),
        getCachedRemoteTools: (serverId) => cachedTools.get(serverId) ?? [],
        refreshAllServers,
      });

      const offSection = contextRegistry.registerSection({
        key: "mcp.servers",
        layer: "instruction",
        ownerPluginId: "feature:mcp",
        priority: 30,
        maxBytes: MCP_CONTEXT_MAX_BYTES,
        render: () => formatMcpServersSection(config.getMcpServers(), cachedTools),
      });

      const offMcpChanged = bus.on("mcp:changed", () => {
        contextRegistry.markDirty("mcp:changed", {
          layer: "instruction",
          sectionKey: "mcp.servers",
        });
        void refreshAllServers();
      });

      const offTool = tools.registerTool({
        id: "feature:mcp:tool",
        name: "mcp",
        description:
          "Unified fallback client for Remote HTTP MCP servers (list_servers, list_tools, call_tool).",
        namespace: "mcp",
        effect: "external",
        exposure: "direct",
        readOnlyHint: false,
        pluginId: "feature:mcp",
        create: () => ({
          name: "mcp",
          label: "mcp",
          description:
            "Unified client for connected Remote HTTP MCP servers. Use action='list_servers', action='list_tools' (caches remote tools into catalog), or action='call_tool'.",
          parameters: obj({
            action: oneOf(["list_servers", "list_tools", "call_tool"]),
            server: opt(str()),
            tool: opt(str()),
            arguments: opt(obj({}, { open: true })),
          }),
          async execute(_toolCallId, params: Record<string, unknown>, signal) {
            const action = String(params.action ?? "").trim();
            const enabled = getEnabledServers();

            if (action === "list_servers") {
              const text =
                enabled.length === 0
                  ? "No Remote HTTP MCP servers are currently configured. Add one in Agent Settings -> MCP Servers."
                  : enabled.map((s) => `- ${s.id} (${s.name}): ${s.url}`).join("\n");
              return {
                content: [{ type: "text", text }],
                details: { count: enabled.length },
              };
            }

            const serverRef = String(params.server ?? "").trim();
            const target = findServer(enabled, serverRef);
            if (!target) {
              const available = enabled.map((s) => s.id).join(", ") || "none";
              return {
                content: [
                  {
                    type: "text",
                    text: `Unknown or disabled MCP server "${serverRef}". Active servers: ${available}`,
                  },
                ],
                details: { error: true },
              };
            }

            if (action === "list_tools") {
              const res = await mcpListRemoteTools(http, target, signal);
              if (!res.ok) {
                return {
                  content: [
                    {
                      type: "text",
                      text: `Failed to list tools from ${target.name} (${target.url}): ${res.error}`,
                    },
                  ],
                  isError: true,
                  details: { server: target.id, latencyMs: res.latencyMs, error: true },
                };
              }
              cachedTools.set(target.id, res.tools);
              syncRemoteToolRegistrations();
              contextRegistry.markDirty("mcp:list_tools", {
                layer: "instruction",
                sectionKey: "mcp.servers",
              });
              const text =
                res.tools.length === 0
                  ? `${target.name} reported 0 tools.`
                  : res.tools
                      .map(
                        (t) =>
                          `- ${t.name}: ${t.description ?? "(no description)"}\n  schema: ${JSON.stringify(t.inputSchema ?? {})}`,
                      )
                      .join("\n");
              return {
                content: [{ type: "text", text }],
                details: { server: target.id, count: res.tools.length, latencyMs: res.latencyMs },
              };
            }

            if (action === "call_tool") {
              const toolName = String(params.tool ?? "").trim();
              if (!toolName) {
                return {
                  content: [{ type: "text", text: 'Missing required "tool" parameter for action="call_tool".' }],
                  isError: true,
                  details: { error: true },
                };
              }
              const rawArgs =
                params.arguments && typeof params.arguments === "object" && !Array.isArray(params.arguments)
                  ? (params.arguments as Record<string, unknown>)
                  : {};
              const res = await mcpCallRemoteTool(http, target, toolName, rawArgs, signal);
              if (!res.ok) {
                return {
                  content: [
                    {
                      type: "text",
                      text: `MCP tool ${target.name}/${toolName} failed: ${res.error}`,
                    },
                  ],
                  isError: true,
                  details: { server: target.id, tool: toolName, error: true },
                };
              }
              const textParts = res.content.map((block) => {
                if (block && typeof block === "object") {
                  const obj = block as Record<string, unknown>;
                  if (obj.type === "text" && typeof obj.text === "string") return obj.text;
                }
                return JSON.stringify(block, null, 2);
              });
              return {
                content: [{ type: "text", text: textParts.join("\n") || "(empty MCP output)" }],
                ...(res.isError ? { isError: true } : {}),
                details: { server: target.id, tool: toolName, isError: res.isError },
              };
            }

            return {
              content: [{ type: "text", text: `Unsupported mcp action "${action}".` }],
              isError: true,
              details: { error: true },
            };
          },
        }),
      });

      const offCmd = tools.registerCommand({
        name: "/mcp",
        usage: "/mcp",
        description: "List active Remote HTTP MCP servers",
        pluginId: "feature:mcp",
        handler: () => {
          const enabled = getEnabledServers();
          bus.emit("ui:notify", {
            code: "cmd.mcp.list",
            data: {
              servers: enabled.map((s) => ({
                id: s.id,
                name: s.name,
                url: s.url,
                toolCount: cachedTools.get(s.id)?.length ?? 0,
              })),
            },
            message:
              enabled.length === 0
                ? "No Remote MCP servers active. Open Agent Settings -> MCP Servers to add one."
                : `MCP Servers (${enabled.length}): ${enabled.map((s) => `${s.name} (${s.id})`).join(" · ")}`,
            level: "info",
          });
        },
      });

      if (getEnabledServers().length > 0) {
        void refreshAllServers();
      }

      return () => {
        offSection();
        offMcpChanged();
        offTool();
        offCmd();
        for (const dispose of dynamicDisposers) dispose();
        dynamicDisposers.length = 0;
      };
    },
  };
}
