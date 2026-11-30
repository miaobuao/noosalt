---
name: mcp-usage
description: Discover and invoke configured Remote HTTP MCP servers through the single unified `mcp` tool while keeping KV cache prefixes intact. Use when external documentation, search, issue trackers, or remote MCP tools are needed.
---

# Using Remote HTTP MCP Servers

Configured Remote MCP servers are managed securely on the Host (E2EE synced in Personal Space; auth headers never enter the sandbox) and exposed through a **single static `mcp` tool** registered by the built-in `mcp` extension.

## 1. Workflow

1. Check `<mcp_servers>` in the latest `<workspace_context>` block (or run `mcp({ action: "list_servers" })`) to see enabled server IDs.
2. Inspect a server's tools before calling them:
   ```json
   { "action": "list_tools", "server": "deepwiki" }
   ```
3. Call a specific tool with JSON arguments matching its input schema:
   ```json
   {
     "action": "call_tool",
     "server": "deepwiki",
     "tool": "ask_question",
     "arguments": { "repoName": "facebook/react", "question": "How does Fiber scheduling work?" }
   }
   ```

## 2. Batching with Code Mode

When querying multiple MCP tools or combining MCP results with mounted `/open/*` files, batch them inside `codemode`:
```js
const [docs, local] = await Promise.all([
  tools.mcp({ action: "call_tool", server: "context7", tool: "query-docs", arguments: { query: "virtualizer" } }),
  tools.read({ path: "/open/<handle>/README.md" }),
]);
return { docs: docs.slice(0, 2000), local };
```

## 3. Adding New Servers

Users can add or hot-reload Remote HTTP MCP servers at any time from **Agent → Settings → MCP Servers** (including one-click Discovery presets). Newly added servers appear automatically on the next turn via append-only context updates without invalidating the KV cache prefix.
