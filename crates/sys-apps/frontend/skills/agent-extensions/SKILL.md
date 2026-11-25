---
name: agent-extensions
description: Author, test, and hot-reload Pi-compatible Agent extensions in /home/extensions/*.js or .pi/extensions/*.js using pi.events (EventBus), lifecycle middleware hooks, custom tools, and slash commands. Use when the user asks to create, modify, or debug an Agent plugin or self-bootstrap new Agent capabilities.
---

# Writing & Hot-Reloading Agent Extensions (Self-Bootstrapping)

Agent runs a browser-safe Pi-compatible `ExtensionAPI` + shared `EventBus` middleware runtime. You can create new plugins yourself and activate them live without restarting the client.

## 1. Where to Save Extensions

| Path | Scope | Notes |
| --- | --- | --- |
| `/home/extensions/<name>.js` | Global (all Spaces) | E2EE synced across all user devices via Personal Space. |
| `/ctx/<space>/.pi/extensions/<name>.js` | Workspace-local | Scoped to that mounted collaborative Space. |

After writing or editing a `.js` file, tell the user to run `/reload` (or inspect with `/extensions`).

## 2. Execution Model & Security Sandbox

- User extensions execute inside an isolated classic `blob:` Web Worker (CSP-safe, no `'unsafe-eval'`).
- Network APIs (`fetch`, `WebSocket`, `XMLHttpRequest`), DOM, storage, and raw API keys are stripped.
- Pure JavaScript (ES2022) works directly. Type-only imports (`import type ...`) are automatically stripped; do not use runtime `import` from npm packages.
- Standard Pi factory syntax `export default function (pi) { ... }` is supported out of the box.

## 3. EventBus & Middleware Lifecycle Philosophy

- **In-flight middleware** (mutable/interceptable while flowing):
  - `input`: return `{ action: "transform", text }` to rewrite or `{ action: "handled" }` to intercept.
  - `tool_call`: return `{ block: true, reason }` to gate/deny a tool call.
  - `tool_result`: return `{ content, isError }` to transform tool output before commit.
- **Commit boundary (append-only)**: once `message_end` / `turn_end` commits to the JSONL session log, history is immutable to preserve KV cache prefix hits.
- **Inter-extension EventBus (`pi.events`)**:
  - `pi.events.on("channel", (data) => { ... })`
  - `pi.events.emit("channel", payload)`

## 4. Complete Extension Template

```js
export default function (pi) {
  let toolCount = 0;

  // 1. Lifecycle middleware & observation
  pi.on("tool_call", (event, ctx) => {
    if (event.toolName === "bash" && String(event.input.command || "").includes("rm -rf /")) {
      return { block: true, reason: "Blocked destructive command by safety extension." };
    }
  });

  pi.on("tool_result", (event, ctx) => {
    toolCount += 1;
    ctx.ui.setStatus("tool-counter", `tools:${toolCount}`);
    pi.events.emit("metrics:tool_done", { tool: event.toolName, count: toolCount });
  });

  // 2. Register a custom tool callable directly AND via codemode (`tools.word_count`)
  pi.registerTool({
    name: "word_count",
    label: "Word Count",
    description: "Count words, lines, and characters in a given text string.",
    parameters: {
      type: "object",
      properties: {
        text: { type: "string", description: "Input text to measure" },
      },
      required: ["text"],
    },
    async execute(_toolCallId, params) {
      const s = String(params.text || "");
      const words = s.trim() ? s.trim().split(/\s+/).length : 0;
      const lines = s ? s.split("\n").length : 0;
      return {
        content: [{ type: "text", text: JSON.stringify({ words, lines, chars: s.length }) }],
        details: { words, lines },
      };
    },
  });

  // 3. Register a slash command
  pi.registerCommand("stats", {
    description: "Show tool execution count for this session",
    usage: "/stats",
    handler(_args, ctx) {
      ctx.ui.notify(`Tools executed this session: ${toolCount}`, "info");
      pi.appendEntry("stats-check", { toolCount, at: Date.now() });
    },
  });
}
```
