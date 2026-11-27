/**
 * Sandboxed `codemode` tool modeled on `@earendil-works/pi-coding-agent` +
 * `@earendil-works/pi-codemode`, adapted for browser/WebView CSP (`script-src ... blob:`).
 *
 * Scripts execute inside an isolated dedicated Web Worker thread via `workerSandbox.ts`:
 * - Zero DOM, window, parent, VFS, LLM proxy, network, storage, or timer access
 * - Closed-IIFE bridge + prototype lockdown (preserving override-mistake setters)
 * - Balanced syntax pre-check preventing wrapper escape
 * - Preemptive `worker.terminate()` on `timeout_ms` or `AbortSignal`
 * - Nested `await tools.<name>(args)` routed through the EXACT same tool pipeline
 *   and user approval gate (`beforeNestedToolCall`) as direct tool calls
 * - Branch-scoped `store(key, value)` / `load(key)` persisted on script success
 * - `ALL_TOOLS`, `searchTools(query, opts)`, `describeTool(name)`, `text()`, `console.*`, `exit()`
 */
import type { AgentTool, AgentToolResult } from "@earendil-works/pi-agent-core";
import { obj, str } from "@earendil-works/pi-schema";
import { rankSearchableTools } from "../../../runtime/toolSearch.ts";
import {
  createSealedWorkerScript,
  spawnWorkerSandbox,
  type WorkerFactory,
} from "../../../runtime/workerSandbox.ts";
import { validateJsSyntaxBalance } from "../../../utils/syntaxBalance.ts";
import { sliceHead, sliceTail } from "../../../utils/truncate.ts";

export const validateCodemodeSyntaxBalance = validateJsSyntaxBalance;

export const CODEMODE_TOOL_NAME = "codemode";
export const CODEMODE_STORE_ENTRY_TYPE = "codemode-store";
export const CODEMODE_OPTIONS_PREFIX = "// @options:";
export const DEFAULT_MAX_OUTPUT_TOKENS = 10_000;
export const DEFAULT_TIMEOUT_MS = 60_000;

const MAX_TIMEOUT_MS = 2_147_483_647;
const CHARS_PER_TOKEN = 4;
const ARGS_PREVIEW_CHARS = 180;
const ERROR_PREVIEW_CHARS = 500;
const MAX_STORE_VALUE_CHARS = 256 * 1024;
const MAX_STORE_TOTAL_CHARS = 1024 * 1024;
const MAX_OUTPUT_CHARS = 16 * 1024 * 1024;
const MAX_OUTPUT_ITEMS = 100_000;
const DEFAULT_TOOL_SEARCH_LIMIT = 8;

export type CodemodeMode = "on" | "off";

export interface CodemodeSourceOptions {
  maxOutputTokens?: number;
  timeoutMs?: number;
}

export interface CodemodeStoreDelta {
  set: Record<string, unknown>;
  delete: string[];
}

interface CodemodeNestedCallBase {
  id: string;
  name: string;
  args: string;
}

export type CodemodeNestedCallRecord =
  | (CodemodeNestedCallBase & {
      status: "running";
    })
  | (CodemodeNestedCallBase & {
      status: "ok";
      durationMs: number;
    })
  | (CodemodeNestedCallBase & {
      status: "error";
      durationMs: number;
      error: string;
    })
  | (CodemodeNestedCallBase & {
      status: "cancelled";
      durationMs?: number;
      error?: string;
    });

export interface CodemodeDetails {
  code: string;
  calls: CodemodeNestedCallRecord[];
  wallTimeSeconds?: number;
  truncated?: boolean;
}

export interface CodemodeOutputItem {
  type: "text";
  text: string;
  console?: boolean;
}

export type CodemodeRunError =
  | {
      kind: "script";
      name?: string;
      message: string;
      stack?: string;
    }
  | {
      kind: "timeout" | "aborted" | "sandbox";
      message: string;
    };

export type CodemodeRunResult =
  | {
      ok: true;
      value?: unknown;
      output: CodemodeOutputItem[];
      storeWrites: CodemodeStoreDelta;
    }
  | {
      ok: false;
      output: CodemodeOutputItem[];
      error: CodemodeRunError;
    };

export interface CodemodeToolEntry {
  name: string;
  jsName: string;
  description: string;
  execute: (
    args: Record<string, unknown>,
    signal: AbortSignal,
  ) => Promise<unknown>;
}

export interface CodemodeGlobalEntry {
  name: string;
  spread?: boolean;
  execute: (args: unknown[], signal: AbortSignal) => Promise<unknown> | unknown;
}

export type CodemodeExecutor = (params: {
  code: string;
  tools: CodemodeToolEntry[];
  globals: CodemodeGlobalEntry[];
  store: Record<string, unknown>;
  timeoutMs: number;
  signal?: AbortSignal;
}) => Promise<CodemodeRunResult>;

export class CodemodeSourceError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "CodemodeSourceError";
  }
}

export function toCodemodeIdentifier(name: string): string {
  const sanitized = name.replace(/[^A-Za-z0-9_$]/g, "_");
  return /^[A-Za-z_$]/.test(sanitized) ? sanitized : `_${sanitized}`;
}

function isSafeInteger(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
}

/**
 * Splits an optional first-line `// @options: {...}` directive from raw JS source.
 */
export function parseCodemodeSource(input: string): {
  code: string;
  options: CodemodeSourceOptions;
} {
  if (typeof input !== "string" || input.trim() === "") {
    throw new CodemodeSourceError(
      'Expected JavaScript source text (non-empty). Provide JS only, optionally with a first line `// @options: {"max_output_tokens": 1000}`.',
    );
  }
  const lines = input.split("\n");
  const misplaced = lines.findIndex(
    (line, idx) => idx > 0 && line.trimStart().startsWith(CODEMODE_OPTIONS_PREFIX),
  );
  if (misplaced !== -1) {
    throw new CodemodeSourceError(
      `The ${CODEMODE_OPTIONS_PREFIX} line must be the first line of the input; found one on line ${misplaced + 1}`,
    );
  }
  const firstLine = lines[0]!.replace(/\r$/, "");
  const trimmed = firstLine.trimStart();
  if (!trimmed.startsWith(CODEMODE_OPTIONS_PREFIX)) {
    return { code: input, options: {} };
  }
  const newline = input.indexOf("\n");
  const code = newline === -1 ? "" : input.slice(newline + 1);
  if (code.trim() === "") {
    throw new CodemodeSourceError(
      "The @options line must be followed by JavaScript source on subsequent lines",
    );
  }

  const rawJson = trimmed.slice(CODEMODE_OPTIONS_PREFIX.length).trim();
  if (!rawJson) {
    throw new CodemodeSourceError(
      "@options must be a JSON object with supported fields `max_output_tokens` and `timeout_ms`",
    );
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawJson);
  } catch (err) {
    throw new CodemodeSourceError(
      `@options must be valid JSON: ${err instanceof Error ? err.message : String(err)}`,
    );
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw new CodemodeSourceError(
      "@options must be a JSON object with supported fields `max_output_tokens` and `timeout_ms`",
    );
  }

  const fields = parsed as Record<string, unknown>;
  for (const key of Object.keys(fields)) {
    if (key !== "max_output_tokens" && key !== "timeout_ms") {
      throw new CodemodeSourceError(
        `@options only supports \`max_output_tokens\` and \`timeout_ms\`; got \`${key}\``,
      );
    }
  }
  const options: CodemodeSourceOptions = {};
  if (fields.max_output_tokens !== undefined) {
    if (!isSafeInteger(fields.max_output_tokens)) {
      throw new CodemodeSourceError(
        "@options field `max_output_tokens` must be a non-negative safe integer",
      );
    }
    options.maxOutputTokens = fields.max_output_tokens;
  }
  if (fields.timeout_ms !== undefined) {
    if (
      !isSafeInteger(fields.timeout_ms) ||
      fields.timeout_ms === 0 ||
      fields.timeout_ms > MAX_TIMEOUT_MS
    ) {
      throw new CodemodeSourceError(
        `@options field \`timeout_ms\` must be a positive integer up to ${MAX_TIMEOUT_MS}`,
      );
    }
    options.timeoutMs = fields.timeout_ms;
  }
  return { code, options };
}

/* ---------------- Schema -> TypeScript declaration rendering ---------------- */

function schemaToTsType(schema: unknown): string {
  if (!schema || typeof schema !== "object") return "unknown";
  const s = schema as Record<string, unknown>;
  if ("const" in s) return JSON.stringify(s.const) ?? "unknown";
  if (Array.isArray(s.enum)) {
    return s.enum.map((v) => JSON.stringify(v) ?? "unknown").join(" | ");
  }
  const variants = Array.isArray(s.anyOf)
    ? s.anyOf
    : Array.isArray(s.oneOf)
      ? s.oneOf
      : undefined;
  if (variants) {
    return variants.map((v) => schemaToTsType(v)).join(" | ");
  }
  switch (s.type) {
    case "string":
      return "string";
    case "number":
    case "integer":
      return "number";
    case "boolean":
      return "boolean";
    case "null":
      return "null";
    case "array":
      return `Array<${schemaToTsType(s.items)}>`;
    case "object": {
      const props =
        s.properties && typeof s.properties === "object"
          ? (s.properties as Record<string, unknown>)
          : {};
      const required = new Set(Array.isArray(s.required) ? s.required : []);
      const keys = Object.keys(props).sort();
      if (keys.length === 0) return "Record<string, unknown>";
      const parts = keys.map((k) => {
        const opt = required.has(k) ? "" : "?";
        return `${k}${opt}: ${schemaToTsType(props[k])};`;
      });
      return `{ ${parts.join(" ")} }`;
    }
    default:
      return "unknown";
  }
}

export function renderToolSample(tool: AgentTool<any>): string {
  const id = toCodemodeIdentifier(tool.name);
  const inputType = schemaToTsType(tool.parameters);
  const decl = `declare const tools: { ${id}(args: ${inputType}): Promise<string>; };`;
  return `${tool.description.trim()}\n\ncodemode tool declaration:\n\`\`\`ts\n${decl}\n\`\`\``;
}

export function createCodemodeDescription(
  callableTools: ReadonlyArray<AgentTool<any>>,
  includeToolDecls: boolean,
): string {
  const sections: string[] = [
    `Run sandboxed JavaScript that calls other workspace tools. Input is raw JavaScript (not JSON, no markdown code fence), executed as an async function body: top-level \`await\` and \`return\` work. No DOM, network, storage, or timers.
- \`await tools.<name>({ ...args })\` runs the tool (with the same permission checks and /ctx/* path isolation) and resolves to its text output, or rejects with an Error on failure.
- Use \`Promise.allSettled([...])\` to batch independent calls in parallel or filter large outputs before returning.
- Optional first line: \`// @options: {"max_output_tokens": 10000, "timeout_ms": 60000}\``,
    `Globals:
- \`text(value)\`, \`console.log(...)\`, and top-level \`return\` add output; \`exit()\` ends the script cleanly. Multiple text items start with \`==> text N/M <==\`, and console output follows in \`<console_output>\`.
- \`store(key, value)\` and \`load(key)\` persist small JSON values across codemode calls on the current conversation branch.
- \`ALL_TOOLS\`, \`await searchTools(query, { limit? })\`, \`await describeTool(name)\`: inspect callable tool declarations.`,
  ];

  if (includeToolDecls && callableTools.length > 0) {
    const listed = callableTools.map((tool) => {
      const id = toCodemodeIdentifier(tool.name);
      return `### \`${id}\`\n${renderToolSample(tool)}`;
    });
    sections.push(`Callable tools:\n\n${listed.join("\n\n")}`);
  }

  return sections.join("\n\n");
}

/* ---------------- Sealed Browser Web Worker Sandbox ---------------- */

function buildCodemodeWorkerScript(
  userCode: string,
  toolsMeta: Array<{ name: string; jsName: string; description: string }>,
  globalsMeta: Array<{ name: string; spread: boolean }>,
  storeSnapshot: Record<string, unknown>,
): string {
  const storeEntries: Record<string, string> = {};
  for (const [k, v] of Object.entries(storeSnapshot)) {
    try {
      const json = JSON.stringify(v);
      if (json !== undefined) storeEntries[k] = json;
    } catch {
      // Ignore non-serializable entries
    }
  }

  const runtimeBody = `
  let __finished = false;
  let __started = false;
  const __EXIT = Object.freeze({});

  function __done(ok, payload, writes) {
    if (__finished) return;
    __finished = true;
    emit("done", { ok, payload, writes });
  }

  function __format(value) {
    if (typeof value === "string") return value;
    if (value instanceof __Error) {
      return value.message ? value.name + ": " + value.message : String(value.name);
    }
    if (typeof value === "number") return String(value);
    try {
      const j = __stringify(value);
      return j === undefined ? String(value) : j;
    } catch {
      return String(value);
    }
  }

  function __describeError(err) {
    try {
      if (err instanceof __Error) {
        return __stringify({
          name: String(err.name),
          message: String(err.message),
          stack: typeof err.stack === "string" ? err.stack : String(err.name) + ": " + String(err.message),
        });
      }
      return __stringify({ message: String(__format(err)) });
    } catch {
      return __stringify({ message: "The script threw a non-describable value" });
    }
  }

  function __caller(kind, name, spread) {
    return (...args) => {
      let json;
      try {
        const raw = spread ? args : args[0];
        json = raw === undefined ? undefined : __stringify(raw);
      } catch (err) {
        return __Promise.reject(err);
      }
      return __promiseThen.call(
        callHost(kind, { name, argsJson: json }),
        (payload) => (payload === undefined ? undefined : __parse(payload)),
      );
    };
  }

  const toolsObj = Object.create(null);
  const allTools = [];
  for (const item of __config.tools) {
    const fn = __caller("tool", item.name, false);
    if (!(item.jsName in toolsObj)) {
      toolsObj[item.jsName] = fn;
      allTools.push(Object.freeze({ name: item.jsName, description: item.description }));
    }
    if (!(item.name in toolsObj)) toolsObj[item.name] = fn;
  }
  Object.freeze(toolsObj);
  Object.freeze(allTools);

  const comparable = (s) => s.toLowerCase().replace(/[^a-z0-9]/g, "");
  const toolNames = allTools.map((t) => t.name);
  const toolsProxy = new Proxy(toolsObj, {
    get(target, prop, receiver) {
      if (typeof prop !== "string" || prop in target || prop in Object.prototype || prop === "then" || prop === "toJSON") {
        return Reflect.get(target, prop, receiver);
      }
      const wanted = comparable(prop);
      const close = toolNames.filter((n) => wanted && (comparable(n).includes(wanted) || wanted.includes(comparable(n))));
      let msg = "tools." + prop + " does not exist.";
      if (close.length > 0) msg += " Did you mean " + close.slice(0, 5).map((n) => "tools." + n).join(", ") + "?";
      else msg += " Available: " + toolNames.join(", ") + ".";
      throw new __TypeError(msg);
    },
  });

  for (const g of __config.globals) {
    const fn = __caller("global", g.name, Boolean(g.spread));
    Object.defineProperty(globalThis, g.name, { value: fn, enumerable: true, writable: false, configurable: false });
  }

  const stored = new Map(Object.entries(__config.store));
  const writes = new Map();
  let storedChars = 0;
  for (const [k, v] of stored) storedChars += k.length + v.length;

  function store(key, value) {
    if (typeof key !== "string") throw new __TypeError("store() key must be a string");
    const prev = stored.has(key) ? key.length + stored.get(key).length : 0;
    if (value === undefined) {
      stored.delete(key);
      storedChars -= prev;
      writes.set(key, undefined);
      return;
    }
    let json;
    try { json = __stringify(value); } catch (e) {
      throw new __TypeError("store(" + __stringify(key) + ") value is not JSON-serializable: " + __format(e));
    }
    if (json === undefined) {
      throw new __TypeError("store(" + __stringify(key) + ") value is not JSON-serializable");
    }
    if (json.length > ${MAX_STORE_VALUE_CHARS}) {
      throw new __RangeError("store() value exceeds ${MAX_STORE_VALUE_CHARS} chars limit");
    }
    const next = storedChars - prev + key.length + json.length;
    if (next > ${MAX_STORE_TOTAL_CHARS}) {
      throw new __RangeError("store is full (exceeds ${MAX_STORE_TOTAL_CHARS} chars limit)");
    }
    stored.set(key, json);
    storedChars = next;
    writes.set(key, json);
  }

  function load(key) {
    if (typeof key !== "string") throw new __TypeError("load() key must be a string");
    const json = stored.get(key);
    return json === undefined ? undefined : __parse(json);
  }

  function __serializeWrites() {
    const out = [];
    for (const [k, j] of writes) out.push(j === undefined ? [k] : [k, j]);
    return __stringify(out);
  }

  let outputChars = 0;
  let outputItems = 0;
  function __emitOutput(kind, data) {
    if (__finished) return;
    outputChars += data.length;
    outputItems += 1;
    if (outputChars > ${MAX_OUTPUT_CHARS} || outputItems > ${MAX_OUTPUT_ITEMS}) {
      const err = new __RangeError("script output exceeded limit (${MAX_OUTPUT_CHARS} chars or ${MAX_OUTPUT_ITEMS} items)");
      __done(false, __describeError(err));
      throw err;
    }
    emit("output", { kind, text: data });
  }

  function text(value) {
    const rendered =
      value === undefined || value === null || (typeof value !== "object" && typeof value !== "function")
        ? String(value)
        : (__stringify(value) ?? String(value));
    __emitOutput("text", rendered);
  }

  function exit() {
    let w;
    try { w = __serializeWrites(); } catch (err) {
      __done(false, __describeError(err));
      throw __EXIT;
    }
    __done(true, undefined, w);
    throw __EXIT;
  }

  const sandboxConsole = {};
  for (const level of ["log", "info", "warn", "error", "debug"]) {
    sandboxConsole[level] = (...args) => __emitOutput("console", args.map(__format).join(" "));
  }
  Object.freeze(sandboxConsole);

  Object.defineProperty(globalThis, "tools", { value: toolsProxy, enumerable: true, writable: false, configurable: false });
  Object.defineProperty(globalThis, "ALL_TOOLS", { value: allTools, enumerable: true, writable: false, configurable: false });
  Object.defineProperty(globalThis, "console", { value: sandboxConsole, enumerable: true, writable: false, configurable: false });
  Object.defineProperty(globalThis, "text", { value: text, enumerable: true, writable: false, configurable: false });
  Object.defineProperty(globalThis, "exit", { value: exit, enumerable: true, writable: false, configurable: false });
  Object.defineProperty(globalThis, "store", { value: store, enumerable: true, writable: false, configurable: false });
  Object.defineProperty(globalThis, "load", { value: load, enumerable: true, writable: false, configurable: false });

  return function runUserScript(fn) {
    if (__started) return;
    __started = true;
    let p;
    try {
      p = fn(toolsProxy, sandboxConsole, text, exit, store, load, allTools);
    } catch (err) {
      if (err !== __EXIT) __done(false, __describeError(err));
      return;
    }
    __promiseThen.call(
      p,
      (val) => {
        let json;
        try { json = val === undefined ? undefined : __stringify(val); } catch (err) {
          __done(false, __describeError(err));
          return;
        }
        __done(true, json, __serializeWrites());
      },
      (err) => {
        if (err !== __EXIT) __done(false, __describeError(err));
      },
    );
  };
`;

  return createSealedWorkerScript({
    userSource: userCode,
    blockTimers: true,
    config: {
      tools: toolsMeta,
      globals: globalsMeta,
      store: storeEntries,
    },
    runtimeBody,
    userWrapper: (src) =>
      `async function (tools, console, text, exit, store, load, ALL_TOOLS) {\n${src}\n}`,
  });
}

function parseStoreWrites(rawWritesJson: unknown): CodemodeStoreDelta {
  const delta: CodemodeStoreDelta = { set: {}, delete: [] };
  if (typeof rawWritesJson !== "string") return delta;
  try {
    const entries = JSON.parse(rawWritesJson) as Array<[string] | [string, string]>;
    for (const entry of entries) {
      if (entry.length === 1) {
        delta.delete.push(entry[0]);
      } else {
        delta.set[entry[0]] = JSON.parse(entry[1]);
      }
    }
  } catch {
    // Ignore malformed delta
  }
  return delta;
}

/**
 * Creates a codemode executor backed by `spawnWorkerSandbox` and the given
 * `workerFactory` (defaulting to `defaultBlobWorkerFactory`).
 */
export function createWorkerCodemodeExecutor(
  workerFactory?: WorkerFactory,
): CodemodeExecutor {
  return async ({ code, tools, globals, store, timeoutMs, signal }) => {
    if (!workerFactory && (typeof Worker === "undefined" || typeof Blob === "undefined")) {
      throw new Error("Web Worker sandbox is unavailable in this environment.");
    }

    let workerSource: string;
    try {
      workerSource = buildCodemodeWorkerScript(
        code,
        tools.map((t) => ({ name: t.name, jsName: t.jsName, description: t.description })),
        globals.map((g) => ({ name: g.name, spread: Boolean(g.spread) })),
        store,
      );
    } catch (err) {
      return {
        ok: false,
        output: [],
        error: {
          kind: "script",
          name: err instanceof Error ? err.name : "SyntaxError",
          message: err instanceof Error ? err.message : String(err),
        },
      };
    }

    if (signal?.aborted) {
      return {
        ok: false,
        output: [],
        error: { kind: "aborted", message: "Execution aborted by user" },
      };
    }

    const toolsByName = new Map(tools.map((t) => [t.name, t]));
    const globalsByName = new Map(globals.map((g) => [g.name, g]));
    const output: CodemodeOutputItem[] = [];

    const sandbox = spawnWorkerSandbox({
      source: workerSource,
      workerFactory,
      timeoutMs,
      signal,
      label: "Script",
    });

    return new Promise<CodemodeRunResult>((resolve) => {
      let settled = false;
      const finish = (res: CodemodeRunResult) => {
        if (settled) return;
        settled = true;
        sandbox.dispose();
        resolve(res);
      };

      const parseArgsJson = (raw: unknown): unknown => {
        if (typeof raw !== "string") return undefined;
        try {
          return JSON.parse(raw);
        } catch (err) {
          throw new Error(
            `Invalid arguments JSON: ${err instanceof Error ? err.message : String(err)}`,
          );
        }
      };

      sandbox.onCall("tool", async (rawParams, callSignal) => {
        const p = (rawParams && typeof rawParams === "object" ? rawParams : {}) as Record<string, unknown>;
        const name = String(p.name ?? "");
        const tool = toolsByName.get(name);
        if (!tool) throw new Error(`Unknown tool "${name}"`);
        const parsedArgs = parseArgsJson(p.argsJson);
        const argObj =
          parsedArgs && typeof parsedArgs === "object" && !Array.isArray(parsedArgs)
            ? (parsedArgs as Record<string, unknown>)
            : {};
        const val = await tool.execute(argObj, callSignal);
        return val === undefined ? undefined : JSON.stringify(val);
      });

      sandbox.onCall("global", async (rawParams, callSignal) => {
        const p = (rawParams && typeof rawParams === "object" ? rawParams : {}) as Record<string, unknown>;
        const name = String(p.name ?? "");
        const g = globalsByName.get(name);
        if (!g) throw new Error(`Unknown global "${name}"`);
        const parsedArgs = parseArgsJson(p.argsJson);
        const argArr = Array.isArray(parsedArgs) ? parsedArgs : [parsedArgs];
        const val = await g.execute(argArr, callSignal);
        return val === undefined ? undefined : JSON.stringify(val);
      });

      sandbox.onEvent("output", (rawPayload) => {
        if (settled || !rawPayload || typeof rawPayload !== "object") return;
        const msg = rawPayload as Record<string, unknown>;
        output.push({
          type: "text",
          text: String(msg.text ?? ""),
          console: msg.kind === "console",
        });
      });

      sandbox.onEvent("done", (rawPayload) => {
        if (settled || !rawPayload || typeof rawPayload !== "object") return;
        const msg = rawPayload as Record<string, unknown>;
        if (msg.ok) {
          let value: unknown;
          if (typeof msg.payload === "string") {
            try {
              value = JSON.parse(msg.payload);
            } catch {
              value = msg.payload;
            }
          }
          finish({
            ok: true,
            value,
            output,
            storeWrites: parseStoreWrites(msg.writes),
          });
        } else {
          let parsedErr: { name?: string; message?: string; stack?: string } = {};
          if (typeof msg.payload === "string") {
            try {
              parsedErr = JSON.parse(msg.payload) as typeof parsedErr;
            } catch {
              parsedErr = { message: msg.payload };
            }
          }
          finish({
            ok: false,
            output,
            error: {
              kind: "script",
              name: parsedErr.name,
              message: parsedErr.message ?? "Script failed",
              stack: parsedErr.stack,
            },
          });
        }
      });

      sandbox.onError((info) => {
        if (info.kind === "timeout") {
          finish({
            ok: false,
            output,
            error: { kind: "timeout", message: info.message },
          });
        } else if (info.kind === "aborted") {
          finish({
            ok: false,
            output,
            error: { kind: "aborted", message: info.message },
          });
        } else {
          finish({
            ok: false,
            output,
            error: {
              kind: "script",
              name: "SyntaxError",
              message: info.event?.message || info.message || "Script syntax or runtime error",
            },
          });
        }
      });
    });
  };
}

/**
 * Default browser sandbox executor backed by an isolated `blob:` Web Worker.
 */
export const browserWorkerCodemodeExecutor: CodemodeExecutor =
  createWorkerCodemodeExecutor();

/* ---------------- Output Formatting & Codemode Tool Factory ---------------- */

function previewArgs(args: unknown): string {
  if (args === undefined) return "";
  try {
    const s = JSON.stringify(args) ?? "";
    return s.length > ARGS_PREVIEW_CHARS ? `${sliceHead(s, ARGS_PREVIEW_CHARS - 3)}...` : s;
  } catch {
    return "";
  }
}

function textOfResult(result: AgentToolResult<unknown>): string {
  return (result.content ?? [])
    .filter((b): b is { type: "text"; text: string } => b.type === "text")
    .map((b) => b.text)
    .join("\n");
}

function formatScriptOutput(items: CodemodeOutputItem[]): string {
  const nonConsole = items.filter((i) => !i.console);
  const consoleLines = items.filter((i) => i.console).map((i) => i.text);
  const parts: string[] = [];
  nonConsole.forEach((item, idx) => {
    parts.push(
      nonConsole.length > 1
        ? `==> text ${idx + 1}/${nonConsole.length} <==\n${item.text}`
        : item.text,
    );
  });
  if (consoleLines.length > 0) {
    parts.push(`<console_output>\n${consoleLines.join("\n")}\n</console_output>`);
  }
  return parts.join("\n");
}

function truncateScriptOutput(
  text: string,
  maxTokens: number,
): { text: string; truncated: boolean } {
  const budget = maxTokens * CHARS_PER_TOKEN;
  if (!text || text.length <= budget) return { text, truncated: false };
  const headChars = Math.floor(budget / 2);
  const tailChars = budget - headChars;
  const removed = text.length - headChars - tailChars;
  const head = sliceHead(text, headChars);
  const tail = sliceTail(text, tailChars);
  const lineCount = text.split("\n").length;
  return {
    truncated: true,
    text: `Warning: truncated output (original ~${Math.ceil(text.length / CHARS_PER_TOKEN)} tokens, ${lineCount} lines)\n\n${head}…${Math.ceil(removed / CHARS_PER_TOKEN)} tokens truncated…${tail}`,
  };
}

export interface CreateCodemodeToolOptions {
  getCallableTools: () => ReadonlyArray<AgentTool<any>>;
  /**
   * Optional unified pipeline executor invoked for every nested `tools.<name>(args)`
   * call so PolicyGate, FsObservationTracker, SpillPolicy, Hooks, and RepeatGuard
   * execute identically to top-level calls.
   */
  executeNestedTool?: (ctx: {
    parentToolCallId: string;
    nestedCallId: string;
    toolName: string;
    args: Record<string, unknown>;
    signal?: AbortSignal;
  }) => Promise<AgentToolResult<unknown> & { isError?: boolean }>;
  /**
   * Optional gate invoked before every nested `tools.<name>(args)` call.
   * Return `{ block: true, reason }` to deny (runs the same approval UI as direct calls).
   */
  beforeNestedToolCall?: (ctx: {
    parentToolCallId: string;
    nestedCallId: string;
    toolName: string;
    args: Record<string, unknown>;
    signal?: AbortSignal;
  }) => Promise<{ block: true; reason?: string } | undefined>;
  readStore?: () => Record<string, unknown>;
  onStoreWrites?: (delta: CodemodeStoreDelta) => Promise<unknown> | void;
  executor?: CodemodeExecutor;
}

export function createCodemodeTool(
  options: CreateCodemodeToolOptions,
): AgentTool<any> {
  const executor = options.executor ?? browserWorkerCodemodeExecutor;

  return {
    name: CODEMODE_TOOL_NAME,
    label: CODEMODE_TOOL_NAME,
    description: createCodemodeDescription(options.getCallableTools(), false),
    parameters: obj({
      code: str({
        description:
          "Raw JavaScript async function body (no JSON wrapper or markdown fences). May start with `// @options: {\"max_output_tokens\": ..., \"timeout_ms\": ...}`.",
      }),
    }),
    async execute(toolCallId, params, signal, onUpdate) {
      const startedAt = performance.now();
      const rawInput = String(params.code ?? "");
      const { code, options: srcOpts } = parseCodemodeSource(rawInput);

      const calls: CodemodeNestedCallRecord[] = [];
      let callSeq = 0;
      const snapshot = (): CodemodeDetails => ({
        code: rawInput,
        calls: calls.map((c) => ({ ...c })),
      });
      const publish = () => {
        onUpdate?.({ content: [], details: snapshot() });
      };
      publish();

      const callable = options
        .getCallableTools()
        .filter((t) => t.name !== CODEMODE_TOOL_NAME);
      const samples = new Map(callable.map((t) => [t.name, renderToolSample(t)]));
      const searchable = callable.map((t) => ({
        name: toCodemodeIdentifier(t.name),
        description: samples.get(t.name) ?? t.description,
      }));

      const sandboxTools: CodemodeToolEntry[] = callable.map((tool) => ({
        name: tool.name,
        jsName: toCodemodeIdentifier(tool.name),
        description: samples.get(tool.name) ?? tool.description,
        execute: async (args, callSignal) => {
          const nestedCallId = `${toolCallId}/${++callSeq}`;
          const baseRecord = {
            id: nestedCallId,
            name: tool.name,
            args: previewArgs(args),
          };
          const recordIdx = calls.length;
          calls.push({ ...baseRecord, status: "running" });
          publish();
          const callStart = performance.now();

          try {
            let result: AgentToolResult<unknown>;
            if (options.executeNestedTool) {
              result = await options.executeNestedTool({
                parentToolCallId: toolCallId,
                nestedCallId,
                toolName: tool.name,
                args,
                signal: callSignal,
              });
            } else {
              if (options.beforeNestedToolCall) {
                const gate = await options.beforeNestedToolCall({
                  parentToolCallId: toolCallId,
                  nestedCallId,
                  toolName: tool.name,
                  args,
                  signal: callSignal,
                });
                if (gate?.block) {
                  const reason = gate.reason || `Tool "${tool.name}" blocked`;
                  calls[recordIdx] = {
                    ...baseRecord,
                    status: "error",
                    durationMs: Math.round(performance.now() - callStart),
                    error: reason,
                  };
                  publish();
                  throw new Error(reason);
                }
              }

              result = await tool.execute(nestedCallId, args, callSignal);
            }
            const durationMs = Math.round(performance.now() - callStart);
            const text = textOfResult(result);
            if ((result as { isError?: boolean }).isError) {
              const errMsg =
                text.length > ERROR_PREVIEW_CHARS
                  ? `${sliceHead(text, ERROR_PREVIEW_CHARS - 3)}...`
                  : text || `Tool "${tool.name}" failed`;
              calls[recordIdx] = callSignal.aborted
                ? { ...baseRecord, status: "cancelled", durationMs, error: errMsg }
                : { ...baseRecord, status: "error", durationMs, error: errMsg };
              publish();
              throw new Error(text || `Tool "${tool.name}" failed`);
            }
            calls[recordIdx] = { ...baseRecord, status: "ok", durationMs };
            publish();
            return text;
          } catch (err) {
            if (calls[recordIdx]?.status === "running") {
              const durationMs = Math.round(performance.now() - callStart);
              const msg = err instanceof Error ? err.message : String(err);
              const clipped =
                msg.length > ERROR_PREVIEW_CHARS
                  ? `${sliceHead(msg, ERROR_PREVIEW_CHARS - 3)}...`
                  : msg;
              calls[recordIdx] = callSignal.aborted
                ? { ...baseRecord, status: "cancelled", durationMs, error: clipped }
                : { ...baseRecord, status: "error", durationMs, error: clipped };
              publish();
            }
            throw err;
          }
        },
      }));

      const globals: CodemodeGlobalEntry[] = [
        {
          name: "searchTools",
          spread: true,
          execute: (args) => {
            const [query, opts] = args as [
              unknown,
              { limit?: unknown } | undefined,
            ];
            if (typeof query !== "string") {
              throw new Error("searchTools() expects a query string");
            }
            const limit =
              typeof opts?.limit === "number" && Number.isInteger(opts.limit) && opts.limit > 0
                ? opts.limit
                : DEFAULT_TOOL_SEARCH_LIMIT;
            return rankSearchableTools(query, searchable, limit);
          },
        },
        {
          name: "describeTool",
          spread: true,
          execute: (args) => {
            const [name] = args;
            if (typeof name !== "string") {
              throw new Error("describeTool() expects a tool name");
            }
            const found = callable.find(
              (t) => t.name === name || toCodemodeIdentifier(t.name) === name,
            );
            return found ? samples.get(found.name) : undefined;
          },
        },
      ];

      const initialStore = options.readStore ? options.readStore() : {};
      const runResult = await executor({
        code,
        tools: sandboxTools,
        globals,
        store: initialStore,
        timeoutMs: srcOpts.timeoutMs ?? DEFAULT_TIMEOUT_MS,
        signal,
      });

      for (let i = 0; i < calls.length; i += 1) {
        const c = calls[i]!;
        if (c.status === "running") {
          calls[i] = { id: c.id, name: c.name, args: c.args, status: "cancelled" };
        }
      }

      const combinedOutput: CodemodeOutputItem[] = [...runResult.output];
      if (runResult.ok) {
        const { set, delete: deleted } = runResult.storeWrites;
        if (Object.keys(set).length > 0 || deleted.length > 0) {
          await options.onStoreWrites?.(runResult.storeWrites);
        }
        if (runResult.value !== undefined) {
          combinedOutput.push({
            type: "text",
            text:
              typeof runResult.value === "string"
                ? runResult.value
                : JSON.stringify(runResult.value) ?? String(runResult.value),
          });
        }
      }

      let formatted = formatScriptOutput(combinedOutput);
      if (!runResult.ok) {
        const errHead =
          runResult.error.kind === "script"
            ? runResult.error.stack ||
              `${runResult.error.name ?? "Error"}: ${runResult.error.message}`
            : runResult.error.kind === "timeout"
              ? `Script timed out: ${runResult.error.message}`
              : runResult.error.kind === "aborted"
                ? `Script aborted: ${runResult.error.message}`
                : `Script sandbox failed: ${runResult.error.message}`;
        const callSummary =
          calls.length === 0
            ? "No tool calls were made."
            : `Tool calls made before failure (not undone): ${calls.map((c) => `${c.name} (${c.status})`).join(", ")}`;
        formatted = `${formatted ? `${formatted}\n` : ""}Script error:\n${errHead}\n\n${callSummary}`;
      }

      const { text: boundedOutput, truncated } = truncateScriptOutput(
        formatted,
        srcOpts.maxOutputTokens ?? DEFAULT_MAX_OUTPUT_TOKENS,
      );
      const wallTimeSeconds =
        Math.round((performance.now() - startedAt) / 100) / 10;
      const header = `${runResult.ok ? "Script completed" : "Script failed"}\nWall time ${wallTimeSeconds} seconds\nOutput:\n`;

      const result: AgentToolResult<CodemodeDetails> & { isError?: boolean } = {
        content: [{ type: "text", text: `${header}${boundedOutput}` }],
        details: {
          ...snapshot(),
          wallTimeSeconds,
          truncated,
        },
        ...(runResult.ok ? {} : { isError: true }),
      };
      return result;
    },
  };
}
