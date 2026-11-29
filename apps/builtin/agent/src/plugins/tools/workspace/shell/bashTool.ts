import type { AgentTool } from "@earendil-works/pi-agent-core";
import { num, obj, opt, str } from "@earendil-works/pi-schema";
import type { SpaceKernelApi } from "@spacekernel/sdk";
import {
  DEFAULT_MAX_BYTES,
  DEFAULT_MAX_LINES,
  formatSize,
  truncateTail,
} from "../../../../utils/truncate.ts";
import { normalizeCtxPath } from "../pathPolicy.ts";

export type BashToolShell = Pick<SpaceKernelApi["shell"], "exec">;

export interface BashToolOptions {
  readOnly?: boolean;
  defaultCwd?: string | null;
  ensureDir?: (dirPath: string) => Promise<void>;
}

export const BASH_TOOL_DESCRIPTION = `Execute a POSIX shell command (including ls, find, grep, cat, etc.) in the process namespace (defaults to the active workspace primary directory; sees mounted /open/*, /data/*, and /var/* folders). Enforces a read-only VFS sandbox in plan and read-only modes. Output is truncated to the last ${DEFAULT_MAX_LINES} lines or ${DEFAULT_MAX_BYTES / 1024}KB (whichever is hit first).`;

export const BASH_TOOL_PARAMETERS = obj({
  command: str({ description: "POSIX shell command to execute" }),
  cwd: opt(str({ description: "Optional working directory under /open/..., /data/scratch/..., or /var/scratch/... (defaults to the active workspace primary folder)" })),
  timeout: opt(
    num({
      minimum: 1,
      maximum: 600,
      description: "Optional timeout in seconds (1-600)",
    }),
  ),
});

export function createBashTool(
  shell: BashToolShell,
  options: BashToolOptions = {},
): AgentTool<any> {
  const readOnly = Boolean(options.readOnly);
  return {
    name: "bash",
    label: "bash",
    description: BASH_TOOL_DESCRIPTION,
    executionMode: "sequential",
    parameters: BASH_TOOL_PARAMETERS,
    async execute(_id, params, signal) {
      if (signal?.aborted) throw new Error("Operation aborted");
      const rawCwd = params.cwd?.trim();
      const cwd = rawCwd
        ? normalizeCtxPath(rawCwd, options.defaultCwd)
        : options.defaultCwd
          ? normalizeCtxPath(options.defaultCwd)
          : null;
      if (
        cwd &&
        (cwd.startsWith("/data/scratch/") || cwd.startsWith("/var/scratch/")) &&
        options.ensureDir
      ) {
        await options.ensureDir(cwd);
      }
      const timeoutSec =
        typeof params.timeout === "number" &&
        Number.isFinite(params.timeout) &&
        params.timeout > 0
          ? Math.min(600, params.timeout)
          : undefined;

      const controller = new AbortController();
      let timedOut = false;
      const onParentAbort = () => controller.abort();
      signal?.addEventListener("abort", onParentAbort, { once: true });
      const timer = timeoutSec
        ? setTimeout(() => {
            timedOut = true;
            controller.abort();
          }, timeoutSec * 1000)
        : undefined;

      const startedAt = performance.now();
      try {
        const res = await shell.exec(cwd, params.command, {
          signal: controller.signal,
          readOnly,
        });
        const wallTimeSeconds =
          Math.round((performance.now() - startedAt) / 100) / 10;

        const parts: string[] = [];
        if (res.stdout) parts.push(res.stdout);
        if (res.stderr) parts.push(`[stderr]\n${res.stderr}`);
        const combined = parts.join("\n").trim();
        const truncation = truncateTail(combined);
        let outputText = truncation.content || "(no output)";

        if (truncation.truncated) {
          const startLine = truncation.totalLines - truncation.outputLines + 1;
          const endLine = truncation.totalLines;
          if (truncation.lastLinePartial) {
            outputText += `\n\n[Showing last ${formatSize(truncation.outputBytes)} of line ${endLine} (${formatSize(DEFAULT_MAX_BYTES)} limit)]`;
          } else if (truncation.truncatedBy === "lines") {
            outputText += `\n\n[Showing lines ${startLine}-${endLine} of ${truncation.totalLines}]`;
          } else {
            outputText += `\n\n[Showing lines ${startLine}-${endLine} of ${truncation.totalLines} (${formatSize(DEFAULT_MAX_BYTES)} limit)]`;
          }
        }

        const exitNotice =
          res.exitCode !== 0
            ? `\n\nCommand exited with code ${res.exitCode}`
            : "";
        return {
          content: [{ type: "text", text: `${outputText}${exitNotice}` }],
          details: {
            command: params.command,
            exitCode: res.exitCode,
            wallTimeSeconds,
            truncated: truncation.truncated,
            ...(readOnly ? { readOnly: true } : {}),
          },
          isError: res.exitCode !== 0,
        };
      } catch (err) {
        if (timedOut && timeoutSec) {
          throw new Error(`Command timed out after ${timeoutSec} seconds.`);
        }
        throw err;
      } finally {
        if (timer) clearTimeout(timer);
        signal?.removeEventListener("abort", onParentAbort);
      }
    },
  };
}
