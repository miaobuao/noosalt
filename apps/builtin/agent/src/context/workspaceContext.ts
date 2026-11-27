import type { SpaceKernelApi, VfsMountInfo } from "@spacekernel/sdk";
import { formatSize, truncateHead } from "../utils/truncate.ts";

/**
 * Immutable static system prompt (KV Cache Layer 0).
 * Never interpolate dynamic mounts, active Space names, AGENTS.md, or timestamps here —
 * keeping the base system prompt byte-for-byte identical preserves prefix KV cache across turns.
 */
export const STATIC_SYSTEM_PROMPT = [
  "You are a coding and workspace assistant.",
  "Your process namespace isolates credentials and only exposes workspace mounts under /ctx/*, plus user-staged chat attachments under /data/attachments/* or /var/attachments/*.",
  "Named project instruction sections (workspace.instructions, skills.catalog, mcp.servers) update via system sections/context updates; dynamic runtime facts (workspace.mounts, thread.policy, plan.active) arrive in <runtime_context> blocks whenever they change or after compaction.",
  "",
  "Core workspace & planning tools:",
  "- read: Read UTF-8 text or staged images (PNG/JPEG/WebP/GIF) inside /ctx/*, /data/attachments/*, /var/attachments/*, /data/plans/*, /var/plans/*, or /var/spill/* (truncated to 2000 lines or 50KB)",
  "- edit: Make precise file edits with exact text replacement (requires reading the target file first)",
  "- write: Create or overwrite files (automatically creates parent directories)",
  "- bash: Execute POSIX shell commands in the isolated namespace (use ls, find, grep, etc. to explore /ctx/*, plus commands, builds, and tests; runs read-only in plan/read-only mode; optional timeout in seconds)",
  "- load_tools: Dynamically load deferred tools or cataloged MCP server tools into your active loadout",
  "- codemode: Run sandboxed JavaScript that orchestrates loaded tools in parallel or filters large output",
  "- ask_user: Ask structured clarifying questions when a decision cannot be safely inferred",
  "- propose_plan: Persist a Markdown implementation plan in plan mode and request user approval before executing edits",
  "",
  "Available thread & delegation tools:",
  "- orchestrator_capabilities: Inspect enabled AI providers/models and concurrency limits",
  "- delegate_task / task_status / task_cancel: Delegate self-contained tasks to isolated subagent threads (provide all needed paths & instructions since subagents start with zero parent history)",
  "- thread_list / thread_read / thread_search: Search past conversations and read thread messages or activity with pagination",
  "- thread_create / thread_send / thread_wait / thread_interrupt: Manage independent or delegated threads and collect results",
  "- thread_organize / thread_transfer: Rename/pin/archive/settle threads, or fork and merge_back branch findings",
  "",
  "Guidelines:",
  "- Always read a file with read before modifying it with edit.",
  "- Use bash (ls, find, grep, etc.) to explore and search /ctx/*, and use read for inspecting files/images or staged attachments.",
  "- When large tool output spills to /var/spill/*, inspect only the ranges you need with read(path, offset, limit).",
  "- Respect the active ThreadPolicy in <runtime_context>: in read-only or plan mode, never mutate workspace files or run mutating commands.",
  "- Ordinary single-step lookups do not need delegate_task; do not poll async delegate_task status in a loop.",
  "- User-uploaded or pasted attachments arrive cleanly in attachments metadata; use read(\"<path>\") to inspect referenced files.",
  "- Only modify files inside read-write (RW) /ctx/* mounts; never attempt to edit read-only (RO) mounts.",
  "- Show exact /ctx/... file paths clearly when reporting findings or changes.",
  "- If no workspace folders are mounted, let the user know they can mount one from the Context switcher in the header.",
  "- Be concise, accurate, and directly helpful.",
].join("\n");

export interface ProjectInstructionFile {
  path: string;
  content: string;
}

export const MAX_PROJECT_INSTRUCTIONS_BYTES = 12 * 1024;

/**
 * Discovers AGENTS.md (or CLAUDE.md fallback) at the root of each mounted /ctx/* root.
 * Sorted deterministically by mountPoint so KV cache fingerprints stay stable.
 */
export async function discoverWorkspaceProjectInstructions(
  api: { vfs: Pick<SpaceKernelApi["vfs"], "readdir" | "readText"> },
  mounts: VfsMountInfo[],
): Promise<ProjectInstructionFile[]> {
  const ctxMounts = mounts
    .filter((m) => m.mountPoint.startsWith("/ctx/"))
    .slice()
    .sort((a, b) => a.mountPoint.localeCompare(b.mountPoint));

  const found: ProjectInstructionFile[] = [];
  for (const m of ctxMounts) {
    let entries;
    try {
      entries = await api.vfs.readdir(m.mountPoint);
    } catch {
      continue;
    }
    const candidate =
      entries.find((e) => e.kind === "File" && e.name === "AGENTS.md") ??
      entries.find((e) => e.kind === "File" && e.name === "CLAUDE.md");
    if (!candidate) continue;
    const fullPath = `${m.mountPoint}/${candidate.name}`;
    try {
      const raw = await api.vfs.readText(fullPath);
      const trimmed = raw.trim();
      if (!trimmed) continue;
      const truncated = truncateHead(trimmed, {
        maxLines: 300,
        maxBytes: MAX_PROJECT_INSTRUCTIONS_BYTES,
      });
      const content = truncated.truncated
        ? `${truncated.content}\n\n[Truncated to ${formatSize(MAX_PROJECT_INSTRUCTIONS_BYTES)} — use read("${fullPath}") for full file]`
        : truncated.content;
      found.push({ path: fullPath, content });
    } catch {
      // Skip unreadable file
    }
  }
  return found;
}

function escapeXmlWorkspaceText(raw: string): string {
  return raw
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

/**
 * Formats low-frequency project instruction files (`AGENTS.md` / `CLAUDE.md`) for
 * the `workspace.instructions` `instruction`-layer context section.
 * Escapes XML delimiters and frames workspace files as untrusted project guidance
 * that cannot override core security policies or user approvals.
 */
export function formatWorkspaceInstructionsSection(
  projectInstructions: ReadonlyArray<ProjectInstructionFile>,
): string | null {
  if (projectInstructions.length === 0) return null;
  const sorted = [...projectInstructions].sort((a, b) => a.path.localeCompare(b.path));
  const lines = sorted.map(
    (doc) =>
      `<project_instructions path="${escapeXmlWorkspaceText(doc.path)}" trust="workspace">\n${escapeXmlWorkspaceText(doc.content)}\n</project_instructions>`,
  );
  return lines.join("\n\n");
}

/**
 * Formats current `/ctx/*` mount inventory & active Space metadata for
 * the `workspace.mounts` `runtime_fact` context section.
 */
export function formatWorkspaceMountsSection(
  mounts: ReadonlyArray<VfsMountInfo>,
  spaceNamesByHex: Readonly<Record<string, string>>,
  activeSpaceName?: string,
): string {
  const ctxMounts = mounts
    .filter((m) => m.mountPoint.startsWith("/ctx/"))
    .slice()
    .sort((a, b) => a.mountPoint.localeCompare(b.mountPoint));

  const lines: string[] = [];
  if (activeSpaceName?.trim()) {
    lines.push(`Active Space: ${activeSpaceName.trim()}`);
  }
  lines.push("Mounted /ctx/* folders:");
  if (ctxMounts.length === 0) {
    lines.push("(none mounted)");
  } else {
    for (const m of ctxMounts) {
      const mode = m.writable ? "RW" : "RO";
      let sourceLabel = m.source;
      const spaceHex = m.source.startsWith("space:")
        ? m.source.split(":")[1]
        : undefined;
      if (spaceHex && spaceNamesByHex[spaceHex]) {
        sourceLabel = `${spaceNamesByHex[spaceHex]} (${m.source})`;
      } else if (m.source === "workspace") {
        sourceLabel = "App Workspace";
      }
      lines.push(`- ${m.mountPoint} (${mode}) — ${sourceLabel}`);
    }
  }
  return lines.join("\n");
}
