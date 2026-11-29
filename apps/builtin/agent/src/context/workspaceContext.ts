import type { SpaceKernelApi, VfsMountInfo } from "@spacekernel/sdk";
import type { ResolvedThreadWorkspace } from "../domain/types.ts";
import { formatSize, truncateHead, utf8ByteLength } from "../utils/truncate.ts";

/**
 * Immutable static system prompt (KV Cache Layer 0).
 * Never interpolate dynamic mounts, active Space names, AGENTS.md, or timestamps here —
 * keeping the base system prompt byte-for-byte identical preserves prefix KV cache across turns.
 */
export const STATIC_SYSTEM_PROMPT = [
  "You are a coding and workspace assistant.",
  "Your process namespace exposes granted Space folders under /open/*, automatic scratch folders under /data/scratch/* or /var/scratch/*, plus user-staged chat attachments under /data/attachments/* or /var/attachments/*.",
  "Named project instruction sections (workspace.instructions, skills.catalog, mcp.servers) update via system sections/context updates; dynamic runtime facts (workspace.mounts, thread.policy, plan.active) arrive in <runtime_context> blocks whenever they change or after compaction.",
  "",
  "Core workspace & planning tools:",
  "- read: Read UTF-8 text or staged images (PNG/JPEG/WebP/GIF) inside /open/*, /data/scratch/*, /var/scratch/*, /data/attachments/*, /var/attachments/*, /data/plans/*, /var/plans/*, or /var/spill/* (relative paths resolve from the active workspace primary folder; truncated to 2000 lines or 50KB)",
  "- edit: Make precise file edits with exact text replacement (requires reading the target file first; relative paths resolve from the active workspace primary folder)",
  "- write: Create or overwrite files (automatically creates parent directories; relative paths resolve from the active workspace primary folder)",
  "- bash: Execute POSIX shell commands in the process namespace (defaults to the active workspace primary directory; sees mounted /open/*, /data/*, and /var/* folders; runs read-only in plan/read-only mode; optional timeout in seconds)",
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
  "- Use bash (ls, find, grep, etc.) to explore and search workspace folders, and use read for inspecting files/images or staged attachments.",
  "- When large tool output spills to /var/spill/*, inspect only the ranges you need with read(path, offset, limit).",
  "- Respect the active ThreadPolicy in <runtime_context>: in read-only or plan mode, never mutate workspace files or run mutating commands.",
  "- When a workspace spans multiple folders, respect each folder's scoped <project_instructions> and clearly cite exact paths (/open/..., /data/scratch/..., or /var/scratch/...) when reporting findings or changes.",
  "- Ordinary single-step lookups do not need delegate_task; do not poll async delegate_task status in a loop.",
  "- User-uploaded or pasted attachments arrive cleanly in attachments metadata; use read(\"<path>\") to inspect referenced files.",
  "- Only modify files inside read-write (RW) workspace mounts or /(data|var)/scratch/*; never attempt to edit read-only (RO) mounts.",
  "- Be concise, accurate, and directly helpful.",
].join("\n");

export interface ProjectInstructionFile {
  path: string;
  scope: string;
  primary?: boolean;
  content: string;
}

export interface InstructionDiscoveryRoot {
  path: string;
  primary?: boolean;
}

export const MAX_PROJECT_INSTRUCTIONS_BYTES = 12 * 1024;
export const MAX_TOTAL_PROJECT_INSTRUCTIONS_BYTES = 32 * 1024;

function isVfsMountInfoArray(
  roots: ReadonlyArray<VfsMountInfo> | ReadonlyArray<InstructionDiscoveryRoot>,
): roots is ReadonlyArray<VfsMountInfo> {
  return roots.length > 0 && "mountPoint" in roots[0]!;
}

export function isWorkspaceHandleMount(m: VfsMountInfo): boolean {
  return m.mountPoint.startsWith("/open/") && !m.source.startsWith("handle-import:");
}

/**
 * Discovers `AGENTS.md` (or `CLAUDE.md` fallback) at the root of each workspace
 * folder in deterministic order.
 *
 * - When given `InstructionDiscoveryRoot[]`, preserves explicit workspace folder
 *   order (primary folder first, then remaining folders in configured order).
 * - When given `VfsMountInfo[]`, filters to `/open/*` workspace folder handles and sorts by `mountPoint`.
 */
export async function discoverWorkspaceProjectInstructions(
  api: { vfs: Pick<SpaceKernelApi["vfs"], "readdir" | "readText"> },
  roots: ReadonlyArray<VfsMountInfo> | ReadonlyArray<InstructionDiscoveryRoot>,
): Promise<ProjectInstructionFile[]> {
  const orderedRoots: InstructionDiscoveryRoot[] = isVfsMountInfoArray(roots)
    ? roots
        .filter(isWorkspaceHandleMount)
        .slice()
        .sort((a, b) => a.mountPoint.localeCompare(b.mountPoint))
        .map((m, idx) => ({ path: m.mountPoint, primary: idx === 0 }))
    : (() => {
        const seen = new Set<string>();
        const primaries: InstructionDiscoveryRoot[] = [];
        const rest: InstructionDiscoveryRoot[] = [];
        for (const r of roots) {
          const clean = r.path.replace(/\/+$/, "");
          if (!clean || seen.has(clean)) continue;
          seen.add(clean);
          const item = { path: clean, primary: Boolean(r.primary) };
          if (item.primary) primaries.push(item);
          else rest.push(item);
        }
        return [...primaries, ...rest];
      })();

  const found: ProjectInstructionFile[] = [];
  for (const root of orderedRoots) {
    let entries;
    try {
      entries = await api.vfs.readdir(root.path);
    } catch {
      continue;
    }
    const candidate =
      entries.find((e) => e.kind === "File" && e.name === "AGENTS.md") ??
      entries.find((e) => e.kind === "File" && e.name === "CLAUDE.md");
    if (!candidate) continue;
    const fullPath = `${root.path}/${candidate.name}`;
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
      found.push({
        path: fullPath,
        scope: root.path,
        primary: root.primary,
        content,
      });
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

function renderInstructionBlock(doc: ProjectInstructionFile, body: string): string {
  const scopeAttr = doc.scope ? ` scope="${escapeXmlWorkspaceText(doc.scope)}"` : "";
  const primaryAttr = doc.primary ? ` primary="true"` : "";
  return `<project_instructions path="${escapeXmlWorkspaceText(doc.path)}"${scopeAttr}${primaryAttr} trust="workspace">\n${escapeXmlWorkspaceText(body)}\n</project_instructions>`;
}

/**
 * Formats low-frequency project instruction files (`AGENTS.md` / `CLAUDE.md`) for
 * the `workspace.instructions` `instruction`-layer context section.
 *
 * Preserves workspace folder order (primary first) and applies a fair multi-project
 * total byte budget so earlier projects never starve later projects' instructions.
 */
export function formatWorkspaceInstructionsSection(
  projectInstructions: ReadonlyArray<ProjectInstructionFile>,
  maxTotalBytes = MAX_TOTAL_PROJECT_INSTRUCTIONS_BYTES,
): string | null {
  if (projectInstructions.length === 0) return null;

  const fullBlocks = projectInstructions.map((doc) =>
    renderInstructionBlock(doc, doc.content),
  );
  const fullJoined = fullBlocks.join("\n\n");
  if (utf8ByteLength(fullJoined) <= maxTotalBytes) {
    return fullJoined;
  }

  // Fair budget allocation across projects (primary folder weighted 1.5x,
  // every project guaranteed a meaningful header slice so none is starved).
  const weights = projectInstructions.map((doc) => (doc.primary ? 1.5 : 1));
  const totalWeight = weights.reduce((acc, w) => acc + w, 0);
  const overheadEstimate = projectInstructions.length * 220;
  const availableBodyBytes = Math.max(
    projectInstructions.length * 512,
    maxTotalBytes - overheadEstimate,
  );

  const blocks = projectInstructions.map((doc, idx) => {
    const share = Math.max(
      512,
      Math.floor((availableBodyBytes * weights[idx]!) / totalWeight),
    );
    if (utf8ByteLength(doc.content) <= share) {
      return renderInstructionBlock(doc, doc.content);
    }
    const clipped = truncateHead(doc.content, {
      maxLines: 300,
      maxBytes: Math.max(256, share - 96),
    });
    const body = `${clipped.content}\n\n[Truncated to fit multi-folder workspace budget (${formatSize(share)}) — use read("${doc.path}") for full file]`;
    return renderInstructionBlock(doc, body);
  });

  return blocks.join("\n\n");
}

/**
 * Formats a thread's resolved Workspace (named multi-folder workspace or per-thread
 * scratch workspace) plus any other mounted `/ctx/*` folders visible in the process
 * namespace for the `workspace.mounts` `runtime_fact` context section.
 */
export function formatResolvedWorkspaceSection(
  resolved: ResolvedThreadWorkspace,
  activeSpaceName?: string,
): string {
  const lines: string[] = [];
  if (activeSpaceName?.trim()) {
    lines.push(`Active Space: ${activeSpaceName.trim()}`);
  }
  lines.push(
    resolved.isScratch
      ? `Active Workspace: ${resolved.name} (automatic scratch workspace)`
      : `Active Workspace: ${resolved.name}`,
  );
  if (resolved.primaryRoot) {
    lines.push(`Primary Working Directory (default cwd): ${resolved.primaryRoot}`);
  }

  lines.push("Workspace folders:");
  if (resolved.folders.length === 0) {
    lines.push("(no folders configured in this workspace)");
  } else {
    for (const f of resolved.folders) {
      const tags: string[] = [];
      if (f.primary) tags.push("primary");
      if (!f.mounted) {
        tags.push("not mounted — needs user remount");
      } else {
        tags.push(f.writable ? "RW" : "RO");
      }
      lines.push(`- ${f.path} (${tags.join(", ")}) — ${f.label} [${f.sourceLabel}]`);
    }
  }

  if (resolved.otherNamespaceMounts.length > 0) {
    lines.push("Other granted /open/* folders in process namespace:");
    for (const m of resolved.otherNamespaceMounts) {
      const mode = m.writable ? "RW" : "RO";
      lines.push(`- ${m.mountPoint} (${mode}) — ${m.sourceLabel}`);
    }
  }

  return lines.join("\n");
}

/**
 * Formats raw `/open/*` mount inventory & active Space metadata (used as fallback
 * when no WorkspaceService thread context is supplied).
 */
export function formatWorkspaceMountsSection(
  mounts: ReadonlyArray<VfsMountInfo>,
  spaceNamesByHex: Readonly<Record<string, string>>,
  activeSpaceName?: string,
): string {
  const ctxMounts = mounts
    .filter(isWorkspaceHandleMount)
    .slice()
    .sort((a, b) => a.mountPoint.localeCompare(b.mountPoint));

  const lines: string[] = [];
  if (activeSpaceName?.trim()) {
    lines.push(`Active Space: ${activeSpaceName.trim()}`);
  }
  lines.push("Granted /open/* folders:");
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
