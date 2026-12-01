import { compareCodeUnits, type SpaceKernelApi, type VfsMountInfo } from "@spacekernel/sdk";
import type { ResolvedThreadWorkspace } from "../domain/types.ts";
import { formatSize, truncateHead, utf8ByteLength } from "../utils/truncate.ts";

/**
 * Immutable static system prompt (KV Cache Layer 0).
 * Never interpolate dynamic mounts, active Space names, AGENTS.md, or timestamps here —
 * keeping the base system prompt byte-for-byte identical preserves prefix KV cache across turns.
 */
export const STATIC_SYSTEM_PROMPT = [
  "You are a concise, accurate coding and workspace assistant.",
  "",
  "Guidelines:",
  "- Respect <runtime_context> (ThreadPolicy and mounted /open/* or /(data|var)/scratch/* roots); never mutate files in read-only/plan mode or inside RO mounts.",
  "- Use read(path) to inspect files, staged attachments, spilled outputs (/var/spill/*), and matching skills listed in <available_skills>.",
  "- Read a file before editing it, and cite exact VFS paths when reporting findings or changes.",
  "- Rely on active tool declarations (use load_tools when additional tools are needed).",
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
        .sort((a, b) => compareCodeUnits(a.mountPoint, b.mountPoint))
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
    .sort((a, b) => compareCodeUnits(a.mountPoint, b.mountPoint));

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
