import type { AgentMessage } from "@earendil-works/pi-agent-core";
import type { ImageContent } from "@earendil-works/pi-ai";
import type { SpaceKernelApi } from "@spacekernel/sdk";
import mime from "mime/lite";
import type { SessionStorageMode } from "../domain/types.ts";

export const MAX_ATTACHMENT_BYTES = 16 * 1024 * 1024;
export const LARGE_TEXT_PASTE_BYTES = 24 * 1024;
const IMAGE_RESCALE_THRESHOLD_BYTES = 3 * 1024 * 1024;
const IMAGE_MAX_DIM_PX = 2048;

export const VISION_IMAGE_MIME_TYPES = new Set([
  "image/png",
  "image/jpeg",
  "image/webp",
  "image/gif",
]);

const CODE_MIME_OVERRIDES: Record<string, string> = {
  ts: "text/typescript",
  tsx: "text/tsx",
  py: "text/x-python",
  rs: "text/rust",
  go: "text/x-go",
  sh: "application/x-sh",
  jsonl: "application/x-ndjson",
};

interface StagedAttachmentBase {
  id: string;
  name: string;
  vfsPath: string;
  mimeType: string;
  sizeBytes: number;
}

export type StagedAttachment =
  | (StagedAttachmentBase & {
      kind: "image";
      base64Data: string;
      previewUrl: string;
    })
  | (StagedAttachmentBase & {
      kind: "file";
    });

export type UserBubbleSegment =
  | { type: "text"; text: string }
  | { type: "image"; label: string; path: string }
  | { type: "file"; label: string; path: string };

const SAFE_VFS_LINK_RE =
  /(!)?\[([^\]\n]{1,200})\]\((\/(?:data\/attachments|var\/attachments|ctx|data|var)\/[^\s)]+)\)/g;

export function sanitizeSessionSegment(sessionId: string): string {
  const cleaned = sessionId.replace(/[^a-zA-Z0-9._-]+/g, "-").replace(/^-+|-+$/g, "");
  return cleaned || "default-session";
}

export function sanitizeAttachmentFilename(name: string): string {
  const base = name.split(/[/\\]/).pop() ?? "";
  const cleaned = base
    .replace(/[^a-zA-Z0-9._-]+/g, "-")
    .replace(/^-+|-+$/g, "");
  if (!cleaned) return "attachment.bin";
  if (cleaned.length <= 96) return cleaned;
  const dotIdx = cleaned.lastIndexOf(".");
  if (dotIdx > 0 && cleaned.length - dotIdx <= 12) {
    const ext = cleaned.slice(dotIdx);
    const stem = cleaned.slice(0, 96 - ext.length);
    return `${stem}${ext}`;
  }
  return cleaned.slice(0, 96);
}

/**
 * Truncates long filenames in the middle (preserving stem prefix and extension)
 * so file types remain legible inside narrow inline composer chips.
 */
export function middleTruncateAttachmentName(
  name: string,
  maxCharacters = 34,
): string {
  const chars = Array.from(name);
  if (chars.length <= maxCharacters) return name;
  if (maxCharacters <= 0) return "";
  if (maxCharacters === 1) return "…";
  const available = maxCharacters - 1;
  const suffixLength = Math.min(
    available - 1,
    available >= 18 ? 14 : Math.ceil(available / 2),
  );
  const prefixLength = available - suffixLength;
  const suffix =
    suffixLength === 0 ? "" : chars.slice(-suffixLength).join("");
  return `${chars.slice(0, prefixLength).join("")}…${suffix}`;
}

export function attachmentsDirForSession(
  mode: SessionStorageMode,
  sessionId: string,
): string {
  const root = mode === "home" ? "/data/attachments" : "/var/attachments";
  return `${root}/${sanitizeSessionSegment(sessionId)}`;
}

export function isAttachmentVfsPath(rawPath: string): boolean {
  const clean = rawPath.trim();
  return (
    clean === "/data/attachments" ||
    clean.startsWith("/data/attachments/") ||
    clean === "/var/attachments" ||
    clean.startsWith("/var/attachments/")
  );
}

export function inferMimeType(filename: string, explicitMime?: string): string {
  const trimmed = explicitMime?.trim().toLowerCase() ?? "";
  if (trimmed && trimmed !== "application/octet-stream") {
    return trimmed.split(";")[0]!.trim();
  }
  const base = filename.split(/[/\\]/).pop() ?? filename;
  const dotIdx = base.lastIndexOf(".");
  if (dotIdx >= 0 && dotIdx < base.length - 1) {
    const ext = base.slice(dotIdx + 1).toLowerCase();
    if (CODE_MIME_OVERRIDES[ext]) return CODE_MIME_OVERRIDES[ext]!;
  }
  return mime.getType(base) ?? (trimmed || "application/octet-stream");
}

export function isSupportedVisionImageMime(mimeType: string): boolean {
  return VISION_IMAGE_MIME_TYPES.has(mimeType.toLowerCase());
}

export function uint8ArrayToBase64(bytes: Uint8Array): string {
  if (bytes.byteLength === 0) return "";
  if (typeof Buffer !== "undefined") {
    return Buffer.from(bytes).toString("base64");
  }
  const chunkSize = 0x8000;
  let binary = "";
  for (let i = 0; i < bytes.byteLength; i += chunkSize) {
    const slice = bytes.subarray(i, Math.min(i + chunkSize, bytes.byteLength));
    binary += String.fromCharCode(...slice);
  }
  return btoa(binary);
}

export function base64ToUint8Array(base64: string): Uint8Array {
  if (!base64) return new Uint8Array(0);
  if (typeof Buffer !== "undefined") {
    return new Uint8Array(Buffer.from(base64, "base64"));
  }
  const binary = atob(base64);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

function sanitizeMarkdownLabel(raw: string): string {
  return raw.replace(/[[\]\r\n]/g, " ").trim() || "attachment";
}

export function formatAttachmentMarkdown(
  att: Pick<StagedAttachment, "kind" | "name" | "vfsPath">,
): string {
  const safeLabel = sanitizeMarkdownLabel(att.name);
  return att.kind === "image"
    ? `![${safeLabel}](${att.vfsPath})`
    : `[${safeLabel}](${att.vfsPath})`;
}

export function buildAttachmentId(): string {
  if (typeof crypto !== "undefined" && typeof crypto.randomUUID === "function") {
    return crypto.randomUUID().slice(0, 8);
  }
  return Math.random().toString(36).slice(2, 10);
}

/**
 * Downscales large raster images on an offscreen canvas so LLM payloads stay compact
 * without touching image dimensions in non-DOM runtimes (Node tests).
 */
export async function normalizeImageBytesIfNeeded(
  bytes: Uint8Array,
  mimeType: string,
): Promise<{ bytes: Uint8Array; mimeType: string }> {
  const normMime = mimeType.toLowerCase();
  if (
    !isSupportedVisionImageMime(normMime) ||
    normMime === "image/gif" ||
    typeof document === "undefined" ||
    typeof createImageBitmap !== "function"
  ) {
    return { bytes, mimeType: normMime };
  }

  let bitmap: ImageBitmap | null = null;
  try {
    const blob = new Blob([bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer], {
      type: normMime,
    });
    bitmap = await createImageBitmap(blob);
    const { width, height } = bitmap;
    const needsResize =
      width > IMAGE_MAX_DIM_PX ||
      height > IMAGE_MAX_DIM_PX ||
      bytes.byteLength > IMAGE_RESCALE_THRESHOLD_BYTES;
    if (!needsResize || width === 0 || height === 0) {
      return { bytes, mimeType: normMime };
    }

    const scale = Math.min(1, IMAGE_MAX_DIM_PX / Math.max(width, height));
    const targetW = Math.max(1, Math.round(width * scale));
    const targetH = Math.max(1, Math.round(height * scale));
    const canvas = document.createElement("canvas");
    canvas.width = targetW;
    canvas.height = targetH;
    const ctx = canvas.getContext("2d");
    if (!ctx) return { bytes, mimeType: normMime };
    ctx.drawImage(bitmap, 0, 0, targetW, targetH);

    const outMime =
      normMime === "image/png" && bytes.byteLength <= IMAGE_RESCALE_THRESHOLD_BYTES
        ? "image/png"
        : normMime === "image/webp"
          ? "image/webp"
          : "image/jpeg";
    const quality = outMime === "image/png" ? undefined : 0.88;

    const encodedBlob = await new Promise<Blob | null>((resolve) =>
      canvas.toBlob(resolve, outMime, quality),
    );
    if (!encodedBlob) return { bytes, mimeType: normMime };
    const outBytes = new Uint8Array(await encodedBlob.arrayBuffer());
    if (outBytes.byteLength >= bytes.byteLength && width <= IMAGE_MAX_DIM_PX && height <= IMAGE_MAX_DIM_PX) {
      return { bytes, mimeType: normMime };
    }
    return { bytes: outBytes, mimeType: outMime };
  } catch {
    return { bytes, mimeType: normMime };
  } finally {
    bitmap?.close();
  }
}

export async function stageAttachmentToVfs(
  vfs: Pick<SpaceKernelApi["vfs"], "mkdir" | "writeBytes">,
  opts: {
    storageMode: SessionStorageMode;
    sessionId: string;
    name: string;
    bytes: Uint8Array;
    mimeType?: string;
    id?: string;
  },
): Promise<StagedAttachment> {
  const initialMime = inferMimeType(opts.name, opts.mimeType);
  const { bytes: finalBytes, mimeType: finalMime } =
    await normalizeImageBytesIfNeeded(opts.bytes, initialMime);

  if (finalBytes.byteLength > MAX_ATTACHMENT_BYTES) {
    throw new Error(
      `Attachment "${opts.name}" exceeds the ${Math.round(MAX_ATTACHMENT_BYTES / (1024 * 1024))} MB limit.`,
    );
  }

  const id = opts.id ?? buildAttachmentId();
  const safeName = sanitizeAttachmentFilename(opts.name);
  const rootDir = opts.storageMode === "home" ? "/data/attachments" : "/var/attachments";
  const dir = attachmentsDirForSession(opts.storageMode, opts.sessionId);
  for (const folder of [rootDir, dir]) {
    try {
      await vfs.mkdir(folder);
    } catch {
      // Directory already exists
    }
  }

  const sizeBytes = finalBytes.byteLength;
  const isVisionImg = isSupportedVisionImageMime(finalMime);
  const base64Data = isVisionImg ? uint8ArrayToBase64(finalBytes) : undefined;

  const vfsPath = `${dir}/${id}-${safeName}`;
  // Pass an isolated copy so SDK postMessage transferables cannot neuter finalBytes.
  await vfs.writeBytes(vfsPath, finalBytes.slice());

  if (isVisionImg && base64Data !== undefined) {
    return {
      id,
      name: safeName,
      vfsPath,
      mimeType: finalMime,
      kind: "image",
      sizeBytes,
      base64Data,
      previewUrl: `data:${finalMime};base64,${base64Data}`,
    };
  }

  return {
    id,
    name: safeName,
    vfsPath,
    mimeType: finalMime,
    kind: "file",
    sizeBytes,
  };
}

/**
 * Splits a user message's Markdown display text into plain text segments,
 * VFS image embeds (`![label](/data/attachments/...)`), and VFS file links (`[label](/ctx/...)`).
 */
export function parseUserMessageSegments(text: string): UserBubbleSegment[] {
  if (!text) return [];
  const out: UserBubbleSegment[] = [];
  let cursor = 0;
  SAFE_VFS_LINK_RE.lastIndex = 0;

  let match: RegExpExecArray | null;
  while ((match = SAFE_VFS_LINK_RE.exec(text)) !== null) {
    if (match.index > cursor) {
      out.push({ type: "text", text: text.slice(cursor, match.index) });
    }
    const isImageBang = Boolean(match[1]);
    const label = match[2] ?? "file";
    const path = match[3] ?? "";
    const inferredMime = inferMimeType(path || label);
    const isImage = isImageBang && (isSupportedVisionImageMime(inferredMime) || inferredMime === "image/svg+xml");
    out.push({
      type: isImage ? "image" : "file",
      label,
      path,
    });
    cursor = match.index + match[0].length;
  }

  if (cursor < text.length) {
    out.push({ type: "text", text: text.slice(cursor) });
  }
  return out;
}

/**
 * Strips raw base64 ImageContent blocks before persisting JSONL so /data/sessions/*.jsonl
 * stays lightweight while preserving the Markdown path reference in the text block.
 */
export function stripImagesFromUserMessageForPersistence(
  msg: AgentMessage,
): AgentMessage {
  return stripImagesForPersistence(msg);
}

export function stripImagesForPersistence(msg: AgentMessage): AgentMessage {
  if (
    (msg.role !== "user" && msg.role !== "toolResult") ||
    !Array.isArray(msg.content)
  ) {
    return msg;
  }
  const hasImage = msg.content.some((b) => b.type === "image");
  if (!hasImage) return msg;

  const kept = msg.content.filter((b) => b.type !== "image");
  if (kept.length === 0) {
    kept.push({
      type: "text",
      text: msg.role === "user" ? "(attached image)" : "(image output)",
    });
  }
  return {
    ...msg,
    content: kept,
  };
}

export function extractImageContentsFromAttachments(
  attachments: StagedAttachment[],
): ImageContent[] {
  const images: ImageContent[] = [];
  for (const att of attachments) {
    if (att.kind === "image" && isSupportedVisionImageMime(att.mimeType)) {
      images.push({
        type: "image",
        data: att.base64Data,
        mimeType: att.mimeType,
      });
    }
  }
  return images;
}

export interface SerializableNodeLike {
  nodeType: number;
  nodeName?: string;
  textContent?: string | null;
  dataset?: Record<string, string | undefined>;
  childNodes: ArrayLike<SerializableNodeLike>;
}

function serializeInlineSequence(node: SerializableNodeLike): string {
  if (node.nodeType === 3) {
    return (node.textContent ?? "").replace(/\u200b/g, "");
  }
  if (node.nodeType !== 1) return "";
  const tag = (node.nodeName ?? "").toUpperCase();
  const refPath = node.dataset?.refPath;
  if (refPath) {
    const kind = node.dataset?.refKind === "image" ? "image" : "file";
    const label = sanitizeMarkdownLabel(node.dataset?.refLabel ?? "");
    return kind === "image" ? `![${label}](${refPath})` : `[${label}](${refPath})`;
  }
  if (tag === "BR") return "\n";

  let acc = "";
  for (let i = 0; i < node.childNodes.length; i += 1) {
    const child = node.childNodes[i]!;
    if (child.nodeType === 1) {
      const ctag = (child.nodeName ?? "").toUpperCase();
      if ((ctag === "DIV" || ctag === "P") && !child.dataset?.refPath) {
        if (acc.length > 0 && !acc.endsWith("\n")) acc += "\n";
        acc += serializeBlockContent(child);
        if (i < node.childNodes.length - 1) acc += "\n";
        continue;
      }
    }
    acc += serializeInlineSequence(child);
  }
  return acc;
}

function serializeBlockContent(block: SerializableNodeLike): string {
  if (
    block.childNodes.length === 1 &&
    block.childNodes[0]!.nodeType === 1 &&
    (block.childNodes[0]!.nodeName ?? "").toUpperCase() === "BR"
  ) {
    return "";
  }
  let out = "";
  for (let i = 0; i < block.childNodes.length; i += 1) {
    out += serializeInlineSequence(block.childNodes[i]!);
  }
  return out;
}

/**
 * Converts a contenteditable DOM tree (or mock DOM node structure) into pure Markdown
 * with `![name](vfsPath)` image links and `[name](vfsPath)` file links at exact positions.
 */
export function serializeEditorToMarkdown(root: SerializableNodeLike): string {
  if (!root || !root.childNodes || root.childNodes.length === 0) return "";
  if (
    root.childNodes.length === 1 &&
    root.childNodes[0]!.nodeType === 1 &&
    (root.childNodes[0]!.nodeName ?? "").toUpperCase() === "BR"
  ) {
    return "";
  }

  let out = "";
  let prevWasBlock = false;
  for (let i = 0; i < root.childNodes.length; i += 1) {
    const child = root.childNodes[i]!;
    const tag = (child.nodeName ?? "").toUpperCase();
    const isBlock =
      child.nodeType === 1 &&
      (tag === "DIV" || tag === "P") &&
      !child.dataset?.refPath;
    if (isBlock) {
      if (out.length > 0 && !out.endsWith("\n")) {
        out += "\n";
      }
      out += serializeBlockContent(child);
      if (i < root.childNodes.length - 1) {
        out += "\n";
      }
      prevWasBlock = true;
    } else {
      if (prevWasBlock && out.length > 0 && !out.endsWith("\n")) {
        out += "\n";
      }
      if (tag === "BR" && i === root.childNodes.length - 1) {
        continue;
      }
      out += serializeInlineSequence(child);
      prevWasBlock = false;
    }
  }
  return out;
}
