import type { AgentMessage } from "@earendil-works/pi-agent-core";
import type { ImageContent } from "@earendil-works/pi-ai";
import type { SpaceKernelApi } from "@spacekernel/sdk";
import mime from "mime/lite";
import type { SessionStorageMode } from "../domain/types.ts";
import { formatSize } from "../utils/truncate.ts";
import { extractAgentHomeSubpath, resolveHomeBase } from "../config/homeRoot.ts";

export const MAX_ATTACHMENT_BYTES = 16 * 1024 * 1024;
export const LARGE_TEXT_PASTE_BYTES = 24 * 1024;
/** Safe 4.5 MB payload ceiling leaving headroom under strict 5 MB vision API limits. */
export const MODEL_IMAGE_MAX_BYTES = Math.floor(4.5 * 1024 * 1024);
export const MODEL_IMAGE_MAX_DIM_PX = 2000;
export const PASTE_WEBP_QUALITY = 0.88;

export type AttachmentOrigin = "paste" | "attachment";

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
  fsPath: string;
  mimeType: string;
  sizeBytes: number;
}

export type StagedAttachment =
  | (StagedAttachmentBase & {
      kind: "image";
      bytes?: Uint8Array;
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

const SAFE_FS_LINK_RE =
  /(!)?\[([^\]\n]{1,200})\]\((\/(?:spaces\/[0-9a-fA-F]{64}\/data\/\.config\/agent\/attachments|var\/attachments|open|ctx|var)\/[^\s)]+)\)/g;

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
  homeRoot?: string | null,
): string {
  const root =
    mode === "home" ? `${resolveHomeBase(homeRoot)}/attachments` : "/var/attachments";
  return `${root}/${sanitizeSessionSegment(sessionId)}`;
}

export function isAttachmentFsPath(rawPath: string): boolean {
  const clean = rawPath.trim();
  if (clean === "/var/attachments" || clean.startsWith("/var/attachments/")) {
    return true;
  }
  const home = extractAgentHomeSubpath(clean);
  return Boolean(
    home && (home.subpath === "/attachments" || home.subpath.startsWith("/attachments/")),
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

function matchesAsciiAt(bytes: Uint8Array, offset: number, ascii: string): boolean {
  if (offset < 0 || offset + ascii.length > bytes.byteLength) return false;
  for (let i = 0; i < ascii.length; i += 1) {
    if (bytes[offset + i] !== ascii.charCodeAt(i)) return false;
  }
  return true;
}

function readU32Be(bytes: Uint8Array, offset: number): number {
  return (
    ((bytes[offset]! << 24) |
      (bytes[offset + 1]! << 16) |
      (bytes[offset + 2]! << 8) |
      bytes[offset + 3]!) >>>
    0
  );
}

function readU32Le(bytes: Uint8Array, offset: number): number {
  return (
    (bytes[offset]! |
      (bytes[offset + 1]! << 8) |
      (bytes[offset + 2]! << 16) |
      (bytes[offset + 3]! << 24)) >>>
    0
  );
}

/**
 * Sniffs canonical vision MIME type directly from magic bytes so providers never reject
 * requests due to a mismatched filename extension.
 */
export function detectImageMimeFromBytes(bytes: Uint8Array): string | null {
  if (!bytes || bytes.byteLength < 4) return null;
  if (
    bytes.byteLength >= 8 &&
    bytes[0] === 0x89 &&
    bytes[1] === 0x50 &&
    bytes[2] === 0x4e &&
    bytes[3] === 0x47 &&
    bytes[4] === 0x0d &&
    bytes[5] === 0x0a &&
    bytes[6] === 0x1a &&
    bytes[7] === 0x0a
  ) {
    return "image/png";
  }
  if (bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff) {
    return "image/jpeg";
  }
  if (matchesAsciiAt(bytes, 0, "GIF87a") || matchesAsciiAt(bytes, 0, "GIF89a")) {
    return "image/gif";
  }
  if (
    bytes.byteLength >= 12 &&
    matchesAsciiAt(bytes, 0, "RIFF") &&
    matchesAsciiAt(bytes, 8, "WEBP")
  ) {
    return "image/webp";
  }
  return null;
}

function pngHasActlChunk(bytes: Uint8Array): boolean {
  let pos = 8;
  let chunks = 0;
  while (pos + 12 <= bytes.byteLength && chunks < 2048) {
    chunks += 1;
    const len = readU32Be(bytes, pos);
    if (matchesAsciiAt(bytes, pos + 4, "acTL")) return true;
    if (matchesAsciiAt(bytes, pos + 4, "IDAT") || matchesAsciiAt(bytes, pos + 4, "IEND")) {
      return false;
    }
    const next = pos + 12 + len;
    if (next <= pos || next > bytes.byteLength) return false;
    pos = next;
  }
  return false;
}

function webpIsAnimated(bytes: Uint8Array): boolean {
  if (bytes.byteLength < 16) return false;
  const riffSize = readU32Le(bytes, 4);
  const riffEnd = Math.min(bytes.byteLength, 8 + riffSize);
  let pos = 12;
  let chunks = 0;
  while (pos + 8 <= riffEnd && chunks < 2048) {
    chunks += 1;
    const size = readU32Le(bytes, pos + 4);
    const payloadStart = pos + 8;
    const padded = size + (size & 1);
    const next = payloadStart + padded;
    if (next <= pos || next > riffEnd) return false;
    if (matchesAsciiAt(bytes, pos, "ANIM")) return true;
    if (matchesAsciiAt(bytes, pos, "VP8X") && size >= 10 && payloadStart < riffEnd) {
      if ((bytes[payloadStart]! & 0x02) !== 0) return true;
    }
    pos = next;
  }
  return false;
}

export function isAnimatedImageBytes(bytes: Uint8Array, mimeType?: string): boolean {
  const effective = (detectImageMimeFromBytes(bytes) ?? mimeType ?? "").toLowerCase();
  if (effective === "image/gif") return true;
  if (effective === "image/png") return pngHasActlChunk(bytes);
  if (effective === "image/webp") return webpIsAnimated(bytes);
  return false;
}

const MIME_TO_IMAGE_EXT: Record<string, string> = {
  "image/webp": ".webp",
  "image/jpeg": ".jpg",
  "image/png": ".png",
  "image/gif": ".gif",
};

const KNOWN_IMAGE_EXT_RE = /\.(?:png|jpe?g|webp|gif|bmp|tiff?|avif)$/i;

export function replaceImageExtensionForMime(filename: string, mimeType: string): string {
  const safe = sanitizeAttachmentFilename(filename);
  const ext = MIME_TO_IMAGE_EXT[mimeType.toLowerCase()];
  if (!ext) return safe;
  if (safe.toLowerCase().endsWith(ext)) return safe;
  const replaced = KNOWN_IMAGE_EXT_RE.test(safe)
    ? safe.replace(KNOWN_IMAGE_EXT_RE, ext)
    : `${safe}${ext}`;
  return sanitizeAttachmentFilename(replaced);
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
    const buf = Buffer.from(base64, "base64");
    return new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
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
  att: Pick<StagedAttachment, "kind" | "name" | "fsPath">,
): string {
  const safeLabel = sanitizeMarkdownLabel(att.name);
  return att.kind === "image"
    ? `![${safeLabel}](${att.fsPath})`
    : `[${safeLabel}](${att.fsPath})`;
}

export function buildAttachmentId(): string {
  if (typeof crypto !== "undefined" && typeof crypto.randomUUID === "function") {
    return crypto.randomUUID().slice(0, 8);
  }
  return Math.random().toString(36).slice(2, 10);
}

export interface DecodedRasterImage {
  width: number;
  height: number;
  encode: (
    targetWidth: number,
    targetHeight: number,
    mimeType: "image/webp" | "image/jpeg" | "image/png",
    quality?: number,
  ) => Promise<{ bytes: Uint8Array; mimeType: string } | null>;
  close: () => void;
}

export type RasterImageDecoder = (
  bytes: Uint8Array,
  mimeType: string,
) => Promise<DecodedRasterImage | null>;

const defaultBrowserRasterDecoder: RasterImageDecoder = async (bytes, mimeType) => {
  if (typeof document === "undefined" || typeof createImageBitmap !== "function") {
    return null;
  }
  let bitmap: ImageBitmap | null = null;
  try {
    const blob = new Blob(
      [bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer],
      { type: mimeType },
    );
    bitmap = await createImageBitmap(blob);
    const { width, height } = bitmap;
    if (width <= 0 || height <= 0) {
      bitmap.close();
      return null;
    }
    const liveBitmap = bitmap;
    return {
      width,
      height,
      encode: async (targetW, targetH, targetMime, quality) => {
        const canvas = document.createElement("canvas");
        canvas.width = Math.max(1, Math.round(targetW));
        canvas.height = Math.max(1, Math.round(targetH));
        const ctx = canvas.getContext("2d");
        if (!ctx) return null;
        if (targetMime === "image/jpeg") {
          ctx.fillStyle = "#ffffff";
          ctx.fillRect(0, 0, canvas.width, canvas.height);
        }
        ctx.imageSmoothingEnabled = true;
        ctx.imageSmoothingQuality = "high";
        ctx.drawImage(liveBitmap, 0, 0, canvas.width, canvas.height);
        const encodedBlob = await new Promise<Blob | null>((resolve) =>
          canvas.toBlob(resolve, targetMime, targetMime === "image/png" ? undefined : quality),
        );
        if (!encodedBlob || encodedBlob.size === 0) return null;
        const outBytes = new Uint8Array(await encodedBlob.arrayBuffer());
        return {
          bytes: outBytes,
          mimeType: (encodedBlob.type || targetMime).toLowerCase(),
        };
      },
      close: () => liveBitmap.close(),
    };
  } catch {
    bitmap?.close();
    return null;
  }
};

/**
 * Formats a coordinate-mapping note whenever a model-facing image copy is downscaled,
 * allowing vision models to map spatial coordinates accurately back to the original image.
 */
export function formatImageDimensionNote(info: {
  originalWidth: number;
  originalHeight: number;
  width: number;
  height: number;
}): string | undefined {
  if (
    info.originalWidth <= 0 ||
    info.originalHeight <= 0 ||
    info.width <= 0 ||
    info.height <= 0
  ) {
    return undefined;
  }
  if (info.width >= info.originalWidth && info.height >= info.originalHeight) {
    return undefined;
  }
  const scale = info.originalWidth / info.width;
  return `[Image: original ${info.originalWidth}x${info.originalHeight}, displayed at ${info.width}x${info.height}. Multiply coordinates by ${scale.toFixed(2)} to map to original image.]`;
}

/**
 * Converts static clipboard-pasted raster images to compact WebP at original resolution
 * before storing them in FS. Skips animated images and falls back to the original bytes
 * if WebP encoding is unavailable or larger than the input.
 */
export async function convertPastedImageToWebp(
  bytes: Uint8Array,
  mimeType: string,
  opts?: { quality?: number; decoder?: RasterImageDecoder },
): Promise<{ bytes: Uint8Array; mimeType: string; converted: boolean }> {
  const effectiveMime = (detectImageMimeFromBytes(bytes) ?? mimeType).toLowerCase();
  if (
    !isSupportedVisionImageMime(effectiveMime) ||
    isAnimatedImageBytes(bytes, effectiveMime)
  ) {
    return { bytes, mimeType: effectiveMime, converted: false };
  }

  const decoder = opts?.decoder ?? defaultBrowserRasterDecoder;
  const decoded = await decoder(bytes, effectiveMime);
  if (!decoded) {
    return { bytes, mimeType: effectiveMime, converted: false };
  }

  try {
    const encoded = await decoded.encode(
      decoded.width,
      decoded.height,
      "image/webp",
      opts?.quality ?? PASTE_WEBP_QUALITY,
    );
    if (
      !encoded ||
      encoded.mimeType !== "image/webp" ||
      encoded.bytes.byteLength === 0 ||
      encoded.bytes.byteLength >= bytes.byteLength
    ) {
      return { bytes, mimeType: effectiveMime, converted: false };
    }
    return {
      bytes: encoded.bytes,
      mimeType: "image/webp",
      converted: true,
    };
  } catch {
    return { bytes, mimeType: effectiveMime, converted: false };
  } finally {
    decoded.close();
  }
}

export interface ResizedModelImage {
  bytes: Uint8Array;
  mimeType: string;
  originalWidth?: number;
  originalHeight?: number;
  width?: number;
  height?: number;
  wasResized: boolean;
  dimensionNote?: string;
  exceedsMaxBytes: boolean;
}

/**
 * Produces an in-memory model-facing image copy bounded to safe provider limits
 * (2000×2000 and 4.5 MB by default) without ever mutating persisted FS files.
 * Images already within bounds are passed through untouched.
 */
export async function resizeImageForModel(
  bytes: Uint8Array,
  mimeType: string,
  opts?: {
    maxWidth?: number;
    maxHeight?: number;
    maxBytes?: number;
    decoder?: RasterImageDecoder;
  },
): Promise<ResizedModelImage> {
  const maxWidth = opts?.maxWidth ?? MODEL_IMAGE_MAX_DIM_PX;
  const maxHeight = opts?.maxHeight ?? MODEL_IMAGE_MAX_DIM_PX;
  const maxBytes = opts?.maxBytes ?? MODEL_IMAGE_MAX_BYTES;
  const effectiveMime = (detectImageMimeFromBytes(bytes) ?? mimeType).toLowerCase();

  if (
    !isSupportedVisionImageMime(effectiveMime) ||
    isAnimatedImageBytes(bytes, effectiveMime)
  ) {
    return {
      bytes,
      mimeType: effectiveMime,
      wasResized: false,
      exceedsMaxBytes: bytes.byteLength > maxBytes,
    };
  }

  const decoder = opts?.decoder ?? defaultBrowserRasterDecoder;
  const decoded = await decoder(bytes, effectiveMime);
  if (!decoded) {
    return {
      bytes,
      mimeType: effectiveMime,
      wasResized: false,
      exceedsMaxBytes: bytes.byteLength > maxBytes,
    };
  }

  try {
    const { width: origW, height: origH } = decoded;
    if (origW <= maxWidth && origH <= maxHeight && bytes.byteLength <= maxBytes) {
      return {
        bytes,
        mimeType: effectiveMime,
        originalWidth: origW,
        originalHeight: origH,
        width: origW,
        height: origH,
        wasResized: false,
        exceedsMaxBytes: false,
      };
    }

    const fitScale = Math.min(1, maxWidth / origW, maxHeight / origH);
    const baseW = Math.max(1, Math.round(origW * fitScale));
    const baseH = Math.max(1, Math.round(origH * fitScale));

    type EncodedCandidate = {
      bytes: Uint8Array;
      mimeType: string;
      width: number;
      height: number;
    };
    const state: { best: EncodedCandidate | null } = { best: null };
    const consider = (
      candidate: { bytes: Uint8Array; mimeType: string } | null,
      w: number,
      h: number,
    ): boolean => {
      if (!candidate || candidate.bytes.byteLength === 0) return false;
      if (!isSupportedVisionImageMime(candidate.mimeType)) return false;
      if (!state.best || candidate.bytes.byteLength < state.best.bytes.byteLength) {
        state.best = {
          bytes: candidate.bytes,
          mimeType: candidate.mimeType,
          width: w,
          height: h,
        };
      }
      return candidate.bytes.byteLength <= maxBytes;
    };

    const tryEncodeAt = async (w: number, h: number, quality: number): Promise<boolean> => {
      const webp = await decoded.encode(w, h, "image/webp", quality);
      if (webp && webp.mimeType === "image/webp" && consider(webp, w, h)) {
        return true;
      }
      const jpeg = await decoded.encode(w, h, "image/jpeg", quality);
      if (jpeg && jpeg.mimeType === "image/jpeg" && consider(jpeg, w, h)) {
        return true;
      }
      return false;
    };

    // Pass 1: quality ladder at fitted dimensions
    let fitFound = false;
    for (const q of [0.85, 0.72, 0.58, 0.45]) {
      if (await tryEncodeAt(baseW, baseH, q)) {
        fitFound = true;
        break;
      }
    }

    // Pass 2: progressive dimension reduction if still over maxBytes
    if (!fitFound) {
      for (const dimScale of [0.75, 0.5, 0.35, 0.25]) {
        const w = Math.max(1, Math.round(baseW * dimScale));
        const h = Math.max(1, Math.round(baseH * dimScale));
        for (const q of [0.8, 0.65, 0.5]) {
          if (await tryEncodeAt(w, h, q)) {
            fitFound = true;
            break;
          }
        }
        if (fitFound) break;
      }
    }

    const chosen = state.best;

    if (!chosen) {
      return {
        bytes,
        mimeType: effectiveMime,
        originalWidth: origW,
        originalHeight: origH,
        width: origW,
        height: origH,
        wasResized: false,
        exceedsMaxBytes: bytes.byteLength > maxBytes,
      };
    }

    const dimensionNote = formatImageDimensionNote({
      originalWidth: origW,
      originalHeight: origH,
      width: chosen.width,
      height: chosen.height,
    });

    return {
      bytes: chosen.bytes,
      mimeType: chosen.mimeType,
      originalWidth: origW,
      originalHeight: origH,
      width: chosen.width,
      height: chosen.height,
      wasResized: true,
      ...(dimensionNote ? { dimensionNote } : {}),
      exceedsMaxBytes: chosen.bytes.byteLength > maxBytes,
    };
  } finally {
    decoded.close();
  }
}

export async function stageAttachmentToFs(
  fs: Pick<SpaceKernelApi["fs"], "mkdir" | "writeBytes">,
  opts: {
    storageMode: SessionStorageMode;
    sessionId: string;
    name: string;
    bytes: Uint8Array;
    mimeType?: string;
    id?: string;
    origin?: AttachmentOrigin;
    decoder?: RasterImageDecoder;
    homeRoot?: string | null;
  },
): Promise<StagedAttachment> {
  const detectedMime = detectImageMimeFromBytes(opts.bytes);
  const initialMime = detectedMime ?? inferMimeType(opts.name, opts.mimeType);
  const origin: AttachmentOrigin = opts.origin ?? "attachment";

  let finalBytes = opts.bytes;
  let finalMime = initialMime;
  let convertedToWebp = false;

  if (origin === "paste" && isSupportedVisionImageMime(initialMime)) {
    const res = await convertPastedImageToWebp(opts.bytes, initialMime, {
      decoder: opts.decoder,
    });
    finalBytes = res.bytes;
    finalMime = res.mimeType;
    convertedToWebp = res.converted;
  }

  if (finalBytes.byteLength > MAX_ATTACHMENT_BYTES) {
    throw new Error(
      `Attachment "${opts.name}" exceeds the ${Math.round(MAX_ATTACHMENT_BYTES / (1024 * 1024))} MB limit.`,
    );
  }

  const id = opts.id ?? buildAttachmentId();
  const safeName = convertedToWebp
    ? replaceImageExtensionForMime(opts.name, finalMime)
    : sanitizeAttachmentFilename(opts.name);
  const dir = attachmentsDirForSession(opts.storageMode, opts.sessionId, opts.homeRoot);
  const lastSlash = dir.lastIndexOf("/");
  const rootDir = lastSlash > 0 ? dir.slice(0, lastSlash) : dir;
  const folders = rootDir === dir ? [dir] : [rootDir, dir];
  for (const folder of folders) {
    try {
      await fs.mkdir(folder);
    } catch {
      // Directory already exists
    }
  }

  const sizeBytes = finalBytes.byteLength;
  const isVisionImg = isSupportedVisionImageMime(finalMime);
  const base64Data = isVisionImg ? uint8ArrayToBase64(finalBytes) : undefined;

  const fsPath = `${dir}/${id}-${safeName}`;
  // Pass an isolated copy so SDK postMessage transferables cannot neuter finalBytes.
  await fs.writeBytes(fsPath, finalBytes.slice());

  if (isVisionImg && base64Data !== undefined) {
    return {
      id,
      name: safeName,
      fsPath,
      mimeType: finalMime,
      kind: "image",
      sizeBytes,
      bytes: finalBytes,
      base64Data,
      previewUrl: `data:${finalMime};base64,${base64Data}`,
    };
  }

  return {
    id,
    name: safeName,
    fsPath,
    mimeType: finalMime,
    kind: "file",
    sizeBytes,
  };
}

/**
 * Splits a user message's Markdown display text into plain text segments,
 * FS image embeds (`![label](/data/attachments/...)`), and FS file links (`[label](/ctx/...)`).
 */
export function parseUserMessageSegments(text: string): UserBubbleSegment[] {
  if (!text) return [];
  const out: UserBubbleSegment[] = [];
  let cursor = 0;
  SAFE_FS_LINK_RE.lastIndex = 0;

  let match: RegExpExecArray | null;
  while ((match = SAFE_FS_LINK_RE.exec(text)) !== null) {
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

/**
 * Prepares staged image attachments for an LLM request right before submission,
 * applying in-memory bounds scaling when oversized without mutating persisted FS files.
 */
export async function prepareAttachmentsForLlm(
  attachments: StagedAttachment[],
  opts: {
    maxWidth?: number;
    maxHeight?: number;
    maxBytes?: number;
    decoder?: RasterImageDecoder;
  } = {},
): Promise<{ images: ImageContent[]; dimensionNotes: string[]; omitNotes: string[] }> {
  const images: ImageContent[] = [];
  const dimensionNotes: string[] = [];
  const omitNotes: string[] = [];
  const imageAttachments = attachments.filter(
    (att): att is Extract<StagedAttachment, { kind: "image" }> =>
      att.kind === "image" && isSupportedVisionImageMime(att.mimeType),
  );
  const maxBytes = opts.maxBytes ?? MODEL_IMAGE_MAX_BYTES;

  for (const att of imageAttachments) {
    const rawBytes = att.bytes ?? base64ToUint8Array(att.base64Data);
    const resized = await resizeImageForModel(rawBytes, att.mimeType, {
      maxWidth: opts.maxWidth,
      maxHeight: opts.maxHeight,
      maxBytes,
      decoder: opts.decoder,
    });
    if (resized.exceedsMaxBytes) {
      omitNotes.push(
        `[Image "${att.name}" (${formatSize(resized.bytes.byteLength)}) exceeds the ${formatSize(maxBytes)} image payload limit and was omitted from the vision payload. Original file remains at ${att.fsPath}.]`,
      );
      continue;
    }
    images.push({
      type: "image",
      data: uint8ArrayToBase64(resized.bytes),
      mimeType: resized.mimeType,
    });
    if (resized.dimensionNote) {
      dimensionNotes.push(
        imageAttachments.length > 1
          ? `${att.name}: ${resized.dimensionNote}`
          : resized.dimensionNote,
      );
    }
  }

  return { images, dimensionNotes, omitNotes };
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
 * with `![name](fsPath)` image links and `[name](fsPath)` file links at exact positions.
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
