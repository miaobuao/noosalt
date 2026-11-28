import { AVATAR_MAX_BYTES } from "@spacekernel/sdk";

export type AvatarInputKind =
  | "static_raster"
  | "animated_gif"
  | "animated_webp"
  | "apng"
  | "svg"
  | "unsupported";

export const AVATAR_OUTPUT_SIZE = 256;
export const AVATAR_ACCEPT_MIME = "image/png,image/jpeg,image/webp,image/gif";

function matchesAscii(bytes: Uint8Array, offset: number, ascii: string): boolean {
  if (offset < 0 || offset + ascii.length > bytes.length) return false;
  for (let i = 0; i < ascii.length; i++) {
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

function looksLikeSvg(bytes: Uint8Array): boolean {
  const headLen = Math.min(bytes.length, 512);
  const head = new TextDecoder("utf-8", { fatal: false })
    .decode(bytes.subarray(0, headLen))
    .trimStart()
    .toLowerCase();
  if (head.startsWith("<svg")) return true;
  if (head.startsWith("<?xml") && head.includes("<svg")) return true;
  if (head.startsWith("<!doctype svg")) return true;
  return false;
}

function isPng(bytes: Uint8Array): boolean {
  return (
    bytes.length >= 24 &&
    bytes[0] === 0x89 &&
    bytes[1] === 0x50 &&
    bytes[2] === 0x4e &&
    bytes[3] === 0x47 &&
    bytes[4] === 0x0d &&
    bytes[5] === 0x0a &&
    bytes[6] === 0x1a &&
    bytes[7] === 0x0a
  );
}

function pngHasActlChunk(bytes: Uint8Array): boolean {
  let pos = 8;
  let chunks = 0;
  while (pos + 12 <= bytes.length && chunks < 2048) {
    chunks += 1;
    const len = readU32Be(bytes, pos);
    const typeOffset = pos + 4;
    if (matchesAscii(bytes, typeOffset, "acTL")) {
      return true;
    }
    if (matchesAscii(bytes, typeOffset, "IEND")) {
      return false;
    }
    const next = pos + 12 + len;
    if (next <= pos || next > bytes.length) return false;
    pos = next;
  }
  return false;
}

function isJpeg(bytes: Uint8Array): boolean {
  return bytes.length >= 4 && bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff;
}

function inspectGif(bytes: Uint8Array): "animated_gif" | "static_raster" | "unsupported" {
  if (bytes.length < 14) return "unsupported";
  const packed = bytes[10]!;
  let pos = 13;
  if ((packed & 0x80) !== 0) {
    const gctSize = 3 * (1 << ((packed & 0x07) + 1));
    pos += gctSize;
  }
  let frames = 0;
  let steps = 0;
  while (pos < bytes.length && steps < 4096) {
    steps += 1;
    const introducer = bytes[pos]!;
    if (introducer === 0x3b) {
      break;
    }
    if (introducer === 0x2c) {
      frames += 1;
      if (frames >= 2) return "animated_gif";
      if (pos + 10 > bytes.length) return "unsupported";
      const localPacked = bytes[pos + 9]!;
      pos += 10;
      if ((localPacked & 0x80) !== 0) {
        const lctSize = 3 * (1 << ((localPacked & 0x07) + 1));
        pos += lctSize;
      }
      if (pos >= bytes.length) return "unsupported";
      pos += 1; // LZW min code size
      while (pos < bytes.length) {
        const subLen = bytes[pos]!;
        pos += 1;
        if (subLen === 0) break;
        pos += subLen;
      }
      continue;
    }
    if (introducer === 0x21) {
      if (pos + 2 > bytes.length) return "unsupported";
      pos += 2;
      while (pos < bytes.length) {
        const subLen = bytes[pos]!;
        pos += 1;
        if (subLen === 0) break;
        pos += subLen;
      }
      continue;
    }
    return "unsupported";
  }
  return frames >= 1 ? "static_raster" : "unsupported";
}

function inspectWebp(bytes: Uint8Array): "animated_webp" | "static_raster" | "unsupported" {
  if (bytes.length < 16) return "unsupported";
  const riffSize = readU32Le(bytes, 4);
  const riffEnd = Math.min(bytes.length, 8 + riffSize);
  let pos = 12;
  let chunks = 0;
  while (pos + 8 <= riffEnd && chunks < 2048) {
    chunks += 1;
    const size = readU32Le(bytes, pos + 4);
    const payloadStart = pos + 8;
    const padded = size + (size & 1);
    const next = payloadStart + padded;
    if (next > riffEnd || next <= pos) return "unsupported";
    if (matchesAscii(bytes, pos, "ANIM")) {
      return "animated_webp";
    }
    if (matchesAscii(bytes, pos, "VP8X") && size === 10 && payloadStart < riffEnd) {
      if ((bytes[payloadStart]! & 0x02) !== 0) {
        return "animated_webp";
      }
    }
    pos = next;
  }
  return "static_raster";
}

/**
 * Classifies raw uploaded image bytes without pixel decompression:
 * - Rejects SVG and APNG (`acTL`).
 * - Distinguishes animated GIF / animated WebP (pass-through to kernel sanitizer)
 *   from static raster formats (eligible for interactive 1:1 square crop + 256×256 re-encode).
 */
export function inspectAvatarInputBytes(bytes: Uint8Array): AvatarInputKind {
  if (!bytes || bytes.byteLength === 0) return "unsupported";
  if (looksLikeSvg(bytes)) return "svg";
  if (isPng(bytes)) {
    return pngHasActlChunk(bytes) ? "apng" : "static_raster";
  }
  if (isJpeg(bytes)) {
    return "static_raster";
  }
  if (matchesAscii(bytes, 0, "GIF87a") || matchesAscii(bytes, 0, "GIF89a")) {
    return inspectGif(bytes);
  }
  if (matchesAscii(bytes, 0, "RIFF") && matchesAscii(bytes, 8, "WEBP")) {
    return inspectWebp(bytes);
  }
  return "unsupported";
}

export function isAvatarSizeAllowed(sizeBytes: number): boolean {
  return sizeBytes > 0 && sizeBytes <= AVATAR_MAX_BYTES;
}

export function clampAvatarCropPan(
  panX: number,
  panY: number,
  naturalWidth: number,
  naturalHeight: number,
  viewportPx: number,
  zoom: number,
): { x: number; y: number } {
  const safeW = Math.max(1, naturalWidth);
  const safeH = Math.max(1, naturalHeight);
  const baseScale = Math.max(viewportPx / safeW, viewportPx / safeH);
  const scale = baseScale * Math.max(1, zoom);
  const drawnW = safeW * scale;
  const drawnH = safeH * scale;
  const maxX = Math.max(0, (drawnW - viewportPx) / 2);
  const maxY = Math.max(0, (drawnH - viewportPx) / 2);
  return {
    x: Math.max(-maxX, Math.min(maxX, panX)) || 0,
    y: Math.max(-maxY, Math.min(maxY, panY)) || 0,
  };
}
