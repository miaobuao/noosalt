import type { SpaceKernelApi } from "@spacekernel/sdk";

export type EolStyle = "LF" | "CRLF";

export type DecodedDocument =
  | { kind: "binary"; byteLength: number }
  | {
      kind: "text";
      text: string;
      eol: EolStyle;
      hasBom: boolean;
      byteLength: number;
    };

export class FileTooLargeError extends Error {
  readonly maxBytes: number;
  readonly actualBytes: number;

  constructor(maxBytes: number, actualBytes: number) {
    super(`File size ${actualBytes} exceeds limit ${maxBytes}`);
    this.name = "FileTooLargeError";
    this.maxBytes = maxBytes;
    this.actualBytes = actualBytes;
  }
}

export const LARGE_FILE_THRESHOLD_BYTES = 1024 * 1024; // 1 MiB
export const MAX_EDITABLE_BYTES = 16 * 1024 * 1024; // 16 MiB
export const READ_CHUNK_BYTES = 512 * 1024; // 512 KiB

const UTF8_BOM_0 = 0xef;
const UTF8_BOM_1 = 0xbb;
const UTF8_BOM_2 = 0xbf;

/**
 * Decode raw file bytes into a normalized LF editor string while preserving
 * UTF-8 BOM and dominant line-ending metadata for lossless round-trip saves.
 */
export function decodeDocumentBytes(bytes: Uint8Array): DecodedDocument {
  const byteLength = bytes.byteLength;
  for (let i = 0; i < byteLength; i++) {
    if (bytes[i] === 0) {
      return { kind: "binary", byteLength };
    }
  }

  const hasBom =
    byteLength >= 3 &&
    bytes[0] === UTF8_BOM_0 &&
    bytes[1] === UTF8_BOM_1 &&
    bytes[2] === UTF8_BOM_2;

  const payload = hasBom ? bytes.subarray(3) : bytes;
  let rawText: string;
  try {
    rawText = new TextDecoder("utf-8", { fatal: true }).decode(payload);
  } catch {
    return { kind: "binary", byteLength };
  }

  let crlfCount = 0;
  let lfOnlyCount = 0;
  for (let i = 0; i < rawText.length; i++) {
    const ch = rawText.charCodeAt(i);
    if (ch === 10) {
      if (i > 0 && rawText.charCodeAt(i - 1) === 13) {
        crlfCount++;
      } else {
        lfOnlyCount++;
      }
    }
  }

  const eol: EolStyle = crlfCount > 0 && crlfCount >= lfOnlyCount ? "CRLF" : "LF";
  const normalized =
    crlfCount > 0 || rawText.includes("\r")
      ? rawText.replace(/\r\n/g, "\n").replace(/\r/g, "\n")
      : rawText;

  return {
    kind: "text",
    text: normalized,
    eol,
    hasBom,
    byteLength,
  };
}

/**
 * Serialize normalized LF editor text back to UTF-8 bytes with the chosen EOL
 * style and optional UTF-8 BOM.
 */
export function encodeDocumentText(
  text: string,
  eol: EolStyle,
  hasBom: boolean,
): Uint8Array {
  const serialized = eol === "CRLF" ? text.replace(/\n/g, "\r\n") : text;
  const encoded = new TextEncoder().encode(serialized);
  if (!hasBom) return encoded;
  const out = new Uint8Array(encoded.byteLength + 3);
  out[0] = UTF8_BOM_0;
  out[1] = UTF8_BOM_1;
  out[2] = UTF8_BOM_2;
  out.set(encoded, 3);
  return out;
}

export function formatByteSize(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return "0 B";
  if (bytes < 1024) return `${Math.round(bytes)} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function parseGotoInput(
  raw: string,
  maxLine: number,
): { line: number; col: number } | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;
  const match = /^(\d+)(?:\s*:\s*(\d+))?$/.exec(trimmed);
  if (!match || !match[1]) return null;
  const line = Math.max(1, Math.min(maxLine, Number.parseInt(match[1], 10)));
  const col = match[2] ? Math.max(1, Number.parseInt(match[2], 10)) : 1;
  return { line, col };
}

export async function readFileBytesStreamed(
  api: SpaceKernelApi,
  path: string,
  signal: AbortSignal,
  maxBytes = MAX_EDITABLE_BYTES,
): Promise<Uint8Array> {
  const handleId = await api.vfs.open(path, { signal });
  try {
    const chunks: Uint8Array[] = [];
    let total = 0;
    let offset = 0;
    while (true) {
      const chunk = await api.vfs.readRange(handleId, offset, READ_CHUNK_BYTES, {
        signal,
      });
      if (chunk.data.byteLength > 0) {
        chunks.push(chunk.data);
        total += chunk.data.byteLength;
        offset += chunk.data.byteLength;
      }
      if (total > maxBytes) {
        throw new FileTooLargeError(maxBytes, total);
      }
      if (chunk.eof || chunk.data.byteLength === 0) {
        break;
      }
    }
    const merged = new Uint8Array(total);
    let pos = 0;
    for (const c of chunks) {
      merged.set(c, pos);
      pos += c.byteLength;
    }
    return merged;
  } finally {
    await api.vfs.close(handleId).catch(() => {});
  }
}
