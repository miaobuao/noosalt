export interface ImageDimensions {
  width: number;
  height: number;
}

export interface ImageMeta {
  width: number;
  height: number;
  mime?: string;
  motionPhoto?: boolean;
}

export interface ExtractedMotionVideo {
  videoBytes: Uint8Array;
  mime: "video/mp4";
  offset: number;
}

export type ImageAspectClass = "normal" | "tall" | "wide" | "tiny";
export type MediaKind = "image" | "video" | "audio" | "unsupported";
export type BackdropMode = "auto" | "dark" | "light";

export type MediaFileCategory =
  | "image"
  | "video"
  | "audio"
  | "markdown"
  | "code"
  | "text"
  | "pdf"
  | "document"
  | "archive"
  | "other";

export interface BubbleImageBox {
  width: number;
  height: number;
  aspectClass: ImageAspectClass;
  cropped: boolean;
  objectPosition: "center" | "top";
}

export interface ViewerZoomPlan {
  aspectClass: ImageAspectClass;
  initial: number;
  secondary: number;
  max: number;
  /** When true, position the initial pan at the top edge (for ultra-tall screenshots). */
  alignTop: boolean;
}

export const MAX_INLINE_IMAGE_BYTES = 32 * 1024 * 1024;
export const MAX_INLINE_VIDEO_BYTES = 64 * 1024 * 1024;
export const MAX_INLINE_TEXT_BYTES = 256 * 1024;
export const MAX_VIEWER_IMAGE_BYTES = 64 * 1024 * 1024;
export const MAX_IMAGE_DIMENSION_PX = 65_535;

export const IMAGE_MIME_BY_EXT: Readonly<Record<string, string>> = {
  ".png": "image/png",
  ".jpg": "image/jpeg",
  ".jpeg": "image/jpeg",
  ".jfif": "image/jpeg",
  ".gif": "image/gif",
  ".webp": "image/webp",
  ".avif": "image/avif",
  ".bmp": "image/bmp",
  ".ico": "image/x-icon",
  ".svg": "image/svg+xml",
};

export const VIDEO_MIME_BY_EXT: Readonly<Record<string, string>> = {
  ".mp4": "video/mp4",
  ".m4v": "video/mp4",
  ".webm": "video/webm",
  ".mov": "video/quicktime",
  ".ogv": "video/ogg",
  ".mkv": "video/x-matroska",
  ".avi": "video/x-msvideo",
};

export const AUDIO_MIME_BY_EXT: Readonly<Record<string, string>> = {
  ".mp3": "audio/mpeg",
  ".m4a": "audio/mp4",
  ".aac": "audio/aac",
  ".wav": "audio/wav",
  ".flac": "audio/flac",
  ".ogg": "audio/ogg",
  ".oga": "audio/ogg",
  ".opus": "audio/ogg",
};
const AUDIO_EXTS = new Set(Object.keys(AUDIO_MIME_BY_EXT));
const MARKDOWN_EXTS = new Set([".md", ".markdown", ".mdx"]);
const PDF_EXTS = new Set([".pdf"]);
const DOCUMENT_EXTS = new Set([
  ".doc",
  ".docx",
  ".rtf",
  ".odt",
  ".xls",
  ".xlsx",
  ".ods",
  ".ppt",
  ".pptx",
  ".odp",
  ".pages",
  ".numbers",
  ".key",
]);
const ARCHIVE_EXTS = new Set([
  ".zip",
  ".tar",
  ".gz",
  ".tgz",
  ".7z",
  ".rar",
  ".xz",
  ".bz2",
  ".zst",
]);
const CODE_EXTS = new Set([
  ".ts",
  ".tsx",
  ".js",
  ".mjs",
  ".cjs",
  ".jsx",
  ".rs",
  ".dart",
  ".py",
  ".go",
  ".c",
  ".h",
  ".cpp",
  ".hpp",
  ".cc",
  ".java",
  ".kt",
  ".swift",
  ".rb",
  ".php",
  ".lua",
  ".html",
  ".htm",
  ".css",
  ".scss",
  ".less",
  ".json",
  ".jsonl",
  ".toml",
  ".yaml",
  ".yml",
  ".xml",
  ".sh",
  ".bash",
  ".zsh",
  ".sql",
  ".ini",
  ".cfg",
  ".conf",
  ".env",
  ".dockerfile",
  ".makefile",
]);
const PLAIN_TEXT_EXTS = new Set([".txt", ".log", ".csv", ".tsv", ".patch", ".diff"]);

const FORMAT_LABELS: Readonly<Record<string, string>> = {
  ".png": "PNG",
  ".jpg": "JPEG",
  ".jpeg": "JPEG",
  ".jfif": "JPEG",
  ".gif": "GIF",
  ".webp": "WebP",
  ".avif": "AVIF",
  ".bmp": "BMP",
  ".ico": "ICO",
  ".svg": "SVG",
  ".mp4": "MP4",
  ".m4v": "MP4",
  ".webm": "WebM",
  ".mov": "MOV",
  ".mkv": "MKV",
  ".avi": "AVI",
  ".mp3": "MP3",
  ".wav": "WAV",
  ".flac": "FLAC",
  ".ogg": "OGG",
  ".m4a": "M4A",
  ".aac": "AAC",
  ".opus": "Opus",
  ".md": "Markdown",
  ".markdown": "Markdown",
  ".mdx": "MDX",
  ".txt": "Text",
  ".log": "Log",
  ".csv": "CSV",
  ".tsv": "TSV",
  ".pdf": "PDF",
  ".doc": "Word",
  ".docx": "Word",
  ".xls": "Excel",
  ".xlsx": "Excel",
  ".ppt": "PowerPoint",
  ".pptx": "PowerPoint",
  ".zip": "ZIP",
  ".tar": "TAR",
  ".gz": "GZIP",
  ".tgz": "TAR.GZ",
  ".7z": "7Z",
  ".rar": "RAR",
  ".xz": "XZ",
  ".ts": "TypeScript",
  ".tsx": "TypeScript",
  ".js": "JavaScript",
  ".mjs": "JavaScript",
  ".cjs": "JavaScript",
  ".jsx": "JavaScript",
  ".rs": "Rust",
  ".dart": "Dart",
  ".py": "Python",
  ".go": "Go",
  ".c": "C",
  ".h": "C/C++",
  ".cpp": "C++",
  ".hpp": "C++",
  ".java": "Java",
  ".kt": "Kotlin",
  ".swift": "Swift",
  ".rb": "Ruby",
  ".php": "PHP",
  ".html": "HTML",
  ".htm": "HTML",
  ".css": "CSS",
  ".scss": "SCSS",
  ".json": "JSON",
  ".jsonl": "JSONL",
  ".toml": "TOML",
  ".yaml": "YAML",
  ".yml": "YAML",
  ".xml": "XML",
  ".sh": "Shell",
  ".bash": "Shell",
  ".zsh": "Shell",
  ".sql": "SQL",
  ".ini": "INI",
  ".cfg": "Config",
  ".conf": "Config",
  ".env": "Env",
  ".diff": "Diff",
  ".patch": "Patch",
  ".dockerfile": "Dockerfile",
  ".makefile": "Makefile",
};

const EXT_BY_IMAGE_MIME: Readonly<Record<string, string>> = {
  "image/png": ".png",
  "image/jpeg": ".jpg",
  "image/gif": ".gif",
  "image/webp": ".webp",
  "image/avif": ".avif",
  "image/bmp": ".bmp",
  "image/x-icon": ".ico",
  "image/svg+xml": ".svg",
};

export function fileExtOf(fileName: string): string {
  const lower = String(fileName || "").trim().toLowerCase();
  if (lower === "dockerfile" || lower === "makefile") return `.${lower}`;
  const dot = lower.lastIndexOf(".");
  return dot === -1 ? "" : lower.slice(dot);
}

export function getImageMimeType(fileName: string): string | null {
  return IMAGE_MIME_BY_EXT[fileExtOf(fileName)] ?? null;
}

export function isImageFileName(fileName: string): boolean {
  return getImageMimeType(fileName) !== null;
}

export function getVideoMimeType(fileName: string): string | null {
  return VIDEO_MIME_BY_EXT[fileExtOf(fileName)] ?? null;
}

export function isVideoFileName(fileName: string): boolean {
  return getVideoMimeType(fileName) !== null;
}

export function getAudioMimeType(fileName: string): string | null {
  return AUDIO_MIME_BY_EXT[fileExtOf(fileName)] ?? null;
}

export function isAudioFileName(fileName: string): boolean {
  return getAudioMimeType(fileName) !== null;
}

export function resolveMediaSpec(
  name: string,
  mimeHint?: string | null,
): { kind: MediaKind; mime: string } {
  const ext = fileExtOf(name);
  if (IMAGE_MIME_BY_EXT[ext]) {
    return { kind: "image", mime: IMAGE_MIME_BY_EXT[ext] };
  }
  if (VIDEO_MIME_BY_EXT[ext]) {
    return { kind: "video", mime: VIDEO_MIME_BY_EXT[ext] };
  }
  if (AUDIO_MIME_BY_EXT[ext]) {
    return { kind: "audio", mime: AUDIO_MIME_BY_EXT[ext] };
  }
  const cleanMime = String(mimeHint || "").trim().toLowerCase().split(";")[0] ?? "";
  if (cleanMime.startsWith("image/")) {
    return { kind: "image", mime: cleanMime };
  }
  if (cleanMime.startsWith("video/")) {
    return { kind: "video", mime: cleanMime };
  }
  if (cleanMime.startsWith("audio/")) {
    return { kind: "audio", mime: cleanMime };
  }
  return { kind: "unsupported", mime: cleanMime || "application/octet-stream" };
}

export function isKnownTextFileName(fileName: string): boolean {
  const ext = fileExtOf(fileName);
  return MARKDOWN_EXTS.has(ext) || CODE_EXTS.has(ext) || PLAIN_TEXT_EXTS.has(ext);
}

export function classifyFileCategory(fileName: string): MediaFileCategory {
  const ext = fileExtOf(fileName);
  if (IMAGE_MIME_BY_EXT[ext]) return "image";
  if (VIDEO_MIME_BY_EXT[ext]) return "video";
  if (AUDIO_EXTS.has(ext)) return "audio";
  if (MARKDOWN_EXTS.has(ext)) return "markdown";
  if (CODE_EXTS.has(ext)) return "code";
  if (PLAIN_TEXT_EXTS.has(ext)) return "text";
  if (PDF_EXTS.has(ext)) return "pdf";
  if (DOCUMENT_EXTS.has(ext)) return "document";
  if (ARCHIVE_EXTS.has(ext)) return "archive";
  return "other";
}

export function isInlinePreviewableFile(fileName: string): boolean {
  const cat = classifyFileCategory(fileName);
  return (
    cat === "image" ||
    cat === "video" ||
    cat === "markdown" ||
    cat === "code" ||
    cat === "text"
  );
}

export function getFileFormatLabel(fileName: string): string {
  const ext = fileExtOf(fileName);
  if (FORMAT_LABELS[ext]) return FORMAT_LABELS[ext];
  if (ext.length > 1 && ext.length <= 8) {
    return ext.slice(1).toUpperCase();
  }
  return "FILE";
}

export function extensionForImageMime(mime: string): string {
  const clean = String(mime || "").trim().toLowerCase().split(";")[0] ?? "";
  return EXT_BY_IMAGE_MIME[clean] ?? ".png";
}

export function suggestMotionVideoFileName(imageName: string): string {
  const trimmed = String(imageName || "").trim();
  if (!trimmed) return "live-photo.mp4";
  const dot = trimmed.lastIndexOf(".");
  const base = dot > 0 ? trimmed.slice(0, dot) : trimmed;
  return `${base}-live.mp4`;
}

export function looksTextualBytes(bytes: Uint8Array, fileName: string): boolean {
  if (isKnownTextFileName(fileName)) return true;
  const checkLen = Math.min(bytes.length, 4096);
  for (let i = 0; i < checkLen; i++) {
    if (bytes[i] === 0) return false;
  }
  return true;
}

export function formatMediaBytes(bytes?: number): string {
  if (typeof bytes !== "number" || !Number.isFinite(bytes) || bytes < 0) return "";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

export function nextBackdropMode(current: BackdropMode): BackdropMode {
  if (current === "auto") return "dark";
  if (current === "dark") return "light";
  return "auto";
}

export function buildImageTransformCss(rotationDeg: number, flipX: boolean): string {
  const normRot = ((rotationDeg % 360) + 360) % 360;
  const parts: string[] = [];
  if (normRot !== 0) parts.push(`rotate(${normRot}deg)`);
  if (flipX) parts.push("scaleX(-1)");
  return parts.join(" ");
}

export function toBlobBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

export function sanitizeImageMeta(raw: unknown): ImageMeta | undefined {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return undefined;
  const obj = raw as Record<string, unknown>;
  const width = Number(obj.width);
  const height = Number(obj.height);
  if (
    !Number.isFinite(width) ||
    !Number.isFinite(height) ||
    width < 1 ||
    height < 1 ||
    width > MAX_IMAGE_DIMENSION_PX ||
    height > MAX_IMAGE_DIMENSION_PX
  ) {
    return undefined;
  }
  const rawMime = typeof obj.mime === "string" ? obj.mime.trim().toLowerCase() : "";
  const mime =
    rawMime.startsWith("image/") && rawMime.length <= 64 && !/[\s\r\n\0]/.test(rawMime)
      ? rawMime
      : undefined;
  return {
    width: Math.round(width),
    height: Math.round(height),
    ...(mime ? { mime } : {}),
    ...(obj.motionPhoto === true ? { motionPhoto: true } : {}),
  };
}

function readUint16BE(bytes: Uint8Array, offset: number): number {
  return ((bytes[offset] ?? 0) << 8) | (bytes[offset + 1] ?? 0);
}

function readUint16LE(bytes: Uint8Array, offset: number): number {
  return (bytes[offset] ?? 0) | ((bytes[offset + 1] ?? 0) << 8);
}

function readUint32BE(bytes: Uint8Array, offset: number): number {
  return (
    (((bytes[offset] ?? 0) << 24) |
      ((bytes[offset + 1] ?? 0) << 16) |
      ((bytes[offset + 2] ?? 0) << 8) |
      (bytes[offset + 3] ?? 0)) >>>
    0
  );
}

function readUint32LE(bytes: Uint8Array, offset: number): number {
  return (
    ((bytes[offset] ?? 0) |
      ((bytes[offset + 1] ?? 0) << 8) |
      ((bytes[offset + 2] ?? 0) << 16) |
      ((bytes[offset + 3] ?? 0) << 24)) >>>
    0
  );
}

const KNOWN_MP4_BRANDS = new Set([
  "isom",
  "iso2",
  "mp41",
  "mp42",
  "mp71",
  "avc1",
  "hev1",
  "M4V ",
  "qt  ",
  "3gp4",
  "3gp5",
]);

function isValidFtypBoxAt(bytes: Uint8Array, offset: number): boolean {
  if (offset < 16 || offset + 16 > bytes.byteLength) return false;
  if (
    bytes[offset + 4] !== 0x66 ||
    bytes[offset + 5] !== 0x74 ||
    bytes[offset + 6] !== 0x79 ||
    bytes[offset + 7] !== 0x70
  ) {
    return false;
  }
  const boxSize = readUint32BE(bytes, offset);
  if (boxSize < 12 || boxSize > 256 || offset + boxSize > bytes.byteLength) {
    return false;
  }
  const brand = String.fromCharCode(
    bytes[offset + 8] ?? 0,
    bytes[offset + 9] ?? 0,
    bytes[offset + 10] ?? 0,
    bytes[offset + 11] ?? 0,
  );
  return KNOWN_MP4_BRANDS.has(brand);
}

function hasMoovAtom(bytes: Uint8Array, startOffset: number): boolean {
  let pos = startOffset;
  let hops = 0;
  while (pos + 8 <= bytes.byteLength && hops < 64) {
    const size = readUint32BE(bytes, pos);
    if (
      bytes[pos + 4] === 0x6d &&
      bytes[pos + 5] === 0x6f &&
      bytes[pos + 6] === 0x6f &&
      bytes[pos + 7] === 0x76
    ) {
      return true;
    }
    if (size < 8) break;
    pos += size;
    hops += 1;
  }
  return false;
}

function findXmpMotionVideoOffset(bytes: Uint8Array): number | null {
  const scanLimit = Math.min(bytes.byteLength, 128 * 1024);
  const headText = new TextDecoder("latin1").decode(bytes.subarray(0, scanLimit));

  // Motion Photo v2: Container:Directory Item with Semantic="MotionPhoto" and Length="..."
  const v2Match =
    headText.match(/Semantic=["']MotionPhoto["'][^>]*Length=["'](\d+)["']/i) ??
    headText.match(/Length=["'](\d+)["'][^>]*Semantic=["']MotionPhoto["']/i);
  if (v2Match?.[1]) {
    const len = Number(v2Match[1]);
    if (Number.isFinite(len) && len >= 64 && len < bytes.byteLength) {
      const candidate = bytes.byteLength - len;
      if (isValidFtypBoxAt(bytes, candidate)) return candidate;
    }
  }

  // MicroVideo v1: GCamera:MicroVideoOffset="..."
  const v1Match = headText.match(/MicroVideoOffset=["'](\d+)["']/i);
  if (v1Match?.[1]) {
    const offsetFromEnd = Number(v1Match[1]);
    if (
      Number.isFinite(offsetFromEnd) &&
      offsetFromEnd >= 64 &&
      offsetFromEnd < bytes.byteLength
    ) {
      const candidate = bytes.byteLength - offsetFromEnd;
      if (isValidFtypBoxAt(bytes, candidate)) return candidate;
    }
  }

  return null;
}

/**
 * Extract the embedded MP4 video stream from a single-file Motion Photo / Live Photo
 * (JPEG or WebP container carrying XMP Motion Photo v1/v2 metadata or an appended ISO BMFF MP4).
 */
export function extractMotionPhotoVideo(bytes: Uint8Array): ExtractedMotionVideo | null {
  if (!bytes || bytes.byteLength < 128) return null;
  const isJpeg = bytes[0] === 0xff && bytes[1] === 0xd8;
  const isWebp =
    bytes[0] === 0x52 &&
    bytes[1] === 0x49 &&
    bytes[2] === 0x46 &&
    bytes[3] === 0x46;
  if (!isJpeg && !isWebp) return null;

  const xmpOffset = findXmpMotionVideoOffset(bytes);
  if (xmpOffset !== null && hasMoovAtom(bytes, xmpOffset)) {
    return {
      videoBytes: bytes.subarray(xmpOffset),
      mime: "video/mp4",
      offset: xmpOffset,
    };
  }

  for (let i = 20; i + 12 < bytes.byteLength; i++) {
    if (
      bytes[i] === 0x66 &&
      bytes[i + 1] === 0x74 &&
      bytes[i + 2] === 0x79 &&
      bytes[i + 3] === 0x70
    ) {
      const candidate = i - 4;
      if (
        isValidFtypBoxAt(bytes, candidate) &&
        bytes.byteLength - candidate >= 64 &&
        hasMoovAtom(bytes, candidate)
      ) {
        return {
          videoBytes: bytes.subarray(candidate),
          mime: "video/mp4",
          offset: candidate,
        };
      }
    }
  }
  return null;
}

export function isMotionPhotoBytes(bytes: Uint8Array): boolean {
  return extractMotionPhotoVideo(bytes) !== null;
}

function parsePngDimensions(bytes: Uint8Array): ImageDimensions | null {
  if (bytes.byteLength < 24) return null;
  if (
    bytes[0] !== 0x89 ||
    bytes[1] !== 0x50 ||
    bytes[2] !== 0x4e ||
    bytes[3] !== 0x47 ||
    bytes[4] !== 0x0d ||
    bytes[5] !== 0x0a ||
    bytes[6] !== 0x1a ||
    bytes[7] !== 0x0a
  ) {
    return null;
  }
  const width = readUint32BE(bytes, 16);
  const height = readUint32BE(bytes, 20);
  if (
    width < 1 ||
    height < 1 ||
    width > MAX_IMAGE_DIMENSION_PX ||
    height > MAX_IMAGE_DIMENSION_PX
  ) {
    return null;
  }
  return { width, height };
}

function parseGifDimensions(bytes: Uint8Array): ImageDimensions | null {
  if (bytes.byteLength < 10) return null;
  if (
    bytes[0] !== 0x47 ||
    bytes[1] !== 0x49 ||
    bytes[2] !== 0x46 ||
    bytes[3] !== 0x38 ||
    (bytes[4] !== 0x37 && bytes[4] !== 0x39) ||
    bytes[5] !== 0x61
  ) {
    return null;
  }
  const width = readUint16LE(bytes, 6);
  const height = readUint16LE(bytes, 8);
  if (width < 1 || height < 1) return null;
  return { width, height };
}

function parseBmpDimensions(bytes: Uint8Array): ImageDimensions | null {
  if (bytes.byteLength < 26) return null;
  if (bytes[0] !== 0x42 || bytes[1] !== 0x4d) return null;
  const width = Math.abs(readUint32LE(bytes, 18) | 0);
  const height = Math.abs(readUint32LE(bytes, 22) | 0);
  if (
    width < 1 ||
    height < 1 ||
    width > MAX_IMAGE_DIMENSION_PX ||
    height > MAX_IMAGE_DIMENSION_PX
  ) {
    return null;
  }
  return { width, height };
}

function parseWebpDimensions(bytes: Uint8Array): ImageDimensions | null {
  if (bytes.byteLength < 30) return null;
  if (
    bytes[0] !== 0x52 ||
    bytes[1] !== 0x49 ||
    bytes[2] !== 0x46 ||
    bytes[3] !== 0x46 ||
    bytes[8] !== 0x57 ||
    bytes[9] !== 0x45 ||
    bytes[10] !== 0x42 ||
    bytes[11] !== 0x50
  ) {
    return null;
  }
  const c0 = bytes[12];
  const c1 = bytes[13];
  const c2 = bytes[14];
  const c3 = bytes[15];
  if (c0 === 0x56 && c1 === 0x50 && c2 === 0x38 && c3 === 0x58) {
    const width =
      1 + ((bytes[24] ?? 0) | ((bytes[25] ?? 0) << 8) | ((bytes[26] ?? 0) << 16));
    const height =
      1 + ((bytes[27] ?? 0) | ((bytes[28] ?? 0) << 8) | ((bytes[29] ?? 0) << 16));
    return width >= 1 && height >= 1 ? { width, height } : null;
  }
  if (c0 === 0x56 && c1 === 0x50 && c2 === 0x38 && c3 === 0x4c && bytes[20] === 0x2f) {
    const b0 = bytes[21] ?? 0;
    const b1 = bytes[22] ?? 0;
    const b2 = bytes[23] ?? 0;
    const b3 = bytes[24] ?? 0;
    const width = 1 + (b0 | ((b1 & 0x3f) << 8));
    const height = 1 + (((b1 & 0xc0) >> 6) | (b2 << 2) | ((b3 & 0x0f) << 10));
    return width >= 1 && height >= 1 ? { width, height } : null;
  }
  if (
    c0 === 0x56 &&
    c1 === 0x50 &&
    c2 === 0x38 &&
    c3 === 0x20 &&
    bytes[23] === 0x9d &&
    bytes[24] === 0x01 &&
    bytes[25] === 0x2a
  ) {
    const width = readUint16LE(bytes, 26) & 0x3fff;
    const height = readUint16LE(bytes, 28) & 0x3fff;
    return width >= 1 && height >= 1 ? { width, height } : null;
  }
  return null;
}

function readExifOrientation(
  bytes: Uint8Array,
  segmentStart: number,
  segmentLen: number,
): number {
  const end = Math.min(bytes.byteLength, segmentStart + segmentLen);
  if (segmentStart + 14 > end) return 1;
  if (
    bytes[segmentStart] !== 0x45 ||
    bytes[segmentStart + 1] !== 0x78 ||
    bytes[segmentStart + 2] !== 0x69 ||
    bytes[segmentStart + 3] !== 0x66 ||
    bytes[segmentStart + 4] !== 0x00 ||
    bytes[segmentStart + 5] !== 0x00
  ) {
    return 1;
  }
  const tiff = segmentStart + 6;
  const little = bytes[tiff] === 0x49 && bytes[tiff + 1] === 0x49;
  const big = bytes[tiff] === 0x4d && bytes[tiff + 1] === 0x4d;
  if (!little && !big) return 1;
  const r16 = (off: number) => (little ? readUint16LE(bytes, off) : readUint16BE(bytes, off));
  const r32 = (off: number) => (little ? readUint32LE(bytes, off) : readUint32BE(bytes, off));
  if (r16(tiff + 2) !== 0x002a) return 1;
  const ifd0Offset = r32(tiff + 4);
  const ifd0 = tiff + ifd0Offset;
  if (ifd0 + 2 > end) return 1;
  const count = r16(ifd0);
  for (let i = 0; i < count; i++) {
    const entry = ifd0 + 2 + i * 12;
    if (entry + 12 > end) break;
    if (r16(entry) === 0x0112) {
      return r16(entry + 8);
    }
  }
  return 1;
}

function parseJpegDimensions(bytes: Uint8Array): ImageDimensions | null {
  if (bytes.byteLength < 4 || bytes[0] !== 0xff || bytes[1] !== 0xd8) return null;
  let offset = 2;
  let orientation = 1;
  while (offset + 4 <= bytes.byteLength) {
    if (bytes[offset] !== 0xff) {
      offset += 1;
      continue;
    }
    while (offset < bytes.byteLength && bytes[offset] === 0xff) {
      offset += 1;
    }
    if (offset >= bytes.byteLength) break;
    const marker = bytes[offset] ?? 0;
    offset += 1;
    if (marker === 0xd9 || marker === 0xda) break;
    if (marker === 0x01 || (marker >= 0xd0 && marker <= 0xd7)) continue;
    if (offset + 2 > bytes.byteLength) break;
    const length = readUint16BE(bytes, offset);
    if (length < 2 || offset + length > bytes.byteLength) break;
    if (marker === 0xe1) {
      orientation = readExifOrientation(bytes, offset + 2, length - 2);
    }
    const isSof =
      (marker >= 0xc0 && marker <= 0xc3) ||
      (marker >= 0xc5 && marker <= 0xc7) ||
      (marker >= 0xc9 && marker <= 0xcb) ||
      (marker >= 0xcd && marker <= 0xcf);
    if (isSof && length >= 7) {
      const height = readUint16BE(bytes, offset + 3);
      const width = readUint16BE(bytes, offset + 5);
      if (width < 1 || height < 1) return null;
      return orientation >= 5 && orientation <= 8
        ? { width: height, height: width }
        : { width, height };
    }
    offset += length;
  }
  return null;
}

/**
 * Pure binary header parser for PNG, JPEG (EXIF-orientation aware), GIF, WebP, and BMP.
 */
export function parseImageDimensionsFromBytes(bytes: Uint8Array): ImageDimensions | null {
  if (!bytes || bytes.byteLength < 10) return null;
  return (
    parsePngDimensions(bytes) ??
    parseJpegDimensions(bytes) ??
    parseWebpDimensions(bytes) ??
    parseGifDimensions(bytes) ??
    parseBmpDimensions(bytes)
  );
}

export function classifyImageAspect(width: number, height: number): ImageAspectClass {
  const w = Math.max(1, Number(width) || 1);
  const h = Math.max(1, Number(height) || 1);
  if (h / w >= 2.4) return "tall";
  if (w / h >= 2.5) return "wide";
  if (w <= 200 && h <= 200) return "tiny";
  return "normal";
}

export function computeBubbleImageBox(
  naturalWidth: number,
  naturalHeight: number,
  maxWidth = 300,
  maxHeight = 320,
): BubbleImageBox {
  const w = Math.max(1, Number(naturalWidth) || 1);
  const h = Math.max(1, Number(naturalHeight) || 1);
  const safeMaxW = Math.max(120, maxWidth);
  const safeMaxH = Math.max(120, maxHeight);
  const aspectClass = classifyImageAspect(w, h);

  if (aspectClass === "tiny") {
    const scale = Math.min(1, safeMaxW / w, safeMaxH / h);
    return {
      width: Math.max(48, Math.round(w * scale)),
      height: Math.max(48, Math.round(h * scale)),
      aspectClass,
      cropped: false,
      objectPosition: "center",
    };
  }

  if (aspectClass === "tall") {
    const boxW = Math.round(Math.min(safeMaxW * 0.62, Math.max(150, Math.min(w, 210))));
    const boxH = Math.round(Math.min(safeMaxH, Math.max(220, boxW * 1.85)));
    return {
      width: boxW,
      height: boxH,
      aspectClass,
      cropped: true,
      objectPosition: "top",
    };
  }

  if (aspectClass === "wide") {
    const boxW = Math.round(safeMaxW);
    const naturalScaledH = (h / w) * boxW;
    const minReadableH = Math.min(112, safeMaxH * 0.45);
    const cropped = naturalScaledH < minReadableH;
    const boxH = Math.round(Math.max(minReadableH, Math.min(safeMaxH, naturalScaledH)));
    return {
      width: boxW,
      height: boxH,
      aspectClass,
      cropped,
      objectPosition: "center",
    };
  }

  const fitScale = Math.min(safeMaxW / w, safeMaxH / h, 1);
  const dispW = Math.max(80, Math.round(w * fitScale));
  const dispH = Math.max(80, Math.round(h * fitScale));
  return {
    width: Math.min(safeMaxW, dispW),
    height: Math.min(safeMaxH, dispH),
    aspectClass,
    cropped: false,
    objectPosition: "center",
  };
}

export function computeViewerZoomPlan(
  naturalWidth: number,
  naturalHeight: number,
  viewportWidth: number,
  viewportHeight: number,
): ViewerZoomPlan {
  const w = Math.max(1, Number(naturalWidth) || 1);
  const h = Math.max(1, Number(naturalHeight) || 1);
  const vw = Math.max(100, Number(viewportWidth) || 100);
  const vh = Math.max(100, Number(viewportHeight) || 100);

  const fit = Math.min(vw / w, vh / h);
  const aspectClass = classifyImageAspect(w, h);

  if (aspectClass === "tiny") {
    const initial = Math.min(fit, 1);
    const secondary = Math.max(initial * 2.5, Math.min(fit, 4));
    const max = Math.max(8, secondary * 2, fit * 2);
    return { aspectClass, initial, secondary, max, alignTop: false };
  }

  if (aspectClass === "tall") {
    const fitDisplayedW = w * fit;
    const targetReadWidth = Math.min(vw * 0.92, Math.max(w, Math.min(vw * 0.72, 760)));
    const widthFit = Math.min(targetReadWidth / w, 1);
    if (fitDisplayedW < vw * 0.45 && widthFit > fit * 1.2) {
      return {
        aspectClass,
        initial: widthFit,
        secondary: fit,
        max: Math.max(4, widthFit * 4, (vw / w) * 2.5),
        alignTop: true,
      };
    }

    const initial = Math.min(fit, 1);
    const secondary = Math.max(vw / w, initial * 2.2);
    const max = Math.max(4, secondary * 2.5);
    return { aspectClass, initial, secondary, max, alignTop: false };
  }

  if (aspectClass === "wide") {
    const initial = Math.min(fit, 1);
    const heightReadable = Math.min((vh * 0.78) / h, Math.max(1.5, fit * 4));
    const secondary = Math.max(initial * 2.4, heightReadable, Math.min(1, vh / h));
    const max = Math.max(4, secondary * 2.5, (vh / h) * 2);
    return { aspectClass, initial, secondary, max, alignTop: false };
  }

  const initial = Math.min(fit, 1);
  const secondary = Math.max(initial * 2, Math.min(1.5, Math.max(1, initial * 1.5)));
  const max = Math.max(5, fit * 4, secondary * 2.5);
  return { aspectClass, initial, secondary, max, alignTop: false };
}

export function probeNaturalSize(url: string): Promise<ImageDimensions | null> {
  if (typeof Image === "undefined") return Promise.resolve(null);
  return new Promise((resolve) => {
    const img = new Image();
    img.onload = () => {
      const w = img.naturalWidth;
      const h = img.naturalHeight;
      resolve(w > 0 && h > 0 ? { width: w, height: h } : null);
    };
    img.onerror = () => resolve(null);
    img.src = url;
  });
}

/**
 * Downsample heavy images (> 4MP or edge > 2400px) in memory for inline chat thumbnails
 * without writing any extra thumbnail file to VFS.
 */
export async function createDisplayThumbnailUrl(
  blob: Blob,
  naturalWidth: number,
  naturalHeight: number,
  maxRenderEdge = 1280,
): Promise<{ url: string; downsampled: boolean }> {
  const mime = (blob.type || "").toLowerCase();
  if (mime === "image/gif" || mime === "image/svg+xml") {
    return { url: URL.createObjectURL(blob), downsampled: false };
  }
  const maxDim = Math.max(naturalWidth, naturalHeight);
  const totalPixels = naturalWidth * naturalHeight;
  if (totalPixels <= 4_000_000 && maxDim <= 2400) {
    return { url: URL.createObjectURL(blob), downsampled: false };
  }
  if (typeof document === "undefined" || typeof createImageBitmap !== "function") {
    return { url: URL.createObjectURL(blob), downsampled: false };
  }

  let bitmap: ImageBitmap | null = null;
  try {
    bitmap = await createImageBitmap(blob);
    const bw = bitmap.width || naturalWidth;
    const bh = bitmap.height || naturalHeight;
    const aspectClass = classifyImageAspect(bw, bh);
    let targetW: number;
    let targetH: number;
    if (aspectClass === "tall") {
      const scale = Math.min(1, 640 / bw, 2400 / bh);
      targetW = Math.max(1, Math.round(bw * scale));
      targetH = Math.max(1, Math.round(bh * scale));
    } else if (aspectClass === "wide") {
      const scale = Math.min(1, 2400 / bw, 640 / bh);
      targetW = Math.max(1, Math.round(bw * scale));
      targetH = Math.max(1, Math.round(bh * scale));
    } else {
      const scale = Math.min(1, maxRenderEdge / Math.max(bw, bh));
      targetW = Math.max(1, Math.round(bw * scale));
      targetH = Math.max(1, Math.round(bh * scale));
    }

    const canvas = document.createElement("canvas");
    canvas.width = targetW;
    canvas.height = targetH;
    const ctx = canvas.getContext("2d");
    if (!ctx) {
      return { url: URL.createObjectURL(blob), downsampled: false };
    }
    ctx.imageSmoothingEnabled = true;
    ctx.imageSmoothingQuality = "high";
    ctx.drawImage(bitmap, 0, 0, targetW, targetH);

    const outBlob = await new Promise<Blob | null>((resolve) => {
      canvas.toBlob((b) => resolve(b), "image/webp", 0.86);
    });
    if (!outBlob) {
      return { url: URL.createObjectURL(blob), downsampled: false };
    }
    return { url: URL.createObjectURL(outBlob), downsampled: true };
  } catch {
    return { url: URL.createObjectURL(blob), downsampled: false };
  } finally {
    bitmap?.close();
  }
}

export async function probeImageDimensions(
  bytes: Uint8Array,
  fileName: string,
): Promise<ImageMeta | undefined> {
  const mime = getImageMimeType(fileName) ?? undefined;
  const motionPhoto = isMotionPhotoBytes(bytes);
  const parsed = parseImageDimensionsFromBytes(bytes);
  if (parsed) {
    return {
      width: parsed.width,
      height: parsed.height,
      ...(mime ? { mime } : {}),
      ...(motionPhoto ? { motionPhoto: true } : {}),
    };
  }
  if (typeof URL === "undefined" || typeof Image === "undefined") {
    return undefined;
  }
  const blob = new Blob([toBlobBuffer(bytes)], {
    type: mime ?? "application/octet-stream",
  });
  const url = URL.createObjectURL(blob);
  try {
    const dims = await probeNaturalSize(url);
    if (!dims) return undefined;
    return sanitizeImageMeta({
      ...dims,
      mime,
      ...(motionPhoto ? { motionPhoto: true } : {}),
    });
  } finally {
    URL.revokeObjectURL(url);
  }
}
