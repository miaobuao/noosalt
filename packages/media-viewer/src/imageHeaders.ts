export interface ByteRange {
  start: number;
  len: number;
}

export interface JpegSegment {
  marker: number;
  /** Offset right after the 2-byte segment length field (payload start). */
  payloadStart: number;
  /** Payload length excluding the 2-byte length field itself. */
  payloadLen: number;
}

export interface PngChunk {
  type4: number;
  dataStart: number;
  chunkLen: number;
}

export interface WebpChunk {
  type4: number;
  dataStart: number;
  chunkLen: number;
}

export function readUint16BE(bytes: Uint8Array, offset: number): number {
  return ((bytes[offset] ?? 0) << 8) | (bytes[offset + 1] ?? 0);
}

export function readUint16LE(bytes: Uint8Array, offset: number): number {
  return (bytes[offset] ?? 0) | ((bytes[offset + 1] ?? 0) << 8);
}

export function readUint32BE(bytes: Uint8Array, offset: number): number {
  return (
    (((bytes[offset] ?? 0) << 24) |
      ((bytes[offset + 1] ?? 0) << 16) |
      ((bytes[offset + 2] ?? 0) << 8) |
      (bytes[offset + 3] ?? 0)) >>>
    0
  );
}

export function readUint32LE(bytes: Uint8Array, offset: number): number {
  return (
    ((bytes[offset] ?? 0) |
      ((bytes[offset + 1] ?? 0) << 8) |
      ((bytes[offset + 2] ?? 0) << 16) |
      ((bytes[offset + 3] ?? 0) << 24)) >>>
    0
  );
}

export function readUint16(bytes: Uint8Array, offset: number, little: boolean): number {
  return little ? readUint16LE(bytes, offset) : readUint16BE(bytes, offset);
}

export function readUint32(bytes: Uint8Array, offset: number, little: boolean): number {
  return little ? readUint32LE(bytes, offset) : readUint32BE(bytes, offset);
}

export function isJpegBytes(bytes: Uint8Array): boolean {
  return bytes.byteLength >= 4 && bytes[0] === 0xff && bytes[1] === 0xd8;
}

export function isPngBytes(bytes: Uint8Array): boolean {
  return (
    bytes.byteLength >= 24 &&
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

export function isGifBytes(bytes: Uint8Array): boolean {
  return (
    bytes.byteLength >= 10 &&
    bytes[0] === 0x47 &&
    bytes[1] === 0x49 &&
    bytes[2] === 0x46 &&
    bytes[3] === 0x38 &&
    (bytes[4] === 0x37 || bytes[4] === 0x39) &&
    bytes[5] === 0x61
  );
}

export function isWebpBytes(bytes: Uint8Array): boolean {
  return (
    bytes.byteLength >= 16 &&
    bytes[0] === 0x52 &&
    bytes[1] === 0x49 &&
    bytes[2] === 0x46 &&
    bytes[3] === 0x46 &&
    bytes[8] === 0x57 &&
    bytes[9] === 0x45 &&
    bytes[10] === 0x42 &&
    bytes[11] === 0x50
  );
}

export function hasExifPrefix(bytes: Uint8Array, start: number, len: number): boolean {
  return (
    len >= 14 &&
    start + 6 <= bytes.byteLength &&
    bytes[start] === 0x45 &&
    bytes[start + 1] === 0x78 &&
    bytes[start + 2] === 0x69 &&
    bytes[start + 3] === 0x66 &&
    bytes[start + 4] === 0x00 &&
    bytes[start + 5] === 0x00
  );
}

export function extractExifTiffRange(
  bytes: Uint8Array,
  payloadStart: number,
  payloadLen: number,
): ByteRange | null {
  if (!hasExifPrefix(bytes, payloadStart, payloadLen)) return null;
  return { start: payloadStart + 6, len: payloadLen - 6 };
}

/**
 * Walks JPEG marker segments up to SOS (`0xda`) or EOI (`0xd9`).
 * Return `false` from `visitor` to stop early. Returns the byte offset where scanning stopped.
 */
export function walkJpegSegments(
  bytes: Uint8Array,
  visitor: (segment: JpegSegment) => boolean | void,
): number {
  if (!isJpegBytes(bytes)) return 0;
  let offset = 2;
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
    const segLen = readUint16BE(bytes, offset);
    if (segLen < 2 || offset + segLen > bytes.byteLength) break;
    const keepGoing = visitor({
      marker,
      payloadStart: offset + 2,
      payloadLen: segLen - 2,
    });
    offset += segLen;
    if (keepGoing === false) break;
  }
  return offset;
}

/**
 * Walks PNG chunks starting right after the 8-byte signature until `IEND` or EOF.
 * Return `false` from `visitor` to stop early.
 */
export function walkPngChunks(
  bytes: Uint8Array,
  visitor: (chunk: PngChunk) => boolean | void,
): void {
  if (!isPngBytes(bytes)) return;
  let offset = 8;
  while (offset + 12 <= bytes.byteLength) {
    const chunkLen = readUint32BE(bytes, offset);
    if (offset + 12 + chunkLen > bytes.byteLength) break;
    const type4 = readUint32BE(bytes, offset + 4);
    const keepGoing = visitor({
      type4,
      dataStart: offset + 8,
      chunkLen,
    });
    if (keepGoing === false || type4 === 0x49454e44) break; // "IEND"
    offset += 12 + chunkLen;
  }
}

/**
 * Walks WebP RIFF chunks starting at offset 12 (after `RIFF....WEBP`).
 * Return `false` from `visitor` to stop early.
 */
export function walkWebpChunks(
  bytes: Uint8Array,
  visitor: (chunk: WebpChunk) => boolean | void,
): void {
  if (!isWebpBytes(bytes)) return;
  let offset = 12;
  while (offset + 8 <= bytes.byteLength) {
    const type4 = readUint32BE(bytes, offset);
    const chunkLen = readUint32LE(bytes, offset + 4);
    const dataStart = offset + 8;
    if (dataStart + chunkLen > bytes.byteLength) break;
    const keepGoing = visitor({
      type4,
      dataStart,
      chunkLen,
    });
    if (keepGoing === false) break;
    offset = dataStart + chunkLen + (chunkLen % 2);
  }
}

/**
 * Reads the EXIF IFD0 Orientation tag (`0x0112`) from a TIFF header slice (returns 1 if absent).
 */
export function readTiffOrientation(
  bytes: Uint8Array,
  tiffStart: number,
  tiffLen: number,
): number {
  const end = Math.min(bytes.byteLength, tiffStart + tiffLen);
  if (tiffStart + 8 > end) return 1;
  const little = bytes[tiffStart] === 0x49 && bytes[tiffStart + 1] === 0x49;
  const big = bytes[tiffStart] === 0x4d && bytes[tiffStart + 1] === 0x4d;
  if (!little && !big) return 1;
  if (readUint16(bytes, tiffStart + 2, little) !== 0x002a) return 1;
  const ifd0Offset = readUint32(bytes, tiffStart + 4, little);
  const ifd0 = tiffStart + ifd0Offset;
  if (ifd0 < tiffStart || ifd0 + 2 > end) return 1;
  const count = Math.min(readUint16(bytes, ifd0, little), 256);
  for (let i = 0; i < count; i++) {
    const entry = ifd0 + 2 + i * 12;
    if (entry + 12 > end) break;
    if (readUint16(bytes, entry, little) === 0x0112) {
      return readUint16(bytes, entry + 8, little);
    }
  }
  return 1;
}
