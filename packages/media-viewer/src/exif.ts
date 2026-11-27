export interface ExifMetadata {
  make?: string;
  model?: string;
  lensMake?: string;
  lensModel?: string;
  software?: string;
  artist?: string;
  dateTimeOriginal?: string;
  orientation?: number;
  exposureTimeSec?: number;
  exposureTimeLabel?: string;
  fNumber?: number;
  fNumberLabel?: string;
  iso?: number;
  exposureBiasEv?: number;
  exposureBiasLabel?: string;
  focalLengthMm?: number;
  focalLengthLabel?: string;
  focalLength35mm?: number;
  flash?: number;
  whiteBalance?: number;
  meteringMode?: number;
  exposureProgram?: number;
  colorSpace?: number;
  gpsLatitude?: number;
  gpsLongitude?: number;
  gpsAltitudeM?: number;
  gpsLabel?: string;
}

function r16(bytes: Uint8Array, offset: number, little: boolean): number {
  const b0 = bytes[offset] ?? 0;
  const b1 = bytes[offset + 1] ?? 0;
  return little ? b0 | (b1 << 8) : (b0 << 8) | b1;
}

function r32(bytes: Uint8Array, offset: number, little: boolean): number {
  const b0 = bytes[offset] ?? 0;
  const b1 = bytes[offset + 1] ?? 0;
  const b2 = bytes[offset + 2] ?? 0;
  const b3 = bytes[offset + 3] ?? 0;
  return little
    ? (b0 | (b1 << 8) | (b2 << 16) | (b3 << 24)) >>> 0
    : ((b0 << 24) | (b1 << 16) | (b2 << 8) | b3) >>> 0;
}

function r32s(bytes: Uint8Array, offset: number, little: boolean): number {
  return r32(bytes, offset, little) | 0;
}

function typeByteSize(tagType: number): number {
  switch (tagType) {
    case 1: // BYTE
    case 2: // ASCII
    case 6: // SBYTE
    case 7: // UNDEFINED
      return 1;
    case 3: // SHORT
    case 8: // SSHORT
      return 2;
    case 4: // LONG
    case 9: // SLONG
    case 11: // FLOAT
      return 4;
    case 5: // RATIONAL
    case 10: // SRATIONAL
    case 12: // DOUBLE
      return 8;
    default:
      return 0;
  }
}

interface IfdEntry {
  tag: number;
  type: number;
  count: number;
  valueOffset: number;
}

function readIfdEntries(
  bytes: Uint8Array,
  tiffStart: number,
  ifdRelOffset: number,
  end: number,
  little: boolean,
): IfdEntry[] {
  const ifdStart = tiffStart + ifdRelOffset;
  if (ifdRelOffset === 0 || ifdStart < tiffStart || ifdStart + 2 > end) return [];
  const count = Math.min(r16(bytes, ifdStart, little), 256);
  const out: IfdEntry[] = [];
  for (let i = 0; i < count; i++) {
    const entryStart = ifdStart + 2 + i * 12;
    if (entryStart + 12 > end) break;
    const tag = r16(bytes, entryStart, little);
    const type = r16(bytes, entryStart + 2, little);
    const num = r32(bytes, entryStart + 4, little);
    const elemSize = typeByteSize(type);
    if (elemSize === 0 || num > 65_536) continue;
    const totalBytes = elemSize * num;
    const valueOffset =
      totalBytes <= 4 ? entryStart + 8 : tiffStart + r32(bytes, entryStart + 8, little);
    if (valueOffset < tiffStart || valueOffset + totalBytes > end) continue;
    out.push({ tag, type, count: num, valueOffset });
  }
  return out;
}

function readAscii(bytes: Uint8Array, entry: IfdEntry): string | undefined {
  if (entry.type !== 2 || entry.count === 0) return undefined;
  const slice = bytes.subarray(entry.valueOffset, entry.valueOffset + entry.count);
  let len = slice.length;
  while (len > 0 && slice[len - 1] === 0) len -= 1;
  if (len === 0) return undefined;
  const text = new TextDecoder("utf-8", { fatal: false })
    .decode(slice.subarray(0, len))
    .replace(/\0/g, "")
    .trim();
  return text.length > 0 ? text : undefined;
}

function readUInt(bytes: Uint8Array, entry: IfdEntry, little: boolean): number | undefined {
  if (entry.count < 1) return undefined;
  if (entry.type === 3) return r16(bytes, entry.valueOffset, little);
  if (entry.type === 4) return r32(bytes, entry.valueOffset, little);
  if (entry.type === 1) return bytes[entry.valueOffset];
  return undefined;
}

function readRational(
  bytes: Uint8Array,
  entry: IfdEntry,
  little: boolean,
  index = 0,
): number | undefined {
  if (index >= entry.count) return undefined;
  const off = entry.valueOffset + index * 8;
  if (entry.type === 5) {
    const num = r32(bytes, off, little);
    const den = r32(bytes, off + 4, little);
    return den > 0 ? num / den : undefined;
  }
  if (entry.type === 10) {
    const num = r32s(bytes, off, little);
    const den = r32s(bytes, off + 4, little);
    return den !== 0 ? num / den : undefined;
  }
  return undefined;
}

export function formatShutterSpeed(seconds: number): string {
  if (!Number.isFinite(seconds) || seconds <= 0) return "";
  if (seconds >= 0.5) {
    const rounded = Math.round(seconds * 10) / 10;
    return `${rounded} s`;
  }
  const denom = Math.max(1, Math.round(1 / seconds));
  return `1/${denom} s`;
}

export function formatAperture(fNumber: number): string {
  if (!Number.isFinite(fNumber) || fNumber <= 0) return "";
  const rounded = Math.round(fNumber * 10) / 10;
  return `f/${rounded}`;
}

export function formatExposureBias(ev: number): string {
  if (!Number.isFinite(ev)) return "";
  if (Math.abs(ev) < 0.05) return "0 EV";
  const rounded = Math.round(ev * 10) / 10;
  return `${rounded > 0 ? "+" : ""}${rounded} EV`;
}

export function formatFocalLength(mm: number): string {
  if (!Number.isFinite(mm) || mm <= 0) return "";
  const rounded = Math.round(mm * 10) / 10;
  return `${rounded} mm`;
}

export function formatGpsCoordinates(lat: number, lon: number): string {
  const latDir = lat >= 0 ? "N" : "S";
  const lonDir = lon >= 0 ? "E" : "W";
  return `${Math.abs(lat).toFixed(4)}° ${latDir}, ${Math.abs(lon).toFixed(4)}° ${lonDir}`;
}

export function formatAspectRatioLabel(width: number, height: number): string {
  const w = Math.max(1, Math.round(width));
  const h = Math.max(1, Math.round(height));
  const ratio = w / h;
  const common: Array<[number, string]> = [
    [1, "1:1"],
    [4 / 3, "4:3"],
    [3 / 4, "3:4"],
    [3 / 2, "3:2"],
    [2 / 3, "2:3"],
    [16 / 9, "16:9"],
    [9 / 16, "9:16"],
    [16 / 10, "16:10"],
    [10 / 16, "10:16"],
    [21 / 9, "21:9"],
    [5 / 4, "5:4"],
    [4 / 5, "4:5"],
  ];
  for (const [target, label] of common) {
    if (Math.abs(ratio - target) / target <= 0.015) {
      return label;
    }
  }
  const gcd = (a: number, b: number): number => (b === 0 ? a : gcd(b, a % b));
  const g = gcd(w, h);
  const sw = w / g;
  const sh = h / g;
  if (sw <= 32 && sh <= 32) {
    return `${sw}:${sh}`;
  }
  return ratio >= 1 ? `${ratio.toFixed(2)}:1` : `1:${(1 / ratio).toFixed(2)}`;
}

function parseTiffBlock(
  bytes: Uint8Array,
  tiffStart: number,
  tiffLen: number,
): ExifMetadata | null {
  const end = Math.min(bytes.byteLength, tiffStart + tiffLen);
  if (tiffStart + 8 > end) return null;
  const little = bytes[tiffStart] === 0x49 && bytes[tiffStart + 1] === 0x49;
  const big = bytes[tiffStart] === 0x4d && bytes[tiffStart + 1] === 0x4d;
  if (!little && !big) return null;
  if (r16(bytes, tiffStart + 2, little) !== 0x002a) return null;

  const ifd0Offset = r32(bytes, tiffStart + 4, little);
  const ifd0 = readIfdEntries(bytes, tiffStart, ifd0Offset, end, little);
  if (ifd0.length === 0) return null;

  const out: ExifMetadata = {};
  let exifIfdOffset = 0;
  let gpsIfdOffset = 0;
  let fallbackDateTime: string | undefined;

  for (const entry of ifd0) {
    switch (entry.tag) {
      case 0x010f:
        out.make = readAscii(bytes, entry);
        break;
      case 0x0110:
        out.model = readAscii(bytes, entry);
        break;
      case 0x0112:
        out.orientation = readUInt(bytes, entry, little);
        break;
      case 0x0131:
        out.software = readAscii(bytes, entry);
        break;
      case 0x0132:
        fallbackDateTime = readAscii(bytes, entry);
        break;
      case 0x013b:
        out.artist = readAscii(bytes, entry);
        break;
      case 0x8769:
        exifIfdOffset = readUInt(bytes, entry, little) ?? 0;
        break;
      case 0x8825:
        gpsIfdOffset = readUInt(bytes, entry, little) ?? 0;
        break;
      default:
        break;
    }
  }

  if (exifIfdOffset > 0) {
    const exifEntries = readIfdEntries(bytes, tiffStart, exifIfdOffset, end, little);
    for (const entry of exifEntries) {
      switch (entry.tag) {
        case 0x829a: {
          const val = readRational(bytes, entry, little);
          if (val !== undefined && val > 0) {
            out.exposureTimeSec = val;
            out.exposureTimeLabel = formatShutterSpeed(val);
          }
          break;
        }
        case 0x829d: {
          const val = readRational(bytes, entry, little);
          if (val !== undefined && val > 0) {
            out.fNumber = val;
            out.fNumberLabel = formatAperture(val);
          }
          break;
        }
        case 0x8822:
          out.exposureProgram = readUInt(bytes, entry, little);
          break;
        case 0x8827:
        case 0x8833: {
          if (out.iso === undefined) {
            const val = readUInt(bytes, entry, little);
            if (val !== undefined && val > 0) out.iso = val;
          }
          break;
        }
        case 0x9003:
          out.dateTimeOriginal = readAscii(bytes, entry);
          break;
        case 0x9204: {
          const val = readRational(bytes, entry, little);
          if (val !== undefined) {
            out.exposureBiasEv = val;
            out.exposureBiasLabel = formatExposureBias(val);
          }
          break;
        }
        case 0x9207:
          out.meteringMode = readUInt(bytes, entry, little);
          break;
        case 0x9209:
          out.flash = readUInt(bytes, entry, little);
          break;
        case 0x920a: {
          const val = readRational(bytes, entry, little);
          if (val !== undefined && val > 0) {
            out.focalLengthMm = val;
            out.focalLengthLabel = formatFocalLength(val);
          }
          break;
        }
        case 0xa001:
          out.colorSpace = readUInt(bytes, entry, little);
          break;
        case 0xa403:
          out.whiteBalance = readUInt(bytes, entry, little);
          break;
        case 0xa405: {
          const val = readUInt(bytes, entry, little);
          if (val !== undefined && val > 0) out.focalLength35mm = val;
          break;
        }
        case 0xa433:
          out.lensMake = readAscii(bytes, entry);
          break;
        case 0xa434:
          out.lensModel = readAscii(bytes, entry);
          break;
        default:
          break;
      }
    }
  }

  if (!out.dateTimeOriginal && fallbackDateTime) {
    out.dateTimeOriginal = fallbackDateTime;
  }

  if (gpsIfdOffset > 0) {
    const gpsEntries = readIfdEntries(bytes, tiffStart, gpsIfdOffset, end, little);
    let latRef: string | undefined;
    let lonRef: string | undefined;
    let latDeg: number | undefined;
    let lonDeg: number | undefined;
    let altRef = 0;
    let altVal: number | undefined;

    for (const entry of gpsEntries) {
      if (entry.tag === 0x0001) latRef = readAscii(bytes, entry);
      else if (entry.tag === 0x0003) lonRef = readAscii(bytes, entry);
      else if (entry.tag === 0x0002 && entry.count >= 3) {
        const d = readRational(bytes, entry, little, 0);
        const m = readRational(bytes, entry, little, 1);
        const s = readRational(bytes, entry, little, 2);
        if (d !== undefined && m !== undefined && s !== undefined) {
          latDeg = d + m / 60 + s / 3600;
        }
      } else if (entry.tag === 0x0004 && entry.count >= 3) {
        const d = readRational(bytes, entry, little, 0);
        const m = readRational(bytes, entry, little, 1);
        const s = readRational(bytes, entry, little, 2);
        if (d !== undefined && m !== undefined && s !== undefined) {
          lonDeg = d + m / 60 + s / 3600;
        }
      } else if (entry.tag === 0x0005) {
        altRef = readUInt(bytes, entry, little) ?? 0;
      } else if (entry.tag === 0x0006) {
        altVal = readRational(bytes, entry, little, 0);
      }
    }

    if (latDeg !== undefined && lonDeg !== undefined) {
      const lat = latRef === "S" ? -latDeg : latDeg;
      const lon = lonRef === "W" ? -lonDeg : lonDeg;
      if (Math.abs(lat) <= 90 && Math.abs(lon) <= 180) {
        out.gpsLatitude = lat;
        out.gpsLongitude = lon;
        out.gpsLabel = formatGpsCoordinates(lat, lon);
      }
    }
    if (altVal !== undefined && Number.isFinite(altVal)) {
      out.gpsAltitudeM = Math.round((altRef === 1 ? -altVal : altVal) * 10) / 10;
    }
  }

  return Object.keys(out).length > 0 ? out : null;
}

function findJpegExifPayload(bytes: Uint8Array): { start: number; len: number } | null {
  if (bytes.byteLength < 12 || bytes[0] !== 0xff || bytes[1] !== 0xd8) return null;
  let offset = 2;
  while (offset + 4 <= bytes.byteLength) {
    if (bytes[offset] !== 0xff) {
      offset += 1;
      continue;
    }
    while (offset < bytes.byteLength && bytes[offset] === 0xff) offset += 1;
    if (offset >= bytes.byteLength) break;
    const marker = bytes[offset] ?? 0;
    offset += 1;
    if (marker === 0xd9 || marker === 0xda) break;
    if (marker === 0x01 || (marker >= 0xd0 && marker <= 0xd7)) continue;
    if (offset + 2 > bytes.byteLength) break;
    const segLen = r16(bytes, offset, false);
    if (segLen < 2 || offset + segLen > bytes.byteLength) break;
    if (
      marker === 0xe1 &&
      segLen >= 16 &&
      bytes[offset + 2] === 0x45 &&
      bytes[offset + 3] === 0x78 &&
      bytes[offset + 4] === 0x69 &&
      bytes[offset + 5] === 0x66 &&
      bytes[offset + 6] === 0x00 &&
      bytes[offset + 7] === 0x00
    ) {
      return { start: offset + 8, len: segLen - 8 };
    }
    offset += segLen;
  }
  return null;
}

function findPngExifPayload(bytes: Uint8Array): { start: number; len: number } | null {
  if (
    bytes.byteLength < 24 ||
    bytes[0] !== 0x89 ||
    bytes[1] !== 0x50 ||
    bytes[2] !== 0x4e ||
    bytes[3] !== 0x47
  ) {
    return null;
  }
  let offset = 8;
  while (offset + 12 <= bytes.byteLength) {
    const chunkLen = r32(bytes, offset, false);
    if (offset + 12 + chunkLen > bytes.byteLength) break;
    if (
      bytes[offset + 4] === 0x65 &&
      bytes[offset + 5] === 0x58 &&
      bytes[offset + 6] === 0x49 &&
      bytes[offset + 7] === 0x66
    ) {
      return { start: offset + 8, len: chunkLen };
    }
    if (
      bytes[offset + 4] === 0x49 &&
      bytes[offset + 5] === 0x45 &&
      bytes[offset + 6] === 0x4e &&
      bytes[offset + 7] === 0x44
    ) {
      break;
    }
    offset += 12 + chunkLen;
  }
  return null;
}

function findWebpExifPayload(bytes: Uint8Array): { start: number; len: number } | null {
  if (
    bytes.byteLength < 20 ||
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
  let offset = 12;
  while (offset + 8 <= bytes.byteLength) {
    const chunkLen = r32(bytes, offset + 4, true);
    const dataStart = offset + 8;
    if (dataStart + chunkLen > bytes.byteLength) break;
    if (
      bytes[offset] === 0x45 &&
      bytes[offset + 1] === 0x58 &&
      bytes[offset + 2] === 0x49 &&
      bytes[offset + 3] === 0x46
    ) {
      // Some encoders prepend "Exif\0\0" inside the WebP EXIF chunk, others start directly at TIFF header.
      if (
        chunkLen >= 14 &&
        bytes[dataStart] === 0x45 &&
        bytes[dataStart + 1] === 0x78 &&
        bytes[dataStart + 2] === 0x69 &&
        bytes[dataStart + 3] === 0x66 &&
        bytes[dataStart + 4] === 0x00 &&
        bytes[dataStart + 5] === 0x00
      ) {
        return { start: dataStart + 6, len: chunkLen - 6 };
      }
      return { start: dataStart, len: chunkLen };
    }
    offset = dataStart + chunkLen + (chunkLen % 2);
  }
  return null;
}

/**
 * Pure binary EXIF metadata parser supporting JPEG (APP1 Exif), PNG (`eXIf`), and WebP (`EXIF`).
 */
export function parseExifFromBytes(bytes: Uint8Array): ExifMetadata | null {
  if (!bytes || bytes.byteLength < 12) return null;
  const payload =
    findJpegExifPayload(bytes) ??
    findPngExifPayload(bytes) ??
    findWebpExifPayload(bytes);
  if (!payload) return null;
  return parseTiffBlock(bytes, payload.start, payload.len);
}
