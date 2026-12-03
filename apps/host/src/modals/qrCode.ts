/**
 * Compact, dependency-free ISO/IEC 18004 QR Code encoder (Versions 1–20, ECC Level L, Byte mode).
 * Produces an SVG data-path representation suitable for crisp light/dark-safe pairing & invite codes.
 */

export interface QrMatrix {
  version: number;
  size: number;
  modules: Uint8Array; // 1 = dark, 0 = light (row-major size * size)
}

// [totalCodewords, ecPerBlock, g1Blocks, g1DataCw, g2Blocks, g2DataCw] for ECC Level L, V1..V20
const ECC_L_SPEC: ReadonlyArray<readonly [number, number, number, number, number, number]> = [
  [26, 7, 1, 19, 0, 0], // V1
  [44, 10, 1, 34, 0, 0], // V2
  [70, 15, 1, 55, 0, 0], // V3
  [100, 20, 1, 80, 0, 0], // V4
  [134, 26, 1, 108, 0, 0], // V5
  [172, 18, 2, 68, 0, 0], // V6
  [196, 20, 2, 78, 0, 0], // V7
  [242, 24, 2, 97, 0, 0], // V8
  [292, 30, 2, 116, 0, 0], // V9
  [346, 18, 2, 68, 2, 69], // V10
  [404, 20, 4, 81, 0, 0], // V11
  [466, 24, 2, 92, 2, 93], // V12
  [532, 26, 4, 107, 0, 0], // V13
  [581, 30, 3, 115, 1, 116], // V14
  [655, 22, 5, 87, 1, 88], // V15
  [733, 24, 5, 98, 1, 99], // V16
  [815, 28, 1, 107, 5, 108], // V17
  [901, 30, 5, 120, 1, 121], // V18
  [991, 28, 3, 113, 4, 114], // V19
  [1085, 28, 3, 107, 5, 108], // V20
];

// GF(256) with primitive polynomial 0x11d (x^8 + x^4 + x^3 + x^2 + 1)
const GF_EXP = new Uint8Array(512);
const GF_LOG = new Uint8Array(256);
{
  let x = 1;
  for (let i = 0; i < 255; i++) {
    GF_EXP[i] = x;
    GF_LOG[x] = i;
    x <<= 1;
    if (x & 0x100) x ^= 0x11d;
  }
  for (let i = 255; i < 512; i++) {
    GF_EXP[i] = GF_EXP[i - 255]!;
  }
}

function gfMul(a: number, b: number): number {
  if (a === 0 || b === 0) return 0;
  return GF_EXP[GF_LOG[a]! + GF_LOG[b]!]!;
}

function rsGeneratorPoly(degree: number): Uint8Array {
  let poly = new Uint8Array([1]);
  for (let i = 0; i < degree; i++) {
    const next = new Uint8Array(poly.length + 1);
    const factor = GF_EXP[i]!;
    for (let j = 0; j < poly.length; j++) {
      next[j] = (next[j]! ^ poly[j]!) & 0xff;
      next[j + 1] = (next[j + 1]! ^ gfMul(poly[j]!, factor)) & 0xff;
    }
    poly = next;
  }
  return poly;
}

function rsComputeRemainder(data: Uint8Array, ecCount: number): Uint8Array {
  const gen = rsGeneratorPoly(ecCount);
  const rem = new Uint8Array(ecCount);
  for (let i = 0; i < data.length; i++) {
    const factor = data[i]! ^ rem[0]!;
    rem.copyWithin(0, 1);
    rem[ecCount - 1] = 0;
    if (factor !== 0) {
      for (let j = 0; j < ecCount; j++) {
        rem[j] = rem[j]! ^ gfMul(gen[j + 1]!, factor);
      }
    }
  }
  return rem;
}

function alignmentPositions(version: number): number[] {
  if (version === 1) return [];
  const size = version * 4 + 17;
  const count = Math.floor(version / 7) + 2;
  const step = Math.ceil((size - 13) / (count - 1) / 2) * 2;
  const out = [6];
  for (let pos = size - 7; out.length < count; pos -= step) {
    out.splice(1, 0, pos);
  }
  return out;
}

function bchFormatBits(eccBits: number, mask: number): number {
  const data = (eccBits << 3) | mask;
  let rem = data;
  for (let i = 0; i < 10; i++) {
    rem = (rem << 1) ^ ((rem >> 9) * 0x537);
  }
  return ((data << 10) | rem) ^ 0x5412;
}

function bchVersionBits(version: number): number {
  let rem = version;
  for (let i = 0; i < 12; i++) {
    rem = (rem << 1) ^ ((rem >> 11) * 0x1f25);
  }
  return (version << 12) | rem;
}

function applyMask(mask: number, x: number, y: number): boolean {
  switch (mask) {
    case 0:
      return (x + y) % 2 === 0;
    case 1:
      return y % 2 === 0;
    case 2:
      return x % 3 === 0;
    case 3:
      return (x + y) % 3 === 0;
    case 4:
      return (Math.floor(y / 2) + Math.floor(x / 3)) % 2 === 0;
    case 5:
      return ((x * y) % 2) + ((x * y) % 3) === 0;
    case 6:
      return (((x * y) % 2) + ((x * y) % 3)) % 2 === 0;
    default:
      return (((x + y) % 2) + ((x * y) % 3)) % 2 === 0;
  }
}

function computePenalty(modules: Uint8Array, size: number): number {
  let penalty = 0;
  // Rule 1: runs of >= 5 same-color modules
  for (let y = 0; y < size; y++) {
    let run = 1;
    for (let x = 1; x < size; x++) {
      if (modules[y * size + x] === modules[y * size + x - 1]) {
        run++;
        if (run === 5) penalty += 3;
        else if (run > 5) penalty += 1;
      } else {
        run = 1;
      }
    }
  }
  for (let x = 0; x < size; x++) {
    let run = 1;
    for (let y = 1; y < size; y++) {
      if (modules[y * size + x] === modules[(y - 1) * size + x]) {
        run++;
        if (run === 5) penalty += 3;
        else if (run > 5) penalty += 1;
      } else {
        run = 1;
      }
    }
  }
  // Rule 2: 2x2 same-color blocks
  for (let y = 0; y < size - 1; y++) {
    for (let x = 0; x < size - 1; x++) {
      const c = modules[y * size + x];
      if (
        c === modules[y * size + x + 1] &&
        c === modules[(y + 1) * size + x] &&
        c === modules[(y + 1) * size + x + 1]
      ) {
        penalty += 3;
      }
    }
  }
  // Rule 4: dark ratio balance
  let dark = 0;
  for (let i = 0; i < modules.length; i++) dark += modules[i]!;
  const ratioDiff = Math.abs(dark * 20 - modules.length * 10);
  penalty += Math.floor(ratioDiff / modules.length) * 10;
  return penalty;
}

export function encodeQrMatrix(text: string): QrMatrix | null {
  const bytes = new TextEncoder().encode(text);
  let version = 0;
  for (let v = 1; v <= ECC_L_SPEC.length; v++) {
    const [, , g1b, g1d, g2b, g2d] = ECC_L_SPEC[v - 1]!;
    const totalDataCw = g1b * g1d + g2b * g2d;
    const countBits = v <= 9 ? 8 : 16;
    const neededBits = 4 + countBits + bytes.length * 8;
    if (neededBits <= totalDataCw * 8) {
      version = v;
      break;
    }
  }
  if (version === 0) return null;

  const [totalCw, ecPerBlock, g1b, g1d, g2b, g2d] = ECC_L_SPEC[version - 1]!;
  const totalDataCw = g1b * g1d + g2b * g2d;

  // Build bit buffer
  const bits: number[] = [];
  const pushBits = (val: number, len: number) => {
    for (let i = len - 1; i >= 0; i--) bits.push((val >>> i) & 1);
  };
  pushBits(0b0100, 4); // Byte mode
  pushBits(bytes.length, version <= 9 ? 8 : 16);
  for (let i = 0; i < bytes.length; i++) pushBits(bytes[i]!, 8);
  const maxBits = totalDataCw * 8;
  pushBits(0, Math.min(4, maxBits - bits.length));
  while (bits.length % 8 !== 0) bits.push(0);

  const dataCw = new Uint8Array(totalDataCw);
  const byteLen = bits.length / 8;
  for (let i = 0; i < byteLen; i++) {
    let b = 0;
    for (let k = 0; k < 8; k++) b = (b << 1) | bits[i * 8 + k]!;
    dataCw[i] = b;
  }
  for (let i = byteLen, pad = 0; i < totalDataCw; i++, pad ^= 1) {
    dataCw[i] = pad === 0 ? 0xec : 0x11;
  }

  // Split blocks & compute RS ECC
  const dataBlocks: Uint8Array[] = [];
  const ecBlocks: Uint8Array[] = [];
  let offset = 0;
  for (let i = 0; i < g1b; i++) {
    const blk = dataCw.subarray(offset, offset + g1d);
    dataBlocks.push(blk);
    ecBlocks.push(rsComputeRemainder(blk, ecPerBlock));
    offset += g1d;
  }
  for (let i = 0; i < g2b; i++) {
    const blk = dataCw.subarray(offset, offset + g2d);
    dataBlocks.push(blk);
    ecBlocks.push(rsComputeRemainder(blk, ecPerBlock));
    offset += g2d;
  }

  // Interleave codewords
  const allCw = new Uint8Array(totalCw);
  let outIdx = 0;
  const maxDataLen = Math.max(g1d, g2d);
  for (let i = 0; i < maxDataLen; i++) {
    for (const blk of dataBlocks) {
      if (i < blk.length) allCw[outIdx++] = blk[i]!;
    }
  }
  for (let i = 0; i < ecPerBlock; i++) {
    for (const blk of ecBlocks) {
      allCw[outIdx++] = blk[i]!;
    }
  }

  // Draw function patterns
  const size = version * 4 + 17;
  const base = new Uint8Array(size * size);
  const isFn = new Uint8Array(size * size);
  const setFn = (x: number, y: number, dark: boolean) => {
    if (x < 0 || y < 0 || x >= size || y >= size) return;
    base[y * size + x] = dark ? 1 : 0;
    isFn[y * size + x] = 1;
  };

  // Timing patterns
  for (let i = 0; i < size; i++) {
    setFn(6, i, i % 2 === 0);
    setFn(i, 6, i % 2 === 0);
  }

  // Finder patterns + separators
  const drawFinder = (cx: number, cy: number) => {
    for (let dy = -4; dy <= 4; dy++) {
      for (let dx = -4; dx <= 4; dx++) {
        const dist = Math.max(Math.abs(dx), Math.abs(dy));
        setFn(cx + dx, cy + dy, dist !== 2 && dist !== 4);
      }
    }
  };
  drawFinder(3, 3);
  drawFinder(size - 4, 3);
  drawFinder(3, size - 4);

  // Alignment patterns
  const align = alignmentPositions(version);
  for (let i = 0; i < align.length; i++) {
    for (let j = 0; j < align.length; j++) {
      if (
        (i === 0 && j === 0) ||
        (i === 0 && j === align.length - 1) ||
        (i === align.length - 1 && j === 0)
      ) {
        continue;
      }
      const cx = align[i]!;
      const cy = align[j]!;
      for (let dy = -2; dy <= 2; dy++) {
        for (let dx = -2; dx <= 2; dx++) {
          setFn(cx + dx, cy + dy, Math.max(Math.abs(dx), Math.abs(dy)) !== 1);
        }
      }
    }
  }

  // Reserve format areas + dark module
  for (let i = 0; i <= 8; i++) {
    setFn(8, i, false);
    setFn(i, 8, false);
  }
  for (let i = size - 8; i < size; i++) {
    setFn(8, i, false);
    setFn(i, 8, false);
  }
  setFn(8, size - 8, true);

  // Version info (V7+)
  if (version >= 7) {
    const vBits = bchVersionBits(version);
    for (let i = 0; i < 18; i++) {
      const bit = ((vBits >>> i) & 1) === 1;
      const a = size - 11 + (i % 3);
      const b = Math.floor(i / 3);
      setFn(a, b, bit);
      setFn(b, a, bit);
    }
  }

  // Place data bits in zig-zag columns
  let bitIdx = 0;
  const totalBits = allCw.length * 8;
  for (let right = size - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5;
    const upward = ((right + 1) & 2) === 0;
    for (let vert = 0; vert < size; vert++) {
      const y = upward ? size - 1 - vert : vert;
      for (let j = 0; j < 2; j++) {
        const x = right - j;
        if (!isFn[y * size + x]) {
          let dark = 0;
          if (bitIdx < totalBits) {
            dark = (allCw[bitIdx >>> 3]! >>> (7 - (bitIdx & 7))) & 1;
            bitIdx++;
          }
          base[y * size + x] = dark;
        }
      }
    }
  }

  const drawFormat = (grid: Uint8Array, mask: number) => {
    const fmt = bchFormatBits(0b01, mask); // ECC Level L = 01
    for (let i = 0; i <= 5; i++) grid[i * size + 8] = (fmt >>> i) & 1;
    grid[7 * size + 8] = (fmt >>> 6) & 1;
    grid[8 * size + 8] = (fmt >>> 7) & 1;
    grid[8 * size + 7] = (fmt >>> 8) & 1;
    for (let i = 9; i < 15; i++) grid[8 * size + (14 - i)] = (fmt >>> i) & 1;
    for (let i = 0; i < 8; i++) grid[8 * size + (size - 1 - i)] = (fmt >>> i) & 1;
    for (let i = 8; i < 15; i++) grid[(size - 15 + i) * size + 8] = (fmt >>> i) & 1;
    grid[(size - 8) * size + 8] = 1;
  };

  let bestGrid: Uint8Array | null = null;
  let bestScore = Number.POSITIVE_INFINITY;
  for (let mask = 0; mask < 8; mask++) {
    const grid = base.slice();
    for (let y = 0; y < size; y++) {
      for (let x = 0; x < size; x++) {
        if (!isFn[y * size + x] && applyMask(mask, x, y)) {
          grid[y * size + x] = (grid[y * size + x] ?? 0) ^ 1;
        }
      }
    }
    drawFormat(grid, mask);
    const score = computePenalty(grid, size);
    if (score < bestScore) {
      bestScore = score;
      bestGrid = grid;
    }
  }

  return {
    version,
    size,
    modules: bestGrid ?? base,
  };
}

/**
 * Convert a QR matrix into a compact single-path SVG `d` string with quiet zone `margin`.
 */
export function qrMatrixToSvgPath(matrix: QrMatrix, margin = 4): { viewBox: string; path: string } {
  const { size, modules } = matrix;
  const parts: string[] = [];
  for (let y = 0; y < size; y++) {
    let x = 0;
    while (x < size) {
      if (!modules[y * size + x]) {
        x++;
        continue;
      }
      const start = x;
      while (x < size && modules[y * size + x]) x++;
      const run = x - start;
      parts.push(`M${start + margin},${y + margin}h${run}v1h-${run}z`);
    }
  }
  const total = size + margin * 2;
  return {
    viewBox: `0 0 ${total} ${total}`,
    path: parts.join(""),
  };
}
