import { execFileSync, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import zlib from 'node:zlib';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const GUI_DIR = path.resolve(__dirname, '..');
const BRAND_DIR = path.join(GUI_DIR, 'assets', 'brand');
const LOGO_SVG_PATH = path.join(BRAND_DIR, 'logo.svg');
const STAMP_PATH = path.join(GUI_DIR, '.dart_tool', 'brand_icons.stamp');

function resolveResvgBinary() {
  const envBin = process.env.RESVG_BIN;
  if (envBin && fs.existsSync(envBin)) {
    return envBin;
  }
  const probe = spawnSync('resvg', ['--version'], {
    stdio: 'pipe',
    shell: process.platform === 'win32',
  });
  if (probe.status === 0) {
    return 'resvg';
  }
  const miseProbe = spawnSync('mise', ['which', 'resvg'], {
    cwd: GUI_DIR,
    stdio: ['ignore', 'pipe', 'pipe'],
    encoding: 'utf8',
    shell: process.platform === 'win32',
  });
  if (miseProbe.status === 0) {
    const resolved = miseProbe.stdout.trim();
    if (resolved && fs.existsSync(resolved)) {
      return resolved;
    }
  }
  throw new Error(
    'resvg binary not found on PATH, RESVG_BIN, or via `mise which resvg`',
  );
}

function parseRootSvg(svgSource) {
  const openTagMatch = svgSource.match(/<svg\b([^>]*)>/i);
  if (!openTagMatch) {
    throw new Error(`Invalid SVG root in ${LOGO_SVG_PATH}`);
  }
  const attrs = openTagMatch[1];
  const viewBoxMatch = attrs.match(/\bviewBox\s*=\s*["']([^"']+)["']/i);
  const fillMatch = attrs.match(/\bfill\s*=\s*["']([^"']+)["']/i);
  const viewBox = viewBoxMatch ? viewBoxMatch[1].trim() : '0 0 256 256';
  const fill = fillMatch ? fillMatch[1].trim() : '#3145D2';
  const inner = svgSource
    .replace(/^[\s\S]*?<svg\b[^>]*>/i, '')
    .replace(/<\/svg>\s*$/i, '')
    .trim();
  return { viewBox, fill, inner };
}

function composeMasterSvg(parsed, { backgroundRect = '', x, y, size }) {
  return [
    '<svg xmlns="http://www.w3.org/2000/svg" width="1024" height="1024" viewBox="0 0 1024 1024">',
    backgroundRect,
    `  <svg x="${x}" y="${y}" width="${size}" height="${size}" viewBox="${parsed.viewBox}" fill="${parsed.fill}">`,
    parsed.inner,
    '  </svg>',
    '</svg>',
    '',
  ]
    .filter(Boolean)
    .join('\n');
}

function composeAdaptiveFaviconSvg(parsed) {
  return [
    `<svg xmlns="http://www.w3.org/2000/svg" width="256" height="256" viewBox="${parsed.viewBox}" role="img" aria-labelledby="brand-logo-title">`,
    '  <style>',
    `    :root { fill: ${parsed.fill}; }`,
    '    @media (prefers-color-scheme: dark) { :root { fill: #759BFF; } }',
    '  </style>',
    `  ${parsed.inner}`,
    '</svg>',
    '',
  ].join('\n');
}

function renderSvgToPng(resvgBin, svgXml, size) {
  return execFileSync(
    resvgBin,
    ['--quiet', '--resources-dir', BRAND_DIR, '-w', String(size), '-h', String(size), '-', '-c'],
    {
      input: svgXml,
      shell: process.platform === 'win32' && /\.(cmd|bat)$/i.test(resvgBin),
    },
  );
}

function paethPredictor(a, b, c) {
  const p = a + b - c;
  const pa = Math.abs(p - a);
  const pb = Math.abs(p - b);
  const pc = Math.abs(p - c);
  if (pa <= pb && pa <= pc) return a;
  if (pb <= pc) return b;
  return c;
}

function decodePngRgba(pngBuf) {
  const sig = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
  if (!pngBuf.subarray(0, 8).equals(sig)) {
    throw new Error('Invalid PNG signature from resvg');
  }
  let pos = 8;
  let width = 0;
  let height = 0;
  const idats = [];
  while (pos < pngBuf.length) {
    const len = pngBuf.readUInt32BE(pos);
    const type = pngBuf.toString('ascii', pos + 4, pos + 8);
    const data = pngBuf.subarray(pos + 8, pos + 8 + len);
    if (type === 'IHDR') {
      width = data.readUInt32BE(0);
      height = data.readUInt32BE(4);
      const bitDepth = data[8];
      const colorType = data[9];
      if (bitDepth !== 8 || colorType !== 6) {
        throw new Error(`Expected 8-bit RGBA PNG, got depth=${bitDepth} colorType=${colorType}`);
      }
    } else if (type === 'IDAT') {
      idats.push(data);
    } else if (type === 'IEND') {
      break;
    }
    pos += 12 + len;
  }
  const raw = zlib.inflateSync(Buffer.concat(idats));
  const bpp = 4;
  const rowBytes = width * bpp;
  const rgba = Buffer.alloc(height * rowBytes);
  for (let y = 0; y < height; y++) {
    const filter = raw[y * (1 + rowBytes)];
    const src = y * (1 + rowBytes) + 1;
    const dst = y * rowBytes;
    for (let x = 0; x < rowBytes; x++) {
      const a = x >= bpp ? rgba[dst + x - bpp] : 0;
      const b = y > 0 ? rgba[dst - rowBytes + x] : 0;
      const c = x >= bpp && y > 0 ? rgba[dst - rowBytes + x - bpp] : 0;
      const v = raw[src + x];
      let recon;
      if (filter === 0) recon = v;
      else if (filter === 1) recon = v + a;
      else if (filter === 2) recon = v + b;
      else if (filter === 3) recon = v + ((a + b) >> 1);
      else if (filter === 4) recon = v + paethPredictor(a, b, c);
      else throw new Error(`Unsupported PNG scanline filter ${filter}`);
      rgba[dst + x] = recon & 0xff;
    }
  }
  return { width, height, rgba };
}

function pngChunk(type, data) {
  const lenBuf = Buffer.alloc(4);
  lenBuf.writeUInt32BE(data.length, 0);
  const typeBuf = Buffer.from(type, 'ascii');
  const crcPayload = Buffer.concat([typeBuf, data]);
  const crc = zlib.crc32(crcPayload) >>> 0;
  const crcBuf = Buffer.alloc(4);
  crcBuf.writeUInt32BE(crc, 0);
  return Buffer.concat([lenBuf, typeBuf, data, crcBuf]);
}

function encodePngRgbOnWhite(rgbaPngBuf) {
  const { width, height, rgba } = decodePngRgba(rgbaPngBuf);
  const rawRowStride = 1 + width * 3;
  const raw = Buffer.alloc(height * rawRowStride);
  for (let y = 0; y < height; y++) {
    raw[y * rawRowStride] = 0;
    for (let x = 0; x < width; x++) {
      const si = (y * width + x) * 4;
      const di = y * rawRowStride + 1 + x * 3;
      const r = rgba[si];
      const g = rgba[si + 1];
      const b = rgba[si + 2];
      const a = rgba[si + 3];
      if (a === 255) {
        raw[di] = r;
        raw[di + 1] = g;
        raw[di + 2] = b;
      } else if (a === 0) {
        raw[di] = 255;
        raw[di + 1] = 255;
        raw[di + 2] = 255;
      } else {
        raw[di] = Math.round((r * a + 255 * (255 - a)) / 255);
        raw[di + 1] = Math.round((g * a + 255 * (255 - a)) / 255);
        raw[di + 2] = Math.round((b * a + 255 * (255 - a)) / 255);
      }
    }
  }

  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(width, 0);
  ihdr.writeUInt32BE(height, 4);
  ihdr[8] = 8;
  ihdr[9] = 2; // 24-bit RGB without alpha channel
  ihdr[10] = 0;
  ihdr[11] = 0;
  ihdr[12] = 0;

  return Buffer.concat([
    Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]),
    pngChunk('IHDR', ihdr),
    pngChunk('IDAT', zlib.deflateSync(raw)),
    pngChunk('IEND', Buffer.alloc(0)),
  ]);
}

function encodeBmpDibFromRgba(rgbaPngBuf) {
  const { width, height, rgba } = decodePngRgba(rgbaPngBuf);
  const xorBytes = width * height * 4;
  const andRowStride = ((width + 31) >> 5) << 2;
  const andBytes = andRowStride * height;
  const header = Buffer.alloc(40);
  header.writeUInt32LE(40, 0); // biSize
  header.writeInt32LE(width, 4); // biWidth
  header.writeInt32LE(height * 2, 8); // biHeight (XOR + AND)
  header.writeUInt16LE(1, 12); // biPlanes
  header.writeUInt16LE(32, 14); // biBitCount
  header.writeUInt32LE(0, 16); // BI_RGB
  header.writeUInt32LE(xorBytes + andBytes, 20); // biSizeImage

  const xorBuf = Buffer.alloc(xorBytes);
  const andBuf = Buffer.alloc(andBytes);
  for (let row = 0; row < height; row++) {
    const srcY = height - 1 - row;
    for (let x = 0; x < width; x++) {
      const si = (srcY * width + x) * 4;
      const di = (row * width + x) * 4;
      const r = rgba[si];
      const g = rgba[si + 1];
      const b = rgba[si + 2];
      const a = rgba[si + 3];
      xorBuf[di] = b;
      xorBuf[di + 1] = g;
      xorBuf[di + 2] = r;
      xorBuf[di + 3] = a;
      if (a === 0) {
        andBuf[row * andRowStride + (x >> 3)] |= 0x80 >> (x & 7);
      }
    }
  }
  return Buffer.concat([header, xorBuf, andBuf]);
}

function encodeWindowsIco(entries) {
  const dirHeader = Buffer.alloc(6);
  dirHeader.writeUInt16LE(0, 0);
  dirHeader.writeUInt16LE(1, 2);
  dirHeader.writeUInt16LE(entries.length, 4);

  const dirEntries = [];
  let offset = 6 + entries.length * 16;
  for (const entry of entries) {
    const rec = Buffer.alloc(16);
    rec[0] = entry.size >= 256 ? 0 : entry.size;
    rec[1] = entry.size >= 256 ? 0 : entry.size;
    rec[2] = 0;
    rec[3] = 0;
    rec.writeUInt16LE(1, 4);
    rec.writeUInt16LE(32, 6);
    rec.writeUInt32LE(entry.payload.length, 8);
    rec.writeUInt32LE(offset, 12);
    dirEntries.push(rec);
    offset += entry.payload.length;
  }

  return Buffer.concat([
    dirHeader,
    ...dirEntries,
    ...entries.map((e) => e.payload),
  ]);
}

function buildTargetManifest() {
  const androidMipmaps = [
    ['mdpi', 48, 108],
    ['hdpi', 72, 162],
    ['xhdpi', 96, 216],
    ['xxhdpi', 144, 324],
    ['xxxhdpi', 192, 432],
  ];

  const iosIcons = [
    ['Icon-App-20x20@1x.png', 20],
    ['Icon-App-20x20@2x.png', 40],
    ['Icon-App-20x20@3x.png', 60],
    ['Icon-App-29x29@1x.png', 29],
    ['Icon-App-29x29@2x.png', 58],
    ['Icon-App-29x29@3x.png', 87],
    ['Icon-App-40x40@1x.png', 40],
    ['Icon-App-40x40@2x.png', 80],
    ['Icon-App-40x40@3x.png', 120],
    ['Icon-App-60x60@2x.png', 120],
    ['Icon-App-60x60@3x.png', 180],
    ['Icon-App-76x76@1x.png', 76],
    ['Icon-App-76x76@2x.png', 152],
    ['Icon-App-83.5x83.5@2x.png', 167],
    ['Icon-App-1024x1024@1x.png', 1024],
  ];

  const iosLaunchImages = [
    ['LaunchImage.png', 96],
    ['LaunchImage@2x.png', 192],
    ['LaunchImage@3x.png', 288],
  ];

  const macosSizes = [16, 32, 64, 128, 256, 512, 1024];

  const targets = [
    ...androidMipmaps.flatMap(([density, launcherSize, fgSize]) => [
      {
        variant: 'desktopTile',
        size: launcherSize,
        format: 'rgba',
        outPath: path.join(GUI_DIR, 'android', 'app', 'src', 'main', 'res', `mipmap-${density}`, 'ic_launcher.png'),
      },
      {
        variant: 'adaptiveFg',
        size: fgSize,
        format: 'rgba',
        outPath: path.join(GUI_DIR, 'android', 'app', 'src', 'main', 'res', `mipmap-${density}`, 'ic_launcher_foreground.png'),
      },
    ]),
    ...iosIcons.map(([name, size]) => ({
      variant: 'opaqueSquare',
      size,
      format: 'rgb24',
      outPath: path.join(GUI_DIR, 'ios', 'Runner', 'Assets.xcassets', 'AppIcon.appiconset', name),
    })),
    ...iosLaunchImages.map(([name, size]) => ({
      variant: 'glyph',
      size,
      format: 'rgba',
      outPath: path.join(GUI_DIR, 'ios', 'Runner', 'Assets.xcassets', 'LaunchImage.imageset', name),
    })),
    ...macosSizes.map((size) => ({
      variant: 'macosSquircle',
      size,
      format: 'rgba',
      outPath: path.join(GUI_DIR, 'macos', 'Runner', 'Assets.xcassets', 'AppIcon.appiconset', `app_icon_${size}.png`),
    })),
    {
      variant: 'desktopTile',
      size: 256,
      format: 'rgba',
      outPath: path.join(GUI_DIR, 'linux', 'runner', 'resources', 'app_icon.png'),
    },
    {
      variant: 'faviconBalanced',
      size: 64,
      format: 'rgba',
      outPath: path.join(GUI_DIR, 'web', 'favicon.png'),
    },
    {
      variant: 'glyph',
      size: 192,
      format: 'rgba',
      outPath: path.join(GUI_DIR, 'web', 'icons', 'Icon-192.png'),
    },
    {
      variant: 'glyph',
      size: 512,
      format: 'rgba',
      outPath: path.join(GUI_DIR, 'web', 'icons', 'Icon-512.png'),
    },
    {
      variant: 'maskable',
      size: 192,
      format: 'rgba',
      outPath: path.join(GUI_DIR, 'web', 'icons', 'Icon-maskable-192.png'),
    },
    {
      variant: 'maskable',
      size: 512,
      format: 'rgba',
      outPath: path.join(GUI_DIR, 'web', 'icons', 'Icon-maskable-512.png'),
    },
  ];

  const icoOutPath = path.join(GUI_DIR, 'windows', 'runner', 'resources', 'app_icon.ico');
  const faviconSvgOutPath = path.join(GUI_DIR, 'web', 'favicon.svg');
  return { targets, icoOutPath, faviconSvgOutPath };
}

function writeFileIfChanged(filePath, content) {
  const next = Buffer.isBuffer(content) ? content : Buffer.from(content, 'utf8');
  try {
    const prev = fs.readFileSync(filePath);
    if (prev.equals(next)) {
      return;
    }
  } catch {
    // Missing or unreadable file will be written below.
  }
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  fs.writeFileSync(filePath, next);
}

function main() {
  const svgSource = fs.readFileSync(LOGO_SVG_PATH, 'utf8');
  const scriptSource = fs.readFileSync(__filename, 'utf8');
  const expectedStamp = createHash('sha256')
    .update(svgSource)
    .update('\0')
    .update(scriptSource)
    .digest('hex');

  const { targets, icoOutPath, faviconSvgOutPath } = buildTargetManifest();
  const allOutputPaths = [...targets.map((t) => t.outPath), icoOutPath, faviconSvgOutPath];

  if (
    fs.existsSync(STAMP_PATH) &&
    fs.readFileSync(STAMP_PATH, 'utf8').trim() === expectedStamp &&
    allOutputPaths.every((p) => fs.existsSync(p))
  ) {
    return;
  }

  const resvgBin = resolveResvgBinary();
  const parsed = parseRootSvg(svgSource);

  const variants = {
    glyph: composeMasterSvg(parsed, { x: 64, y: 64, size: 896 }),
    faviconBalanced: composeMasterSvg(
      { ...parsed, fill: '#4D79FF' },
      { x: 0, y: 0, size: 1024 },
    ),
    opaqueSquare: composeMasterSvg(parsed, {
      backgroundRect: '  <rect width="1024" height="1024" fill="#FFFFFF"/>',
      x: 152,
      y: 152,
      size: 720,
    }),
    maskable: composeMasterSvg(parsed, {
      backgroundRect: '  <rect width="1024" height="1024" fill="#FFFFFF"/>',
      x: 212,
      y: 212,
      size: 600,
    }),
    adaptiveFg: composeMasterSvg(parsed, { x: 232, y: 232, size: 560 }),
    macosSquircle: composeMasterSvg(parsed, {
      backgroundRect:
        '  <rect x="100" y="100" width="824" height="824" rx="185" ry="185" fill="#FFFFFF" stroke="#E0E5FA" stroke-width="6"/>',
      x: 232,
      y: 232,
      size: 560,
    }),
    desktopTile: composeMasterSvg(parsed, {
      backgroundRect:
        '  <rect x="48" y="48" width="928" height="928" rx="208" ry="208" fill="#FFFFFF" stroke="#DCE2FA" stroke-width="8"/>',
      x: 192,
      y: 192,
      size: 640,
    }),
  };

  const cache = new Map();
  const getPng = (variant, size) => {
    const key = `${variant}:${size}`;
    let buf = cache.get(key);
    if (!buf) {
      buf = renderSvgToPng(resvgBin, variants[variant], size);
      cache.set(key, buf);
    }
    return buf;
  };

  for (const target of targets) {
    const rgbaPng = getPng(target.variant, target.size);
    const out =
      target.format === 'rgb24' ? encodePngRgbOnWhite(rgbaPng) : rgbaPng;
    writeFileIfChanged(target.outPath, out);
  }

  const icoEntries = [16, 24, 32, 48, 64, 128, 256].map((size) => {
    const rgbaPng = getPng('desktopTile', size);
    return {
      size,
      payload: size < 256 ? encodeBmpDibFromRgba(rgbaPng) : rgbaPng,
    };
  });
  writeFileIfChanged(icoOutPath, encodeWindowsIco(icoEntries));
  writeFileIfChanged(faviconSvgOutPath, composeAdaptiveFaviconSvg(parsed));

  writeFileIfChanged(STAMP_PATH, `${expectedStamp}\n`);
  console.log(
    `Generated ${targets.length} PNGs, 1 SVG favicon, and 1 multi-resolution ICO from assets/brand/logo.svg`,
  );
}

main();
