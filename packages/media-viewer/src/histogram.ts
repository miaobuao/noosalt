export interface ImageHistogram {
  r: Uint32Array;
  g: Uint32Array;
  b: Uint32Array;
  luma: Uint32Array;
  /** Robust peak (ignoring extreme 0/255 clipping spikes unless they dominate) for clean Y scaling. */
  rgbScalePeak: number;
  lumaScalePeak: number;
  pixelCount: number;
  meanLuma: number;
  shadowPct: number;
  midtonePct: number;
  highlightPct: number;
  hasAlpha: boolean;
}

function robustPeak(bins: Uint32Array): number {
  const nonZero: number[] = [];
  let fullMax = 0;
  for (let i = 0; i < 256; i++) {
    const v = bins[i] ?? 0;
    if (v > fullMax) fullMax = v;
    if (i >= 2 && i <= 253 && v > 0) {
      nonZero.push(v);
    }
  }
  if (nonZero.length >= 16) {
    nonZero.sort((a, b) => a - b);
    const p97 = nonZero[Math.min(nonZero.length - 1, Math.floor(nonZero.length * 0.97))] ?? 0;
    if (p97 > 0 && fullMax > p97 * 2.2) {
      return Math.max(1, Math.round(p97 * 1.35));
    }
  }
  return Math.max(1, fullMax);
}

/**
 * Compute 256-bin R, G, B, and Rec.709 Luminance histograms plus tonal distribution stats
 * from a flat RGBA pixel buffer.
 */
export function computeRgbaHistogram(rgba: Uint8ClampedArray | Uint8Array): ImageHistogram {
  const r = new Uint32Array(256);
  const g = new Uint32Array(256);
  const b = new Uint32Array(256);
  const luma = new Uint32Array(256);

  const totalPixels = Math.floor(rgba.length / 4);
  let opaqueCount = 0;
  let lumaSum = 0;
  let shadows = 0;
  let midtones = 0;
  let highlights = 0;
  let hasAlpha = false;

  for (let i = 0; i + 3 < rgba.length; i += 4) {
    const a = rgba[i + 3] ?? 255;
    if (a < 250) {
      hasAlpha = true;
    }
    if (a === 0) continue;

    const rv = rgba[i] ?? 0;
    const gv = rgba[i + 1] ?? 0;
    const bv = rgba[i + 2] ?? 0;
    const lv = Math.min(255, Math.round(0.2126 * rv + 0.7152 * gv + 0.0722 * bv));

    r[rv] = (r[rv] ?? 0) + 1;
    g[gv] = (g[gv] ?? 0) + 1;
    b[bv] = (b[bv] ?? 0) + 1;
    luma[lv] = (luma[lv] ?? 0) + 1;

    opaqueCount += 1;
    lumaSum += lv;
    if (lv < 64) shadows += 1;
    else if (lv < 192) midtones += 1;
    else highlights += 1;
  }

  const denom = Math.max(1, opaqueCount);
  const rgbScalePeak = Math.max(robustPeak(r), robustPeak(g), robustPeak(b));
  const lumaScalePeak = robustPeak(luma);

  return {
    r,
    g,
    b,
    luma,
    rgbScalePeak,
    lumaScalePeak,
    pixelCount: opaqueCount || totalPixels,
    meanLuma: Math.round(lumaSum / denom),
    shadowPct: Math.round((shadows / denom) * 100),
    midtonePct: Math.round((midtones / denom) * 100),
    highlightPct: Math.round((highlights / denom) * 100),
    hasAlpha,
  };
}

/**
 * Compute an image histogram in the browser by downsampling into a bounded <= 480px canvas.
 */
export async function computeImageHistogramFromBlob(
  blob: Blob,
  maxSampleEdge = 480,
): Promise<ImageHistogram | null> {
  if (typeof document === "undefined") return null;

  let bitmap: ImageBitmap | null = null;
  let fallbackUrl: string | null = null;
  try {
    let srcW = 0;
    let srcH = 0;
    let drawSource: CanvasImageSource | null = null;

    if (typeof createImageBitmap === "function" && blob.type !== "image/svg+xml") {
      try {
        bitmap = await createImageBitmap(blob);
        srcW = bitmap.width;
        srcH = bitmap.height;
        drawSource = bitmap;
      } catch {
        bitmap = null;
      }
    }

    if (!drawSource && typeof Image !== "undefined") {
      fallbackUrl = URL.createObjectURL(blob);
      const url = fallbackUrl;
      const img = await new Promise<HTMLImageElement | null>((resolve) => {
        const el = new Image();
        el.onload = () => resolve(el);
        el.onerror = () => resolve(null);
        el.src = url;
      });
      if (img && img.naturalWidth > 0 && img.naturalHeight > 0) {
        srcW = img.naturalWidth;
        srcH = img.naturalHeight;
        drawSource = img;
      }
    }

    if (!drawSource || srcW < 1 || srcH < 1) return null;

    const scale = Math.min(1, maxSampleEdge / Math.max(srcW, srcH));
    const tw = Math.max(1, Math.round(srcW * scale));
    const th = Math.max(1, Math.round(srcH * scale));
    const canvas = document.createElement("canvas");
    canvas.width = tw;
    canvas.height = th;
    const ctx = canvas.getContext("2d", { willReadFrequently: true });
    if (!ctx) return null;
    ctx.drawImage(drawSource, 0, 0, tw, th);
    const data = ctx.getImageData(0, 0, tw, th).data;
    return computeRgbaHistogram(data);
  } catch {
    return null;
  } finally {
    bitmap?.close();
    if (fallbackUrl) URL.revokeObjectURL(fallbackUrl);
  }
}
