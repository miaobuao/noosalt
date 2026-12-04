import {
  computeObjectBounds,
  shortAuthorLabel,
  stickerDisplayLabel,
  type BoardBackground,
  type BoardBounds,
  type BoardObject,
  type BoardPoint,
  type BoardStickerObject,
  type BoardStrokeObject,
  type BoardTextObject,
} from "./model.ts";

export interface BoardViewport {
  x: number;
  y: number;
  zoom: number;
}

export interface RemoteCursorView {
  authorId: string;
  x: number;
  y: number;
  color: string;
}

export interface BoardRenderOptions {
  width: number;
  height: number;
  dpr: number;
  viewport: BoardViewport;
  background: BoardBackground;
  isDark: boolean;
  objects: readonly BoardObject[];
  liveStrokes?: readonly BoardStrokeObject[];
  selectedObjectId?: string | null;
  cursors?: readonly RemoteCursorView[];
}

export function screenToWorld(
  viewport: BoardViewport,
  screenX: number,
  screenY: number,
): { x: number; y: number } {
  return {
    x: viewport.x + screenX / viewport.zoom,
    y: viewport.y + screenY / viewport.zoom,
  };
}

export function worldToScreen(
  viewport: BoardViewport,
  worldX: number,
  worldY: number,
): { x: number; y: number } {
  return {
    x: (worldX - viewport.x) * viewport.zoom,
    y: (worldY - viewport.y) * viewport.zoom,
  };
}

function drawBackground(
  ctx: CanvasRenderingContext2D,
  width: number,
  height: number,
  viewport: BoardViewport,
  background: BoardBackground,
  isDark: boolean,
) {
  ctx.fillStyle = isDark ? "#131620" : "#fcfdff";
  ctx.fillRect(0, 0, width, height);

  if (background === "plain") return;

  let step = 28;
  while (step * viewport.zoom < 18) step *= 2;
  while (step * viewport.zoom > 56) step /= 2;

  const worldLeft = viewport.x;
  const worldTop = viewport.y;
  const worldRight = viewport.x + width / viewport.zoom;
  const worldBottom = viewport.y + height / viewport.zoom;

  const startX = Math.floor(worldLeft / step) * step;
  const startY = Math.floor(worldTop / step) * step;

  if (background === "dot") {
    ctx.fillStyle = isDark ? "rgba(148, 163, 184, 0.22)" : "rgba(100, 116, 139, 0.24)";
    const radius = Math.max(0.85, Math.min(1.6, viewport.zoom * 1.1));
    ctx.beginPath();
    for (let wx = startX; wx <= worldRight; wx += step) {
      const sx = (wx - viewport.x) * viewport.zoom;
      for (let wy = startY; wy <= worldBottom; wy += step) {
        const sy = (wy - viewport.y) * viewport.zoom;
        ctx.moveTo(sx + radius, sy);
        ctx.arc(sx, sy, radius, 0, Math.PI * 2);
      }
    }
    ctx.fill();
    return;
  }

  ctx.strokeStyle = isDark ? "rgba(148, 163, 184, 0.12)" : "rgba(100, 116, 139, 0.14)";
  ctx.lineWidth = 1;
  ctx.beginPath();
  for (let wx = startX; wx <= worldRight; wx += step) {
    const sx = Math.round((wx - viewport.x) * viewport.zoom) + 0.5;
    ctx.moveTo(sx, 0);
    ctx.lineTo(sx, height);
  }
  for (let wy = startY; wy <= worldBottom; wy += step) {
    const sy = Math.round((wy - viewport.y) * viewport.zoom) + 0.5;
    ctx.moveTo(0, sy);
    ctx.lineTo(width, sy);
  }
  ctx.stroke();
}

function drawTaperedPenStroke(
  ctx: CanvasRenderingContext2D,
  stroke: BoardStrokeObject,
) {
  const pts = stroke.points;
  ctx.fillStyle = stroke.color;

  if (pts.length === 1) {
    const [x, y, p] = pts[0]!;
    const r = Math.max(0.9, stroke.size * (0.42 + p * 0.48));
    ctx.beginPath();
    ctx.arc(x, y, r, 0, Math.PI * 2);
    ctx.fill();
    return;
  }

  const leftEdge: Array<[number, number]> = [];
  const rightEdge: Array<[number, number]> = [];
  let smoothedR = stroke.size * 0.5;

  for (let i = 0; i < pts.length; i += 1) {
    const curr = pts[i]!;
    const prev = pts[Math.max(0, i - 1)]!;
    const next = pts[Math.min(pts.length - 1, i + 1)]!;
    const tx = next[0] - prev[0];
    const ty = next[1] - prev[1];
    const len = Math.hypot(tx, ty) || 1;
    const nx = -ty / len;
    const ny = tx / len;

    const segDist = Math.hypot(curr[0] - prev[0], curr[1] - prev[1]);
    const velocityFactor = Math.max(0.55, Math.min(1.12, 1.08 - segDist * 0.012));
    const taperStart = i < 3 ? 0.55 + (i / 3) * 0.45 : 1;
    const taperEnd =
      i > pts.length - 4 ? 0.45 + ((pts.length - 1 - i) / 3) * 0.55 : 1;
    const targetR =
      stroke.size * 0.5 * (0.55 + curr[2] * 0.72) * velocityFactor * Math.min(taperStart, taperEnd);
    smoothedR = smoothedR * 0.55 + targetR * 0.45;
    const r = Math.max(0.6, smoothedR);

    leftEdge.push([curr[0] + nx * r, curr[1] + ny * r]);
    rightEdge.push([curr[0] - nx * r, curr[1] - ny * r]);
  }

  ctx.beginPath();
  ctx.moveTo(leftEdge[0]![0], leftEdge[0]![1]);
  for (let i = 1; i < leftEdge.length; i += 1) {
    const prev = leftEdge[i - 1]!;
    const curr = leftEdge[i]!;
    ctx.quadraticCurveTo(prev[0], prev[1], (prev[0] + curr[0]) * 0.5, (prev[1] + curr[1]) * 0.5);
  }
  const lastLeft = leftEdge[leftEdge.length - 1]!;
  ctx.lineTo(lastLeft[0], lastLeft[1]);

  const lastRight = rightEdge[rightEdge.length - 1]!;
  ctx.lineTo(lastRight[0], lastRight[1]);
  for (let i = rightEdge.length - 2; i >= 0; i -= 1) {
    const next = rightEdge[i + 1]!;
    const curr = rightEdge[i]!;
    ctx.quadraticCurveTo(next[0], next[1], (next[0] + curr[0]) * 0.5, (next[1] + curr[1]) * 0.5);
  }
  ctx.closePath();
  ctx.fill();

  const firstPt = pts[0]!;
  const lastPt = pts[pts.length - 1]!;
  ctx.beginPath();
  ctx.arc(firstPt[0], firstPt[1], Math.max(0.6, stroke.size * 0.28), 0, Math.PI * 2);
  ctx.arc(lastPt[0], lastPt[1], Math.max(0.6, stroke.size * 0.22), 0, Math.PI * 2);
  ctx.fill();
}

function drawCalligraphyStroke(
  ctx: CanvasRenderingContext2D,
  stroke: BoardStrokeObject,
) {
  const pts = stroke.points;
  const angle = -Math.PI * 0.21;
  const halfNib = Math.max(1.5, stroke.size * 0.85);
  const dx = Math.cos(angle) * halfNib;
  const dy = Math.sin(angle) * halfNib;

  ctx.fillStyle = stroke.color;
  if (pts.length === 1) {
    const [x, y] = pts[0]!;
    ctx.strokeStyle = stroke.color;
    ctx.lineWidth = Math.max(1.2, stroke.size * 0.28);
    ctx.lineCap = "round";
    ctx.beginPath();
    ctx.moveTo(x - dx, y - dy);
    ctx.lineTo(x + dx, y + dy);
    ctx.stroke();
    return;
  }

  for (let i = 1; i < pts.length; i += 1) {
    const [ax, ay, ap] = pts[i - 1]!;
    const [bx, by, bp] = pts[i]!;
    const scaleA = 0.72 + ap * 0.5;
    const scaleB = 0.72 + bp * 0.5;
    ctx.beginPath();
    ctx.moveTo(ax - dx * scaleA, ay - dy * scaleA);
    ctx.lineTo(ax + dx * scaleA, ay + dy * scaleA);
    ctx.lineTo(bx + dx * scaleB, by + dy * scaleB);
    ctx.lineTo(bx - dx * scaleB, by - dy * scaleB);
    ctx.closePath();
    ctx.fill();
  }
}

function drawSmoothPolylineStroke(
  ctx: CanvasRenderingContext2D,
  pts: readonly BoardPoint[],
  color: string,
  lineWidth: number,
  cap: CanvasLineCap,
) {
  ctx.strokeStyle = color;
  ctx.lineWidth = lineWidth;
  ctx.lineCap = cap;
  ctx.lineJoin = "round";

  if (pts.length === 1) {
    const [x, y] = pts[0]!;
    ctx.fillStyle = color;
    ctx.beginPath();
    ctx.arc(x, y, lineWidth * 0.5, 0, Math.PI * 2);
    ctx.fill();
    return;
  }

  ctx.beginPath();
  ctx.moveTo(pts[0]![0], pts[0]![1]);
  if (pts.length === 2) {
    ctx.lineTo(pts[1]![0], pts[1]![1]);
  } else {
    for (let i = 1; i < pts.length - 1; i += 1) {
      const curr = pts[i]!;
      const next = pts[i + 1]!;
      ctx.quadraticCurveTo(curr[0], curr[1], (curr[0] + next[0]) * 0.5, (curr[1] + next[1]) * 0.5);
    }
    const last = pts[pts.length - 1]!;
    ctx.lineTo(last[0], last[1]);
  }
  ctx.stroke();
}

interface CachedBoundsEntry {
  pointCount: number;
  lastX: number;
  lastY: number;
  size: number;
  bounds: BoardBounds;
}

type CachedStrokeGeometry =
  | {
      kind: "pen";
      pointCount: number;
      lastX: number;
      lastY: number;
      size: number;
      body: Path2D;
      caps?: Path2D;
    }
  | {
      kind: "calligraphy";
      pointCount: number;
      lastX: number;
      lastY: number;
      size: number;
      mode: "fill" | "stroke";
      lineWidth?: number;
      path: Path2D;
    }
  | {
      kind: "polyline";
      brush: "highlighter" | "marker";
      pointCount: number;
      lastX: number;
      lastY: number;
      size: number;
      mode: "fill" | "stroke";
      lineWidth: number;
      cap: CanvasLineCap;
      path: Path2D;
    };

const objectBoundsCache = new WeakMap<BoardObject, CachedBoundsEntry>();
const strokePathCache = new WeakMap<BoardStrokeObject, CachedStrokeGeometry>();

function strokeSignature(stroke: BoardStrokeObject): {
  pointCount: number;
  lastX: number;
  lastY: number;
  size: number;
} {
  const count = stroke.points.length;
  const last = count > 0 ? stroke.points[count - 1]! : undefined;
  return {
    pointCount: count,
    lastX: last ? last[0] : 0,
    lastY: last ? last[1] : 0,
    size: stroke.size,
  };
}

export function getCachedObjectBounds(obj: BoardObject): BoardBounds {
  const existing = objectBoundsCache.get(obj);
  if (obj.kind === "stroke") {
    const sig = strokeSignature(obj);
    if (
      existing &&
      existing.pointCount === sig.pointCount &&
      existing.lastX === sig.lastX &&
      existing.lastY === sig.lastY &&
      existing.size === sig.size
    ) {
      return existing.bounds;
    }
    const bounds = computeObjectBounds(obj);
    objectBoundsCache.set(obj, { ...sig, bounds });
    return bounds;
  }
  if (existing) return existing.bounds;
  const bounds = computeObjectBounds(obj);
  objectBoundsCache.set(obj, { pointCount: 0, lastX: 0, lastY: 0, size: 0, bounds });
  return bounds;
}

function buildPenStrokePath(stroke: BoardStrokeObject): {
  body: Path2D;
  caps?: Path2D;
} {
  const pts = stroke.points;
  const body = new Path2D();
  if (pts.length === 1) {
    const [x, y, p] = pts[0]!;
    const r = Math.max(0.9, stroke.size * (0.42 + p * 0.48));
    body.arc(x, y, r, 0, Math.PI * 2);
    return { body };
  }

  const leftEdge: Array<[number, number]> = [];
  const rightEdge: Array<[number, number]> = [];
  let smoothedR = stroke.size * 0.5;

  for (let i = 0; i < pts.length; i += 1) {
    const curr = pts[i]!;
    const prev = pts[Math.max(0, i - 1)]!;
    const next = pts[Math.min(pts.length - 1, i + 1)]!;
    const tx = next[0] - prev[0];
    const ty = next[1] - prev[1];
    const len = Math.hypot(tx, ty) || 1;
    const nx = -ty / len;
    const ny = tx / len;

    const segDist = Math.hypot(curr[0] - prev[0], curr[1] - prev[1]);
    const velocityFactor = Math.max(0.55, Math.min(1.12, 1.08 - segDist * 0.012));
    const taperStart = i < 3 ? 0.55 + (i / 3) * 0.45 : 1;
    const taperEnd =
      i > pts.length - 4 ? 0.45 + ((pts.length - 1 - i) / 3) * 0.55 : 1;
    const targetR =
      stroke.size * 0.5 * (0.55 + curr[2] * 0.72) * velocityFactor * Math.min(taperStart, taperEnd);
    smoothedR = smoothedR * 0.55 + targetR * 0.45;
    const r = Math.max(0.6, smoothedR);

    leftEdge.push([curr[0] + nx * r, curr[1] + ny * r]);
    rightEdge.push([curr[0] - nx * r, curr[1] - ny * r]);
  }

  body.moveTo(leftEdge[0]![0], leftEdge[0]![1]);
  for (let i = 1; i < leftEdge.length; i += 1) {
    const prev = leftEdge[i - 1]!;
    const curr = leftEdge[i]!;
    body.quadraticCurveTo(prev[0], prev[1], (prev[0] + curr[0]) * 0.5, (prev[1] + curr[1]) * 0.5);
  }
  const lastLeft = leftEdge[leftEdge.length - 1]!;
  body.lineTo(lastLeft[0], lastLeft[1]);

  const lastRight = rightEdge[rightEdge.length - 1]!;
  body.lineTo(lastRight[0], lastRight[1]);
  for (let i = rightEdge.length - 2; i >= 0; i -= 1) {
    const next = rightEdge[i + 1]!;
    const curr = rightEdge[i]!;
    body.quadraticCurveTo(next[0], next[1], (next[0] + curr[0]) * 0.5, (next[1] + curr[1]) * 0.5);
  }
  body.closePath();

  const firstPt = pts[0]!;
  const lastPt = pts[pts.length - 1]!;
  const caps = new Path2D();
  caps.arc(firstPt[0], firstPt[1], Math.max(0.6, stroke.size * 0.28), 0, Math.PI * 2);
  caps.moveTo(lastPt[0] + Math.max(0.6, stroke.size * 0.22), lastPt[1]);
  caps.arc(lastPt[0], lastPt[1], Math.max(0.6, stroke.size * 0.22), 0, Math.PI * 2);
  return { body, caps };
}

function buildCalligraphyPath(stroke: BoardStrokeObject): {
  mode: "fill" | "stroke";
  lineWidth?: number;
  path: Path2D;
} {
  const pts = stroke.points;
  const angle = -Math.PI * 0.21;
  const halfNib = Math.max(1.5, stroke.size * 0.85);
  const dx = Math.cos(angle) * halfNib;
  const dy = Math.sin(angle) * halfNib;
  const path = new Path2D();

  if (pts.length === 1) {
    const [x, y] = pts[0]!;
    path.moveTo(x - dx, y - dy);
    path.lineTo(x + dx, y + dy);
    return { mode: "stroke", lineWidth: Math.max(1.2, stroke.size * 0.28), path };
  }

  for (let i = 1; i < pts.length; i += 1) {
    const [ax, ay, ap] = pts[i - 1]!;
    const [bx, by, bp] = pts[i]!;
    const scaleA = 0.72 + ap * 0.5;
    const scaleB = 0.72 + bp * 0.5;
    const x0 = ax - dx * scaleA;
    const y0 = ay - dy * scaleA;
    const x1 = ax + dx * scaleA;
    const y1 = ay + dy * scaleA;
    const x2 = bx + dx * scaleB;
    const y2 = by + dy * scaleB;
    const x3 = bx - dx * scaleB;
    const y3 = by - dy * scaleB;
    // Normalize winding so overlapping quads never cancel under nonzero fill rule.
    const cross = (x1 - x0) * (y2 - y0) - (y1 - y0) * (x2 - x0);
    if (cross >= 0) {
      path.moveTo(x0, y0);
      path.lineTo(x1, y1);
      path.lineTo(x2, y2);
      path.lineTo(x3, y3);
    } else {
      path.moveTo(x0, y0);
      path.lineTo(x3, y3);
      path.lineTo(x2, y2);
      path.lineTo(x1, y1);
    }
    path.closePath();
  }
  return { mode: "fill", path };
}

function buildPolylinePath(
  pts: readonly BoardPoint[],
  lineWidth: number,
): { mode: "fill" | "stroke"; path: Path2D } {
  const path = new Path2D();
  if (pts.length === 1) {
    const [x, y] = pts[0]!;
    path.arc(x, y, lineWidth * 0.5, 0, Math.PI * 2);
    return { mode: "fill", path };
  }
  path.moveTo(pts[0]![0], pts[0]![1]);
  if (pts.length === 2) {
    path.lineTo(pts[1]![0], pts[1]![1]);
  } else {
    for (let i = 1; i < pts.length - 1; i += 1) {
      const curr = pts[i]!;
      const next = pts[i + 1]!;
      path.quadraticCurveTo(
        curr[0],
        curr[1],
        (curr[0] + next[0]) * 0.5,
        (curr[1] + next[1]) * 0.5,
      );
    }
    const last = pts[pts.length - 1]!;
    path.lineTo(last[0], last[1]);
  }
  return { mode: "stroke", path };
}

function getCachedStrokeGeometry(stroke: BoardStrokeObject): CachedStrokeGeometry | null {
  if (typeof Path2D === "undefined" || stroke.points.length === 0) return null;
  const sig = strokeSignature(stroke);
  const existing = strokePathCache.get(stroke);
  if (
    existing &&
    existing.pointCount === sig.pointCount &&
    existing.lastX === sig.lastX &&
    existing.lastY === sig.lastY &&
    existing.size === sig.size
  ) {
    if (
      (stroke.brush === "pen" && existing.kind === "pen") ||
      (stroke.brush === "calligraphy" && existing.kind === "calligraphy") ||
      ((stroke.brush === "highlighter" || stroke.brush === "marker") &&
        existing.kind === "polyline" &&
        existing.brush === stroke.brush)
    ) {
      return existing;
    }
  }

  let built: CachedStrokeGeometry;
  if (stroke.brush === "pen") {
    const pen = buildPenStrokePath(stroke);
    built = { kind: "pen", ...sig, body: pen.body, caps: pen.caps };
  } else if (stroke.brush === "calligraphy") {
    const cal = buildCalligraphyPath(stroke);
    built = {
      kind: "calligraphy",
      ...sig,
      mode: cal.mode,
      lineWidth: cal.lineWidth,
      path: cal.path,
    };
  } else if (stroke.brush === "highlighter") {
    const lineWidth = Math.max(8, stroke.size * 2.4);
    const poly = buildPolylinePath(stroke.points, lineWidth);
    built = {
      kind: "polyline",
      brush: "highlighter",
      ...sig,
      mode: poly.mode,
      lineWidth,
      cap: "square",
      path: poly.path,
    };
  } else {
    const lineWidth = Math.max(1.5, stroke.size * 1.15);
    const poly = buildPolylinePath(stroke.points, lineWidth);
    built = {
      kind: "polyline",
      brush: "marker",
      ...sig,
      mode: poly.mode,
      lineWidth,
      cap: "round",
      path: poly.path,
    };
  }

  strokePathCache.set(stroke, built);
  return built;
}

function drawStrokeObject(
  ctx: CanvasRenderingContext2D,
  stroke: BoardStrokeObject,
) {
  ctx.save();
  ctx.globalAlpha = stroke.opacity;
  const cached = getCachedStrokeGeometry(stroke);
  if (cached) {
    if (cached.kind === "pen") {
      ctx.fillStyle = stroke.color;
      ctx.fill(cached.body);
      if (cached.caps) ctx.fill(cached.caps);
    } else if (cached.kind === "calligraphy") {
      if (cached.mode === "stroke") {
        ctx.strokeStyle = stroke.color;
        ctx.lineWidth = cached.lineWidth ?? Math.max(1.2, stroke.size * 0.28);
        ctx.lineCap = "round";
        ctx.stroke(cached.path);
      } else {
        ctx.fillStyle = stroke.color;
        ctx.fill(cached.path);
      }
    } else if (cached.mode === "fill") {
      ctx.fillStyle = stroke.color;
      ctx.fill(cached.path);
    } else {
      ctx.strokeStyle = stroke.color;
      ctx.lineWidth = cached.lineWidth;
      ctx.lineCap = cached.cap;
      ctx.lineJoin = "round";
      ctx.stroke(cached.path);
    }
    ctx.restore();
    return;
  }

  if (stroke.brush === "pen") {
    drawTaperedPenStroke(ctx, stroke);
  } else if (stroke.brush === "calligraphy") {
    drawCalligraphyStroke(ctx, stroke);
  } else if (stroke.brush === "highlighter") {
    drawSmoothPolylineStroke(
      ctx,
      stroke.points,
      stroke.color,
      Math.max(8, stroke.size * 2.4),
      "square",
    );
  } else {
    drawSmoothPolylineStroke(
      ctx,
      stroke.points,
      stroke.color,
      Math.max(1.5, stroke.size * 1.15),
      "round",
    );
  }
  ctx.restore();
}

function drawStickerObject(
  ctx: CanvasRenderingContext2D,
  sticker: BoardStickerObject,
) {
  ctx.save();
  ctx.translate(sticker.x, sticker.y);
  if (sticker.rotation) {
    ctx.rotate((sticker.rotation * Math.PI) / 180);
  }
  const px = Math.round(40 * sticker.scale);
  ctx.font = `${px}px "Apple Color Emoji", "Segoe UI Emoji", "Noto Color Emoji", sans-serif`;
  ctx.textAlign = "center";
  ctx.textBaseline = "middle";
  ctx.fillText(stickerDisplayLabel(sticker.token), 0, 2);
  ctx.restore();
}

function resolveFontFamily(style: BoardTextObject["fontStyle"]): string {
  if (style === "mono") {
    return '"JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, monospace';
  }
  if (style === "hand") {
    return '"Segoe Print", "Bradley Hand", "Chalkboard SE", cursive, sans-serif';
  }
  return '-apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", sans-serif';
}

function drawTextObject(ctx: CanvasRenderingContext2D, item: BoardTextObject) {
  ctx.save();
  ctx.fillStyle = item.color;
  ctx.font = `600 ${item.fontSize}px ${resolveFontFamily(item.fontStyle)}`;
  ctx.textAlign = "left";
  ctx.textBaseline = "top";
  const lineHeight = item.fontSize * 1.35;
  const lines = item.text.split("\n");
  for (let i = 0; i < lines.length; i += 1) {
    ctx.fillText(lines[i]!, item.x, item.y + i * lineHeight);
  }
  ctx.restore();
}

function drawSelectionBox(
  ctx: CanvasRenderingContext2D,
  obj: BoardObject,
  zoom: number,
) {
  const b = getCachedObjectBounds(obj);
  ctx.save();
  ctx.strokeStyle = "#2563eb";
  ctx.lineWidth = Math.max(1.2, 1.6 / zoom);
  ctx.setLineDash([5 / zoom, 4 / zoom]);
  ctx.strokeRect(b.minX, b.minY, b.width, b.height);
  ctx.restore();
}

function drawRemoteCursors(
  ctx: CanvasRenderingContext2D,
  cursors: readonly RemoteCursorView[],
  viewport: BoardViewport,
) {
  for (const c of cursors) {
    const pt = worldToScreen(viewport, c.x, c.y);
    ctx.save();
    ctx.translate(pt.x, pt.y);
    ctx.fillStyle = c.color;
    ctx.strokeStyle = "#ffffff";
    ctx.lineWidth = 1.5;
    ctx.beginPath();
    ctx.moveTo(0, 0);
    ctx.lineTo(0, 14);
    ctx.lineTo(4, 10.5);
    ctx.lineTo(10.5, 10.5);
    ctx.closePath();
    ctx.fill();
    ctx.stroke();

    const label = shortAuthorLabel(c.authorId);
    ctx.font = '600 10.5px -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif';
    const textW = ctx.measureText(label).width;
    const padX = 6;
    const boxW = textW + padX * 2;
    const boxH = 18;
    const bx = 10;
    const by = 12;
    ctx.fillStyle = c.color;
    ctx.beginPath();
    ctx.roundRect(bx, by, boxW, boxH, 999);
    ctx.fill();
    ctx.fillStyle = "#ffffff";
    ctx.textAlign = "left";
    ctx.textBaseline = "middle";
    ctx.fillText(label, bx + padX, by + boxH / 2 + 0.5);
    ctx.restore();
  }
}

export function renderBoardCanvas(
  ctx: CanvasRenderingContext2D,
  opts: BoardRenderOptions,
): void {
  const { width, height, dpr, viewport, background, isDark, objects } = opts;
  if (width <= 0 || height <= 0) return;

  ctx.save();
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

  drawBackground(ctx, width, height, viewport, background, isDark);

  ctx.save();
  ctx.scale(viewport.zoom, viewport.zoom);
  ctx.translate(-viewport.x, -viewport.y);

  const viewMinX = viewport.x - 120 / viewport.zoom;
  const viewMinY = viewport.y - 120 / viewport.zoom;
  const viewMaxX = viewport.x + (width + 120) / viewport.zoom;
  const viewMaxY = viewport.y + (height + 120) / viewport.zoom;

  let selectedObj: BoardObject | null = null;
  for (const obj of objects) {
    const b = getCachedObjectBounds(obj);
    if (
      b.maxX < viewMinX ||
      b.minX > viewMaxX ||
      b.maxY < viewMinY ||
      b.minY > viewMaxY
    ) {
      continue;
    }
    if (obj.kind === "stroke") {
      drawStrokeObject(ctx, obj);
    } else if (obj.kind === "sticker") {
      drawStickerObject(ctx, obj);
    } else {
      drawTextObject(ctx, obj);
    }
    if (opts.selectedObjectId && obj.id === opts.selectedObjectId) {
      selectedObj = obj;
    }
  }

  if (opts.liveStrokes) {
    for (const live of opts.liveStrokes) {
      drawStrokeObject(ctx, live);
    }
  }

  if (selectedObj) {
    drawSelectionBox(ctx, selectedObj, viewport.zoom);
  }

  ctx.restore();

  if (opts.cursors && opts.cursors.length > 0) {
    drawRemoteCursors(ctx, opts.cursors, viewport);
  }

  ctx.restore();
}
