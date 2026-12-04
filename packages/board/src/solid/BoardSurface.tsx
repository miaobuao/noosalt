import { For, Show, createEffect, createSignal, onCleanup, onMount } from "solid-js";
import {
  DEFAULT_BOARD_LABELS,
  type BoardExportPngHandler,
  type BoardLabels,
  type BoardSyncAdapter,
} from "../core/adapter.ts";
import {
  BOARD_PALETTE,
  BOARD_SIZE_PRESETS,
  BOARD_STICKERS,
  authorCursorColor,
  computeBoardBounds,
  generateBoardObjectId,
  getActiveBoardObjects,
  hitTestBoardObject,
  simplifyStrokePoints,
  stickerDisplayLabel,
  type BoardBackground,
  type BoardBrushKind,
  type BoardCrdtDelta,
  type BoardCrdtState,
  type BoardObject,
  type BoardPoint,
  type BoardStickerToken,
  type BoardStrokeObject,
  type BoardTextObject,
  type BoardToolKind,
} from "../core/model.ts";
import {
  renderBoardCanvas,
  screenToWorld,
  worldToScreen,
  type BoardViewport,
  type RemoteCursorView,
} from "../core/renderer.ts";

export interface BoardSurfaceProps {
  adapter: BoardSyncAdapter;
  title?: string;
  background: BoardBackground;
  isDark: boolean;
  labels?: Partial<BoardLabels>;
  onExportPng?: BoardExportPngHandler;
  onClose?: () => void;
  showTopBar?: boolean;
}

type UndoEntry =
  | { kind: "created"; objectId: string }
  | { kind: "deleted"; objectId: string }
  | { kind: "updated"; before: BoardObject; after: BoardObject; zIndex: number };

interface InlineTextDraft {
  worldX: number;
  worldY: number;
  screenX: number;
  screenY: number;
  value: string;
}

const MIN_ZOOM = 0.15;
const MAX_ZOOM = 6;

function translateBoardObject(obj: BoardObject, dx: number, dy: number): BoardObject {
  if (obj.kind === "stroke") {
    return {
      ...obj,
      points: obj.points.map(([x, y, p]) => [
        Math.round((x + dx) * 10) / 10,
        Math.round((y + dy) * 10) / 10,
        p,
      ]),
    };
  }
  return {
    ...obj,
    x: Math.round((obj.x + dx) * 10) / 10,
    y: Math.round((obj.y + dy) * 10) / 10,
  };
}

export function BoardSurface(props: BoardSurfaceProps) {
  const [boardState, setBoardState] = createSignal<BoardCrdtState>(
    props.adapter.getState(),
  );
  const [tool, setTool] = createSignal<BoardToolKind>(
    props.adapter.canWrite ? "pen" : "pan",
  );
  const [color, setColor] = createSignal<string>(BOARD_PALETTE[0]!);
  const [brushSize, setBrushSize] = createSignal<number>(BOARD_SIZE_PRESETS[1]!);
  const [background, setBackground] = createSignal<BoardBackground>(props.background);
  const [selectedSticker, setSelectedSticker] = createSignal<BoardStickerToken>(
    BOARD_STICKERS[0]!,
  );
  const [stickerMenuOpen, setStickerMenuOpen] = createSignal(false);
  const [selectedObjectId, setSelectedObjectId] = createSignal<string | null>(null);
  const [inlineText, setInlineText] = createSignal<InlineTextDraft | null>(null);
  const [viewport, setViewport] = createSignal<BoardViewport>({
    x: -420,
    y: -260,
    zoom: 1,
  });
  const [undoStack, setUndoStack] = createSignal<UndoEntry[]>([]);
  const [redoStack, setRedoStack] = createSignal<UndoEntry[]>([]);
  const [remoteCursors, setRemoteCursors] = createSignal<
    Record<string, RemoteCursorView & { ts: number }>
  >({});
  const [remoteLiveStrokes, setRemoteLiveStrokes] = createSignal<
    Record<string, { stroke: BoardStrokeObject; ts: number }>
  >({});
  const [spacePressed, setSpacePressed] = createSignal(false);
  const [syncError, setSyncError] = createSignal<string | null>(null);

  let stageEl: HTMLDivElement | undefined;
  let canvasEl: HTMLCanvasElement | undefined;
  let textInputEl: HTMLTextAreaElement | undefined;
  let ro: ResizeObserver | null = null;
  let rafId = 0;
  let pruneTimer: ReturnType<typeof setInterval> | null = null;
  let lastPresenceAt = 0;
  let lastHlc = 0;

  // Mutable pointer interaction state for 60fps zero-reallocation drawing
  let activeStroke: BoardStrokeObject | null = null;
  let draggingPan: {
    pointerId: number;
    startX: number;
    startY: number;
    originVpX: number;
    originVpY: number;
  } | null = null;
  let draggingObject: {
    pointerId: number;
    objectId: string;
    zIndex: number;
    original: BoardObject;
    current: BoardObject;
    startWorldX: number;
    startWorldY: number;
    moved: boolean;
  } | null = null;
  let erasingPointerId: number | null = null;
  const erasedThisGesture = new Set<string>();
  const activeTouches = new Map<number, { x: number; y: number }>();
  let pinchStart: {
    dist: number;
    midX: number;
    midY: number;
    viewport: BoardViewport;
  } | null = null;

  const labels = (): BoardLabels => ({
    ...DEFAULT_BOARD_LABELS,
    ...props.labels,
  });

  const canWrite = () => props.adapter.canWrite;
  const activeObjects = () => getActiveBoardObjects(boardState());

  const livePeerCount = () => {
    const peers = new Set<string>();
    for (const k of Object.keys(remoteCursors())) peers.add(k);
    for (const k of Object.keys(remoteLiveStrokes())) peers.add(k);
    return peers.size;
  };

  function nextHlc(): number {
    const now = Date.now();
    lastHlc = now > lastHlc ? now : lastHlc + 1;
    return lastHlc;
  }

  function nextZIndex(): number {
    let maxZ = 0;
    for (const rec of Object.values(boardState().objects)) {
      if (rec.zIndex > maxZ) maxZ = rec.zIndex;
    }
    return maxZ + 1;
  }

  function commitDelta(delta: BoardCrdtDelta) {
    if (!canWrite()) return;
    props.adapter
      .applyDelta(delta)
      .then(() => {
        if (syncError()) setSyncError(null);
      })
      .catch((err) => {
        const detail = err instanceof Error && err.message ? err.message : "";
        setSyncError(detail || labels().saveError || DEFAULT_BOARD_LABELS.saveError || "Save failed");
      });
  }

  function pushUndo(entry: UndoEntry) {
    setUndoStack((prev) => [...prev.slice(-79), entry]);
    setRedoStack([]);
  }

  function scheduleRender() {
    if (rafId) return;
    rafId = requestAnimationFrame(() => {
      rafId = 0;
      drawCanvas();
    });
  }

  function drawCanvas() {
    if (!canvasEl || !stageEl) return;
    const width = Math.max(100, Math.floor(stageEl.clientWidth));
    const height = Math.max(100, Math.floor(stageEl.clientHeight));
    const dpr = Math.min(2, window.devicePixelRatio || 1);
    const pxW = Math.round(width * dpr);
    const pxH = Math.round(height * dpr);
    if (canvasEl.width !== pxW || canvasEl.height !== pxH) {
      canvasEl.width = pxW;
      canvasEl.height = pxH;
    }
    const ctx = canvasEl.getContext("2d");
    if (!ctx) return;

    let objects = activeObjects();
    if (draggingObject && draggingObject.moved) {
      const movedObj = draggingObject.current;
      objects = objects.map((o) => (o.id === movedObj.id ? movedObj : o));
    }

    const liveStrokes: BoardStrokeObject[] = [];
    for (const entry of Object.values(remoteLiveStrokes())) {
      liveStrokes.push(entry.stroke);
    }
    if (activeStroke) {
      liveStrokes.push(activeStroke);
    }

    renderBoardCanvas(ctx, {
      width,
      height,
      dpr,
      viewport: viewport(),
      background: background(),
      isDark: props.isDark,
      objects,
      liveStrokes,
      selectedObjectId: selectedObjectId(),
      cursors: Object.values(remoteCursors()),
    });
  }

  function centerOrFitView() {
    if (!stageEl) return;
    const width = Math.max(200, stageEl.clientWidth);
    const height = Math.max(160, stageEl.clientHeight);
    const objs = activeObjects();
    const bounds = computeBoardBounds(objs);
    if (!bounds) {
      setViewport({ x: -width * 0.5, y: -height * 0.5, zoom: 1 });
      return;
    }
    const pad = 72;
    const availW = Math.max(80, width - pad * 2);
    const availH = Math.max(80, height - pad * 2);
    const zoom = Math.max(
      MIN_ZOOM,
      Math.min(1.6, Math.min(availW / bounds.width, availH / bounds.height)),
    );
    const cx = (bounds.minX + bounds.maxX) * 0.5;
    const cy = (bounds.minY + bounds.maxY) * 0.5;
    setViewport({
      x: cx - width / (2 * zoom),
      y: cy - height / (2 * zoom),
      zoom,
    });
  }

  function zoomBy(factor: number, anchorScreenX?: number, anchorScreenY?: number) {
    if (!stageEl) return;
    const vp = viewport();
    const sx = anchorScreenX ?? stageEl.clientWidth * 0.5;
    const sy = anchorScreenY ?? stageEl.clientHeight * 0.5;
    const worldBefore = screenToWorld(vp, sx, sy);
    const nextZoom = Math.max(MIN_ZOOM, Math.min(MAX_ZOOM, vp.zoom * factor));
    setViewport({
      x: worldBefore.x - sx / nextZoom,
      y: worldBefore.y - sy / nextZoom,
      zoom: nextZoom,
    });
  }

  function performUndo() {
    if (!canWrite()) return;
    const stack = undoStack();
    if (stack.length === 0) return;
    const entry = stack[stack.length - 1]!;
    setUndoStack(stack.slice(0, -1));
    setRedoStack((prev) => [...prev, entry]);
    const hlc = nextHlc();
    if (entry.kind === "created") {
      commitDelta({ kind: "delete", objectId: entry.objectId, hlc });
      if (selectedObjectId() === entry.objectId) setSelectedObjectId(null);
    } else if (entry.kind === "deleted") {
      commitDelta({ kind: "restore", objectId: entry.objectId, hlc });
    } else {
      commitDelta({
        kind: "upsert",
        object: entry.before,
        zIndex: entry.zIndex,
        hlc,
      });
    }
  }

  function performRedo() {
    if (!canWrite()) return;
    const stack = redoStack();
    if (stack.length === 0) return;
    const entry = stack[stack.length - 1]!;
    setRedoStack(stack.slice(0, -1));
    setUndoStack((prev) => [...prev, entry]);
    const hlc = nextHlc();
    if (entry.kind === "created") {
      commitDelta({ kind: "restore", objectId: entry.objectId, hlc });
    } else if (entry.kind === "deleted") {
      commitDelta({ kind: "delete", objectId: entry.objectId, hlc });
      if (selectedObjectId() === entry.objectId) setSelectedObjectId(null);
    } else {
      commitDelta({
        kind: "upsert",
        object: entry.after,
        zIndex: entry.zIndex,
        hlc,
      });
    }
  }

  function deleteSelectedObject() {
    const id = selectedObjectId();
    if (!id || !canWrite()) return;
    commitDelta({ kind: "delete", objectId: id, hlc: nextHlc() });
    pushUndo({ kind: "deleted", objectId: id });
    setSelectedObjectId(null);
  }

  function commitInlineText(draft: InlineTextDraft | null) {
    setInlineText(null);
    if (!draft || !canWrite()) return;
    const trimmed = draft.value.trim();
    if (!trimmed) return;
    const obj: BoardTextObject = {
      kind: "text",
      id: generateBoardObjectId("txt"),
      text: trimmed,
      x: Math.round(draft.worldX * 10) / 10,
      y: Math.round(draft.worldY * 10) / 10,
      color: color(),
      fontSize: Math.max(16, Math.round(14 + brushSize() * 1.1)),
      fontStyle: "sans",
    };
    commitDelta({
      kind: "upsert",
      object: obj,
      zIndex: nextZIndex(),
      hlc: nextHlc(),
    });
    pushUndo({ kind: "created", objectId: obj.id });
  }

  function emitPresenceThrottled(worldX: number, worldY: number, force = false) {
    const now = Date.now();
    if (!force && now - lastPresenceAt < 55) return;
    lastPresenceAt = now;
    if (activeStroke) {
      props.adapter.publishPresence({
        kind: "live_stroke",
        stroke: {
          ...activeStroke,
          points: activeStroke.points.slice(-160),
        },
      });
      return;
    }
    props.adapter.publishPresence({
      kind: "cursor",
      x: Math.round(worldX * 10) / 10,
      y: Math.round(worldY * 10) / 10,
      tool: tool(),
      color: authorCursorColor(props.adapter.selfAuthorId),
    });
  }

  function eraseAt(worldX: number, worldY: number) {
    if (!canWrite()) return;
    const hit = hitTestBoardObject(
      activeObjects(),
      worldX,
      worldY,
      Math.max(10, 14 / viewport().zoom),
    );
    if (!hit || erasedThisGesture.has(hit.id)) return;
    erasedThisGesture.add(hit.id);
    commitDelta({ kind: "delete", objectId: hit.id, hlc: nextHlc() });
    pushUndo({ kind: "deleted", objectId: hit.id });
    if (selectedObjectId() === hit.id) setSelectedObjectId(null);
  }

  function getStageCoords(e: { clientX: number; clientY: number }) {
    const rect = stageEl!.getBoundingClientRect();
    return { x: e.clientX - rect.left, y: e.clientY - rect.top };
  }

  function isBrushTool(t: BoardToolKind): t is BoardBrushKind {
    return (
      t === "pen" ||
      t === "marker" ||
      t === "highlighter" ||
      t === "calligraphy"
    );
  }

  function handlePointerDown(e: PointerEvent) {
    if (!stageEl || !canvasEl) return;
    if (stickerMenuOpen()) setStickerMenuOpen(false);

    if (e.pointerType === "touch") {
      activeTouches.set(e.pointerId, { x: e.clientX, y: e.clientY });
      if (activeTouches.size === 2) {
        activeStroke = null;
        draggingPan = null;
        draggingObject = null;
        erasingPointerId = null;
        const pts = Array.from(activeTouches.values());
        const rect = stageEl.getBoundingClientRect();
        const dist = Math.hypot(pts[0]!.x - pts[1]!.x, pts[0]!.y - pts[1]!.y);
        pinchStart = {
          dist: Math.max(10, dist),
          midX: (pts[0]!.x + pts[1]!.x) * 0.5 - rect.left,
          midY: (pts[0]!.y + pts[1]!.y) * 0.5 - rect.top,
          viewport: viewport(),
        };
        return;
      }
    }

    const activeDraft = inlineText();
    if (activeDraft) {
      commitInlineText(activeDraft);
    }

    const pos = getStageCoords(e);
    const world = screenToWorld(viewport(), pos.x, pos.y);
    const activeTool = tool();

    // Middle-click, Space+drag, or pan tool -> pan infinite canvas
    if (e.button === 1 || spacePressed() || activeTool === "pan" || !canWrite()) {
      canvasEl.setPointerCapture(e.pointerId);
      draggingPan = {
        pointerId: e.pointerId,
        startX: pos.x,
        startY: pos.y,
        originVpX: viewport().x,
        originVpY: viewport().y,
      };
      return;
    }

    if (e.button !== 0) return;

    if (activeTool === "text") {
      // Prevent browser from shifting focus back to canvas after pointerdown!
      e.preventDefault();
      const screenPos = worldToScreen(viewport(), world.x, world.y);
      setSelectedObjectId(null);
      setInlineText({
        worldX: world.x,
        worldY: world.y,
        screenX: screenPos.x,
        screenY: screenPos.y,
        value: "",
      });
      requestAnimationFrame(() => {
        textInputEl?.focus();
      });
      return;
    }

    if (activeTool === "sticker") {
      const obj: BoardObject = {
        kind: "sticker",
        id: generateBoardObjectId("stk"),
        token: selectedSticker(),
        x: Math.round(world.x * 10) / 10,
        y: Math.round(world.y * 10) / 10,
        scale: 1,
        rotation: 0,
      };
      commitDelta({
        kind: "upsert",
        object: obj,
        zIndex: nextZIndex(),
        hlc: nextHlc(),
      });
      pushUndo({ kind: "created", objectId: obj.id });
      return;
    }

    if (activeTool === "eraser") {
      canvasEl.setPointerCapture(e.pointerId);
      erasingPointerId = e.pointerId;
      erasedThisGesture.clear();
      eraseAt(world.x, world.y);
      return;
    }

    if (activeTool === "select") {
      const hit = hitTestBoardObject(
        activeObjects(),
        world.x,
        world.y,
        Math.max(8, 12 / viewport().zoom),
      );
      if (hit) {
        setSelectedObjectId(hit.id);
        const rec = boardState().objects[hit.id];
        canvasEl.setPointerCapture(e.pointerId);
        draggingObject = {
          pointerId: e.pointerId,
          objectId: hit.id,
          zIndex: rec?.zIndex ?? nextZIndex(),
          original: hit,
          current: hit,
          startWorldX: world.x,
          startWorldY: world.y,
          moved: false,
        };
      } else {
        setSelectedObjectId(null);
      }
      return;
    }

    if (isBrushTool(activeTool)) {
      canvasEl.setPointerCapture(e.pointerId);
      setSelectedObjectId(null);
      const pressure = e.pressure > 0 && e.pressure <= 1 ? e.pressure : 0.5;
      activeStroke = {
        kind: "stroke",
        id: generateBoardObjectId("str"),
        brush: activeTool,
        color: color(),
        size: brushSize(),
        opacity: activeTool === "highlighter" ? 0.34 : 1,
        points: [[world.x, world.y, pressure]],
      };
      scheduleRender();
      emitPresenceThrottled(world.x, world.y, true);
    }
  }

  function handlePointerMove(e: PointerEvent) {
    if (!stageEl) return;

    if (e.pointerType === "touch" && activeTouches.has(e.pointerId)) {
      activeTouches.set(e.pointerId, { x: e.clientX, y: e.clientY });
      if (activeTouches.size === 2 && pinchStart) {
        const pts = Array.from(activeTouches.values());
        const rect = stageEl.getBoundingClientRect();
        const dist = Math.hypot(pts[0]!.x - pts[1]!.x, pts[0]!.y - pts[1]!.y);
        const midX = (pts[0]!.x + pts[1]!.x) * 0.5 - rect.left;
        const midY = (pts[0]!.y + pts[1]!.y) * 0.5 - rect.top;
        const scale = Math.max(0.25, Math.min(4, dist / pinchStart.dist));
        const nextZoom = Math.max(
          MIN_ZOOM,
          Math.min(MAX_ZOOM, pinchStart.viewport.zoom * scale),
        );
        const worldMid = screenToWorld(
          pinchStart.viewport,
          pinchStart.midX,
          pinchStart.midY,
        );
        setViewport({
          x: worldMid.x - midX / nextZoom,
          y: worldMid.y - midY / nextZoom,
          zoom: nextZoom,
        });
        return;
      }
    }

    const pos = getStageCoords(e);
    const vp = viewport();
    const world = screenToWorld(vp, pos.x, pos.y);

    if (draggingPan && draggingPan.pointerId === e.pointerId) {
      const dx = (pos.x - draggingPan.startX) / vp.zoom;
      const dy = (pos.y - draggingPan.startY) / vp.zoom;
      setViewport({
        x: draggingPan.originVpX - dx,
        y: draggingPan.originVpY - dy,
        zoom: vp.zoom,
      });
      return;
    }

    if (erasingPointerId === e.pointerId) {
      eraseAt(world.x, world.y);
      emitPresenceThrottled(world.x, world.y);
      return;
    }

    if (draggingObject && draggingObject.pointerId === e.pointerId) {
      const dx = world.x - draggingObject.startWorldX;
      const dy = world.y - draggingObject.startWorldY;
      if (Math.hypot(dx, dy) > 1.5 / vp.zoom) {
        draggingObject.moved = true;
        draggingObject.current = translateBoardObject(
          draggingObject.original,
          dx,
          dy,
        );
        scheduleRender();
      }
      return;
    }

    if (activeStroke) {
      const prev = activeStroke.points[activeStroke.points.length - 1]!;
      const minStep = Math.max(0.75, 1.5 / vp.zoom);
      if (Math.hypot(world.x - prev[0], world.y - prev[1]) >= minStep) {
        const pressure = e.pressure > 0 && e.pressure <= 1 ? e.pressure : 0.5;
        activeStroke.points.push([world.x, world.y, pressure]);
        scheduleRender();
        emitPresenceThrottled(world.x, world.y);
      }
      return;
    }

    emitPresenceThrottled(world.x, world.y);
  }

  function handlePointerUp(e: PointerEvent) {
    if (e.pointerType === "touch") {
      activeTouches.delete(e.pointerId);
      if (activeTouches.size < 2) {
        pinchStart = null;
      }
    }

    if (draggingPan && draggingPan.pointerId === e.pointerId) {
      draggingPan = null;
      return;
    }

    if (erasingPointerId === e.pointerId) {
      erasingPointerId = null;
      erasedThisGesture.clear();
      return;
    }

    if (draggingObject && draggingObject.pointerId === e.pointerId) {
      const finished = draggingObject;
      draggingObject = null;
      if (finished.moved) {
        commitDelta({
          kind: "upsert",
          object: finished.current,
          zIndex: finished.zIndex,
          hlc: nextHlc(),
        });
        pushUndo({
          kind: "updated",
          before: finished.original,
          after: finished.current,
          zIndex: finished.zIndex,
        });
      }
      scheduleRender();
      return;
    }

    if (activeStroke) {
      const finished = activeStroke;
      activeStroke = null;
      const simplified: BoardPoint[] = simplifyStrokePoints(
        finished.points,
        Math.max(0.6, 1.1 / viewport().zoom),
      );
      const finalStroke: BoardStrokeObject = {
        ...finished,
        points: simplified,
      };
      commitDelta({
        kind: "upsert",
        object: finalStroke,
        zIndex: nextZIndex(),
        hlc: nextHlc(),
      });
      pushUndo({ kind: "created", objectId: finalStroke.id });
      scheduleRender();
    }
  }

  function handleWheel(e: WheelEvent) {
    e.preventDefault();
    if (!stageEl) return;
    const pos = getStageCoords(e);
    if (e.ctrlKey || e.metaKey || Math.abs(e.deltaY) >= 40) {
      const factor = Math.exp(-e.deltaY * 0.0016);
      zoomBy(factor, pos.x, pos.y);
    } else {
      const vp = viewport();
      setViewport({
        x: vp.x + e.deltaX / vp.zoom,
        y: vp.y + e.deltaY / vp.zoom,
        zoom: vp.zoom,
      });
    }
  }

  async function handleExportPng() {
    if (!props.onExportPng) return;
    const objs = activeObjects();
    const bounds = computeBoardBounds(objs);
    const pad = 48;
    const outW = bounds ? Math.min(2400, Math.max(640, Math.ceil(bounds.width + pad * 2))) : 960;
    const outH = bounds ? Math.min(1800, Math.max(480, Math.ceil(bounds.height + pad * 2))) : 640;
    const offscreen = document.createElement("canvas");
    offscreen.width = outW * 2;
    offscreen.height = outH * 2;
    const ctx = offscreen.getContext("2d");
    if (!ctx) return;

    const exportVp: BoardViewport = bounds
      ? {
          x: (bounds.minX + bounds.maxX) * 0.5 - outW * 0.5,
          y: (bounds.minY + bounds.maxY) * 0.5 - outH * 0.5,
          zoom: 1,
        }
      : { x: -outW * 0.5, y: -outH * 0.5, zoom: 1 };

    renderBoardCanvas(ctx, {
      width: outW,
      height: outH,
      dpr: 2,
      viewport: exportVp,
      background: background(),
      isDark: props.isDark,
      objects: objs,
    });

    const blob = await new Promise<Blob | null>((resolve) =>
      offscreen.toBlob((b) => resolve(b), "image/png"),
    );
    if (!blob) return;
    const bytes = new Uint8Array(await blob.arrayBuffer());
    const cleanSlug = (props.title || "board")
      .trim()
      .toLowerCase()
      .replace(/[^a-z0-9_-]+/g, "-")
      .replace(/^-+|-+$/g, "")
      .slice(0, 40) || "board";
    await props.onExportPng(bytes, `${cleanSlug}.png`);
  }

  onMount(() => {
    const offState = props.adapter.subscribeState((next) => {
      setBoardState(next);
    });
    const offPresence = props.adapter.subscribePresence((ev) => {
      const now = Date.now();
      const packet = ev.packet;
      if (packet.kind === "leave") {
        setRemoteCursors((prev) => {
          if (!(ev.authorId in prev)) return prev;
          const copy = { ...prev };
          delete copy[ev.authorId];
          return copy;
        });
        setRemoteLiveStrokes((prev) => {
          if (!(ev.authorId in prev)) return prev;
          const copy = { ...prev };
          delete copy[ev.authorId];
          return copy;
        });
      } else if (packet.kind === "cursor") {
        const { x, y, color: cursorColor } = packet;
        setRemoteCursors((prev) => ({
          ...prev,
          [ev.authorId]: {
            authorId: ev.authorId,
            x,
            y,
            color: cursorColor || authorCursorColor(ev.authorId),
            ts: now,
          },
        }));
      } else if (packet.kind === "live_stroke") {
        const { stroke } = packet;
        setRemoteLiveStrokes((prev) => ({
          ...prev,
          [ev.authorId]: { stroke, ts: now },
        }));
      }
    });

    const offError = props.adapter.subscribeError?.((err) => {
      if (!err) {
        setSyncError(null);
      } else {
        setSyncError(
          err.message || labels().saveError || DEFAULT_BOARD_LABELS.saveError || "Save failed",
        );
      }
    });

    if (stageEl && typeof ResizeObserver !== "undefined") {
      ro = new ResizeObserver(() => scheduleRender());
      ro.observe(stageEl);
    }

    requestAnimationFrame(() => {
      centerOrFitView();
      scheduleRender();
    });

    pruneTimer = setInterval(() => {
      const now = Date.now();
      setRemoteCursors((prev) => {
        let changed = false;
        const next: Record<string, RemoteCursorView & { ts: number }> = {};
        for (const [k, v] of Object.entries(prev)) {
          if (now - v.ts < 5000) next[k] = v;
          else changed = true;
        }
        return changed ? next : prev;
      });
      setRemoteLiveStrokes((prev) => {
        let changed = false;
        const next: Record<string, { stroke: BoardStrokeObject; ts: number }> = {};
        for (const [k, v] of Object.entries(prev)) {
          if (now - v.ts < 2500) next[k] = v;
          else changed = true;
        }
        return changed ? next : prev;
      });
    }, 1200);

    const onKeyDown = (e: KeyboardEvent) => {
      if (inlineText()) return;
      if (e.code === "Space" && !e.repeat) {
        setSpacePressed(true);
      }
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "z") {
        e.preventDefault();
        if (e.shiftKey) performRedo();
        else performUndo();
        return;
      }
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "y") {
        e.preventDefault();
        performRedo();
        return;
      }
      if (
        (e.key === "Delete" || e.key === "Backspace") &&
        selectedObjectId()
      ) {
        e.preventDefault();
        deleteSelectedObject();
      }
    };

    const onKeyUp = (e: KeyboardEvent) => {
      if (e.code === "Space") {
        setSpacePressed(false);
      }
    };

    document.addEventListener("keydown", onKeyDown);
    document.addEventListener("keyup", onKeyUp);

    onCleanup(() => {
      if (rafId) cancelAnimationFrame(rafId);
      if (pruneTimer) clearInterval(pruneTimer);
      ro?.disconnect();
      document.removeEventListener("keydown", onKeyDown);
      document.removeEventListener("keyup", onKeyUp);
      offState();
      offPresence();
      offError?.();
    });
  });

  createEffect(() => {
    void boardState();
    void viewport();
    void background();
    void props.isDark;
    void selectedObjectId();
    void remoteCursors();
    void remoteLiveStrokes();
    scheduleRender();
  });

  const displayTitle = () => (props.title || "").trim() || labels().defaultTitle;

  const cursorClass = () => {
    if (spacePressed() || tool() === "pan") return "cursor-grab";
    if (tool() === "text") return "cursor-text";
    if (tool() === "select") return "cursor-default";
    return "cursor-crosshair";
  };

  function cycleBackground() {
    setBackground((cur) =>
      cur === "dot" ? "grid" : cur === "grid" ? "plain" : "dot",
    );
  }

  return (
    <div class="ns-board-surface" data-testid="board-surface">
      <Show when={props.showTopBar !== false}>
        <header class="ns-board-topbar">
          <div class="ns-board-topbar-left">
            <span class="ns-board-topbar-title" data-testid="board-modal-title">
              {displayTitle()}
            </span>
            <span class="ns-board-topbar-pill" data-testid="board-modal-count">
              {labels().objectsCount(activeObjects().length)}
            </span>
            <Show when={livePeerCount() > 0}>
              <span class="ns-board-live-pill">
                <span class="ns-board-live-dot" aria-hidden="true" />
                <span>{labels().collaboratorsCount(livePeerCount())}</span>
              </span>
            </Show>
            <Show when={!canWrite()}>
              <span class="ns-board-topbar-pill warn">{labels().readOnly}</span>
            </Show>
            <Show when={syncError()}>
              {(msg) => (
                <span
                  role="alert"
                  data-testid="board-sync-error"
                  class="ns-board-topbar-pill warn"
                  title={msg()}
                >
                  {labels().saveError ?? DEFAULT_BOARD_LABELS.saveError}
                </span>
              )}
            </Show>
          </div>

          <div class="ns-board-topbar-right">
            <button
              type="button"
              class="ns-board-icon-btn"
              data-testid="board-undo-btn"
              title={labels().undo}
              aria-label={labels().undo}
              disabled={!canWrite() || undoStack().length === 0}
              onClick={performUndo}
            >
              <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                <path d="M3 7v6h6" />
                <path d="M21 17a9 9 0 0 0-9-9 9 9 0 0 0-6 2.3L3 13" />
              </svg>
            </button>
            <button
              type="button"
              class="ns-board-icon-btn"
              data-testid="board-redo-btn"
              title={labels().redo}
              aria-label={labels().redo}
              disabled={!canWrite() || redoStack().length === 0}
              onClick={performRedo}
            >
              <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                <path d="M21 7v6h-6" />
                <path d="M3 17a9 9 0 0 1 9-9 9 9 0 0 1 6 2.3L21 13" />
              </svg>
            </button>
            <span class="ns-board-divider" aria-hidden="true" />
            <button
              type="button"
              class="ns-board-icon-btn"
              data-testid="board-bg-btn"
              title={labels().backgroundLabel}
              aria-label={labels().backgroundLabel}
              onClick={cycleBackground}
            >
              <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                <rect x="3" y="3" width="7" height="7" rx="1" />
                <rect x="14" y="3" width="7" height="7" rx="1" />
                <rect x="14" y="14" width="7" height="7" rx="1" />
                <rect x="3" y="14" width="7" height="7" rx="1" />
              </svg>
            </button>
            <button
              type="button"
              class="ns-board-icon-btn"
              data-testid="board-zoom-out-btn"
              title={labels().zoomOut}
              aria-label={labels().zoomOut}
              onClick={() => zoomBy(0.8)}
            >
              <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round">
                <line x1="5" y1="12" x2="19" y2="12" />
              </svg>
            </button>
            <button
              type="button"
              class="ns-board-zoom-readout"
              data-testid="board-fit-btn"
              title={labels().fitView}
              aria-label={labels().fitView}
              onClick={centerOrFitView}
            >
              {Math.round(viewport().zoom * 100)}%
            </button>
            <button
              type="button"
              class="ns-board-icon-btn"
              data-testid="board-zoom-in-btn"
              title={labels().zoomIn}
              aria-label={labels().zoomIn}
              onClick={() => zoomBy(1.25)}
            >
              <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round">
                <line x1="12" y1="5" x2="12" y2="19" />
                <line x1="5" y1="12" x2="19" y2="12" />
              </svg>
            </button>
            <Show when={props.onExportPng}>
              <button
                type="button"
                class="ns-board-icon-btn"
                data-testid="board-export-btn"
                title={labels().exportPng}
                aria-label={labels().exportPng}
                onClick={() => {
                  handleExportPng().catch(() => {});
                }}
              >
                <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                  <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4" />
                  <polyline points="7 10 12 15 17 10" />
                  <line x1="12" y1="15" x2="12" y2="3" />
                </svg>
              </button>
            </Show>
            <Show when={props.onClose}>
              <button
                type="button"
                class="ns-board-icon-btn close-btn"
                data-testid="board-close-btn"
                title={labels().close}
                aria-label={labels().close}
                onClick={() => props.onClose?.()}
              >
                <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round">
                  <line x1="18" y1="6" x2="6" y2="18" />
                  <line x1="6" y1="6" x2="18" y2="18" />
                </svg>
              </button>
            </Show>
          </div>
        </header>
      </Show>

      <div class={`ns-board-stage ${cursorClass()}`} ref={stageEl}>
        <canvas
          class="ns-board-canvas"
          ref={canvasEl}
          data-testid="board-canvas"
          onPointerDown={handlePointerDown}
          onPointerMove={handlePointerMove}
          onPointerUp={handlePointerUp}
          onPointerCancel={handlePointerUp}
          onWheel={handleWheel}
        />

        <Show when={inlineText()}>
          {(draft) => (
            <textarea
              ref={textInputEl}
              class="ns-board-text-overlay"
              data-testid="board-text-input"
              placeholder={labels().textPlaceholder}
              style={{
                left: `${Math.max(12, Math.min((stageEl?.clientWidth ?? 400) - 200, draft().screenX))}px`,
                top: `${Math.max(12, Math.min((stageEl?.clientHeight ?? 300) - 80, draft().screenY))}px`,
                color: color(),
                "font-size": `${Math.max(14, Math.round((14 + brushSize() * 1.1) * viewport().zoom))}px`,
              }}
              value={draft().value}
              onInput={(e) => {
                const val = e.currentTarget.value;
                setInlineText((cur) => (cur ? { ...cur, value: val } : null));
              }}
              onKeyDown={(e) => {
                if (e.key === "Enter" && !e.shiftKey) {
                  e.preventDefault();
                  commitInlineText(inlineText());
                } else if (e.key === "Escape") {
                  e.preventDefault();
                  setInlineText(null);
                }
              }}
              onBlur={() => commitInlineText(inlineText())}
            />
          )}
        </Show>

        <Show when={selectedObjectId() && canWrite()}>
          <div class="ns-board-selection-bar">
            <button
              type="button"
              class="ns-board-delete-btn"
              data-testid="board-delete-selected-btn"
              onClick={deleteSelectedObject}
            >
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                <polyline points="3 6 5 6 21 6" />
                <path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6" />
                <path d="M10 11v6" />
                <path d="M14 11v6" />
              </svg>
              <span>{labels().deleteSelected}</span>
            </button>
          </div>
        </Show>

        <Show when={canWrite()}>
          <div class="ns-board-dock-wrap">
            <Show when={stickerMenuOpen()}>
              <div
                class="ns-board-sticker-popover"
                data-testid="board-sticker-popover"
                role="dialog"
                aria-label={labels().toolSticker}
              >
                <For each={BOARD_STICKERS}>
                  {(token) => {
                    const glyph = stickerDisplayLabel(token);
                    const active = () => {
                      const cur = selectedSticker();
                      return (
                        cur.kind === "unicode" &&
                        token.kind === "unicode" &&
                        cur.value === token.value
                      );
                    };
                    return (
                      <button
                        type="button"
                        class={`ns-board-sticker-cell${active() ? " active" : ""}`}
                        data-testid={`board-sticker-${glyph}`}
                        onClick={() => {
                          setSelectedSticker(token);
                          setTool("sticker");
                          setStickerMenuOpen(false);
                        }}
                      >
                        {glyph}
                      </button>
                    );
                  }}
                </For>
              </div>
            </Show>

            <div class="ns-board-dock" role="toolbar" aria-label={displayTitle()}>
              <div class="ns-board-tool-group">
                <button
                  type="button"
                  class={`ns-board-tool-btn${tool() === "select" ? " active" : ""}`}
                  data-testid="board-tool-select"
                  title={labels().toolSelect}
                  aria-label={labels().toolSelect}
                  aria-pressed={tool() === "select"}
                  onClick={() => setTool("select")}
                >
                  <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                    <path d="M4 4l7 17 2.5-6.5L20 12 4 4z" />
                  </svg>
                </button>
                <button
                  type="button"
                  class={`ns-board-tool-btn${tool() === "pan" ? " active" : ""}`}
                  data-testid="board-tool-pan"
                  title={labels().toolPan}
                  aria-label={labels().toolPan}
                  aria-pressed={tool() === "pan"}
                  onClick={() => setTool("pan")}
                >
                  <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                    <path d="M18 11V6a2 2 0 0 0-4 0v4" />
                    <path d="M14 10V4a2 2 0 0 0-4 0v6" />
                    <path d="M10 10.5V6a2 2 0 0 0-4 0v8" />
                    <path d="M18 8a2 2 0 1 1 4 0v6a8 8 0 0 1-8 8h-2c-2.8 0-4.5-.9-5.9-2.5L3.3 16a2 2 0 0 1 3-2.6L8 15" />
                  </svg>
                </button>
                <span class="ns-board-divider" aria-hidden="true" />
                <button
                  type="button"
                  class={`ns-board-tool-btn${tool() === "pen" ? " active" : ""}`}
                  data-testid="board-tool-pen"
                  title={labels().toolPen}
                  aria-label={labels().toolPen}
                  aria-pressed={tool() === "pen"}
                  onClick={() => setTool("pen")}
                >
                  <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                    <path d="M12 20h9" />
                    <path d="M16.5 3.5a2.12 2.12 0 0 1 3 3L7 19l-4 1 1-4Z" />
                  </svg>
                </button>
                <button
                  type="button"
                  class={`ns-board-tool-btn${tool() === "marker" ? " active" : ""}`}
                  data-testid="board-tool-marker"
                  title={labels().toolMarker}
                  aria-label={labels().toolMarker}
                  aria-pressed={tool() === "marker"}
                  onClick={() => setTool("marker")}
                >
                  <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round">
                    <path d="M14 4l6 6-9 9-6-6 9-9z" />
                    <path d="M5 19l-2 2 4-1" />
                  </svg>
                </button>
                <button
                  type="button"
                  class={`ns-board-tool-btn${tool() === "highlighter" ? " active" : ""}`}
                  data-testid="board-tool-highlighter"
                  title={labels().toolHighlighter}
                  aria-label={labels().toolHighlighter}
                  aria-pressed={tool() === "highlighter"}
                  onClick={() => setTool("highlighter")}
                >
                  <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                    <path d="m9 11-6 6v3h9l3-3" />
                    <path d="m22 12-4.6 4.6a2 2 0 0 1-2.8 0l-5.2-5.2a2 2 0 0 1 0-2.8L14 4" />
                  </svg>
                </button>
                <button
                  type="button"
                  class={`ns-board-tool-btn${tool() === "calligraphy" ? " active" : ""}`}
                  data-testid="board-tool-calligraphy"
                  title={labels().toolCalligraphy}
                  aria-label={labels().toolCalligraphy}
                  aria-pressed={tool() === "calligraphy"}
                  onClick={() => setTool("calligraphy")}
                >
                  <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                    <path d="M20.24 12.24a6 6 0 0 0-8.49-8.49L5 10.5V19h8.5z" />
                    <line x1="16" y1="8" x2="2" y2="22" />
                    <line x1="17.5" y1="15" x2="9" y2="15" />
                  </svg>
                </button>
                <button
                  type="button"
                  class={`ns-board-tool-btn${tool() === "eraser" ? " active" : ""}`}
                  data-testid="board-tool-eraser"
                  title={labels().toolEraser}
                  aria-label={labels().toolEraser}
                  aria-pressed={tool() === "eraser"}
                  onClick={() => setTool("eraser")}
                >
                  <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                    <path d="m7 21-4.3-4.3c-1-1-1-2.5 0-3.4l9.6-9.6c1-1 2.5-1 3.4 0l5.6 5.6c1 1 1 2.5 0 3.4L13 21" />
                    <path d="M22 21H7" />
                    <path d="m5 11 9 9" />
                  </svg>
                </button>
                <span class="ns-board-divider" aria-hidden="true" />
                <button
                  type="button"
                  class={`ns-board-tool-btn${tool() === "text" ? " active" : ""}`}
                  data-testid="board-tool-text"
                  title={labels().toolText}
                  aria-label={labels().toolText}
                  aria-pressed={tool() === "text"}
                  onClick={() => setTool("text")}
                >
                  <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round">
                    <polyline points="4 7 4 4 20 4 20 7" />
                    <line x1="9" y1="20" x2="15" y2="20" />
                    <line x1="12" y1="4" x2="12" y2="20" />
                  </svg>
                </button>
                <button
                  type="button"
                  class={`ns-board-tool-btn${tool() === "sticker" ? " active" : ""}`}
                  data-testid="board-tool-sticker"
                  title={labels().toolSticker}
                  aria-label={labels().toolSticker}
                  aria-pressed={tool() === "sticker"}
                  onClick={() => {
                    if (tool() === "sticker") {
                      setStickerMenuOpen((v) => !v);
                    } else {
                      setTool("sticker");
                      setStickerMenuOpen(true);
                    }
                  }}
                >
                  <span class="ns-board-sticker-icon">
                    {stickerDisplayLabel(selectedSticker())}
                  </span>
                </button>
              </div>

              <span class="ns-board-divider" aria-hidden="true" />

              <div class="ns-board-palette" role="group" aria-label={labels().colorLabel}>
                <For each={BOARD_PALETTE}>
                  {(swatch) => (
                    <button
                      type="button"
                      class={`ns-board-swatch${color() === swatch ? " active" : ""}`}
                      style={{ background: swatch }}
                      title={swatch}
                      aria-label={swatch}
                      aria-pressed={color() === swatch}
                      onClick={() => setColor(swatch)}
                    />
                  )}
                </For>
              </div>

              <span class="ns-board-divider" aria-hidden="true" />

              <div class="ns-board-sizes" role="group" aria-label={labels().sizeLabel}>
                <For each={BOARD_SIZE_PRESETS}>
                  {(sz, i) => (
                    <button
                      type="button"
                      class={`ns-board-size-btn${brushSize() === sz ? " active" : ""}`}
                      data-testid={`board-size-${i()}`}
                      title={`${labels().sizeLabel} ${sz}`}
                      aria-label={`${labels().sizeLabel} ${sz}`}
                      aria-pressed={brushSize() === sz}
                      onClick={() => setBrushSize(sz)}
                    >
                      <span
                        class="ns-board-size-dot"
                        style={{
                          width: `${Math.min(14, Math.max(4, sz * 0.85))}px`,
                          height: `${Math.min(14, Math.max(4, sz * 0.85))}px`,
                        }}
                      />
                    </button>
                  )}
                </For>
              </div>
            </div>
          </div>
        </Show>
      </div>
    </div>
  );
}
