import { Show, createEffect, createSignal, onCleanup } from "solid-js";
import {
  DEFAULT_BOARD_LABELS,
  type BoardLabels,
  type BoardSyncAdapter,
} from "../core/adapter.ts";
import {
  authorCursorColor,
  boardCrdtCodec,
  computeBoardBounds,
  getActiveBoardObjects,
  type BoardBackground,
  type BoardCrdtState,
  type BoardStrokeObject,
} from "../core/model.ts";
import {
  renderBoardCanvas,
  type BoardViewport,
  type RemoteCursorView,
} from "../core/renderer.ts";

export interface BoardPreviewCardProps {
  createAdapter: () => BoardSyncAdapter;
  title?: string;
  background: BoardBackground;
  isDark: boolean;
  labels?: Partial<BoardLabels>;
  refreshKey?: number;
  onOpen: () => void;
  testId?: string;
}

export function BoardPreviewCard(props: BoardPreviewCardProps) {
  const [boardState, setBoardState] = createSignal<BoardCrdtState>(
    boardCrdtCodec.createInitialState(),
  );
  const [remoteLiveStrokes, setRemoteLiveStrokes] = createSignal<
    Record<string, { stroke: BoardStrokeObject; ts: number }>
  >({});
  const [remoteCursors, setRemoteCursors] = createSignal<
    Record<string, RemoteCursorView & { ts: number }>
  >({});
  const [visible, setVisible] = createSignal(false);

  let canvasWrapEl: HTMLDivElement | undefined;
  let canvasEl: HTMLCanvasElement | undefined;
  let activeAdapter: BoardSyncAdapter | null = null;
  let io: IntersectionObserver | null = null;
  let ro: ResizeObserver | null = null;
  let pruneTimer: ReturnType<typeof setInterval> | null = null;
  let rafId = 0;

  function schedulePreviewDraw() {
    if (rafId) return;
    rafId = requestAnimationFrame(() => {
      rafId = 0;
      drawPreview();
    });
  }

  const labels = (): BoardLabels => ({
    ...DEFAULT_BOARD_LABELS,
    ...props.labels,
  });

  const activeObjects = () => getActiveBoardObjects(boardState());

  const livePeerCount = () => {
    const authors = new Set<string>();
    for (const k of Object.keys(remoteCursors())) authors.add(k);
    for (const k of Object.keys(remoteLiveStrokes())) authors.add(k);
    return authors.size;
  };

  function drawPreview() {
    if (!canvasEl || !canvasWrapEl) return;
    const width = Math.max(120, Math.floor(canvasWrapEl.clientWidth));
    const height = Math.max(96, Math.floor(canvasWrapEl.clientHeight));
    const dpr = Math.min(2, window.devicePixelRatio || 1);
    const pxW = Math.round(width * dpr);
    const pxH = Math.round(height * dpr);
    if (canvasEl.width !== pxW || canvasEl.height !== pxH) {
      canvasEl.width = pxW;
      canvasEl.height = pxH;
    }
    const ctx = canvasEl.getContext("2d");
    if (!ctx) return;

    const objects = activeObjects();
    const liveStrokes = Object.values(remoteLiveStrokes()).map((e) => e.stroke);
    const allForBounds = [...objects, ...liveStrokes];
    const bounds = computeBoardBounds(allForBounds);

    let viewport: BoardViewport;
    if (bounds) {
      const pad = 28;
      const availW = Math.max(40, width - pad * 2);
      const availH = Math.max(40, height - pad * 2);
      const zoom = Math.max(
        0.15,
        Math.min(1.5, Math.min(availW / bounds.width, availH / bounds.height)),
      );
      const cx = (bounds.minX + bounds.maxX) * 0.5;
      const cy = (bounds.minY + bounds.maxY) * 0.5;
      viewport = {
        x: cx - width / (2 * zoom),
        y: cy - height / (2 * zoom),
        zoom,
      };
    } else {
      viewport = { x: -width * 0.5, y: -height * 0.5, zoom: 1 };
    }

    renderBoardCanvas(ctx, {
      width,
      height,
      dpr,
      viewport,
      background: props.background,
      isDark: props.isDark,
      objects,
      liveStrokes,
      cursors: Object.values(remoteCursors()),
    });
  }

  function attachCardRef(el: HTMLDivElement) {
    if (typeof IntersectionObserver !== "undefined") {
      io?.disconnect();
      io = new IntersectionObserver(
        (entries) => {
          const latest = entries[entries.length - 1];
          if (!latest) return;
          setVisible(latest.isIntersecting);
        },
        { rootMargin: "160px" },
      );
      io.observe(el);
    } else {
      setVisible(true);
    }
  }

  function attachCanvasWrapRef(el: HTMLDivElement) {
    canvasWrapEl = el;
    if (typeof ResizeObserver !== "undefined") {
      ro?.disconnect();
      ro = new ResizeObserver(() => {
        if (visible()) schedulePreviewDraw();
      });
      ro.observe(el);
    }
    schedulePreviewDraw();
  }

  createEffect(() => {
    if (!visible()) return;
    const adapter = props.createAdapter();
    activeAdapter = adapter;
    setBoardState(adapter.getState());

    const offState = adapter.subscribeState((next) => {
      setBoardState(next);
    });
    const offPresence = adapter.subscribePresence((ev) => {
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
        const { x, y, color } = packet;
        setRemoteCursors((prev) => ({
          ...prev,
          [ev.authorId]: {
            authorId: ev.authorId,
            x,
            y,
            color: color || authorCursorColor(ev.authorId),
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
          if (now - v.ts < 3000) next[k] = v;
          else changed = true;
        }
        return changed ? next : prev;
      });
    }, 1500);

    onCleanup(() => {
      if (pruneTimer) {
        clearInterval(pruneTimer);
        pruneTimer = null;
      }
      offState();
      offPresence();
      adapter.dispose();
      if (activeAdapter === adapter) {
        activeAdapter = null;
      }
      setRemoteCursors({});
      setRemoteLiveStrokes({});
    });
  });

  createEffect(() => {
    const key = props.refreshKey;
    if (key !== undefined && key > 0 && activeAdapter) {
      activeAdapter.refresh().catch(() => {});
    }
  });

  createEffect(() => {
    void boardState();
    void remoteLiveStrokes();
    void remoteCursors();
    void props.background;
    void props.isDark;
    if (!visible()) return;
    schedulePreviewDraw();
  });

  onCleanup(() => {
    if (rafId) {
      cancelAnimationFrame(rafId);
      rafId = 0;
    }
    io?.disconnect();
    io = null;
    ro?.disconnect();
    ro = null;
  });

  const displayTitle = () => (props.title || "").trim() || labels().defaultTitle;

  return (
    <div
      class="ns-board-card"
      ref={attachCardRef}
      data-testid={props.testId ?? "board-preview-card"}
    >
      <div class="ns-board-card-head">
        <div class="ns-board-card-title-wrap">
          <span class="ns-board-card-badge" aria-hidden="true">
            <svg
              width="13"
              height="13"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              stroke-width="2.1"
              stroke-linecap="round"
              stroke-linejoin="round"
            >
              <path d="M12 19l7-7 3 3-7 7-3-3z" />
              <path d="M18 13l-1.5-7.5L2 2l3.5 14.5L13 18l5-5z" />
              <path d="M2 2l7.586 7.586" />
              <circle cx="11" cy="11" r="2" />
            </svg>
          </span>
          <span class="ns-board-card-title" data-testid="board-card-title">
            {displayTitle()}
          </span>
        </div>
        <div class="ns-board-card-meta">
          <Show when={livePeerCount() > 0}>
            <span class="ns-board-live-pill">
              <span class="ns-board-live-dot" aria-hidden="true" />
              <span>{labels().collaboratorsCount(livePeerCount())}</span>
            </span>
          </Show>
          <span class="ns-board-count-tag" data-testid="board-card-count">
            {labels().objectsCount(activeObjects().length)}
          </span>
        </div>
      </div>

      <button
        type="button"
        class="ns-board-card-stage-btn"
        data-testid="board-card-open-btn"
        aria-label={labels().open}
        title={labels().open}
        onClick={() => props.onOpen()}
      >
        <div class="ns-board-card-canvas-wrap" ref={attachCanvasWrapRef}>
          <canvas class="ns-board-card-canvas" ref={canvasEl} />
          <Show when={activeObjects().length === 0 && livePeerCount() === 0}>
            <div class="ns-board-card-empty-hint">{labels().emptyHint}</div>
          </Show>
        </div>
        <div class="ns-board-card-footer">
          <span class="ns-board-card-open-cta">
            <svg
              width="13"
              height="13"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              stroke-width="2.2"
              stroke-linecap="round"
              stroke-linejoin="round"
              aria-hidden="true"
            >
              <path d="M15 3h6v6" />
              <path d="M9 21H3v-6" />
              <path d="M21 3l-7 7" />
              <path d="M3 21l7-7" />
            </svg>
            <span>{labels().open}</span>
          </span>
        </div>
      </button>
    </div>
  );
}
