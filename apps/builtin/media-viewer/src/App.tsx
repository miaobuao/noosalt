import { Show, createEffect, createMemo, createSignal, onCleanup, onMount } from "solid-js";
import {
  SLOT_WORKBENCH_BACKDROP,
  isSpaceKernelError,
  localizeError,
  setHostBackdropViaService,
  spacekernel,
  type OpenTarget,
} from "@spacekernel/sdk";
import { useLocale } from "@spacekernel/sdk-solid";
import {
  CheckIcon,
  ContrastIcon,
  DownloadIcon,
  EmptyState,
  FileTypeIcon,
  FilmIcon,
  FlipHorizontalIcon,
  ImageIcon,
  InfoIcon,
  Maximize2Icon,
  MoveHorizontalIcon,
  RotateCcwIcon,
  RotateCwIcon,
  Volume2Icon,
  VolumeXIcon,
  ZoomInIcon,
  ZoomOutIcon,
} from "@spacekernel/ui";
import {
  MAX_VIEWER_IMAGE_BYTES,
  MAX_VIEWER_VIDEO_BYTES,
  computeImageHistogramFromBlob,
  extractMotionPhotoVideo,
  formatMediaBytes,
  nextBackdropMode,
  parseExifFromBytes,
  probeNaturalSize,
  resolveMediaSpec,
  suggestMotionVideoFileName,
  toBlobBuffer,
  type BackdropMode,
  type ExifMetadata,
  type ImageHistogram,
} from "@spacekernel/media-viewer";
import {
  EmbeddedMediaStage,
  LivePhotoGlyph,
  createLivePhotoController,
  type EmbeddedMediaStageController,
} from "@spacekernel/media-viewer/solid";
import { MediaInspector } from "./MediaInspector";
import { getMediaViewerDict } from "./locales";

type ViewerState =
  | { kind: "empty" }
  | { kind: "loading" }
  | {
      kind: "image";
      url: string;
      mime: string;
      motionVideoUrl?: string;
      motionVideoSizeBytes?: number;
      width: number;
      height: number;
      sizeBytes: number;
      exif: ExifMetadata | null;
    }
  | {
      kind: "video";
      url: string;
      mime: string;
      sizeBytes: number;
    }
  | { kind: "too-large"; sizeBytes: number }
  | { kind: "unsupported" }
  | { kind: "error"; message: string };

const READ_CHUNK_SIZE = 1024 * 1024;

async function readTargetBytes(
  path: string,
  maxBytes: number,
  signal: AbortSignal,
): Promise<{ bytes: Uint8Array; totalSize: number }> {
  const handleId = await spacekernel.vfs.open(path, { signal });
  try {
    const chunks: Uint8Array[] = [];
    let offset = 0;
    let totalSize = 0;
    while (!signal.aborted) {
      const chunk = await spacekernel.vfs.readRange(handleId, offset, READ_CHUNK_SIZE, {
        signal,
      });
      totalSize = chunk.totalSize || offset + chunk.data.byteLength;
      if (chunk.totalSize > maxBytes || offset + chunk.data.byteLength > maxBytes) {
        throw Object.assign(new Error("TOO_LARGE"), { totalSize: chunk.totalSize });
      }
      if (chunk.data.byteLength > 0) {
        chunks.push(new Uint8Array(chunk.data));
        offset += chunk.data.byteLength;
      }
      if (chunk.eof || chunk.data.byteLength === 0) break;
    }
    const merged = new Uint8Array(offset);
    let pos = 0;
    for (const part of chunks) {
      merged.set(part, pos);
      pos += part.byteLength;
    }
    return { bytes: merged, totalSize: totalSize || offset };
  } finally {
    spacekernel.vfs.close(handleId).catch(() => {});
  }
}

export function App() {
  const locale = useLocale();
  const dict = createMemo(() => getMediaViewerDict(locale()));

  const [sdkReady, setSdkReady] = createSignal(false);
  const [target, setTarget] = createSignal<OpenTarget | null>(null);
  const [state, setState] = createSignal<ViewerState>({ kind: "empty" });
  const [zoomPercent, setZoomPercent] = createSignal(100);
  const [isFitMode, setIsFitMode] = createSignal(true);
  const [rotationDeg, setRotationDeg] = createSignal(0);
  const [flipX, setFlipX] = createSignal(false);
  const [backdrop, setBackdrop] = createSignal<BackdropMode>("auto");
  const [inspectorOpen, setInspectorOpen] = createSignal(
    typeof window !== "undefined" ? window.innerWidth >= 1024 : false,
  );
  const [histogram, setHistogram] = createSignal<ImageHistogram | null>(null);
  const [histogramLoading, setHistogramLoading] = createSignal(false);
  const [videoMeta, setVideoMeta] = createSignal<{
    width?: number;
    height?: number;
    durationSec?: number;
  }>({});
  const [wallpaperBusy, setWallpaperBusy] = createSignal(false);
  const [wallpaperApplied, setWallpaperApplied] = createSignal(false);
  const [saveError, setSaveError] = createSignal<string | null>(null);
  let wallpaperAppliedTimer: number | null = null;

  const activeMotionUrl = createMemo(() => {
    const s = state();
    return s.kind === "image" ? (s.motionVideoUrl ?? null) : null;
  });

  const liveCtrl = createLivePhotoController(activeMotionUrl);

  let stageController: EmbeddedMediaStageController | null = null;
  let activeObjectUrl: string | null = null;
  let activeMotionObjectUrl: string | null = null;
  let activeBytes: Uint8Array | null = null;
  let activeMotionBytes: Uint8Array | null = null;
  let loadAbort: AbortController | null = null;
  let loadSeq = 0;

  function revokeActiveMedia() {
    liveCtrl.stop();
    if (activeObjectUrl) {
      URL.revokeObjectURL(activeObjectUrl);
      activeObjectUrl = null;
    }
    if (activeMotionObjectUrl) {
      URL.revokeObjectURL(activeMotionObjectUrl);
      activeMotionObjectUrl = null;
    }
    activeBytes = null;
    activeMotionBytes = null;
  }

  function rotateBy(delta: number) {
    setRotationDeg((cur) => (cur + delta + 360) % 360);
  }

  function toggleFlip() {
    setFlipX((cur) => !cur);
  }

  async function saveCurrentFile() {
    const t = target();
    if (!t) return;
    setSaveError(null);
    try {
      const picked = await spacekernel.portal.pick({
        intent: "save",
        kind: "file",
        suggestedName: t.name,
      });
      const dst = picked[0];
      if (!dst || !dst.path) return;
      if (activeBytes) {
        await spacekernel.vfs.writeBytes(dst.path, activeBytes);
      } else {
        await spacekernel.vfs.copyStream(t.path, dst.path);
      }
    } catch (err) {
      if (!isSpaceKernelError(err, "Cancelled")) {
        setSaveError(localizeError(err, locale(), dict().saveFailed));
      }
    }
  }

  async function exportLiveVideo() {
    const t = target();
    if (!t || !activeMotionBytes) return;
    setSaveError(null);
    try {
      const outName = suggestMotionVideoFileName(t.name);
      const picked = await spacekernel.portal.pick({
        intent: "save",
        kind: "file",
        suggestedName: outName,
      });
      const dst = picked[0];
      if (!dst || !dst.path) return;
      await spacekernel.vfs.writeBytes(dst.path, activeMotionBytes);
    } catch (err) {
      if (!isSpaceKernelError(err, "Cancelled")) {
        setSaveError(localizeError(err, locale(), dict().saveFailed));
      }
    }
  }

  async function setCurrentAsWallpaper() {
    const t = target();
    if (!t || wallpaperBusy()) return;
    setWallpaperBusy(true);
    try {
      const res = await setHostBackdropViaService(
        spacekernel,
        t.path,
        SLOT_WORKBENCH_BACKDROP,
      );
      if (res.status === "applied") {
        setWallpaperApplied(true);
        if (wallpaperAppliedTimer !== null) {
          window.clearTimeout(wallpaperAppliedTimer);
        }
        wallpaperAppliedTimer = window.setTimeout(() => {
          setWallpaperApplied(false);
          wallpaperAppliedTimer = null;
        }, 2000);
      }
    } catch {
      // Host modal handles rejections cleanly.
    } finally {
      setWallpaperBusy(false);
    }
  }

  async function loadTarget(nextTarget: OpenTarget) {
    loadAbort?.abort();
    const ac = new AbortController();
    loadAbort = ac;
    const seq = ++loadSeq;

    setTarget(nextTarget);
    setRotationDeg(0);
    setFlipX(false);
    setHistogram(null);
    setHistogramLoading(false);
    setVideoMeta({});
    setState({ kind: "loading" });
    revokeActiveMedia();

    const spec = resolveMediaSpec(nextTarget.name, nextTarget.mime);
    if (spec.kind === "unsupported") {
      setState({ kind: "unsupported" });
      return;
    }
    const maxBytes =
      spec.kind === "image" ? MAX_VIEWER_IMAGE_BYTES : MAX_VIEWER_VIDEO_BYTES;

    try {
      const { bytes, totalSize } = await readTargetBytes(
        nextTarget.path,
        maxBytes,
        ac.signal,
      );
      if (seq !== loadSeq || ac.signal.aborted) return;

      const blob = new Blob([toBlobBuffer(bytes)], { type: spec.mime });
      const url = URL.createObjectURL(blob);
      activeObjectUrl = url;
      activeBytes = bytes;

      if (spec.kind === "video") {
        setState({ kind: "video", url, mime: spec.mime, sizeBytes: totalSize });
        return;
      }

      const exif = parseExifFromBytes(bytes);
      const extractedMotion = extractMotionPhotoVideo(bytes);
      let motionVideoUrl: string | undefined;
      let motionVideoSizeBytes: number | undefined;
      if (extractedMotion) {
        const videoBytes = new Uint8Array(extractedMotion.videoBytes.byteLength);
        videoBytes.set(extractedMotion.videoBytes);
        activeMotionBytes = videoBytes;
        motionVideoSizeBytes = videoBytes.byteLength;
        motionVideoUrl = URL.createObjectURL(
          new Blob([videoBytes.buffer], { type: extractedMotion.mime }),
        );
        activeMotionObjectUrl = motionVideoUrl;
      }

      const dims = await probeNaturalSize(url);
      if (seq !== loadSeq || ac.signal.aborted) {
        URL.revokeObjectURL(url);
        if (motionVideoUrl) URL.revokeObjectURL(motionVideoUrl);
        return;
      }

      setState({
        kind: "image",
        url,
        mime: spec.mime,
        motionVideoUrl,
        motionVideoSizeBytes,
        width: dims?.width ?? 1200,
        height: dims?.height ?? 900,
        sizeBytes: totalSize,
        exif,
      });

      // Analyze RGB/Luminance histogram asynchronously so the photo paints immediately
      setHistogramLoading(true);
      void computeImageHistogramFromBlob(blob).then((hist) => {
        if (seq !== loadSeq || ac.signal.aborted) return;
        setHistogram(hist);
        setHistogramLoading(false);
      });
    } catch (err) {
      if (seq !== loadSeq || ac.signal.aborted) return;
      if (err instanceof Error && err.message === "TOO_LARGE") {
        setState({
          kind: "too-large",
          sizeBytes: Number((err as { totalSize?: number }).totalSize || 0),
        });
        return;
      }
      setState({
        kind: "error",
        message: localizeError(err, locale(), dict().loadFailed),
      });
    }
  }

  onMount(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.ctrlKey || e.metaKey || e.altKey) return;
      const targetEl = e.target as HTMLElement | null;
      if (
        targetEl &&
        (targetEl.tagName === "INPUT" ||
          targetEl.tagName === "TEXTAREA" ||
          targetEl.tagName === "SELECT" ||
          targetEl.isContentEditable)
      ) {
        return;
      }
      const s = state();
      if ((e.key === "i" || e.key === "I") && (s.kind === "image" || s.kind === "video")) {
        e.preventDefault();
        setInspectorOpen((v) => !v);
        return;
      }
      if (s.kind !== "image") return;
      if (e.key === "+" || e.key === "=") {
        e.preventDefault();
        stageController?.zoomStep(1.3);
      } else if (e.key === "-" || e.key === "_") {
        e.preventDefault();
        stageController?.zoomStep(1 / 1.3);
      } else if (e.key === "0") {
        e.preventDefault();
        stageController?.zoomToFit();
      } else if (e.key === "1") {
        e.preventDefault();
        stageController?.zoomToActual();
      } else if (e.key === "r" || e.key === "R") {
        e.preventDefault();
        rotateBy(e.shiftKey ? -90 : 90);
      } else if (e.key === "f" || e.key === "F") {
        e.preventDefault();
        toggleFlip();
      } else if (e.key === "b" || e.key === "B") {
        e.preventDefault();
        setBackdrop((cur) => nextBackdropMode(cur));
      } else if ((e.key === "l" || e.key === "L" || e.key === " ") && activeMotionUrl()) {
        e.preventDefault();
        liveCtrl.toggle();
      } else if ((e.key === "m" || e.key === "M") && activeMotionUrl()) {
        e.preventDefault();
        liveCtrl.toggleMute();
      }
    };
    window.addEventListener("keydown", onKeyDown);

    const offTarget = spacekernel.onOpenTarget((next) => {
      if (next && next.path) {
        void loadTarget(next);
      }
    });

    onCleanup(() => {
      window.removeEventListener("keydown", onKeyDown);
      offTarget();
      if (wallpaperAppliedTimer !== null) {
        window.clearTimeout(wallpaperAppliedTimer);
      }
      loadAbort?.abort();
      revokeActiveMedia();
    });

    void spacekernel.ready().then((readyMeta) => {
      setSdkReady(true);
      const initial = readyMeta?.launchTarget;
      if (initial && initial.path) {
        void loadTarget(initial);
      }
    });
  });

  createEffect(() => {
    if (!sdkReady()) return;
    const t = target();
    void spacekernel.window
      .setMeta({
        title: t?.name ?? null,
        dirty: false,
      })
      .catch(() => {});
  });

  const metaLine = createMemo(() => {
    const s = state();
    if (s.kind === "image") {
      const parts = [`${s.width} × ${s.height}`, formatMediaBytes(s.sizeBytes)];
      if (s.motionVideoUrl) parts.push(dict().livePlay);
      return parts.filter(Boolean).join(" · ");
    }
    if (s.kind === "video") {
      const vm = videoMeta();
      const parts: string[] = [];
      if (vm.width && vm.height) parts.push(`${vm.width} × ${vm.height}`);
      parts.push(formatMediaBytes(s.sizeBytes));
      return parts.filter(Boolean).join(" · ");
    }
    if (s.kind === "too-large" && s.sizeBytes > 0) {
      return formatMediaBytes(s.sizeBytes);
    }
    return "";
  });

  const backdropTitle = createMemo(() => {
    const b = backdrop();
    const d = dict();
    const label =
      b === "dark"
        ? d.backdropDark
        : b === "light"
          ? d.backdropLight
          : d.backdropAuto;
    return `${d.backdropCycle} · ${label}`;
  });

  const inspectorMeta = createMemo(() => {
    const t = target();
    const s = state();
    if (!t) return null;
    if (s.kind === "image") {
      return {
        kind: "image" as const,
        fileName: t.name,
        filePath: t.displayPath || t.path,
        mime: s.mime,
        sizeBytes: s.sizeBytes,
        width: s.width,
        height: s.height,
        motionVideoSizeBytes: s.motionVideoSizeBytes,
        exif: s.exif,
      };
    }
    if (s.kind === "video") {
      const vm = videoMeta();
      return {
        kind: "video" as const,
        fileName: t.name,
        filePath: t.displayPath || t.path,
        mime: s.mime,
        sizeBytes: s.sizeBytes,
        width: vm.width,
        height: vm.height,
        durationSec: vm.durationSec,
        exif: null,
      };
    }
    return null;
  });

  return (
    <div class="mv-shell" data-testid="media-viewer-shell">
      <Show when={target()}>
        <header class="mv-bar" data-testid="media-viewer-toolbar">
          <div class="mv-file-info">
            <Show when={metaLine()}>
              <div class="mv-file-meta" data-testid="mv-meta-line">
                {metaLine()}
              </div>
            </Show>
          </div>

          <div class="mv-toolbar">
          <Show when={activeMotionUrl()}>
            <div class="mv-group mv-live-group">
              <button
                type="button"
                class={`mv-btn mv-live-btn${liveCtrl.playing() ? " active" : ""}`}
                title={dict().livePlayHint}
                aria-label={dict().livePlayHint}
                data-testid="mv-live-play"
                onClick={liveCtrl.toggle}
              >
                <LivePhotoGlyph size={15} />
              </button>
              <button
                type="button"
                class="mv-btn"
                title={liveCtrl.muted() ? dict().liveUnmute : dict().liveMute}
                aria-label={liveCtrl.muted() ? dict().liveUnmute : dict().liveMute}
                data-testid="mv-live-mute"
                onClick={liveCtrl.toggleMute}
              >
                <Show when={liveCtrl.muted()} fallback={<Volume2Icon size={14} />}>
                  <VolumeXIcon size={14} />
                </Show>
              </button>
              <button
                type="button"
                class="mv-btn mv-export-live-btn"
                title={dict().liveExportVideo}
                aria-label={dict().liveExportVideo}
                data-testid="mv-export-live"
                onClick={() => {
                  exportLiveVideo().catch(() => {});
                }}
              >
                <FilmIcon size={14} />
              </button>
            </div>
          </Show>

          <Show when={state().kind === "image"}>
            <div class="mv-group mv-zoom-group">
              <button
                type="button"
                class="mv-btn"
                title={dict().zoomOut}
                aria-label={dict().zoomOut}
                data-testid="mv-zoom-out"
                onClick={() => stageController?.zoomStep(1 / 1.3)}
              >
                <ZoomOutIcon size={15} />
              </button>
              <button
                type="button"
                class="mv-btn mv-zoom-readout"
                title={isFitMode() ? dict().actualSize : dict().fitWindow}
                aria-label={isFitMode() ? dict().actualSize : dict().fitWindow}
                data-testid="mv-zoom-readout"
                onClick={() => stageController?.toggleFitOrActual()}
              >
                {zoomPercent()}%
              </button>
              <button
                type="button"
                class="mv-btn"
                title={dict().zoomIn}
                aria-label={dict().zoomIn}
                data-testid="mv-zoom-in"
                onClick={() => stageController?.zoomStep(1.3)}
              >
                <ZoomInIcon size={15} />
              </button>
            </div>

            <div class="mv-group">
              <button
                type="button"
                class="mv-btn"
                title={dict().fitWindow}
                aria-label={dict().fitWindow}
                data-testid="mv-fit-window"
                onClick={() => stageController?.zoomToFit()}
              >
                <Maximize2Icon size={14} />
              </button>
              <button
                type="button"
                class="mv-btn mv-fit-width-btn"
                title={dict().fitWidth}
                aria-label={dict().fitWidth}
                data-testid="mv-fit-width"
                onClick={() => stageController?.zoomToFitWidth()}
              >
                <MoveHorizontalIcon size={15} />
              </button>
              <button
                type="button"
                class="mv-btn mv-rotate-left-btn"
                title={dict().rotateLeft}
                aria-label={dict().rotateLeft}
                data-testid="mv-rotate-left"
                onClick={() => rotateBy(-90)}
              >
                <RotateCcwIcon size={14} />
              </button>
              <button
                type="button"
                class="mv-btn"
                title={dict().rotateRight}
                aria-label={dict().rotateRight}
                data-testid="mv-rotate-right"
                onClick={() => rotateBy(90)}
              >
                <RotateCwIcon size={14} />
              </button>
              <button
                type="button"
                class={`mv-btn${flipX() ? " active" : ""}`}
                title={dict().flipHorizontal}
                aria-label={dict().flipHorizontal}
                data-testid="mv-flip"
                onClick={toggleFlip}
              >
                <FlipHorizontalIcon size={14} />
              </button>
              <button
                type="button"
                class={`mv-btn${backdrop() !== "auto" ? " active" : ""}`}
                title={backdropTitle()}
                aria-label={backdropTitle()}
                data-testid="mv-backdrop"
                onClick={() => setBackdrop((cur) => nextBackdropMode(cur))}
              >
                <ContrastIcon size={14} />
              </button>
            </div>
          </Show>

          <Show when={target()}>
            <div class="mv-group">
              <Show when={state().kind === "image" || state().kind === "video"}>
                <button
                  type="button"
                  class={`mv-btn${wallpaperApplied() ? " active" : ""}`}
                  title={
                    wallpaperApplied() ? dict().wallpaperApplied : dict().setAsWallpaper
                  }
                  aria-label={dict().setAsWallpaper}
                  disabled={wallpaperBusy()}
                  data-testid="mv-set-wallpaper"
                  onClick={() => {
                    setCurrentAsWallpaper().catch(() => {});
                  }}
                >
                  <Show when={wallpaperApplied()} fallback={<ImageIcon size={14} />}>
                    <CheckIcon size={14} />
                  </Show>
                  <span class="mv-wallpaper-label">
                    {wallpaperApplied() ? dict().wallpaperApplied : dict().setAsWallpaper}
                  </span>
                </button>
              </Show>
              <Show when={inspectorMeta()}>
                <button
                  type="button"
                  class={`mv-btn${inspectorOpen() ? " active" : ""}`}
                  title={dict().inspectorToggle}
                  aria-label={dict().inspectorToggle}
                  aria-pressed={inspectorOpen()}
                  data-testid="mv-info-toggle"
                  onClick={() => setInspectorOpen((v) => !v)}
                >
                  <InfoIcon size={14} />
                </button>
              </Show>
              <button
                type="button"
                class="mv-btn"
                title={dict().saveAs}
                aria-label={dict().saveAs}
                data-testid="mv-save"
                onClick={() => {
                  saveCurrentFile().catch(() => {});
                }}
              >
                <DownloadIcon size={14} />
                <span class="mv-save-label">{dict().saveAs}</span>
              </button>
            </div>
          </Show>
        </div>
        </header>
      </Show>

      <Show when={saveError()}>
        {(msg) => (
          <div
            role="alert"
            class="px-3 py-2 text-xs flex items-center justify-between gap-2 border-b"
            style={{
              background: "var(--ui-error-container)",
              color: "var(--ui-on-error-container)",
              "border-color": "var(--ui-border)",
            }}
          >
            <span>{msg()}</span>
            <button
              type="button"
              class="px-2 py-0.5 rounded text-xs cursor-pointer"
              onClick={() => setSaveError(null)}
            >
              ×
            </button>
          </div>
        )}
      </Show>

      <div class="mv-workspace">
        <main
          class={`mv-stage backdrop-${backdrop()}`}
          data-testid="media-viewer-stage"
        >
          {(() => {
            const s = state();
            if (s.kind === "empty") {
              return (
                <EmptyState
                  icon={<ImageIcon size={36} strokeWidth={1.6} />}
                  title={dict().emptyTitle}
                />
              );
            }
            if (s.kind === "loading") {
              return (
                <div class="mv-state-box">
                  <div class="mv-spinner" />
                  <div>{dict().loading}</div>
                </div>
              );
            }
            if (s.kind === "image") {
              return (
                <EmbeddedMediaStage
                  src={s.url}
                  width={s.width}
                  height={s.height}
                  alt={target()?.name ?? ""}
                  rotationDeg={rotationDeg()}
                  flipX={flipX()}
                  motionVideoUrl={s.motionVideoUrl}
                  playingLive={liveCtrl.playing()}
                  liveMuted={liveCtrl.muted()}
                  liveLabel={dict().livePlayHint}
                  onVideoRef={liveCtrl.bindVideoEl}
                  onToggleLive={liveCtrl.toggle}
                  onStopLive={liveCtrl.stop}
                  onLongPressStart={() => liveCtrl.onLongPressStart(320)}
                  onLongPressEnd={liveCtrl.onLongPressEnd}
                  onZoomChange={(info) => {
                    setZoomPercent(info.zoomPercent);
                    setIsFitMode(info.isFitMode);
                  }}
                  onController={(ctrl) => {
                    stageController = ctrl;
                  }}
                  onError={() => {
                    setState({ kind: "error", message: dict().loadFailed });
                  }}
                />
              );
            }
            if (s.kind === "video") {
              return (
                <video
                  class="mv-video"
                  data-testid="mv-video"
                  src={s.url}
                  controls
                  playsinline
                  onLoadedMetadata={(e) => {
                    const el = e.currentTarget;
                    setVideoMeta({
                      width: el.videoWidth || undefined,
                      height: el.videoHeight || undefined,
                      durationSec: Number.isFinite(el.duration) ? el.duration : undefined,
                    });
                  }}
                />
              );
            }
            if (s.kind === "too-large") {
              return (
                <div class="mv-state-box">
                  <Show when={target()}>
                    {(t) => <FileTypeIcon name={t().name} isDir={false} size={56} />}
                  </Show>
                  <div>{dict().tooLarge}</div>
                </div>
              );
            }
            if (s.kind === "unsupported") {
              return (
                <div class="mv-state-box">
                  <Show when={target()}>
                    {(t) => <FileTypeIcon name={t().name} isDir={false} size={56} />}
                  </Show>
                  <div>{dict().unsupported}</div>
                </div>
              );
            }
            return <div class="mv-state-box">{s.message}</div>;
          })()}
        </main>

        <Show when={inspectorMeta()}>
          {(meta) => (
            <MediaInspector
              open={inspectorOpen()}
              fileName={meta().fileName}
              filePath={meta().filePath}
              mime={meta().mime}
              kind={meta().kind}
              sizeBytes={meta().sizeBytes}
              width={meta().width}
              height={meta().height}
              durationSec={meta().durationSec}
              motionVideoSizeBytes={meta().motionVideoSizeBytes}
              exif={meta().exif}
              histogram={histogram()}
              histogramLoading={histogramLoading()}
              dict={dict()}
              onClose={() => setInspectorOpen(false)}
            />
          )}
        </Show>
      </div>
    </div>
  );
}
