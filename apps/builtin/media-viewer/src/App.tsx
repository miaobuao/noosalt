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
  ChevronLeftIcon,
  ChevronRightIcon,
  ContrastIcon,
  DownloadIcon,
  EmptyState,
  FileTypeIcon,
  FilmIcon,
  FlipHorizontalIcon,
  FolderIcon,
  ImageIcon,
  InfoIcon,
  Maximize2Icon,
  MoveHorizontalIcon,
  MusicIcon,
  NsButton,
  RotateCcwIcon,
  RotateCwIcon,
  Volume2Icon,
  VolumeXIcon,
  ZoomInIcon,
  ZoomOutIcon,
} from "@spacekernel/ui";
import {
  MAX_VIEWER_IMAGE_BYTES,
  StreamingMediaError,
  attachStreamingMedia,
  computeImageHistogramFromBlob,
  extractMotionPhotoVideo,
  formatMediaBytes,
  getFileFormatLabel,
  nextBackdropMode,
  parseExifFromBytes,
  probeNaturalSize,
  resolveMediaSpec,
  suggestMotionVideoFileName,
  toBlobBuffer,
  type BackdropMode,
  type ExifMetadata,
  type ImageHistogram,
  type StreamingMediaSession,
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
      streamSeq: number;
      path: string;
      mime: string;
    }
  | {
      kind: "audio";
      streamSeq: number;
      path: string;
      mime: string;
    }
  | { kind: "too-large"; sizeBytes: number }
  | { kind: "stream-unsupported"; sizeBytes: number }
  | { kind: "unsupported" }
  | { kind: "error"; message: string };

const IMAGE_READ_CHUNK_SIZE = 1024 * 1024;

function parentDirOf(fsPath: string): string | null {
  const clean = String(fsPath || "").replace(/\/+$/, "");
  const idx = clean.lastIndexOf("/");
  if (idx <= 0) return null;
  return clean.slice(0, idx);
}

function formatShortDuration(sec?: number): string {
  if (typeof sec !== "number" || !Number.isFinite(sec) || sec <= 0) return "";
  const total = Math.floor(sec);
  const hrs = Math.floor(total / 3600);
  const mins = Math.floor((total % 3600) / 60);
  const secs = total % 60;
  if (hrs > 0) {
    return `${hrs}:${String(mins).padStart(2, "0")}:${String(secs).padStart(2, "0")}`;
  }
  return `${mins}:${String(secs).padStart(2, "0")}`;
}

async function readImageBytes(
  path: string,
  maxBytes: number,
  signal: AbortSignal,
): Promise<{ bytes: Uint8Array; totalSize: number }> {
  const handleId = await spacekernel.fs.open(path, { signal });
  try {
    const chunks: Uint8Array[] = [];
    let offset = 0;
    let totalSize = 0;
    while (!signal.aborted) {
      const chunk = await spacekernel.fs.readRange(handleId, offset, IMAGE_READ_CHUNK_SIZE, {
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
    spacekernel.fs.close(handleId).catch(() => {});
  }
}

export function App() {
  const locale = useLocale();
  const dict = createMemo(() => getMediaViewerDict(locale()));

  const [sdkReady, setSdkReady] = createSignal(false);
  const [target, setTarget] = createSignal<OpenTarget | null>(null);
  const [gallery, setGallery] = createSignal<OpenTarget[]>([]);
  const [galleryIndex, setGalleryIndex] = createSignal(0);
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
  const [mediaMeta, setMediaMeta] = createSignal<{
    width?: number;
    height?: number;
    durationSec?: number;
  }>({});
  const [streamSizeBytes, setStreamSizeBytes] = createSignal(0);
  const [streamAttaching, setStreamAttaching] = createSignal(false);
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
  let activeStreamSession: StreamingMediaSession | null = null;
  let activeBytes: Uint8Array | null = null;
  let activeMotionBytes: Uint8Array | null = null;
  let loadAbort: AbortController | null = null;
  let loadSeq = 0;
  let boundStreamSeq = 0;

  function revokeActiveMedia() {
    liveCtrl.stop();
    if (activeStreamSession) {
      activeStreamSession.dispose();
      activeStreamSession = null;
    }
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

  async function renderTransformedImageBytes(
    objectUrl: string,
    mime: string,
    deg: number,
    flipped: boolean,
  ): Promise<Uint8Array | null> {
    if (mime !== "image/png" && mime !== "image/jpeg" && mime !== "image/webp") {
      return null;
    }
    const img = await new Promise<HTMLImageElement>((resolve, reject) => {
      const el = new Image();
      el.onload = () => resolve(el);
      el.onerror = () => reject(new Error("image decode failed"));
      el.src = objectUrl;
    });
    const w = img.naturalWidth;
    const h = img.naturalHeight;
    if (w <= 0 || h <= 0) return null;
    const swap = deg === 90 || deg === 270;
    const canvas = document.createElement("canvas");
    canvas.width = swap ? h : w;
    canvas.height = swap ? w : h;
    const ctx = canvas.getContext("2d");
    if (!ctx) return null;
    ctx.translate(canvas.width / 2, canvas.height / 2);
    if (deg !== 0) {
      ctx.rotate((deg * Math.PI) / 180);
    }
    if (flipped) {
      ctx.scale(-1, 1);
    }
    ctx.drawImage(img, -w / 2, -h / 2);
    const blob = await new Promise<Blob | null>((resolve) =>
      canvas.toBlob(resolve, mime, mime === "image/png" ? undefined : 0.92),
    );
    if (!blob) return null;
    return new Uint8Array(await blob.arrayBuffer());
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
      const curState = state();
      let outBytes: Uint8Array | null = activeBytes;
      if (
        curState.kind === "image" &&
        activeObjectUrl &&
        (rotationDeg() !== 0 || flipX())
      ) {
        const transformed = await renderTransformedImageBytes(
          activeObjectUrl,
          curState.mime,
          rotationDeg(),
          flipX(),
        ).catch(() => null);
        if (transformed) {
          outBytes = transformed;
        }
      }
      if (outBytes) {
        await spacekernel.fs.writeBytes(dst.path, outBytes);
      } else {
        await spacekernel.fs.copyStream(t.path, dst.path);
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
      await spacekernel.fs.writeBytes(dst.path, activeMotionBytes);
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
    } catch (err) {
      if (!isSpaceKernelError(err, "Cancelled")) {
        setSaveError(localizeError(err, locale(), dict().saveFailed));
      }
    } finally {
      setWallpaperBusy(false);
    }
  }

  async function discoverSiblingGallery(
    nextTarget: OpenTarget,
    seq: number,
    signal: AbortSignal,
  ): Promise<void> {
    const parent = parentDirOf(nextTarget.path);
    if (!parent) return;
    try {
      const entries = await spacekernel.fs.readdir(parent, { signal });
      if (seq !== loadSeq || signal.aborted) return;
      const siblings: OpenTarget[] = entries
        .filter((e) => e.kind === "File" && resolveMediaSpec(e.name).kind !== "unsupported")
        .sort((a, b) => a.name.localeCompare(b.name, undefined, { numeric: true, sensitivity: "base" }))
        .map((e) => {
          const fullPath = `${parent}/${e.name}`;
          const spec = resolveMediaSpec(e.name);
          const displayParent = parentDirOf(nextTarget.displayPath || nextTarget.path);
          return {
            handleId: nextTarget.handleId,
            path: fullPath,
            displayPath: displayParent ? `${displayParent}/${e.name}` : fullPath,
            name: e.name,
            mime: spec.mime,
            action: nextTarget.action,
            writable: nextTarget.writable,
          };
        });
      const idx = siblings.findIndex((item) => item.path === nextTarget.path);
      if (siblings.length > 1 && idx >= 0) {
        setGallery(siblings);
        setGalleryIndex(idx);
      }
    } catch {
      // Single-file /open/<handle> targets have no readable parent directory; stay in single mode.
    }
  }

  function stepGallery(delta: -1 | 1): void {
    const list = gallery();
    if (list.length <= 1) return;
    const nextIdx = (galleryIndex() + delta + list.length) % list.length;
    const nextItem = list[nextIdx];
    if (!nextItem) return;
    setGalleryIndex(nextIdx);
    void loadTarget(nextItem, { preserveGallery: true });
  }

  async function openViaPicker(kind: "file" | "directory" = "file"): Promise<void> {
    setSaveError(null);
    try {
      const picked = await spacekernel.portal.pick({
        intent: "open",
        kind,
        multiple: kind === "file",
      });
      if (kind === "directory") {
        const dir = picked[0];
        if (!dir?.path) return;
        const entries = await spacekernel.fs.readdir(dir.path);
        const mediaItems: OpenTarget[] = entries
          .filter((e) => e.kind === "File" && resolveMediaSpec(e.name).kind !== "unsupported")
          .sort((a, b) =>
            a.name.localeCompare(b.name, undefined, { numeric: true, sensitivity: "base" }),
          )
          .map((e) => {
            const fullPath = `${dir.path.replace(/\/+$/, "")}/${e.name}`;
            const spec = resolveMediaSpec(e.name);
            return {
              handleId: dir.handleId ?? "",
              path: fullPath,
              displayPath: `${dir.displayName || dir.path}/${e.name}`,
              name: e.name,
              mime: spec.mime,
              action: "view",
              writable: dir.writable,
            };
          });
        if (mediaItems.length === 0) {
          setSaveError(dict().unsupported);
          return;
        }
        setGallery(mediaItems);
        setGalleryIndex(0);
        void loadTarget(mediaItems[0]!, { preserveGallery: true });
        return;
      }
      const valid: OpenTarget[] = [];
      for (const item of picked) {
        if (!item?.path) continue;
        const name = item.displayName || item.path.split("/").pop() || "media";
        const spec = resolveMediaSpec(name);
        if (spec.kind === "unsupported") continue;
        valid.push({
          handleId: item.handleId ?? "",
          path: item.path,
          displayPath: item.displayName || item.path,
          name,
          mime: spec.mime,
          action: "view",
          writable: item.writable,
        });
      }
      if (valid.length === 0) {
        setSaveError(dict().unsupported);
        return;
      }
      if (valid.length > 1) {
        setGallery(valid);
        setGalleryIndex(0);
        void loadTarget(valid[0]!, { preserveGallery: true });
      } else {
        setGallery([]);
        setGalleryIndex(0);
        void loadTarget(valid[0]!);
      }
    } catch (err) {
      if (!isSpaceKernelError(err, "Cancelled")) {
        setSaveError(localizeError(err, locale(), dict().loadFailed));
      }
    }
  }

  function bindStreamingElement(
    el: HTMLMediaElement,
    streamSeq: number,
    path: string,
    mime: string,
  ): void {
    if (streamSeq !== loadSeq || streamSeq === boundStreamSeq) return;
    const ac = loadAbort;
    if (!ac || ac.signal.aborted) return;
    boundStreamSeq = streamSeq;

    void attachStreamingMedia({
      fs: spacekernel.fs,
      path,
      mime,
      mediaEl: el,
      signal: ac.signal,
      onError: (err) => {
        if (streamSeq !== loadSeq || ac.signal.aborted) return;
        setStreamAttaching(false);
        setState({
          kind: "error",
          message: localizeError(err, locale(), dict().loadFailed),
        });
      },
    })
      .then((session) => {
        if (streamSeq !== loadSeq || ac.signal.aborted) {
          session.dispose();
          return;
        }
        activeStreamSession = session;
        activeBytes = session.bytes ?? null;
        if (session.width || session.height || session.durationSec) {
          setMediaMeta((prev) => ({
            width: session.width ?? prev.width,
            height: session.height ?? prev.height,
            durationSec: session.durationSec ?? prev.durationSec,
          }));
        }
        setStreamSizeBytes(session.totalSize);
        setStreamAttaching(false);
      })
      .catch((err) => {
        if (streamSeq !== loadSeq || ac.signal.aborted) return;
        setStreamAttaching(false);
        if (err instanceof StreamingMediaError && err.code === "STREAM_UNSUPPORTED") {
          setState({ kind: "stream-unsupported", sizeBytes: err.totalSize });
          return;
        }
        setState({
          kind: "error",
          message: localizeError(err, locale(), dict().loadFailed),
        });
      });
  }

  async function loadTarget(
    nextTarget: OpenTarget,
    options?: { preserveGallery?: boolean },
  ) {
    loadAbort?.abort();
    const ac = new AbortController();
    loadAbort = ac;
    const seq = ++loadSeq;

    if (!options?.preserveGallery) {
      const existingIdx = gallery().findIndex((item) => item.path === nextTarget.path);
      if (existingIdx >= 0) {
        setGalleryIndex(existingIdx);
      } else {
        setGallery([]);
        setGalleryIndex(0);
      }
    }

    setTarget(nextTarget);
    setRotationDeg(0);
    setFlipX(false);
    setHistogram(null);
    setHistogramLoading(false);
    setMediaMeta({});
    setStreamSizeBytes(0);
    setStreamAttaching(false);
    setSaveError(null);
    revokeActiveMedia();

    const spec = resolveMediaSpec(nextTarget.name, nextTarget.mime);
    if (spec.kind === "unsupported") {
      setState({ kind: "unsupported" });
      return;
    }

    if (!options?.preserveGallery && gallery().length <= 1) {
      void discoverSiblingGallery(nextTarget, seq, ac.signal);
    }

    if (spec.kind === "video" || spec.kind === "audio") {
      setStreamAttaching(true);
      setState({
        kind: spec.kind,
        streamSeq: seq,
        path: nextTarget.path,
        mime: spec.mime,
      });
      return;
    }

    setState({ kind: "loading" });

    try {
      const { bytes, totalSize } = await readImageBytes(
        nextTarget.path,
        MAX_VIEWER_IMAGE_BYTES,
        ac.signal,
      );
      if (seq !== loadSeq || ac.signal.aborted) return;

      const blob = new Blob([toBlobBuffer(bytes)], { type: spec.mime });
      const url = URL.createObjectURL(blob);
      activeObjectUrl = url;
      activeBytes = bytes;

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
      if (e.ctrlKey || e.metaKey) return;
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
      if (e.altKey) {
        if (
          (s.kind === "video" || s.kind === "audio") &&
          (e.key === "ArrowLeft" || e.key === "ArrowRight") &&
          gallery().length > 1
        ) {
          e.preventDefault();
          stepGallery(e.key === "ArrowLeft" ? -1 : 1);
        }
        return;
      }
      if (s.kind === "video" || s.kind === "audio") {
        const mediaEl = document.querySelector<HTMLMediaElement>(
          ".mv-stage video, .mv-stage audio",
        );
        if (e.key === " " && targetEl?.tagName !== "BUTTON") {
          if (mediaEl && targetEl !== mediaEl) {
            e.preventDefault();
            if (mediaEl.paused) {
              void mediaEl.play().catch(() => {});
            } else {
              mediaEl.pause();
            }
          }
          return;
        }
        if (e.key === "ArrowLeft" || e.key === "ArrowRight") {
          if (mediaEl && targetEl !== mediaEl) {
            e.preventDefault();
            const delta = e.key === "ArrowLeft" ? -5 : 5;
            const dur = Number.isFinite(mediaEl.duration) ? mediaEl.duration : Infinity;
            mediaEl.currentTime = Math.max(0, Math.min(dur, mediaEl.currentTime + delta));
          }
          return;
        }
      } else if (
        (e.key === "ArrowLeft" || e.key === "ArrowRight") &&
        gallery().length > 1
      ) {
        e.preventDefault();
        stepGallery(e.key === "ArrowLeft" ? -1 : 1);
        return;
      }
      if (
        (e.key === "i" || e.key === "I") &&
        (s.kind === "image" || s.kind === "video" || s.kind === "audio")
      ) {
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
      const vm = mediaMeta();
      const parts: string[] = [];
      if (vm.width && vm.height) parts.push(`${vm.width} × ${vm.height}`);
      if (vm.durationSec) parts.push(formatShortDuration(vm.durationSec));
      const sz = streamSizeBytes();
      if (sz > 0) parts.push(formatMediaBytes(sz));
      return parts.filter(Boolean).join(" · ");
    }
    if (s.kind === "audio") {
      const am = mediaMeta();
      const parts: string[] = [];
      const fmt = target() ? getFileFormatLabel(target()!.name) : "";
      if (fmt) parts.push(fmt);
      if (am.durationSec) parts.push(formatShortDuration(am.durationSec));
      const sz = streamSizeBytes();
      if (sz > 0) parts.push(formatMediaBytes(sz));
      return parts.filter(Boolean).join(" · ");
    }
    if ((s.kind === "too-large" || s.kind === "stream-unsupported") && s.sizeBytes > 0) {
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
      const vm = mediaMeta();
      return {
        kind: "video" as const,
        fileName: t.name,
        filePath: t.displayPath || t.path,
        mime: s.mime,
        sizeBytes: streamSizeBytes(),
        width: vm.width,
        height: vm.height,
        durationSec: vm.durationSec,
        exif: null,
      };
    }
    if (s.kind === "audio") {
      const am = mediaMeta();
      return {
        kind: "audio" as const,
        fileName: t.name,
        filePath: t.displayPath || t.path,
        mime: s.mime,
        sizeBytes: streamSizeBytes(),
        durationSec: am.durationSec,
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
          <Show when={gallery().length > 1}>
            <div class="mv-group mv-gallery-group" data-testid="mv-gallery-nav">
              <button
                type="button"
                class="mv-btn"
                title={dict().prevMedia}
                aria-label={dict().prevMedia}
                data-testid="mv-gallery-prev"
                onClick={() => stepGallery(-1)}
              >
                <ChevronLeftIcon size={15} />
              </button>
              <span class="mv-gallery-counter" data-testid="mv-gallery-counter">
                {galleryIndex() + 1} / {gallery().length}
              </span>
              <button
                type="button"
                class="mv-btn"
                title={dict().nextMedia}
                aria-label={dict().nextMedia}
                data-testid="mv-gallery-next"
                onClick={() => stepGallery(1)}
              >
                <ChevronRightIcon size={15} />
              </button>
            </div>
          </Show>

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
                class="mv-btn mv-fit-window-btn"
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
                class={`mv-btn mv-flip-btn${flipX() ? " active" : ""}`}
                title={dict().flipHorizontal}
                aria-label={dict().flipHorizontal}
                data-testid="mv-flip"
                onClick={toggleFlip}
              >
                <FlipHorizontalIcon size={14} />
              </button>
              <button
                type="button"
                class={`mv-btn mv-backdrop-btn${backdrop() !== "auto" ? " active" : ""}`}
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
                title={dict().openMedia}
                aria-label={dict().openMedia}
                data-testid="mv-open-file-btn"
                onClick={() => {
                  openViaPicker("file").catch(() => {});
                }}
              >
                <ImageIcon size={14} />
              </button>
              <button
                type="button"
                class="mv-btn"
                title={dict().openFolder}
                aria-label={dict().openFolder}
                data-testid="mv-open-folder-btn"
                onClick={() => {
                  openViaPicker("directory").catch(() => {});
                }}
              >
                <FolderIcon size={14} />
              </button>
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
                  actions={
                    <div class="mv-empty-actions">
                      <NsButton
                        variant="primary"
                        size="sm"
                        data-testid="mv-open-empty"
                        onClick={() => {
                          openViaPicker("file").catch(() => {});
                        }}
                      >
                        <ImageIcon size={14} />
                        <span>{dict().openMedia}</span>
                      </NsButton>
                      <NsButton
                        variant="outlined"
                        size="sm"
                        data-testid="mv-open-folder-empty"
                        onClick={() => {
                          openViaPicker("directory").catch(() => {});
                        }}
                      >
                        <FolderIcon size={14} />
                        <span>{dict().openFolder}</span>
                      </NsButton>
                    </div>
                  }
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
              const videoState = s;
              return (
                <div class="mv-video-wrap">
                  <Show when={streamAttaching()}>
                    <div class="mv-stream-pill" data-testid="mv-stream-loading">
                      <div class="mv-spinner mv-spinner-sm" />
                      <span>{dict().loading}</span>
                    </div>
                  </Show>
                  <Show when={videoState.streamSeq} keyed>
                    {(seq) => (
                      <video
                        class="mv-video"
                        data-testid="mv-video"
                        controls
                        playsinline
                        ref={(el) =>
                          bindStreamingElement(el, seq, videoState.path, videoState.mime)
                        }
                        onLoadedMetadata={(e) => {
                          const el = e.currentTarget;
                          setMediaMeta((prev) => ({
                            width: el.videoWidth || prev.width,
                            height: el.videoHeight || prev.height,
                            durationSec: Number.isFinite(el.duration)
                              ? el.duration
                              : prev.durationSec,
                          }));
                        }}
                      />
                    )}
                  </Show>
                </div>
              );
            }
            if (s.kind === "audio") {
              const audioState = s;
              const t = target();
              const fmt = t ? getFileFormatLabel(t.name) : "";
              return (
                <div class="mv-audio-card" data-testid="mv-audio-card">
                  <div class="mv-audio-emblem" aria-hidden="true">
                    <MusicIcon size={32} strokeWidth={1.7} />
                  </div>
                  <div class="mv-audio-heading">
                    <div class="mv-audio-title" title={t?.name ?? ""}>
                      {t?.name ?? ""}
                    </div>
                    <div class="mv-audio-submeta">
                      <Show when={fmt}>
                        <span class="mv-audio-badge">{fmt}</span>
                      </Show>
                      <Show when={mediaMeta().durationSec}>
                        <span>{formatShortDuration(mediaMeta().durationSec)}</span>
                      </Show>
                      <Show when={streamSizeBytes() > 0}>
                        <span>{formatMediaBytes(streamSizeBytes())}</span>
                      </Show>
                    </div>
                  </div>
                  <Show when={audioState.streamSeq} keyed>
                    {(seq) => (
                      <audio
                        class="mv-audio"
                        data-testid="mv-audio"
                        controls
                        ref={(el) =>
                          bindStreamingElement(el, seq, audioState.path, audioState.mime)
                        }
                        onLoadedMetadata={(e) => {
                          const el = e.currentTarget;
                          setMediaMeta((prev) => ({
                            ...prev,
                            durationSec: Number.isFinite(el.duration)
                              ? el.duration
                              : prev.durationSec,
                          }));
                        }}
                      />
                    )}
                  </Show>
                </div>
              );
            }
            if (s.kind === "stream-unsupported") {
              return (
                <div class="mv-state-box" data-testid="mv-stream-unsupported">
                  <Show when={target()}>
                    {(t) => <FileTypeIcon name={t().name} isDir={false} size={56} />}
                  </Show>
                  <div class="mv-state-copy">{dict().streamUnsupported}</div>
                  <NsButton
                    variant="outlined"
                    size="sm"
                    onClick={() => {
                      saveCurrentFile().catch(() => {});
                    }}
                  >
                    <DownloadIcon size={14} />
                    <span>{dict().saveAs}</span>
                  </NsButton>
                </div>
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

          <Show when={gallery().length > 1}>
            <button
              type="button"
              class="mv-stage-nav mv-stage-nav-prev"
              title={dict().prevMedia}
              aria-label={dict().prevMedia}
              data-testid="mv-stage-prev"
              onClick={() => stepGallery(-1)}
            >
              <ChevronLeftIcon size={20} />
            </button>
            <button
              type="button"
              class="mv-stage-nav mv-stage-nav-next"
              title={dict().nextMedia}
              aria-label={dict().nextMedia}
              data-testid="mv-stage-next"
              onClick={() => stepGallery(1)}
            >
              <ChevronRightIcon size={20} />
            </button>
          </Show>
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
