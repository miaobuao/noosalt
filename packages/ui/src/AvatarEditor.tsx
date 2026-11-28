import { Show, createEffect, createMemo, createSignal, onCleanup } from "solid-js";
import {
  AVATAR_MAX_BYTES,
  AVATAR_SAFE_IMAGE_BOUNDS,
  type SafeImageBounds,
  type SafeRasterImage,
} from "@spacekernel/sdk";
import {
  AVATAR_ACCEPT_MIME,
  AVATAR_OUTPUT_SIZE,
  clampAvatarCropPan,
  inspectAvatarInputBytes,
  isAvatarSizeAllowed,
} from "./avatarCodec";
import { NsButton, NsIconButton } from "./Button";
import { cn } from "./cn";
import { NsDialog } from "./Dialog";
import { CameraIcon, TrashIcon, ZoomInIcon, ZoomOutIcon } from "./icons";
import { MemberAvatar } from "./MemberAvatar";
import { NsSlider } from "./Slider";

export interface AvatarEditorLabels {
  change: string;
  remove: string;
  cropTitle: string;
  cropHint: string;
  zoom: string;
  apply: string;
  cancel: string;
  saving: string;
  errorUnsupported: string;
  errorTooLarge: string;
  errorGeneric: string;
}

export interface AvatarEditorProps {
  userHex: string;
  name?: string | null;
  src?: string | null;
  size?: number;
  hasAvatar?: boolean;
  disabled?: boolean;
  busy?: boolean;
  labels: AvatarEditorLabels;
  onPickFiles?: () => Promise<Array<{ name: string; bytes: Uint8Array }>>;
  onSanitizeRaster?: (
    bytes: Uint8Array,
    bounds?: Partial<SafeImageBounds>,
  ) => Promise<SafeRasterImage>;
  onCommit: (bytes: Uint8Array | null) => Promise<void> | void;
  class?: string;
  testId?: string;
}

const CROP_VIEWPORT_PX = 240;
const MIN_ZOOM = 1;
const MAX_ZOOM = 3;

interface CropSession {
  objectUrl: string;
  naturalWidth: number;
  naturalHeight: number;
  imageEl: HTMLImageElement;
}

function classifySanitizeError(err: unknown, labels: AvatarEditorLabels): string {
  const msg = (err instanceof Error ? err.message : String(err)).toLowerCase();
  if (
    msg.includes("byte") ||
    msg.includes("size") ||
    msg.includes("limit") ||
    msg.includes("large") ||
    msg.includes("pixel") ||
    msg.includes("frame") ||
    msg.includes("dimension")
  ) {
    return labels.errorTooLarge;
  }
  if (
    msg.includes("unsupported") ||
    msg.includes("svg") ||
    msg.includes("apng") ||
    msg.includes("format") ||
    msg.includes("malformed")
  ) {
    return labels.errorUnsupported;
  }
  return labels.errorGeneric;
}

function encodeCanvasToAvatarBytes(canvas: HTMLCanvasElement): Promise<Uint8Array | null> {
  const tryEncode = (mime: string, quality?: number): Promise<Uint8Array | null> =>
    new Promise((resolve) => {
      try {
        canvas.toBlob(
          (blob) => {
            if (!blob || blob.size === 0) {
              resolve(null);
              return;
            }
            void blob
              .arrayBuffer()
              .then((ab) => resolve(new Uint8Array(ab)))
              .catch(() => resolve(null));
          },
          mime,
          quality,
        );
      } catch {
        resolve(null);
      }
    });

  return (async () => {
    for (const q of [0.9, 0.8, 0.68]) {
      const webp = await tryEncode("image/webp", q);
      if (webp && webp.byteLength <= AVATAR_MAX_BYTES) return webp;
    }
    const png = await tryEncode("image/png");
    if (png && png.byteLength <= AVATAR_MAX_BYTES) return png;
    const jpeg = await tryEncode("image/jpeg", 0.88);
    if (jpeg && jpeg.byteLength <= AVATAR_MAX_BYTES) return jpeg;
    return null;
  })();
}

export function AvatarEditor(props: AvatarEditorProps) {
  const [working, setWorking] = createSignal(false);
  const [errorMsg, setErrorMsg] = createSignal<string | null>(null);
  const [crop, setCrop] = createSignal<CropSession | null>(null);
  const [zoom, setZoom] = createSignal(1);
  const [pan, setPan] = createSignal({ x: 0, y: 0 });

  let fileInputEl: HTMLInputElement | undefined;
  let dragState: { pointerId: number; startX: number; startY: number; baseX: number; baseY: number } | null =
    null;

  const isBusy = () => Boolean(props.busy) || working();

  function closeCrop() {
    const cur = crop();
    if (cur) {
      try {
        URL.revokeObjectURL(cur.objectUrl);
      } catch {
        // Ignore already-revoked object URLs.
      }
    }
    dragState = null;
    setCrop(null);
    setZoom(1);
    setPan({ x: 0, y: 0 });
  }

  onCleanup(() => {
    closeCrop();
  });

  createEffect(() => {
    const cur = crop();
    if (!cur) return;
    const z = zoom();
    setPan((prev) =>
      clampAvatarCropPan(
        prev.x,
        prev.y,
        cur.naturalWidth,
        cur.naturalHeight,
        CROP_VIEWPORT_PX,
        z,
      ),
    );
  });

  async function commitSanitizedBytes(rawBytes: Uint8Array) {
    setWorking(true);
    setErrorMsg(null);
    try {
      let finalBytes = rawBytes;
      if (props.onSanitizeRaster) {
        const sanitized = await props.onSanitizeRaster(rawBytes, AVATAR_SAFE_IMAGE_BOUNDS);
        finalBytes = sanitized.bytes;
      }
      if (!isAvatarSizeAllowed(finalBytes.byteLength)) {
        setErrorMsg(props.labels.errorTooLarge);
        return;
      }
      await props.onCommit(finalBytes);
      closeCrop();
    } catch (err) {
      setErrorMsg(classifySanitizeError(err, props.labels));
    } finally {
      setWorking(false);
    }
  }

  async function processSelectedBytes(bytes: Uint8Array) {
    setErrorMsg(null);
    const kind = inspectAvatarInputBytes(bytes);
    if (kind === "svg" || kind === "apng" || kind === "unsupported") {
      setErrorMsg(props.labels.errorUnsupported);
      return;
    }

    if (kind === "animated_gif" || kind === "animated_webp") {
      if (!isAvatarSizeAllowed(bytes.byteLength)) {
        setErrorMsg(props.labels.errorTooLarge);
        return;
      }
      await commitSanitizedBytes(bytes);
      return;
    }

    // Static raster image: decode and open 1:1 square crop + zoom dialog.
    const copy = new Uint8Array(bytes.byteLength);
    copy.set(bytes);
    const blob = new Blob([copy.buffer]);
    const url = URL.createObjectURL(blob);
    try {
      const img = await new Promise<HTMLImageElement>((resolve, reject) => {
        const el = new Image();
        el.decoding = "async";
        el.onload = () => resolve(el);
        el.onerror = () => reject(new Error("unsupported raster decode"));
        el.src = url;
      });
      const nw = img.naturalWidth || img.width;
      const nh = img.naturalHeight || img.height;
      if (!nw || !nh) {
        URL.revokeObjectURL(url);
        setErrorMsg(props.labels.errorUnsupported);
        return;
      }
      closeCrop();
      setZoom(1);
      setPan({ x: 0, y: 0 });
      setCrop({
        objectUrl: url,
        naturalWidth: nw,
        naturalHeight: nh,
        imageEl: img,
      });
    } catch {
      URL.revokeObjectURL(url);
      setErrorMsg(props.labels.errorUnsupported);
    }
  }

  async function handleChooseClick() {
    if (props.disabled || isBusy()) return;
    setErrorMsg(null);
    if (props.onPickFiles) {
      try {
        const files = await props.onPickFiles();
        if (!Array.isArray(files) || files.length === 0) return;
        const first = files[0];
        if (!first || !(first.bytes instanceof Uint8Array)) return;
        await processSelectedBytes(first.bytes);
      } catch (err) {
        setErrorMsg(classifySanitizeError(err, props.labels));
      }
      return;
    }
    fileInputEl?.click();
  }

  async function handleFileInputChange(ev: Event) {
    const input = ev.currentTarget as HTMLInputElement;
    const file = input.files?.[0];
    input.value = "";
    if (!file) return;
    try {
      const buf = await file.arrayBuffer();
      await processSelectedBytes(new Uint8Array(buf));
    } catch (err) {
      setErrorMsg(classifySanitizeError(err, props.labels));
    }
  }

  async function handleRemoveClick() {
    if (props.disabled || isBusy()) return;
    setErrorMsg(null);
    setWorking(true);
    try {
      await props.onCommit(null);
    } catch (err) {
      setErrorMsg(classifySanitizeError(err, props.labels));
    } finally {
      setWorking(false);
    }
  }

  async function handleApplyCrop() {
    const cur = crop();
    if (!cur || isBusy()) return;
    const z = zoom();
    const offset = pan();
    const baseScale = Math.max(
      CROP_VIEWPORT_PX / cur.naturalWidth,
      CROP_VIEWPORT_PX / cur.naturalHeight,
    );
    const scale = baseScale * z;
    const drawnW = cur.naturalWidth * scale;
    const drawnH = cur.naturalHeight * scale;
    const drawX = (CROP_VIEWPORT_PX - drawnW) / 2 + offset.x;
    const drawY = (CROP_VIEWPORT_PX - drawnH) / 2 + offset.y;

    const canvas = document.createElement("canvas");
    canvas.width = AVATAR_OUTPUT_SIZE;
    canvas.height = AVATAR_OUTPUT_SIZE;
    const ctx = canvas.getContext("2d");
    if (!ctx) {
      setErrorMsg(props.labels.errorGeneric);
      return;
    }
    const ratio = AVATAR_OUTPUT_SIZE / CROP_VIEWPORT_PX;
    ctx.imageSmoothingEnabled = true;
    ctx.imageSmoothingQuality = "high";
    ctx.clearRect(0, 0, AVATAR_OUTPUT_SIZE, AVATAR_OUTPUT_SIZE);
    ctx.drawImage(
      cur.imageEl,
      drawX * ratio,
      drawY * ratio,
      drawnW * ratio,
      drawnH * ratio,
    );

    const encoded = await encodeCanvasToAvatarBytes(canvas);
    if (!encoded) {
      setErrorMsg(props.labels.errorTooLarge);
      return;
    }
    await commitSanitizedBytes(encoded);
  }

  const previewGeometry = createMemo(() => {
    const cur = crop();
    if (!cur) return { width: 0, height: 0, left: 0, top: 0 };
    const baseScale = Math.max(
      CROP_VIEWPORT_PX / cur.naturalWidth,
      CROP_VIEWPORT_PX / cur.naturalHeight,
    );
    const scale = baseScale * zoom();
    const width = cur.naturalWidth * scale;
    const height = cur.naturalHeight * scale;
    const p = pan();
    return {
      width,
      height,
      left: (CROP_VIEWPORT_PX - width) / 2 + p.x,
      top: (CROP_VIEWPORT_PX - height) / 2 + p.y,
    };
  });

  function stepZoom(delta: number) {
    setZoom((prev) =>
      Math.max(MIN_ZOOM, Math.min(MAX_ZOOM, Math.round((prev + delta) * 20) / 20)),
    );
  }

  const avatarSize = () => props.size ?? 56;
  const showRemove = () => Boolean(props.hasAvatar ?? props.src);

  return (
    <div
      data-testid={props.testId ?? "avatar-editor"}
      class={cn("flex flex-col gap-2", props.class)}
    >
      <div class="flex flex-wrap items-center gap-3.5">
        <button
          type="button"
          data-testid="avatar-editor-preview-btn"
          disabled={props.disabled || isBusy()}
          title={props.labels.change}
          aria-label={props.labels.change}
          onClick={() => void handleChooseClick()}
          class="group relative shrink-0 cursor-pointer rounded-full focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ui-primary disabled:cursor-not-allowed disabled:opacity-60"
        >
          <MemberAvatar
            userHex={props.userHex}
            name={props.name}
            src={props.src}
            size={avatarSize()}
          />
          <span
            aria-hidden="true"
            class="absolute inset-0 flex items-center justify-center rounded-full bg-black/45 text-white opacity-0 transition-opacity duration-140 group-hover:opacity-100 group-focus-visible:opacity-100"
          >
            <CameraIcon size={Math.max(14, Math.round(avatarSize() * 0.32))} />
          </span>
        </button>

        <div class="flex flex-wrap items-center gap-2">
          <NsButton
            size="sm"
            variant="tonal"
            data-testid="avatar-editor-change-btn"
            disabled={props.disabled || isBusy()}
            onClick={() => void handleChooseClick()}
          >
            <CameraIcon size={14} />
            <span>{isBusy() ? props.labels.saving : props.labels.change}</span>
          </NsButton>
          <Show when={showRemove()}>
            <NsButton
              size="sm"
              variant="outlined"
              data-testid="avatar-editor-remove-btn"
              disabled={props.disabled || isBusy()}
              onClick={() => void handleRemoveClick()}
            >
              <TrashIcon size={14} />
              <span>{props.labels.remove}</span>
            </NsButton>
          </Show>
        </div>

        <Show when={!props.onPickFiles}>
          <input
            ref={fileInputEl}
            type="file"
            accept={AVATAR_ACCEPT_MIME}
            class="hidden"
            onChange={(e) => void handleFileInputChange(e)}
          />
        </Show>
      </div>

      <Show when={errorMsg()}>
        {(msg) => (
          <div
            data-testid="avatar-editor-error"
            role="alert"
            class="ns-anim-slide-down rounded-lg bg-ui-error-container px-3 py-2 text-[0.75rem] font-medium text-ui-on-error-container"
          >
            {msg()}
          </div>
        )}
      </Show>

      <NsDialog
        open={crop() !== null}
        onOpenChange={(open) => {
          if (!open && !isBusy()) closeCrop();
        }}
        size="sm"
        title={props.labels.cropTitle}
        description={props.labels.cropHint}
        footer={
          <>
            <NsButton
              variant="text"
              size="sm"
              disabled={isBusy()}
              onClick={() => closeCrop()}
            >
              {props.labels.cancel}
            </NsButton>
            <NsButton
              variant="primary"
              size="sm"
              data-testid="avatar-crop-apply-btn"
              disabled={isBusy()}
              onClick={() => void handleApplyCrop()}
            >
              {isBusy() ? props.labels.saving : props.labels.apply}
            </NsButton>
          </>
        }
      >
        <Show when={crop()}>
          {(session) => (
            <div class="flex flex-col items-center gap-4">
              <div
                data-testid="avatar-crop-stage"
                class="relative touch-none overflow-hidden rounded-2xl border border-ui-border bg-ui-surface-recessed select-none"
                style={{
                  width: `${CROP_VIEWPORT_PX}px`,
                  height: `${CROP_VIEWPORT_PX}px`,
                  cursor: "grab",
                }}
                onPointerDown={(e) => {
                  const el = e.currentTarget;
                  el.setPointerCapture(e.pointerId);
                  const curPan = pan();
                  dragState = {
                    pointerId: e.pointerId,
                    startX: e.clientX,
                    startY: e.clientY,
                    baseX: curPan.x,
                    baseY: curPan.y,
                  };
                }}
                onPointerMove={(e) => {
                  if (!dragState || dragState.pointerId !== e.pointerId) return;
                  const s = crop();
                  if (!s) return;
                  const dx = e.clientX - dragState.startX;
                  const dy = e.clientY - dragState.startY;
                  setPan(
                    clampAvatarCropPan(
                      dragState.baseX + dx,
                      dragState.baseY + dy,
                      s.naturalWidth,
                      s.naturalHeight,
                      CROP_VIEWPORT_PX,
                      zoom(),
                    ),
                  );
                }}
                onPointerUp={(e) => {
                  if (dragState?.pointerId === e.pointerId) {
                    dragState = null;
                  }
                }}
                onPointerCancel={(e) => {
                  if (dragState?.pointerId === e.pointerId) {
                    dragState = null;
                  }
                }}
                onWheel={(e) => {
                  e.preventDefault();
                  stepZoom(e.deltaY < 0 ? 0.1 : -0.1);
                }}
              >
                <img
                  src={session().objectUrl}
                  alt=""
                  draggable={false}
                  class="pointer-events-none absolute max-w-none select-none"
                  style={{
                    width: `${previewGeometry().width}px`,
                    height: `${previewGeometry().height}px`,
                    left: `${previewGeometry().left}px`,
                    top: `${previewGeometry().top}px`,
                  }}
                />
                {/* Circular aperture overlay */}
                <div
                  aria-hidden="true"
                  class="pointer-events-none absolute inset-0 rounded-full ring-2 ring-white/85"
                  style={{
                    "box-shadow": "0 0 0 9999px rgba(0, 0, 0, 0.48)",
                  }}
                />
              </div>

              <div class="flex w-full max-w-[260px] items-center gap-2">
                <NsIconButton
                  size="xs"
                  aria-label={props.labels.zoom}
                  onClick={() => stepZoom(-0.15)}
                >
                  <ZoomOutIcon size={14} />
                </NsIconButton>
                <NsSlider
                  size="sm"
                  data-testid="avatar-crop-zoom-range"
                  aria-label={props.labels.zoom}
                  min={MIN_ZOOM}
                  max={MAX_ZOOM}
                  step={0.05}
                  value={zoom()}
                  class="flex-1"
                  onChange={(next) => setZoom(next)}
                />
                <NsIconButton
                  size="xs"
                  aria-label={props.labels.zoom}
                  onClick={() => stepZoom(0.15)}
                >
                  <ZoomInIcon size={14} />
                </NsIconButton>
              </div>
            </div>
          )}
        </Show>
      </NsDialog>
    </div>
  );
}
