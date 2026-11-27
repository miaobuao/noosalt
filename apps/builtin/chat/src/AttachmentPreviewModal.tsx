import { For, Show, createEffect, createMemo, createSignal, onCleanup } from "solid-js";
import { localizeError } from "@spacekernel/sdk";
import { Dialog, DownloadIcon, FileTypeIcon, NsButton, NsIconButton, XIcon } from "@spacekernel/ui";
import {
  MAX_INLINE_IMAGE_BYTES,
  MAX_INLINE_TEXT_BYTES,
  MAX_INLINE_VIDEO_BYTES,
  extractMotionPhotoVideo,
  formatMediaBytes,
  getFileFormatLabel,
  getImageMimeType,
  getVideoMimeType,
  isImageFileName,
  isKnownTextFileName,
  looksTextualBytes,
  parseImageDimensionsFromBytes,
  toBlobBuffer,
} from "@spacekernel/media-viewer";
import {
  MediaLightbox,
  type LightboxCustomAction,
  type LightboxImageItem,
  type MediaLightboxLabels,
} from "@spacekernel/media-viewer/solid";
import "./attachmentPreview.css";

export interface PreviewAttachmentItem {
  id: string;
  name: string;
  sizeBytes?: number;
  width?: number;
  height?: number;
  senderLabel?: string;
  caption?: string;
  inlineBytes?: Uint8Array;
  src?: string;
  motionVideoUrl?: string;
  loadBytes?: (signal: AbortSignal, maxBytes: number) => Promise<Uint8Array>;
}

export interface PreviewAction {
  id: string;
  label: string;
  variant?: "primary" | "default";
  keepLabelOnMobile?: boolean;
  onClick: (item: PreviewAttachmentItem) => void;
}

export interface AttachmentPreviewLabels extends Partial<MediaLightboxLabels> {
  loadingPreview?: string;
  previewTooLarge?: string;
  previewUnavailable?: string;
}

export interface AttachmentPreviewModalProps {
  target: PreviewAttachmentItem | null;
  galleryItems?: PreviewAttachmentItem[];
  onClose: () => void;
  onDownload?: (item: PreviewAttachmentItem) => void;
  actions?: PreviewAction[];
  labels?: AttachmentPreviewLabels;
  locale?: string;
}

type NonImagePreviewState =
  | { kind: "loading" }
  | { kind: "text"; text: string }
  | { kind: "video"; url: string; mime: string }
  | { kind: "too-large" }
  | { kind: "binary" }
  | { kind: "error"; message: string };

export function AttachmentPreviewModal(props: AttachmentPreviewModalProps) {
  const isImageTarget = createMemo(() => {
    const t = props.target;
    return Boolean(t && isImageFileName(t.name));
  });

  // Build PhotoSwipe gallery list when target is an image.
  const imageGallery = createMemo<{ items: LightboxImageItem[]; initialIndex: number }>(() => {
    const t = props.target;
    if (!t || !isImageFileName(t.name)) {
      return { items: [], initialIndex: 0 };
    }
    const sourceList =
      props.galleryItems && props.galleryItems.length > 0
        ? props.galleryItems.filter((it) => isImageFileName(it.name))
        : [t];
    const hasTarget = sourceList.some((it) => it.id === t.id);
    const merged = hasTarget ? sourceList : [t, ...sourceList];
    const initialIndex = Math.max(
      0,
      merged.findIndex((it) => it.id === t.id),
    );
    const items: LightboxImageItem[] = merged.map((entry) => {
      const mime = getImageMimeType(entry.name) ?? "image/png";
      return {
        id: entry.id,
        name: entry.name,
        sizeBytes: entry.sizeBytes,
        width: entry.width,
        height: entry.height,
        senderLabel: entry.senderLabel,
        caption: entry.caption,
        src: entry.src,
        motionVideoUrl: entry.motionVideoUrl,
        load: entry.src
          ? undefined
          : async (signal) => {
              if (
                typeof entry.sizeBytes === "number" &&
                entry.sizeBytes > MAX_INLINE_IMAGE_BYTES
              ) {
                throw new Error(
                  props.labels?.previewTooLarge ??
                    "File is too large for inline preview.",
                );
              }
              const bytes = entry.inlineBytes
                ? entry.inlineBytes
                : entry.loadBytes
                  ? await entry.loadBytes(signal, MAX_INLINE_IMAGE_BYTES)
                  : null;
              if (!bytes) {
                throw new Error(props.labels?.loadFailed ?? "Unable to load image");
              }
              const parsed = parseImageDimensionsFromBytes(bytes);
              const extractedMotion = extractMotionPhotoVideo(bytes);
              const motionUrl = extractedMotion
                ? URL.createObjectURL(
                    new Blob([toBlobBuffer(extractedMotion.videoBytes)], {
                      type: extractedMotion.mime,
                    }),
                  )
                : undefined;
              const blob = new Blob([toBlobBuffer(bytes)], { type: mime });
              const url = URL.createObjectURL(blob);
              return {
                src: url,
                motionVideoUrl: motionUrl,
                width: entry.width ?? parsed?.width,
                height: entry.height ?? parsed?.height,
                revokeOnDispose: true,
                revokeMotionOnDispose: Boolean(motionUrl),
              };
            },
      };
    });
    return { items, initialIndex };
  });

  const itemById = createMemo(() => {
    const map = new Map<string, PreviewAttachmentItem>();
    if (props.target) map.set(props.target.id, props.target);
    for (const entry of props.galleryItems ?? []) {
      map.set(entry.id, entry);
    }
    return map;
  });

  const lightboxActions = createMemo<LightboxCustomAction[]>(() => {
    const actions = props.actions ?? [];
    return actions.map((act) => ({
      id: act.id,
      label: act.label,
      variant: act.variant,
      keepLabelOnMobile: act.keepLabelOnMobile,
      onClick: (lbItem) => {
        const original = itemById().get(lbItem.id) ?? props.target;
        if (original) act.onClick(original);
      },
    }));
  });

  // Non-image QuickLook state (text / code / video / binary)
  const [content, setContent] = createSignal<NonImagePreviewState>({ kind: "loading" });

  createEffect(() => {
    const t = props.target;
    if (!t || isImageFileName(t.name)) return;

    let cancelled = false;
    let createdUrl: string | null = null;
    const controller = new AbortController();
    setContent({ kind: "loading" });

    onCleanup(() => {
      cancelled = true;
      controller.abort();
      if (createdUrl) {
        URL.revokeObjectURL(createdUrl);
        createdUrl = null;
      }
    });

    const videoMime = getVideoMimeType(t.name);
    const knownText = isKnownTextFileName(t.name);
    const maxBytes = videoMime ? MAX_INLINE_VIDEO_BYTES : MAX_INLINE_TEXT_BYTES;
    const knownSize = typeof t.sizeBytes === "number" ? t.sizeBytes : null;

    if (knownSize !== null) {
      if (videoMime && knownSize > MAX_INLINE_VIDEO_BYTES) {
        setContent({ kind: "too-large" });
        return;
      }
      if (!videoMime && knownSize > MAX_INLINE_TEXT_BYTES && knownText) {
        setContent({ kind: "too-large" });
        return;
      }
      if (!videoMime && knownSize > MAX_INLINE_TEXT_BYTES && !knownText) {
        setContent({ kind: "binary" });
        return;
      }
    }

    (async () => {
      try {
        const bytes = t.inlineBytes
          ? t.inlineBytes
          : t.loadBytes
            ? await t.loadBytes(controller.signal, maxBytes)
            : null;
        if (cancelled) return;
        if (!bytes) {
          setContent({ kind: "binary" });
          return;
        }
        if (bytes.byteLength > maxBytes) {
          setContent({ kind: "too-large" });
          return;
        }
        if (videoMime) {
          createdUrl = URL.createObjectURL(
            new Blob([toBlobBuffer(bytes)], { type: videoMime }),
          );
          setContent({ kind: "video", url: createdUrl, mime: videoMime });
          return;
        }
        if (!looksTextualBytes(bytes, t.name)) {
          setContent({ kind: "binary" });
          return;
        }
        try {
          const text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
          setContent({ kind: "text", text });
        } catch {
          setContent({ kind: "binary" });
        }
      } catch (err) {
        if (cancelled || controller.signal.aborted) return;
        const rawMsg = err instanceof Error ? err.message : String(err);
        if (rawMsg.toLowerCase().includes("limit") || rawMsg.toLowerCase().includes("too large")) {
          setContent({ kind: "too-large" });
          return;
        }
        const msg = localizeError(
          err,
          props.locale ?? "en",
          props.labels?.loadFailed,
        );
        setContent({ kind: "error", message: msg });
      }
    })();
  });

  const nonImageTarget = createMemo(() => {
    const t = props.target;
    return t && !isImageFileName(t.name) ? t : null;
  });

  return (
    <>
      <MediaLightbox
        open={isImageTarget()}
        items={imageGallery().items}
        initialIndex={imageGallery().initialIndex}
        onClose={props.onClose}
        onDownload={
          props.onDownload
            ? (lbItem) => {
                const original = itemById().get(lbItem.id) ?? props.target;
                if (original) props.onDownload?.(original);
              }
            : undefined
        }
        actions={lightboxActions()}
        labels={props.labels}
      />

      <Dialog.Root
        open={nonImageTarget() !== null}
        onOpenChange={(open) => {
          if (!open) props.onClose();
        }}
      >
        <Show when={nonImageTarget()}>
          {(t) => (
            <Dialog.Portal>
              <Dialog.Overlay class="ns-ql-overlay" />
              <div
                class="ns-ql-stage"
                onClick={(e) => {
                  if (e.target === e.currentTarget) props.onClose();
                }}
              >
                <Dialog.Content
                  class="ns-ql-dialog"
                  data-testid="quick-look-dialog"
                  aria-label={t().name}
                >
                  <header class="ns-ql-header">
                    <div class="ns-ql-file">
                      <FileTypeIcon name={t().name} isDir={false} size={26} />
                      <div class="ns-ql-meta">
                        <Dialog.Title class="ns-ql-title">{t().name}</Dialog.Title>
                        <div class="ns-ql-sub">
                          {getFileFormatLabel(t().name)}
                          <Show when={formatMediaBytes(t().sizeBytes)}>
                            {" · "}
                            {formatMediaBytes(t().sizeBytes)}
                          </Show>
                        </div>
                      </div>
                    </div>

                    <div class="ns-ql-actions">
                      <Show when={props.onDownload}>
                        <NsButton
                          variant="tonal"
                          size="sm"
                          onClick={() => props.onDownload?.(t())}
                        >
                          <DownloadIcon size={14} />
                          <span>{props.labels?.download ?? "Save"}</span>
                        </NsButton>
                      </Show>
                      <For each={props.actions ?? []}>
                        {(act) => (
                          <NsButton
                            variant={act.variant === "primary" ? "tonal" : "outlined"}
                            size="sm"
                            onClick={() => act.onClick(t())}
                          >
                            {act.label}
                          </NsButton>
                        )}
                      </For>
                      <NsIconButton
                        size="sm"
                        title={props.labels?.close ?? "Close"}
                        aria-label={props.labels?.close ?? "Close"}
                        onClick={() => props.onClose()}
                      >
                        <XIcon size={15} strokeWidth={2} />
                      </NsIconButton>
                    </div>
                  </header>

                  <div class="ns-ql-body">
                    {(() => {
                      const c = content();
                      if (c.kind === "loading") {
                        return (
                          <div class="ns-ql-empty">
                            {props.labels?.loadingPreview ?? "Loading preview…"}
                          </div>
                        );
                      }
                      if (c.kind === "text") {
                        return (
                          <pre class="ns-ql-code" data-testid="quick-look-text">
                            <code>{c.text}</code>
                          </pre>
                        );
                      }
                      if (c.kind === "video") {
                        return (
                          <video
                            class="ns-ql-video"
                            data-testid="quick-look-video"
                            src={c.url}
                            controls
                            playsinline
                          />
                        );
                      }
                      if (c.kind === "too-large") {
                        return (
                          <div class="ns-ql-empty">
                            <FileTypeIcon name={t().name} isDir={false} size={56} />
                            <div>
                              {props.labels?.previewTooLarge ??
                                "File is too large for inline preview."}
                            </div>
                          </div>
                        );
                      }
                      if (c.kind === "error") {
                        return <div class="ns-ql-empty">{c.message}</div>;
                      }
                      return (
                        <div class="ns-ql-empty">
                          <FileTypeIcon name={t().name} isDir={false} size={56} />
                          <div>
                            {props.labels?.previewUnavailable ??
                              "No inline preview available for this file type."}
                          </div>
                        </div>
                      );
                    })()}
                  </div>
                </Dialog.Content>
              </div>
            </Dialog.Portal>
          )}
        </Show>
      </Dialog.Root>
    </>
  );
}
