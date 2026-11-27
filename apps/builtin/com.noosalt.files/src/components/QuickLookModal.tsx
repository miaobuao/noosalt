import { Show, createEffect, createSignal, onCleanup } from "solid-js";
import { noosalt, type VfsDirEntry } from "@noosalt/sdk";
import {
  Dialog,
  FileTypeIcon,
  NsButton,
  NsIconButton,
  XIcon,
} from "@noosalt/ui";
import type { FilesDict } from "../locales";

export interface QuickLookTarget {
  item: VfsDirEntry;
  fullPath: string;
}

export interface QuickLookModalProps {
  target: QuickLookTarget | null;
  dict: FilesDict;
  onClose: () => void;
  onOpenFile: (fullPath: string, forceChooser: boolean) => void;
}

type PreviewContent =
  | { kind: "loading" }
  | { kind: "image"; url: string }
  | { kind: "text"; text: string }
  | { kind: "too-large" }
  | { kind: "binary" }
  | { kind: "error"; message: string };

const MAX_TEXT_BYTES = 256 * 1024;
const MAX_IMAGE_BYTES = 8 * 1024 * 1024;
const READ_CHUNK_SIZE = 1024 * 1024;

const IMAGE_MIME_BY_EXT: Record<string, string> = {
  ".png": "image/png",
  ".jpg": "image/jpeg",
  ".jpeg": "image/jpeg",
  ".gif": "image/gif",
  ".webp": "image/webp",
  ".svg": "image/svg+xml",
  ".avif": "image/avif",
  ".bmp": "image/bmp",
  ".ico": "image/x-icon",
};

const TEXT_EXTS = new Set([
  ".txt", ".md", ".markdown", ".json", ".toml", ".yaml", ".yml", ".xml",
  ".html", ".htm", ".css", ".scss", ".js", ".mjs", ".cjs", ".jsx",
  ".ts", ".tsx", ".rs", ".dart", ".py", ".go", ".c", ".h", ".cpp", ".hpp",
  ".java", ".kt", ".swift", ".rb", ".php", ".sh", ".bash", ".sql", ".log",
  ".ini", ".cfg", ".conf", ".env", ".csv",
]);

function extOf(name: string): string {
  const lower = name.trim().toLowerCase();
  const idx = lower.lastIndexOf(".");
  return idx === -1 ? "" : lower.slice(idx);
}

function looksTextual(bytes: Uint8Array, ext: string): boolean {
  if (TEXT_EXTS.has(ext)) return true;
  const checkLen = Math.min(bytes.length, 4096);
  for (let i = 0; i < checkLen; i++) {
    if (bytes[i] === 0) return false;
  }
  return true;
}

export function QuickLookModal(props: QuickLookModalProps) {
  const [content, setContent] = createSignal<PreviewContent>({ kind: "loading" });

  createEffect(() => {
    const t = props.target;
    if (!t) return;

    let cancelled = false;
    let createdUrl: string | null = null;
    let handleId: number | null = null;
    const controller = new AbortController();
    setContent({ kind: "loading" });

    onCleanup(() => {
      cancelled = true;
      controller.abort();
      if (handleId !== null) {
        const closingId = handleId;
        handleId = null;
        noosalt.vfs.close(closingId).catch(() => {});
      }
      if (createdUrl) {
        URL.revokeObjectURL(createdUrl);
        createdUrl = null;
      }
    });

    const ext = extOf(t.item.name);
    const imgMime = IMAGE_MIME_BY_EXT[ext];
    const maxBytes = imgMime ? MAX_IMAGE_BYTES : MAX_TEXT_BYTES;
    const knownSize = typeof t.item.size === "number" ? t.item.size : null;

    if (knownSize !== null) {
      if (imgMime && knownSize > MAX_IMAGE_BYTES) {
        setContent({ kind: "too-large" });
        return;
      }
      if (!imgMime && knownSize > MAX_TEXT_BYTES && TEXT_EXTS.has(ext)) {
        setContent({ kind: "too-large" });
        return;
      }
    }

    (async () => {
      try {
        const openedId = await noosalt.vfs.open(t.fullPath, {
          signal: controller.signal,
        });
        handleId = openedId;
        if (cancelled) return;

        const chunks: Uint8Array[] = [];
        let offset = 0;
        let checkedBinaryPrefix = false;
        while (!cancelled) {
          const chunk = await noosalt.vfs.readRange(
            openedId,
            offset,
            READ_CHUNK_SIZE,
            { signal: controller.signal },
          );
          if (cancelled) return;
          if (imgMime && chunk.totalSize > MAX_IMAGE_BYTES) {
            setContent({ kind: "too-large" });
            return;
          }
          if (!imgMime && chunk.totalSize > MAX_TEXT_BYTES && TEXT_EXTS.has(ext)) {
            setContent({ kind: "too-large" });
            return;
          }
          if (chunk.data.byteLength > 0) {
            chunks.push(chunk.data);
            offset += chunk.data.byteLength;
          }
          if (!imgMime && !checkedBinaryPrefix && offset > 0) {
            const probeLen = Math.min(offset, 4096);
            const probe = new Uint8Array(probeLen);
            let copied = 0;
            for (const part of chunks) {
              const take = Math.min(part.byteLength, probeLen - copied);
              probe.set(part.subarray(0, take), copied);
              copied += take;
              if (copied >= probeLen) break;
            }
            if (!looksTextual(probe, ext)) {
              setContent({ kind: "binary" });
              return;
            }
            checkedBinaryPrefix = true;
          }
          if (offset > maxBytes) {
            setContent({ kind: "too-large" });
            return;
          }
          if (chunk.eof || chunk.data.byteLength === 0) {
            break;
          }
        }
        if (cancelled) return;

        const bytes = new Uint8Array(offset);
        let pos = 0;
        for (const part of chunks) {
          bytes.set(part, pos);
          pos += part.byteLength;
        }
        if (imgMime) {
          createdUrl = URL.createObjectURL(new Blob([bytes], { type: imgMime }));
          setContent({ kind: "image", url: createdUrl });
          return;
        }
        if (!looksTextual(bytes, ext)) {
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
        setContent({
          kind: "error",
          message: err instanceof Error ? err.message : String(err),
        });
      } finally {
        if (handleId !== null) {
          const closingId = handleId;
          handleId = null;
          noosalt.vfs.close(closingId).catch(() => {});
        }
      }
    })();
  });

  return (
    <Dialog.Root
      open={props.target !== null}
      onOpenChange={(open) => {
        if (!open) props.onClose();
      }}
    >
      <Show when={props.target}>
        {(t) => (
          <Dialog.Portal>
            <Dialog.Overlay class="fixed inset-0 z-999 bg-ns-scrim" />
            <div
              class="fixed inset-0 z-1000 flex items-center justify-center p-4"
              onClick={(e) => {
                if (e.target === e.currentTarget) props.onClose();
              }}
            >
              <Dialog.Content
                class="flex max-h-[min(560px,90vh)] w-[min(680px,100%)] flex-col overflow-hidden rounded-ns-xl border border-ns-border bg-ns-surface text-ns-ink shadow-[0_20px_56px_rgba(15,23,42,0.28)] outline-none"
                aria-label={t().item.name}
              >
                <header class="flex shrink-0 items-center justify-between gap-2.5 border-b border-ns-border bg-ns-surface-low px-3.5 py-3">
                  <div class="flex min-w-0 flex-1 items-center gap-2.5">
                    <FileTypeIcon name={t().item.name} isDir={false} size={24} />
                    <div class="flex min-w-0 flex-col">
                      <Dialog.Title class="ns-truncate m-0 text-[14px] font-semibold text-ns-ink">
                        {t().item.name}
                      </Dialog.Title>
                      <Show when={typeof t().item.size === "number"}>
                        <div class="text-[11.5px] text-ns-muted">
                          {props.dict.formatSize(t().item.size!)}
                        </div>
                      </Show>
                    </div>
                  </div>
                  <div class="flex shrink-0 items-center gap-1.5">
                    <NsButton
                      variant="tonal"
                      size="sm"
                      class="min-h-[30px] px-3 text-[12px]"
                      onClick={() => {
                        const p = t().fullPath;
                        props.onClose();
                        props.onOpenFile(p, false);
                      }}
                    >
                      {props.dict.open}
                    </NsButton>
                    <NsButton
                      variant="outlined"
                      size="sm"
                      class="min-h-[30px] px-3 text-[12px]"
                      onClick={() => {
                        const p = t().fullPath;
                        props.onClose();
                        props.onOpenFile(p, true);
                      }}
                    >
                      {props.dict.openWith}
                    </NsButton>
                    <NsIconButton
                      size="sm"
                      title={props.dict.close}
                      aria-label={props.dict.close}
                      onClick={() => props.onClose()}
                    >
                      <XIcon size={15} strokeWidth={2} />
                    </NsIconButton>
                  </div>
                </header>

                <div class="flex min-h-[180px] flex-1 items-center justify-center overflow-auto p-4">
                  {(() => {
                    const c = content();
                    if (c.kind === "loading") {
                      return (
                        <div class="flex flex-col items-center gap-3 text-center text-[13.5px] text-ns-muted">
                          {props.dict.loadingPreview}
                        </div>
                      );
                    }
                    if (c.kind === "image") {
                      return (
                        <img
                          class="max-h-[min(420px,60dvh)] max-w-full rounded-ns-sm object-contain"
                          src={c.url}
                          alt={t().item.name}
                        />
                      );
                    }
                    if (c.kind === "text") {
                      return (
                        <pre class="m-0 w-full self-start font-mono text-[12.5px] leading-[1.55] break-words whitespace-pre-wrap text-ns-ink">
                          <code>{c.text}</code>
                        </pre>
                      );
                    }
                    if (c.kind === "too-large") {
                      return (
                        <div class="flex flex-col items-center gap-3 text-center text-[13.5px] text-ns-muted">
                          <FileTypeIcon name={t().item.name} isDir={false} size={56} />
                          <div>{props.dict.previewTooLarge}</div>
                        </div>
                      );
                    }
                    if (c.kind === "error") {
                      return (
                        <div class="flex flex-col items-center gap-3 text-center text-[13.5px] text-ns-muted">
                          {c.message}
                        </div>
                      );
                    }
                    return (
                      <div class="flex flex-col items-center gap-3 text-center text-[13.5px] text-ns-muted">
                        <FileTypeIcon name={t().item.name} isDir={false} size={56} />
                        <div>{props.dict.previewUnavailable}</div>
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
  );
}
