import { Show, createEffect, createSignal, onCleanup } from "solid-js";
import { noosalt, type VfsDirEntry } from "@noosalt/sdk";
import { FileTypeIcon } from "@noosalt/ui";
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

    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        props.onClose();
      }
    };
    document.addEventListener("keydown", onKey, true);

    onCleanup(() => {
      cancelled = true;
      controller.abort();
      if (handleId !== null) {
        const closingId = handleId;
        handleId = null;
        noosalt.vfs.close(closingId).catch(() => {});
      }
      document.removeEventListener("keydown", onKey, true);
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
    <Show when={props.target}>
      {(t) => (
        <div
          class="ns-modal-backdrop ql-backdrop"
          onClick={(e) => {
            if (e.target === e.currentTarget) props.onClose();
          }}
        >
          <div class="ql-modal" role="dialog" aria-modal="true" aria-label={t().item.name}>
            <header class="ql-header">
              <div class="ql-title-wrap">
                <FileTypeIcon name={t().item.name} isDir={false} size={24} />
                <div class="ql-title-meta">
                  <div class="ql-filename ns-truncate">{t().item.name}</div>
                  <Show when={typeof t().item.size === "number"}>
                    <div class="ql-size">
                      {props.dict.formatSize(t().item.size!)}
                    </div>
                  </Show>
                </div>
              </div>
              <div class="ql-actions">
                <button
                  type="button"
                  class="ns-btn ns-btn-tonal ql-btn"
                  onClick={() => {
                    const p = t().fullPath;
                    props.onClose();
                    props.onOpenFile(p, false);
                  }}
                >
                  {props.dict.open}
                </button>
                <button
                  type="button"
                  class="ns-btn ns-btn-outlined ql-btn"
                  onClick={() => {
                    const p = t().fullPath;
                    props.onClose();
                    props.onOpenFile(p, true);
                  }}
                >
                  {props.dict.openWith}
                </button>
                <button
                  type="button"
                  class="ns-icon-btn"
                  title={props.dict.close}
                  aria-label={props.dict.close}
                  onClick={() => props.onClose()}
                >
                  ×
                </button>
              </div>
            </header>

            <div class="ql-body">
              {(() => {
                const c = content();
                if (c.kind === "loading") {
                  return <div class="ql-placeholder">{props.dict.loadingPreview}</div>;
                }
                if (c.kind === "image") {
                  return <img class="ql-image" src={c.url} alt={t().item.name} />;
                }
                if (c.kind === "text") {
                  return (
                    <pre class="ql-text">
                      <code>{c.text}</code>
                    </pre>
                  );
                }
                if (c.kind === "too-large") {
                  return (
                    <div class="ql-placeholder">
                      <FileTypeIcon name={t().item.name} isDir={false} size={56} />
                      <div>{props.dict.previewTooLarge}</div>
                    </div>
                  );
                }
                if (c.kind === "error") {
                  return <div class="ql-placeholder">{c.message}</div>;
                }
                return (
                  <div class="ql-placeholder">
                    <FileTypeIcon name={t().item.name} isDir={false} size={56} />
                    <div>{props.dict.previewUnavailable}</div>
                  </div>
                );
              })()}
            </div>
          </div>
        </div>
      )}
    </Show>
  );
}
