import { For, Show, createEffect, createSignal } from "solid-js";
import {
  localizeError,
  spacekernel,
  type VfsLogEvent,
  type VfsNodeKind,
} from "@spacekernel/sdk";
import { useLocale } from "@spacekernel/sdk-solid";
import {
  CopyIcon,
  Dialog,
  FileTextIcon,
  HistoryIcon,
  LockIcon,
  NsButton,
  NsIconButton,
  XIcon,
} from "@spacekernel/ui";
import type { FilesDict } from "../locales";

export interface FileInspectorTarget {
  fullPath: string;
  name: string;
  kind: VfsNodeKind;
  size?: number;
}

export interface FileInspectorModalProps {
  target: FileInspectorTarget | null;
  dict: FilesDict;
  onClose: () => void;
}

const MAX_TEXT_PREVIEW_BYTES = 256 * 1024;
const READ_CHUNK_BYTES = 64 * 1024;

function decodeUtf8OrBinary(bytes: Uint8Array): { text: string; isBinary: boolean } {
  if (bytes.byteLength === 0) return { text: "", isBinary: false };
  for (let i = 0; i < Math.min(bytes.byteLength, 4096); i++) {
    if (bytes[i] === 0) return { text: "", isBinary: true };
  }
  try {
    const raw = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    try {
      const parsed = JSON.parse(raw);
      return { text: JSON.stringify(parsed, null, 2), isBinary: false };
    } catch {
      return { text: raw, isBinary: false };
    }
  } catch {
    return { text: "", isBinary: true };
  }
}

function decodeLogBody(body: Uint8Array): string {
  try {
    const raw = new TextDecoder("utf-8", { fatal: true }).decode(body);
    try {
      return JSON.stringify(JSON.parse(raw), null, 2);
    } catch {
      return raw;
    }
  } catch {
    return `[binary ${body.byteLength} B]`;
  }
}

export function FileInspectorModal(props: FileInspectorModalProps) {
  const locale = useLocale();
  const [loading, setLoading] = createSignal(false);
  const [loadingMore, setLoadingMore] = createSignal(false);
  const [error, setError] = createSignal<string | null>(null);
  const [textContent, setTextContent] = createSignal<string | null>(null);
  const [isBinary, setIsBinary] = createSignal(false);
  const [totalSize, setTotalSize] = createSignal<number | null>(null);
  const [truncated, setTruncated] = createSignal(false);
  const [logEvents, setLogEvents] = createSignal<VfsLogEvent[]>([]);
  const [nextCursor, setNextCursor] = createSignal<string | null>(null);
  const [copiedPath, setCopiedPath] = createSignal(false);

  let loadGen = 0;

  async function loadTarget(t: FileInspectorTarget) {
    const gen = ++loadGen;
    setLoading(true);
    setError(null);
    setTextContent(null);
    setIsBinary(false);
    setTotalSize(t.size ?? null);
    setTruncated(false);
    setLogEvents([]);
    setNextCursor(null);

    try {
      if (t.kind === "AppendLog") {
        const page = await spacekernel.vfs.readLog(t.fullPath, {
          direction: "Backward",
          limit: 64,
        });
        if (gen !== loadGen) return;
        setLogEvents(page.events);
        setNextCursor(page.nextCursor);
        return;
      }

      const handleId = await spacekernel.vfs.open(t.fullPath, { writable: false });
      try {
        const chunks: Uint8Array[] = [];
        let offset = 0;
        let knownTotal: number | null = t.size ?? null;
        let hitLimit = false;
        while (offset < MAX_TEXT_PREVIEW_BYTES) {
          const toRead = Math.min(READ_CHUNK_BYTES, MAX_TEXT_PREVIEW_BYTES - offset);
          const chunk = await spacekernel.vfs.readRange(handleId, offset, toRead);
          if (typeof chunk.totalSize === "number") {
            knownTotal = chunk.totalSize;
          }
          if (chunk.data.byteLength > 0) {
            chunks.push(chunk.data);
            offset += chunk.data.byteLength;
          }
          if (chunk.eof || chunk.data.byteLength === 0) break;
          if (offset >= MAX_TEXT_PREVIEW_BYTES) {
            hitLimit = true;
            break;
          }
        }
        if (gen !== loadGen) return;
        setTotalSize(knownTotal ?? offset);
        setTruncated(hitLimit || (knownTotal !== null && knownTotal > offset));
        const merged = new Uint8Array(offset);
        let pos = 0;
        for (const c of chunks) {
          merged.set(c, pos);
          pos += c.byteLength;
        }
        const decoded = decodeUtf8OrBinary(merged);
        setIsBinary(decoded.isBinary);
        setTextContent(decoded.isBinary ? null : decoded.text);
      } finally {
        await spacekernel.vfs.close(handleId).catch(() => {});
      }
    } catch (err) {
      if (gen !== loadGen) return;
      setError(localizeError(err, locale(), props.dict.opFailed));
    } finally {
      if (gen === loadGen) {
        setLoading(false);
      }
    }
  }

  async function loadOlderRecords() {
    const t = props.target;
    const cursor = nextCursor();
    if (!t || !cursor || loadingMore()) return;
    setLoadingMore(true);
    try {
      const page = await spacekernel.vfs.readLog(t.fullPath, {
        direction: "Backward",
        limit: 64,
        cursor,
      });
      setLogEvents((prev) => [...prev, ...page.events]);
      setNextCursor(page.nextCursor);
    } catch (err) {
      setError(localizeError(err, locale(), props.dict.opFailed));
    } finally {
      setLoadingMore(false);
    }
  }

  createEffect(() => {
    const t = props.target;
    if (!t) {
      loadGen++;
      return;
    }
    void loadTarget(t);
  });

  function copyPathToClipboard(path: string) {
    if (typeof navigator !== "undefined" && navigator.clipboard) {
      void navigator.clipboard.writeText(path).then(() => {
        setCopiedPath(true);
        window.setTimeout(() => setCopiedPath(false), 1600);
      }).catch(() => {});
    }
  }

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
            <Dialog.Overlay class="ns-anim-scrim fixed inset-0 z-999 bg-ui-scrim" />
            <div
              class="fixed inset-0 z-1000 flex items-center justify-center p-4"
              onClick={(e) => {
                if (e.target === e.currentTarget) props.onClose();
              }}
            >
              <Dialog.Content
                data-testid="file-inspector-modal"
                class="ns-anim-dialog flex max-h-[min(680px,92vh)] w-[min(760px,100%)] flex-col overflow-hidden rounded-ui-xl border border-ui-border bg-ui-surface text-ui-ink shadow-[0_20px_56px_rgba(15,23,42,0.28)] outline-none"
              >
                <header class="flex shrink-0 items-center justify-between gap-3 border-b border-ui-border bg-ui-surface-low px-4 py-3">
                  <div class="flex min-w-0 items-center gap-2.5">
                    <span class="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-ui-primary-container/70 text-ui-on-primary-container">
                      <Show
                        when={t().kind === "AppendLog"}
                        fallback={<FileTextIcon size={17} />}
                      >
                        <HistoryIcon size={17} />
                      </Show>
                    </span>
                    <div class="min-w-0">
                      <Dialog.Title class="ns-truncate m-0 text-[0.9063rem] font-semibold text-ui-ink">
                        {t().name}
                      </Dialog.Title>
                      <div class="flex items-center gap-2 text-[0.7188rem] text-ui-muted">
                        <span class="ns-truncate font-mono">{t().fullPath}</span>
                        <span class="inline-flex shrink-0 items-center gap-1 rounded-full bg-ui-surface-high px-1.5 py-0.5 text-[0.6563rem] font-medium">
                          <LockIcon size={9} />
                          {t().kind === "AppendLog"
                            ? props.dict.appendLogBadge
                            : props.dict.formatSize(totalSize() ?? 0)}
                        </span>
                      </div>
                    </div>
                  </div>
                  <div class="flex shrink-0 items-center gap-1">
                    <NsButton
                      size="sm"
                      variant="outlined"
                      onClick={() => copyPathToClipboard(t().fullPath)}
                    >
                      <CopyIcon size={13} />
                      <span>{copiedPath() ? props.dict.pathCopied : props.dict.copyPath}</span>
                    </NsButton>
                    <NsIconButton
                      size="sm"
                      title={props.dict.close}
                      aria-label={props.dict.close}
                      onClick={() => props.onClose()}
                    >
                      <XIcon size={15} />
                    </NsIconButton>
                  </div>
                </header>

                <Show when={error()}>
                  {(msg) => (
                    <div class="border-b border-ui-error/30 bg-ui-error-container/40 px-4 py-2 text-[0.7813rem] text-ui-error">
                      {msg()}
                    </div>
                  )}
                </Show>

                <div class="min-h-0 flex-1 overflow-y-auto p-4">
                  <Show
                    when={!loading()}
                    fallback={
                      <div class="flex items-center justify-center py-12 text-[0.8125rem] text-ui-muted">
                        {props.dict.previewLoading}
                      </div>
                    }
                  >
                    <Show
                      when={t().kind === "AppendLog"}
                      fallback={
                        <Show
                          when={!isBinary()}
                          fallback={
                            <div class="rounded-ui-md border border-ui-border bg-ui-surface-low px-4 py-8 text-center text-[0.8125rem] text-ui-muted">
                              {props.dict.previewBinarySummary(
                                props.dict.formatSize(totalSize() ?? 0),
                              )}
                            </div>
                          }
                        >
                          <Show
                            when={(textContent()?.length ?? 0) > 0}
                            fallback={
                              <div class="rounded-ui-md border border-ui-border bg-ui-surface-low px-4 py-8 text-center text-[0.8125rem] text-ui-muted">
                                {props.dict.previewEmptyFile}
                              </div>
                            }
                          >
                            <div class="space-y-2">
                              <Show when={truncated() && totalSize() !== null}>
                                <div class="rounded-lg border border-amber-500/30 bg-amber-500/10 px-3 py-1.5 text-[0.75rem] text-amber-700 dark:text-amber-300">
                                  {props.dict.previewTruncated(
                                    props.dict.formatSize(MAX_TEXT_PREVIEW_BYTES),
                                    props.dict.formatSize(totalSize()!),
                                  )}
                                </div>
                              </Show>
                              <pre class="m-0 overflow-x-auto rounded-ui-md border border-ui-border bg-ui-surface-low p-3.5 font-mono text-[0.75rem] leading-relaxed text-ui-ink whitespace-pre-wrap break-words">
                                {textContent()}
                              </pre>
                            </div>
                          </Show>
                        </Show>
                      }
                    >
                      <Show
                        when={logEvents().length > 0}
                        fallback={
                          <div class="rounded-ui-md border border-ui-border bg-ui-surface-low px-4 py-8 text-center text-[0.8125rem] text-ui-muted">
                            {props.dict.previewEmptyLog}
                          </div>
                        }
                      >
                        <div class="space-y-2.5">
                          <div class="text-[0.75rem] font-medium text-ui-muted">
                            {props.dict.previewRecordsCount(logEvents().length)}
                          </div>
                          <For each={logEvents()}>
                            {(ev) => (
                              <div class="rounded-ui-md border border-ui-border bg-ui-surface-low p-3">
                                <div class="mb-1.5 flex flex-wrap items-center gap-2 text-[0.6875rem] text-ui-muted">
                                  <span class="rounded bg-ui-surface-high px-1.5 py-0.5 font-mono font-semibold text-ui-ink">
                                    #{ev.latestCausalHeight}
                                  </span>
                                  <span class="font-mono">
                                    {ev.authorUserHex.slice(0, 12)}…
                                  </span>
                                  <Show when={ev.hasConflict}>
                                    <span class="rounded-full bg-amber-500/15 px-1.5 py-0.5 font-medium text-amber-700 dark:text-amber-300">
                                      conflict
                                    </span>
                                  </Show>
                                  <Show when={ev.redacted}>
                                    <span class="rounded-full bg-ui-error-container/60 px-1.5 py-0.5 font-medium text-ui-on-error-container">
                                      redacted
                                    </span>
                                  </Show>
                                </div>
                                <Show when={!ev.redacted && ev.body}>
                                  <pre class="m-0 overflow-x-auto rounded bg-ui-surface p-2.5 font-mono text-[0.7188rem] leading-relaxed text-ui-ink whitespace-pre-wrap break-words">
                                    {decodeLogBody(ev.body!)}
                                  </pre>
                                </Show>
                              </div>
                            )}
                          </For>
                          <Show when={nextCursor()}>
                            <div class="flex justify-center pt-2">
                              <NsButton
                                size="sm"
                                variant="outlined"
                                disabled={loadingMore()}
                                onClick={() => void loadOlderRecords()}
                              >
                                {props.dict.previewLoadOlder}
                              </NsButton>
                            </div>
                          </Show>
                        </div>
                      </Show>
                    </Show>
                  </Show>
                </div>
              </Dialog.Content>
            </div>
          </Dialog.Portal>
        )}
      </Show>
    </Dialog.Root>
  );
}
