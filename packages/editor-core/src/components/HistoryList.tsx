import { For, Show, createEffect, createMemo, createSignal, onCleanup } from "solid-js";
import { copyTextToClipboard, shortHex, type FileVersion } from "@spacekernel/sdk";
import { collapseUnchangedDiff, computeLineDiff } from "../diff";
import { formatByteSize } from "../document";

const MAX_VERSION_CACHE_ENTRIES = 24;
const MAX_VERSION_CACHE_CHARS = 4 * 1024 * 1024;

export interface HistoryListDict {
  noHistory: string;
  latest: string;
  you: string;
  merged: (n: number) => string;
  copyHash: string;
  copiedHash: string;
  historySelectHint?: string;
  historyPreviewTab?: string;
  historyDiffTab?: string;
  historyLoading?: string;
  historyLoadFailed?: string;
  historyIdentical?: string;
  historyDiffSummary?: (added: number, removed: number) => string;
  historyFoldedLines?: (count: number) => string;
  historyRestoreAction?: string;
  historyRestoring?: string;
  historyRestoreConfirm?: string;
  historyRestoreDirtyWarn?: string;
  historyRestoreConfirmBtn?: string;
  historyCancelBtn?: string;
  historyRestoreFailed?: string;
}

export interface HistoryListProps {
  versions: FileVersion[];
  myUserHex: string;
  dict: HistoryListDict;
  visible: boolean;
  /** Current editor text for diff comparison. */
  currentText?: string;
  /** Whether the user can restore historical versions (writable target). */
  canRestore?: boolean;
  /** Whether the editor currently has unsaved local edits. */
  isDirty?: boolean;
  /** Load the UTF-8 content of a specific historical version. */
  onLoadVersion?: (versionHex: string) => Promise<string>;
  /** Restore the selected version content via CAS write. */
  onRestoreVersion?: (versionHex: string, text: string) => Promise<void>;
}

type InspectorLoadState =
  | { kind: "idle" }
  | { kind: "loading"; versionHex: string }
  | { kind: "ready"; versionHex: string; text: string }
  | { kind: "error"; versionHex: string; message: string };

export function HistoryList(props: HistoryListProps) {
  const [copiedHex, setCopiedHex] = createSignal<string | null>(null);
  const [selectedHex, setSelectedHex] = createSignal<string | null>(null);
  const [viewMode, setViewMode] = createSignal<"diff" | "preview">("diff");
  const [loadState, setLoadState] = createSignal<InspectorLoadState>({ kind: "idle" });
  const [confirmRestore, setConfirmRestore] = createSignal(false);
  const [restoring, setRestoring] = createSignal(false);
  const [restoreError, setRestoreError] = createSignal<string | null>(null);

  const versionCache = new Map<string, string>();
  let versionCacheChars = 0;
  let loadSeq = 0;
  let copyTimer: ReturnType<typeof setTimeout> | null = null;

  function getCachedVersion(versionHex: string): string | undefined {
    const cached = versionCache.get(versionHex);
    if (cached === undefined) return undefined;
    // Refresh LRU recency order.
    versionCache.delete(versionHex);
    versionCache.set(versionHex, cached);
    return cached;
  }

  function deleteCachedVersion(versionHex: string) {
    const existing = versionCache.get(versionHex);
    if (existing === undefined) return;
    versionCache.delete(versionHex);
    versionCacheChars = Math.max(0, versionCacheChars - existing.length);
  }

  function setCachedVersion(versionHex: string, text: string) {
    deleteCachedVersion(versionHex);
    if (text.length > MAX_VERSION_CACHE_CHARS) return;
    while (
      versionCache.size >= MAX_VERSION_CACHE_ENTRIES ||
      (versionCache.size > 0 && versionCacheChars + text.length > MAX_VERSION_CACHE_CHARS)
    ) {
      const oldest = versionCache.keys().next().value;
      if (oldest === undefined) break;
      deleteCachedVersion(oldest);
    }
    versionCache.set(versionHex, text);
    versionCacheChars += text.length;
  }

  onCleanup(() => {
    if (copyTimer !== null) {
      clearTimeout(copyTimer);
      copyTimer = null;
    }
    versionCache.clear();
    versionCacheChars = 0;
  });

  const ordered = createMemo(() => props.versions.slice().reverse());
  const interactive = () => typeof props.onLoadVersion === "function";

  const selectedVersion = createMemo(() => {
    const hex = selectedHex();
    if (!hex) return null;
    const list = ordered();
    const idx = list.findIndex((v) => v.versionHex === hex);
    if (idx < 0) return null;
    return {
      version: list[idx]!,
      idx,
      verNum: list.length - idx,
      isLatest: idx === 0,
    };
  });

  async function selectVersion(versionHex: string) {
    if (!props.onLoadVersion) return;
    setSelectedHex(versionHex);
    setConfirmRestore(false);
    setRestoreError(null);

    const cached = getCachedVersion(versionHex);
    if (cached !== undefined) {
      setLoadState({ kind: "ready", versionHex, text: cached });
      return;
    }

    const seq = ++loadSeq;
    setLoadState({ kind: "loading", versionHex });
    try {
      const text = await props.onLoadVersion(versionHex);
      if (seq !== loadSeq) return;
      setCachedVersion(versionHex, text);
      setLoadState({ kind: "ready", versionHex, text });
    } catch (err) {
      if (seq !== loadSeq) return;
      const msg =
        err instanceof Error && err.message
          ? err.message
          : props.dict.historyLoadFailed ?? "Unable to load version content.";
      setLoadState({ kind: "error", versionHex, message: msg });
    }
  }

  // Keep selection valid when history list refreshes or view opens.
  createEffect(() => {
    const list = ordered();
    const visible = props.visible;
    const validHexes = new Set(list.map((v) => v.versionHex));
    for (const key of Array.from(versionCache.keys())) {
      if (!validHexes.has(key)) deleteCachedVersion(key);
    }

    if (!visible || !interactive() || list.length === 0) {
      if (list.length === 0) {
        setSelectedHex(null);
        setLoadState({ kind: "idle" });
      }
      return;
    }

    const cur = selectedHex();
    if (!cur || !validHexes.has(cur)) {
      const initial = list.length > 1 ? list[1]! : list[0]!;
      void selectVersion(initial.versionHex);
    }
  });

  const diffResult = createMemo(() => {
    if (!props.visible) return null;
    const st = loadState();
    if (st.kind !== "ready") return null;
    const current = props.currentText ?? "";
    return computeLineDiff(current, st.text);
  });

  const collapsedDiff = createMemo(() => {
    const diff = diffResult();
    if (!diff || diff.identical) return [];
    return collapseUnchangedDiff(diff.lines, 3);
  });

  async function copyVersionHex(hex: string) {
    if (!hex) return;
    const copied = await copyTextToClipboard(hex);
    if (!copied) return;
    setCopiedHex(hex);
    if (copyTimer !== null) clearTimeout(copyTimer);
    copyTimer = setTimeout(() => {
      copyTimer = null;
      setCopiedHex(null);
    }, 1400);
  }

  async function handleConfirmRestore() {
    const sel = selectedVersion();
    const st = loadState();
    if (
      !sel ||
      st.kind !== "ready" ||
      st.versionHex !== sel.version.versionHex ||
      !props.onRestoreVersion ||
      restoring()
    ) {
      return;
    }
    setRestoring(true);
    setRestoreError(null);
    try {
      await props.onRestoreVersion(sel.version.versionHex, st.text);
      setConfirmRestore(false);
    } catch (err) {
      setRestoreError(
        err instanceof Error && err.message
          ? err.message
          : props.dict.historyRestoreFailed ?? "Unable to restore version.",
      );
    } finally {
      setRestoring(false);
    }
  }

  return (
    <div
      class={
        props.visible
          ? "ns-anim-view flex min-h-0 flex-1 flex-col overflow-hidden"
          : "hidden"
      }
      data-testid="history-view"
    >
      <Show
        when={ordered().length > 0}
        fallback={
          <div class="flex flex-1 items-center justify-center p-6">
            <div class="ns-empty">{props.dict.noHistory}</div>
          </div>
        }
      >
        <div
          class={
            interactive()
              ? "flex min-h-0 flex-1 flex-col overflow-hidden md:flex-row"
              : "flex min-h-0 flex-1 flex-col items-center gap-2 overflow-y-auto px-6 py-5"
          }
        >
          {/* Left rail: version timeline */}
          <div
            class={
              interactive()
                ? "flex max-h-[38%] shrink-0 flex-col gap-1.5 overflow-y-auto border-b border-ui-border bg-ui-surface-low/50 p-3 md:max-h-none md:w-[300px] md:border-r md:border-b-0"
                : "flex w-full max-w-[640px] flex-col gap-2"
            }
          >
            <For each={ordered()}>
              {(v, idx) => {
                const verNum = () => ordered().length - idx();
                const isSelf = () =>
                  !!props.myUserHex && v.authorUserHex === props.myUserHex;
                const subText = () => {
                  const authorShort = shortHex(v.authorUserHex);
                  const parts = [
                    formatByteSize(v.totalLength),
                    isSelf() ? `${props.dict.you} · ${authorShort}` : authorShort,
                  ];
                  if (v.parentCount > 1) {
                    parts.push(props.dict.merged(v.parentCount));
                  }
                  return parts.join(" · ");
                };
                const isCopied = () => copiedHex() === v.versionHex;
                const isSelected = () => interactive() && selectedHex() === v.versionHex;
                return (
                  <div
                    role={interactive() ? "button" : undefined}
                    tabIndex={interactive() ? 0 : undefined}
                    data-version-hex={v.versionHex}
                    class={`flex w-full items-start gap-2.5 rounded-ui-md border px-3.5 py-3 text-left transition ${
                      isSelected()
                        ? "border-ui-primary/50 bg-ui-primary-container/35"
                        : "border-ui-border bg-ui-surface-low hover:bg-ui-surface-high/60"
                    } ${interactive() ? "cursor-pointer" : ""}`}
                    onClick={() => {
                      if (interactive()) void selectVersion(v.versionHex);
                    }}
                    onKeyDown={(ev) => {
                      if (interactive() && (ev.key === "Enter" || ev.key === " ")) {
                        ev.preventDefault();
                        void selectVersion(v.versionHex);
                      }
                    }}
                  >
                    <div
                      class={`flex h-8 w-8 shrink-0 items-center justify-center rounded-[9px] ${
                        idx() === 0
                          ? "bg-ui-primary-container text-ui-on-primary-container"
                          : "bg-ui-surface-highest text-ui-muted"
                      }`}
                    >
                      <svg
                        width="16"
                        height="16"
                        viewBox="0 0 24 24"
                        fill="none"
                        stroke="currentColor"
                        stroke-width="2"
                        stroke-linecap="round"
                        stroke-linejoin="round"
                      >
                        <polyline points="1 4 1 10 7 10" />
                        <path d="M3.51 15a9 9 0 1 0 2.13-9.36L1 10" />
                        <polyline points="12 7 12 12 15 14" />
                      </svg>
                    </div>
                    <div class="flex min-w-0 flex-1 flex-col gap-0.5">
                      <div class="flex flex-wrap items-center gap-1.5">
                        <span class="text-[0.8438rem] font-bold text-ui-ink">
                          v{verNum()}
                        </span>
                        <Show when={idx() === 0}>
                          <span class="ns-pill ns-pill-success">
                            {props.dict.latest}
                          </span>
                        </Show>
                        <button
                          type="button"
                          class="ns-mono cursor-pointer rounded-[6px] border-0 bg-transparent px-1.5 py-0.5 text-[0.7188rem] text-ui-muted transition hover:bg-ui-surface-high hover:text-ui-ink"
                          title={props.dict.copyHash}
                          onClick={(ev) => {
                            ev.stopPropagation();
                            void copyVersionHex(v.versionHex);
                          }}
                        >
                          {isCopied()
                            ? props.dict.copiedHash
                            : `#${String(v.versionHex || "").slice(0, 8)}`}
                        </button>
                      </div>
                      <div
                        class="truncate text-[0.7188rem] text-ui-muted"
                        title={v.authorUserHex}
                      >
                        {subText()}
                      </div>
                    </div>
                  </div>
                );
              }}
            </For>
          </div>

          {/* Right pane: version preview, diff vs current, and CAS restore */}
          <Show when={interactive()}>
            <div class="flex min-h-0 min-w-0 flex-1 flex-col overflow-hidden bg-ui-surface">
              <Show
                when={selectedVersion()}
                fallback={
                  <div class="flex flex-1 items-center justify-center p-6 text-sm text-ui-muted">
                    {props.dict.historySelectHint ?? "Select a version to inspect or restore."}
                  </div>
                }
              >
                {(sel) => (
                  <>
                    <div class="flex flex-wrap items-center justify-between gap-2 border-b border-ui-border bg-ui-surface-low px-4 py-2.5">
                      <div class="flex min-w-0 items-center gap-2">
                        <span class="text-[0.875rem] font-bold text-ui-ink">
                          v{sel().verNum}
                        </span>
                        <span class="ns-mono text-[0.75rem] text-ui-muted">
                          #{sel().version.versionHex.slice(0, 8)}
                        </span>
                        <Show when={diffResult()}>
                          {(diff) => (
                            <span class="text-[0.75rem] text-ui-muted">
                              {diff().identical
                                ? (props.dict.historyIdentical ?? "Same as current")
                                : props.dict.historyDiffSummary
                                  ? props.dict.historyDiffSummary(diff().added, diff().removed)
                                  : `+${diff().added} / -${diff().removed}`}
                            </span>
                          )}
                        </Show>
                      </div>

                      <div class="flex items-center gap-2">
                        <div class="inline-flex rounded-lg border border-ui-border bg-ui-surface p-0.5 text-xs">
                          <button
                            type="button"
                            class={`cursor-pointer rounded-md border-0 px-2.5 py-1 font-medium transition ${
                              viewMode() === "diff"
                                ? "bg-ui-primary-container text-ui-on-primary-container"
                                : "bg-transparent text-ui-muted hover:text-ui-ink"
                            }`}
                            onClick={() => setViewMode("diff")}
                          >
                            {props.dict.historyDiffTab ?? "Diff"}
                          </button>
                          <button
                            type="button"
                            class={`cursor-pointer rounded-md border-0 px-2.5 py-1 font-medium transition ${
                              viewMode() === "preview"
                                ? "bg-ui-primary-container text-ui-on-primary-container"
                                : "bg-transparent text-ui-muted hover:text-ui-ink"
                            }`}
                            onClick={() => setViewMode("preview")}
                          >
                            {props.dict.historyPreviewTab ?? "Preview"}
                          </button>
                        </div>

                        <Show
                          when={
                            props.canRestore &&
                            props.onRestoreVersion &&
                            loadState().kind === "ready" &&
                            !(sel().isLatest && diffResult()?.identical)
                          }
                        >
                          <button
                            type="button"
                            data-testid="history-restore-btn"
                            disabled={restoring()}
                            class="inline-flex h-7 cursor-pointer items-center rounded-lg border-0 bg-ui-primary px-3 text-xs font-semibold text-ui-on-primary transition hover:opacity-92 disabled:opacity-50"
                            onClick={() => {
                              setRestoreError(null);
                              setConfirmRestore(true);
                            }}
                          >
                            {restoring()
                              ? (props.dict.historyRestoring ?? "Restoring…")
                              : (props.dict.historyRestoreAction ?? "Restore this version")}
                          </button>
                        </Show>
                      </div>
                    </div>

                    <Show when={confirmRestore()}>
                      <div
                        data-testid="history-restore-confirm"
                        class="flex flex-wrap items-center justify-between gap-2 border-b border-ui-border bg-ui-error-container/35 px-4 py-2.5 text-xs text-ui-ink"
                      >
                        <div class="min-w-0 flex-1 leading-relaxed">
                          {props.isDirty
                            ? (props.dict.historyRestoreDirtyWarn ??
                              "You have unsaved edits. Restoring this version will write it as the new latest version and replace your current editor buffer.")
                            : (props.dict.historyRestoreConfirm ??
                              "Write this version as the new latest version of the file?")}
                        </div>
                        <div class="flex shrink-0 items-center gap-2">
                          <button
                            type="button"
                            disabled={restoring()}
                            class="h-7 cursor-pointer rounded-lg border border-ui-border bg-ui-surface px-2.5 text-xs font-medium text-ui-ink"
                            onClick={() => setConfirmRestore(false)}
                          >
                            {props.dict.historyCancelBtn ?? "Cancel"}
                          </button>
                          <button
                            type="button"
                            data-testid="history-restore-confirm-btn"
                            disabled={restoring()}
                            class="h-7 cursor-pointer rounded-lg border-0 bg-ui-primary px-3 text-xs font-semibold text-ui-on-primary disabled:opacity-50"
                            onClick={() => void handleConfirmRestore()}
                          >
                            {restoring()
                              ? (props.dict.historyRestoring ?? "Restoring…")
                              : (props.dict.historyRestoreConfirmBtn ?? "Confirm Restore")}
                          </button>
                        </div>
                      </div>
                    </Show>

                    <Show when={restoreError()}>
                      <div class="border-b border-ui-border bg-ui-error-container px-4 py-2 text-xs text-ui-on-error-container">
                        {restoreError()}
                      </div>
                    </Show>

                    <div class="min-h-0 flex-1 overflow-auto">
                      <Show when={loadState().kind === "loading"}>
                        <div class="p-6 text-sm text-ui-muted">
                          {props.dict.historyLoading ?? "Loading version…"}
                        </div>
                      </Show>

                      <Show when={loadState().kind === "error"}>
                        <div class="p-6 text-sm text-ui-error">
                          {(loadState() as { message: string }).message}
                        </div>
                      </Show>

                      <Show when={loadState().kind === "ready"}>
                        <Show
                          when={viewMode() === "diff" && diffResult() && !diffResult()!.identical}
                          fallback={
                            <div class="p-4">
                              <Show when={viewMode() === "diff" && diffResult()?.identical}>
                                <div class="mb-3 rounded-lg border border-ui-border bg-ui-surface-low px-3 py-2 text-xs text-ui-muted">
                                  {props.dict.historyIdentical ?? "Same as current version."}
                                </div>
                              </Show>
                              <pre
                                data-testid="history-preview-content"
                                class="m-0 overflow-x-auto rounded-lg border border-ui-border bg-ui-surface-low p-3.5 font-mono text-[0.7813rem] leading-[1.6] whitespace-pre-wrap break-words text-ui-ink"
                              >
                                {(loadState() as { text: string }).text}
                              </pre>
                            </div>
                          }
                        >
                          <div
                            data-testid="history-diff-content"
                            class="font-mono text-[0.7813rem] leading-[1.58]"
                          >
                            <For each={collapsedDiff()}>
                              {(entry) => {
                                if (entry.kind === "fold") {
                                  return (
                                    <div class="border-y border-ui-border bg-ui-surface-low px-4 py-1 text-[0.7188rem] text-ui-muted">
                                      {props.dict.historyFoldedLines
                                        ? props.dict.historyFoldedLines(entry.skippedCount)
                                        : `⋯ ${entry.skippedCount} unchanged lines ⋯`}
                                    </div>
                                  );
                                }
                                const rowBg =
                                  entry.kind === "add"
                                    ? "bg-emerald-500/12 text-ui-ink"
                                    : entry.kind === "remove"
                                      ? "bg-rose-500/12 text-ui-ink"
                                      : "text-ui-muted";
                                const prefix =
                                  entry.kind === "add"
                                    ? "+"
                                    : entry.kind === "remove"
                                      ? "−"
                                      : " ";
                                const prefixCls =
                                  entry.kind === "add"
                                    ? "text-emerald-600 dark:text-emerald-400 font-bold"
                                    : entry.kind === "remove"
                                      ? "text-rose-600 dark:text-rose-400 font-bold"
                                      : "text-ui-muted/50";
                                const inlineMarkCls =
                                  entry.kind === "add"
                                    ? "rounded-[3px] bg-emerald-500/28 px-[1px] text-ui-ink"
                                    : "rounded-[3px] bg-rose-500/28 px-[1px] text-ui-ink";
                                return (
                                  <div class={`flex items-baseline gap-2 px-3 py-px ${rowBg}`}>
                                    <span class="w-9 shrink-0 text-right text-[0.6875rem] tabular-nums opacity-60 select-none">
                                      {entry.oldLine ?? ""}
                                    </span>
                                    <span class="w-9 shrink-0 text-right text-[0.6875rem] tabular-nums opacity-60 select-none">
                                      {entry.newLine ?? ""}
                                    </span>
                                    <span class={`w-3 shrink-0 select-none ${prefixCls}`}>
                                      {prefix}
                                    </span>
                                    <span class="min-w-0 flex-1 whitespace-pre-wrap [overflow-wrap:anywhere]">
                                      <Show when={entry.segments} fallback={entry.text}>
                                        {(segs) => (
                                          <For each={segs()}>
                                            {(seg) =>
                                              seg.changed ? (
                                                <mark
                                                  data-testid="diff-inline-highlight"
                                                  class={inlineMarkCls}
                                                >
                                                  {seg.text}
                                                </mark>
                                              ) : (
                                                seg.text
                                              )
                                            }
                                          </For>
                                        )}
                                      </Show>
                                    </span>
                                  </div>
                                );
                              }}
                            </For>
                          </div>
                        </Show>
                      </Show>
                    </div>
                  </>
                )}
              </Show>
            </div>
          </Show>
        </div>
      </Show>
    </div>
  );
}
