import { For, Show, createEffect, createMemo, createSignal } from "solid-js";
import { localizeError, spacekernel, type FileVersion } from "@spacekernel/sdk";
import type { ThreeWayMergeResult } from "@spacekernel/editor-core/diff";
import { useLocale } from "@spacekernel/sdk-solid";
import {
  AlertTriangleIcon,
  CheckCircleIcon,
  Dialog,
  MergeIcon,
  NsButton,
  NsIconButton,
  XIcon,
  cn,
} from "@spacekernel/ui";
import {
  computeConflictThreeWayMerge,
  computeLineDiff,
  loadConflictBundle,
  resolveKeepVersion,
  resolveManualMergeText,
  resolveSaveBoth,
  type ConflictTipDetail,
} from "../conflict/fileConflict";
import type { FilesDict } from "../locales";

export interface FileConflictTarget {
  fullPath: string;
  name: string;
}

export interface FileConflictModalProps {
  target: FileConflictTarget | null;
  canWrite: boolean;
  dict: FilesDict;
  onClose: () => void;
  onResolved: () => void;
}

function buildMergeSeed(left: ConflictTipDetail | null, right: ConflictTipDetail | null): string {
  const firstText = left?.text;
  const secondText = right?.text;
  if (firstText === null || firstText === undefined) return "";
  if (secondText !== null && secondText !== undefined && secondText !== firstText && left && right) {
    return `<<<<<<< Version (${left.versionHex.slice(0, 8)})\n${firstText}\n=======\n${secondText}\n>>>>>>> Version (${right.versionHex.slice(0, 8)})`;
  }
  return firstText;
}

export function FileConflictModal(props: FileConflictModalProps) {
  const locale = useLocale();
  const [tips, setTips] = createSignal<ConflictTipDetail[]>([]);
  const [history, setHistory] = createSignal<FileVersion[]>([]);
  const [autoMerge, setAutoMerge] = createSignal<ThreeWayMergeResult | null>(null);
  const [loading, setLoading] = createSignal(false);
  const [busy, setBusy] = createSignal(false);
  const [error, setError] = createSignal<string | null>(null);
  const [leftIdx, setLeftIdx] = createSignal(0);
  const [rightIdx, setRightIdx] = createSignal(1);
  const [tab, setTab] = createSignal<"diff" | "merge">("diff");
  const [mergedText, setMergedText] = createSignal("");
  const [mergeDirty, setMergeDirty] = createSignal(false);

  createEffect(() => {
    const t = props.target;
    if (!t) {
      setTips([]);
      setHistory([]);
      setAutoMerge(null);
      setError(null);
      setTab("diff");
      setMergeDirty(false);
      return;
    }
    let cancelled = false;
    setLoading(true);
    setError(null);
    setLeftIdx(0);
    setRightIdx(1);
    setTab("diff");
    setMergeDirty(false);
    setAutoMerge(null);

    loadConflictBundle(spacekernel.fs, t.fullPath)
      .then((bundle) => {
        if (cancelled) return;
        setTips(bundle.tips);
        setHistory(bundle.history);
        setMergedText(buildMergeSeed(bundle.tips[0] ?? null, bundle.tips[1] ?? null));
      })
      .catch((err) => {
        if (cancelled) return;
        setError(localizeError(err, locale()));
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });

    return () => {
      cancelled = true;
    };
  });

  const leftTip = createMemo(() => tips()[leftIdx()] ?? null);
  const rightTip = createMemo(() => tips()[rightIdx()] ?? tips()[0] ?? null);
  const allHexes = createMemo(() => tips().map((t) => t.versionHex));
  const hasConflict = createMemo(() => tips().length >= 2);
  const bothTextual = createMemo(
    () =>
      hasConflict() &&
      leftTip()?.text !== null &&
      leftTip()?.text !== undefined &&
      rightTip()?.text !== null &&
      rightTip()?.text !== undefined,
  );

  createEffect(() => {
    const t = props.target;
    const l = leftTip();
    const r = rightTip();
    const hist = history();
    if (!t || !l || !r || l.text === null || r.text === null) {
      setAutoMerge(null);
      if (!mergeDirty()) {
        setMergedText(buildMergeSeed(l, r));
      }
      return;
    }
    let cancelled = false;
    void computeConflictThreeWayMerge(spacekernel.fs, t.fullPath, l, r, hist)
      .then((computed) => {
        if (cancelled) return;
        const result = computed?.result ?? null;
        setAutoMerge(result);
        if (!mergeDirty()) {
          setMergedText(result ? result.mergedText : buildMergeSeed(l, r));
        }
      })
      .catch(() => {
        if (cancelled) return;
        setAutoMerge(null);
        if (!mergeDirty()) {
          setMergedText(buildMergeSeed(l, r));
        }
      });
    return () => {
      cancelled = true;
    };
  });

  const diffRows = createMemo(() => {
    const l = leftTip()?.text;
    const r = rightTip()?.text;
    if (l === null || l === undefined || r === null || r === undefined) return [];
    return computeLineDiff(l, r);
  });

  async function runResolution(fn: () => Promise<unknown>) {
    if (busy() || !props.target) return;
    setBusy(true);
    setError(null);
    try {
      await fn();
      props.onResolved();
      props.onClose();
    } catch (err) {
      setError(localizeError(err, locale()));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Dialog.Root
      open={props.target !== null}
      onOpenChange={(open) => {
        if (!open && !busy()) props.onClose();
      }}
    >
      <Show when={props.target}>
        {(t) => (
          <Dialog.Portal>
            <Dialog.Overlay class="ns-anim-scrim fixed inset-0 z-999 bg-ui-scrim" />
            <div
              class="fixed inset-0 z-1000 flex items-center justify-center p-4"
              onClick={(e) => {
                if (e.target === e.currentTarget && !busy()) props.onClose();
              }}
            >
              <Dialog.Content
                data-testid="file-conflict-modal"
                class="ns-anim-dialog flex max-h-[min(640px,92vh)] w-[min(760px,100%)] flex-col overflow-hidden rounded-ui-xl border border-ui-border bg-ui-surface text-ui-ink shadow-[0_20px_56px_rgba(15,23,42,0.28)] outline-none"
              >
                <header class="flex shrink-0 items-center justify-between gap-3 border-b border-ui-border bg-ui-surface-low px-4 py-3">
                  <div class="flex min-w-0 items-center gap-2.5">
                    <span class="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-amber-500/15 text-amber-600 dark:text-amber-400">
                      <AlertTriangleIcon size={17} />
                    </span>
                    <div class="min-w-0">
                      <Dialog.Title class="ns-truncate m-0 text-[0.9063rem] font-semibold text-ui-ink">
                        {props.dict.conflictModalTitle(t().name)}
                      </Dialog.Title>
                      <div class="text-[0.75rem] text-ui-muted">
                        {hasConflict()
                          ? props.dict.conflictModalSubtitle(tips().length)
                          : props.dict.conflictResolved}
                      </div>
                    </div>
                  </div>
                  <NsIconButton
                    size="sm"
                    title={props.dict.close}
                    aria-label={props.dict.close}
                    disabled={busy()}
                    onClick={() => props.onClose()}
                  >
                    <XIcon size={15} />
                  </NsIconButton>
                </header>

                <Show when={error()}>
                  {(msg) => (
                    <div class="border-b border-ui-error/30 bg-ui-error-container/40 px-4 py-2 text-[0.7813rem] text-ui-error">
                      {msg()}
                    </div>
                  )}
                </Show>

                <div class="flex min-h-0 flex-1 flex-col overflow-hidden">
                  <Show
                    when={!loading()}
                    fallback={
                      <div class="flex flex-1 items-center justify-center p-8 text-[0.8125rem] text-ui-muted">
                        {props.dict.conflictLoading}
                      </div>
                    }
                  >
                    <Show
                      when={hasConflict()}
                      fallback={
                        <div class="flex flex-1 flex-col items-center justify-center gap-2 p-8 text-center text-[0.8125rem] text-ui-muted">
                          <CheckCircleIcon size={24} class="text-emerald-600 dark:text-emerald-400" />
                          <div>{props.dict.conflictResolved}</div>
                        </div>
                      }
                    >
                      <div class="flex shrink-0 flex-wrap items-center justify-between gap-2 border-b border-ui-border px-4 py-2">
                        <div class="flex flex-wrap items-center gap-1.5">
                          <For each={tips()}>
                            {(tip, idx) => (
                              <button
                                type="button"
                                class={cn(
                                  "inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1 text-[0.75rem] font-medium transition-colors",
                                  leftIdx() === idx()
                                    ? "border-ui-primary bg-ui-primary-container text-ui-on-primary-container"
                                    : rightIdx() === idx()
                                      ? "border-ui-primary/50 bg-ui-secondary-container text-ui-on-secondary-container"
                                      : "border-ui-border bg-ui-surface-low text-ui-muted hover:text-ui-ink",
                                )}
                                onClick={() => {
                                  const i = idx();
                                  if (i === leftIdx()) return;
                                  if (i === rightIdx()) {
                                    const prevLeft = leftIdx();
                                    setLeftIdx(i);
                                    setRightIdx(prevLeft);
                                    return;
                                  }
                                  setRightIdx(i);
                                }}
                              >
                                <Show when={leftIdx() === idx()}>
                                  <span class="rounded bg-ui-primary px-1 py-px text-[0.625rem] font-bold text-ui-on-primary">
                                    A
                                  </span>
                                </Show>
                                <Show when={rightIdx() === idx()}>
                                  <span class="rounded bg-ui-surface-highest px-1 py-px text-[0.625rem] font-bold text-ui-ink">
                                    B
                                  </span>
                                </Show>
                                <span>
                                  {props.dict.conflictVersionLabel(idx(), tip.versionHex.slice(0, 8))} ·{" "}
                                  {props.dict.formatSize(tip.size)}
                                </span>
                              </button>
                            )}
                          </For>
                        </div>

                        <Show when={bothTextual()}>
                          <div class="inline-flex rounded-lg border border-ui-border bg-ui-surface-low p-0.5 text-[0.75rem]">
                            <button
                              type="button"
                              class={cn(
                                "rounded-md px-2.5 py-1 font-medium transition-colors",
                                tab() === "diff"
                                  ? "bg-ui-surface text-ui-ink shadow-xs"
                                  : "text-ui-muted hover:text-ui-ink",
                              )}
                              onClick={() => setTab("diff")}
                            >
                              {props.dict.conflictDiffTab}
                            </button>
                            <button
                              type="button"
                              class={cn(
                                "rounded-md px-2.5 py-1 font-medium transition-colors",
                                tab() === "merge"
                                  ? "bg-ui-surface text-ui-ink shadow-xs"
                                  : "text-ui-muted hover:text-ui-ink",
                              )}
                              onClick={() => setTab("merge")}
                            >
                              {props.dict.conflictMergeTab}
                            </button>
                          </div>
                        </Show>
                      </div>

                      <div class="min-h-[220px] flex-1 overflow-auto p-4">
                        <Show
                          when={bothTextual()}
                          fallback={
                            <div class="grid grid-cols-1 gap-3 sm:grid-cols-2">
                              <For each={tips()}>
                                {(tip, idx) => (
                                  <div class="rounded-xl border border-ui-border bg-ui-surface-low p-3.5">
                                    <div class="text-[0.8125rem] font-semibold">
                                      {props.dict.conflictVersionLabel(idx(), tip.versionHex.slice(0, 8))}
                                    </div>
                                    <div class="mt-1 text-[0.75rem] text-ui-muted">
                                      {props.dict.conflictBinaryPreview(props.dict.formatSize(tip.size))}
                                    </div>
                                    <Show when={tip.authorUserHex}>
                                      {(author) => (
                                        <div class="mt-1.5 font-mono text-[0.6875rem] text-ui-muted">
                                          {author().slice(0, 12)}…
                                        </div>
                                      )}
                                    </Show>
                                  </div>
                                )}
                              </For>
                            </div>
                          }
                        >
                          <Show
                            when={tab() === "diff"}
                            fallback={
                              <textarea
                                data-testid="conflict-merge-editor"
                                class="h-full min-h-[240px] w-full resize-none rounded-xl border border-ui-border bg-ui-surface-low p-3 font-mono text-[0.7813rem] leading-relaxed text-ui-ink outline-none focus:border-ui-primary"
                                value={mergedText()}
                                onInput={(e) => {
                                  setMergeDirty(true);
                                  setMergedText(e.currentTarget.value);
                                }}
                              />
                            }
                          >
                            <Show when={autoMerge()?.clean}>
                              <div
                                data-testid="conflict-automerge-banner"
                                class="mb-3 flex flex-wrap items-center justify-between gap-2 rounded-xl border border-emerald-500/35 bg-emerald-500/10 px-3.5 py-2 text-xs text-emerald-700 dark:text-emerald-300"
                              >
                                <span>{props.dict.conflictAutoMergeReady}</span>
                                <Show when={props.canWrite}>
                                  <NsButton
                                    variant="primary"
                                    size="sm"
                                    disabled={busy()}
                                    data-testid="conflict-automerge-btn"
                                    onClick={() => {
                                      const res = autoMerge();
                                      if (!res) return;
                                      void runResolution(() =>
                                        resolveManualMergeText(
                                          spacekernel.fs,
                                          t().fullPath,
                                          allHexes(),
                                          res.mergedText,
                                        ),
                                      );
                                    }}
                                  >
                                    <MergeIcon size={13} class="mr-1" />
                                    {props.dict.conflictAutoMergeAction}
                                  </NsButton>
                                </Show>
                              </div>
                            </Show>
                            <div class="overflow-hidden rounded-xl border border-ui-border bg-ui-surface-low font-mono text-[0.75rem] leading-[1.6]">
                              <For each={diffRows()}>
                                {(row) => (
                                  <div
                                    class={cn(
                                      "px-3 py-0.5 whitespace-pre-wrap break-all",
                                      row.kind === "removed" &&
                                        "bg-red-500/12 text-red-700 dark:text-red-300",
                                      row.kind === "added" &&
                                        "bg-emerald-500/12 text-emerald-700 dark:text-emerald-300",
                                      row.kind === "same" && "text-ui-ink/85",
                                    )}
                                  >
                                    <span class="mr-2 inline-block w-3 select-none opacity-65">
                                      {row.kind === "removed" ? "-" : row.kind === "added" ? "+" : " "}
                                    </span>
                                    <Show when={row.segments} fallback={row.text}>
                                      {(segs) => (
                                        <For each={segs()}>
                                          {(seg) =>
                                            seg.changed ? (
                                              <mark
                                                class={cn(
                                                  "rounded-[3px] px-[1px] text-current",
                                                  row.kind === "removed"
                                                    ? "bg-red-500/28"
                                                    : "bg-emerald-500/28",
                                                )}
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
                                  </div>
                                )}
                              </For>
                            </div>
                          </Show>
                        </Show>
                      </div>
                    </Show>
                  </Show>
                </div>

                <Show when={props.canWrite && hasConflict()}>
                  <footer class="flex shrink-0 flex-wrap items-center justify-between gap-2 border-t border-ui-border bg-ui-surface-low px-4 py-3">
                    <div class="flex flex-wrap items-center gap-2">
                      <NsButton
                        variant="outlined"
                        size="sm"
                        disabled={busy()}
                        onClick={() => {
                          const chosen = leftTip();
                          if (!chosen) return;
                          void runResolution(() =>
                            resolveKeepVersion(spacekernel.fs, t().fullPath, allHexes(), chosen.versionHex),
                          );
                        }}
                      >
                        {props.dict.conflictKeepVersion(leftIdx())}
                      </NsButton>
                      <NsButton
                        variant="outlined"
                        size="sm"
                        disabled={busy()}
                        onClick={() => {
                          const chosen = rightTip();
                          if (!chosen) return;
                          void runResolution(() =>
                            resolveKeepVersion(spacekernel.fs, t().fullPath, allHexes(), chosen.versionHex),
                          );
                        }}
                      >
                        {props.dict.conflictKeepVersion(rightIdx())}
                      </NsButton>
                      <NsButton
                        variant="tonal"
                        size="sm"
                        disabled={busy()}
                        onClick={() => {
                          const primary = leftTip();
                          const secondary = rightTip();
                          if (!primary || !secondary || primary.versionHex === secondary.versionHex) return;
                          void runResolution(() =>
                            resolveSaveBoth(
                              spacekernel.fs,
                              t().fullPath,
                              allHexes(),
                              primary.versionHex,
                              secondary.versionHex,
                            ),
                          );
                        }}
                      >
                        {props.dict.conflictSaveBoth}
                      </NsButton>
                    </div>

                    <Show when={bothTextual()}>
                      <NsButton
                        variant="primary"
                        size="sm"
                        disabled={busy()}
                        onClick={() => {
                          if (tab() !== "merge") {
                            setTab("merge");
                            return;
                          }
                          void runResolution(() =>
                            resolveManualMergeText(spacekernel.fs, t().fullPath, allHexes(), mergedText()),
                          );
                        }}
                      >
                        <MergeIcon size={14} class="mr-1.5" />
                        {tab() === "merge"
                          ? props.dict.conflictSaveMerged
                          : props.dict.conflictEditMerge}
                      </NsButton>
                    </Show>
                  </footer>
                </Show>
              </Dialog.Content>
            </div>
          </Dialog.Portal>
        )}
      </Show>
    </Dialog.Root>
  );
}
