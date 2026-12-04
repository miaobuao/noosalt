import { For, Show, createEffect, createMemo, createSignal } from "solid-js";
import {
  computeLineDiff,
  resolveMergeRegions,
  type ConflictChoice,
  type DiffInlineSegment,
  type ThreeWayMergeResult,
} from "../diff";

export interface ConflictMergeDict {
  mergeTitle: string;
  mergeSubtitle: (conflicts: number, resolved: number) => string;
  mergeBaseTag: (shortHex: string) => string;
  mergeOursLabel: string;
  mergeTheirsLabel: string;
  mergeAcceptAllOurs: string;
  mergeAcceptAllTheirs: string;
  mergeKeepOurs: string;
  mergeKeepTheirs: string;
  mergeKeepBoth: string;
  mergeEditCustom: string;
  mergeConflictIndex: (index: number) => string;
  mergeResolvedTag: string;
  mergePendingTag: string;
  mergeEmptyBlock: string;
  mergeSaveAction: string;
  mergeSaving: string;
  mergeCancel: string;
  mergeFoldedContext: (count: number) => string;
}

export interface ConflictMergeViewProps {
  visible: boolean;
  mergeResult: ThreeWayMergeResult | null;
  oursLabel?: string;
  theirsLabel?: string;
  baseVersionHex?: string | null;
  saving?: boolean;
  error?: string | null;
  dict: ConflictMergeDict;
  onApplyMerged: (mergedText: string) => Promise<void> | void;
  onCancel: () => void;
}

function renderInlineSegments(
  segments: DiffInlineSegment[] | undefined,
  fallbackText: string,
  markClass: string,
) {
  if (!segments) return fallbackText;
  return (
    <For each={segments}>
      {(seg) =>
        seg.changed ? (
          <mark data-testid="merge-inline-highlight" class={markClass}>
            {seg.text}
          </mark>
        ) : (
          seg.text
        )
      }
    </For>
  );
}

export function ConflictMergeView(props: ConflictMergeViewProps) {
  const [choices, setChoices] = createSignal<Record<string, ConflictChoice>>({});
  const [expandedClean, setExpandedClean] = createSignal<Record<number, boolean>>({});
  const [localError, setLocalError] = createSignal<string | null>(null);

  createEffect(() => {
    // Reset selections whenever a new merge session opens or changes.
    void props.mergeResult;
    if (props.visible) {
      setChoices({});
      setExpandedClean({});
      setLocalError(null);
    }
  });

  const conflictIds = createMemo(() => {
    const res = props.mergeResult;
    if (!res) return [];
    return res.regions
      .filter((r): r is Extract<typeof r, { kind: "conflict" }> => r.kind === "conflict")
      .map((r) => r.id);
  });

  const resolvedCount = createMemo(() => {
    const current = choices();
    return conflictIds().filter((id) => current[id] !== undefined).length;
  });

  const allResolved = createMemo(
    () => conflictIds().length > 0 && resolvedCount() === conflictIds().length,
  );

  const oursTitle = () => props.oursLabel || props.dict.mergeOursLabel;
  const theirsTitle = () => props.theirsLabel || props.dict.mergeTheirsLabel;

  function setHunkChoice(id: string, choice: ConflictChoice) {
    setChoices((prev) => ({ ...prev, [id]: choice }));
    setLocalError(null);
  }

  function applyChoiceToAll(choice: "ours" | "theirs") {
    const next: Record<string, ConflictChoice> = {};
    for (const id of conflictIds()) {
      next[id] = choice;
    }
    setChoices(next);
    setLocalError(null);
  }

  async function handleSave() {
    const res = props.mergeResult;
    if (!res || !allResolved() || props.saving) return;
    setLocalError(null);
    try {
      const merged = resolveMergeRegions(res.regions, choices(), res.trailingNewline);
      await props.onApplyMerged(merged);
    } catch (err) {
      setLocalError(err instanceof Error ? err.message : String(err));
    }
  }

  return (
    <Show when={props.visible && props.mergeResult}>
      {(mergeRes) => (
        <section
          data-testid="conflict-merge-view"
          class="flex min-h-0 flex-1 flex-col overflow-hidden bg-ui-surface text-ui-ink"
        >
          <header class="flex flex-wrap items-center justify-between gap-2.5 border-b border-ui-border bg-ui-surface-low px-4 py-2.5">
            <div class="min-w-0 space-y-0.5">
              <div class="flex flex-wrap items-center gap-2">
                <h2 class="m-0 text-sm font-semibold text-ui-ink">
                  {props.dict.mergeTitle}
                </h2>
                <span
                  data-testid="merge-progress-badge"
                  class={`rounded-full px-2 py-0.5 text-[0.6875rem] font-semibold ${
                    allResolved()
                      ? "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300"
                      : "bg-amber-500/15 text-amber-700 dark:text-amber-300"
                  }`}
                >
                  {props.dict.mergeSubtitle(conflictIds().length, resolvedCount())}
                </span>
                <Show when={props.baseVersionHex}>
                  {(hex) => (
                    <span class="ns-mono rounded-md bg-ui-surface-high px-1.5 py-0.5 text-[0.6875rem] text-ui-muted">
                      {props.dict.mergeBaseTag(hex().slice(0, 8))}
                    </span>
                  )}
                </Show>
              </div>
            </div>

            <div class="flex flex-wrap items-center gap-1.5">
              <button
                type="button"
                data-testid="merge-accept-all-ours"
                disabled={props.saving}
                class="h-7 cursor-pointer rounded-lg border border-ui-border bg-ui-surface px-2.5 text-xs font-medium text-ui-ink transition hover:bg-ui-surface-high disabled:opacity-50"
                onClick={() => applyChoiceToAll("ours")}
              >
                {props.dict.mergeAcceptAllOurs}
              </button>
              <button
                type="button"
                data-testid="merge-accept-all-theirs"
                disabled={props.saving}
                class="h-7 cursor-pointer rounded-lg border border-ui-border bg-ui-surface px-2.5 text-xs font-medium text-ui-ink transition hover:bg-ui-surface-high disabled:opacity-50"
                onClick={() => applyChoiceToAll("theirs")}
              >
                {props.dict.mergeAcceptAllTheirs}
              </button>
              <button
                type="button"
                data-testid="merge-cancel-btn"
                disabled={props.saving}
                class="h-7 cursor-pointer rounded-lg border border-ui-border bg-transparent px-2.5 text-xs font-medium text-ui-muted transition hover:bg-ui-surface-high hover:text-ui-ink disabled:opacity-50"
                onClick={() => props.onCancel()}
              >
                {props.dict.mergeCancel}
              </button>
              <button
                type="button"
                data-testid="merge-save-btn"
                disabled={!allResolved() || props.saving}
                class="h-7 cursor-pointer rounded-lg border-0 bg-ui-primary px-3 text-xs font-semibold text-ui-on-primary transition hover:opacity-92 disabled:cursor-not-allowed disabled:opacity-45"
                onClick={() => void handleSave()}
              >
                {props.saving ? props.dict.mergeSaving : props.dict.mergeSaveAction}
              </button>
            </div>
          </header>

          <Show when={props.error || localError()}>
            {(errMsg) => (
              <div
                data-testid="merge-error-banner"
                class="shrink-0 border-b border-ui-border bg-ui-error-container/70 px-4 py-2 text-xs font-medium text-ui-error"
              >
                {errMsg()}
              </div>
            )}
          </Show>

          <div class="min-h-0 flex-1 space-y-3 overflow-y-auto p-4">
            <For each={mergeRes().regions}>
              {(region, regionIdx) => {
                if (region.kind === "clean") {
                  const isExpanded = () => !!expandedClean()[regionIdx()];
                  const shouldFold = () => !isExpanded() && region.lines.length > 8;
                  const headLines = () =>
                    shouldFold() ? region.lines.slice(0, 3) : region.lines;
                  const tailLines = () =>
                    shouldFold() ? region.lines.slice(-3) : [];
                  const skippedCount = () =>
                    shouldFold() ? region.lines.length - 6 : 0;

                  return (
                    <div class="overflow-hidden rounded-xl border border-ui-border/70 bg-ui-surface-low/60 font-mono text-[0.7813rem] leading-[1.55] text-ui-muted">
                      <For each={headLines()}>
                        {(line) => (
                          <div class="px-3.5 py-px whitespace-pre-wrap [overflow-wrap:anywhere]">
                            {line || "\u00A0"}
                          </div>
                        )}
                      </For>
                      <Show when={skippedCount() > 0}>
                        <button
                          type="button"
                          class="block w-full cursor-pointer border-y border-ui-border/60 bg-ui-surface-high/50 px-3.5 py-1 text-left font-sans text-[0.7188rem] text-ui-muted transition hover:bg-ui-surface-high hover:text-ui-ink"
                          onClick={() =>
                            setExpandedClean((prev) => ({
                              ...prev,
                              [regionIdx()]: true,
                            }))
                          }
                        >
                          {props.dict.mergeFoldedContext(skippedCount())}
                        </button>
                      </Show>
                      <For each={tailLines()}>
                        {(line) => (
                          <div class="px-3.5 py-px whitespace-pre-wrap [overflow-wrap:anywhere]">
                            {line || "\u00A0"}
                          </div>
                        )}
                      </For>
                    </div>
                  );
                }

                const conflictNumber = () =>
                  conflictIds().indexOf(region.id) + 1;
                const currentChoice = () => choices()[region.id];
                const isCustom = () => {
                  const c = currentChoice();
                  return typeof c === "object" && c !== null && "custom" in c;
                };
                const customText = () => {
                  const c = currentChoice();
                  if (typeof c === "object" && c !== null && "custom" in c) {
                    return c.custom;
                  }
                  return region.oursLines.join("\n");
                };

                const sideDiff = createMemo(() =>
                  computeLineDiff(
                    region.oursLines.join("\n"),
                    region.theirsLines.join("\n"),
                  ),
                );
                const oursAnnotated = createMemo(() =>
                  sideDiff().lines.filter((l) => l.kind !== "add"),
                );
                const theirsAnnotated = createMemo(() =>
                  sideDiff().lines.filter((l) => l.kind !== "remove"),
                );

                return (
                  <div
                    data-testid={`merge-conflict-${region.id}`}
                    class={`overflow-hidden rounded-xl border ${
                      currentChoice() !== undefined
                        ? "border-emerald-500/45 bg-ui-surface"
                        : "border-amber-500/55 bg-ui-surface"
                    }`}
                  >
                    <div class="flex flex-wrap items-center justify-between gap-2 border-b border-ui-border bg-ui-surface-low px-3.5 py-2">
                      <div class="flex items-center gap-2">
                        <span class="text-xs font-semibold text-ui-ink">
                          {props.dict.mergeConflictIndex(conflictNumber())}
                        </span>
                        <span
                          class={`rounded-full px-2 py-0.5 text-[0.6875rem] font-medium ${
                            currentChoice() !== undefined
                              ? "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300"
                              : "bg-amber-500/15 text-amber-700 dark:text-amber-300"
                          }`}
                        >
                          {currentChoice() !== undefined
                            ? props.dict.mergeResolvedTag
                            : props.dict.mergePendingTag}
                        </span>
                      </div>

                      <div class="flex flex-wrap items-center gap-1">
                        <button
                          type="button"
                          data-testid={`merge-choose-ours-${region.id}`}
                          class={`h-6 cursor-pointer rounded-md border px-2 text-[0.7188rem] font-medium transition ${
                            currentChoice() === "ours"
                              ? "border-ui-primary bg-ui-primary text-ui-on-primary"
                              : "border-ui-border bg-ui-surface text-ui-ink hover:bg-ui-surface-high"
                          }`}
                          onClick={() => setHunkChoice(region.id, "ours")}
                        >
                          {props.dict.mergeKeepOurs}
                        </button>
                        <button
                          type="button"
                          data-testid={`merge-choose-theirs-${region.id}`}
                          class={`h-6 cursor-pointer rounded-md border px-2 text-[0.7188rem] font-medium transition ${
                            currentChoice() === "theirs"
                              ? "border-ui-primary bg-ui-primary text-ui-on-primary"
                              : "border-ui-border bg-ui-surface text-ui-ink hover:bg-ui-surface-high"
                          }`}
                          onClick={() => setHunkChoice(region.id, "theirs")}
                        >
                          {props.dict.mergeKeepTheirs}
                        </button>
                        <button
                          type="button"
                          data-testid={`merge-choose-both-${region.id}`}
                          class={`h-6 cursor-pointer rounded-md border px-2 text-[0.7188rem] font-medium transition ${
                            currentChoice() === "both"
                              ? "border-ui-primary bg-ui-primary text-ui-on-primary"
                              : "border-ui-border bg-ui-surface text-ui-ink hover:bg-ui-surface-high"
                          }`}
                          onClick={() => setHunkChoice(region.id, "both")}
                        >
                          {props.dict.mergeKeepBoth}
                        </button>
                        <button
                          type="button"
                          data-testid={`merge-choose-custom-${region.id}`}
                          class={`h-6 cursor-pointer rounded-md border px-2 text-[0.7188rem] font-medium transition ${
                            isCustom()
                              ? "border-ui-primary bg-ui-primary text-ui-on-primary"
                              : "border-ui-border bg-ui-surface text-ui-ink hover:bg-ui-surface-high"
                          }`}
                          onClick={() =>
                            setHunkChoice(region.id, {
                              custom: customText(),
                            })
                          }
                        >
                          {props.dict.mergeEditCustom}
                        </button>
                      </div>
                    </div>

                    <div class="grid grid-cols-1 divide-y divide-ui-border md:grid-cols-2 md:divide-x md:divide-y-0">
                      <div
                        class={`min-w-0 ${
                          currentChoice() === "ours" || currentChoice() === "both"
                            ? "bg-ui-primary-container/15"
                            : ""
                        }`}
                      >
                        <div class="border-b border-ui-border/70 bg-ui-surface-low/70 px-3 py-1 text-[0.6875rem] font-semibold tracking-wide text-ui-muted uppercase">
                          {oursTitle()}
                        </div>
                        <div class="p-2.5 font-mono text-[0.7813rem] leading-[1.55]">
                          <Show
                            when={region.oursLines.length > 0}
                            fallback={
                              <span class="font-sans text-xs italic text-ui-muted">
                                {props.dict.mergeEmptyBlock}
                              </span>
                            }
                          >
                            <For each={oursAnnotated()}>
                              {(line) => (
                                <div
                                  class={`rounded px-1.5 py-px whitespace-pre-wrap [overflow-wrap:anywhere] ${
                                    line.kind === "remove"
                                      ? "bg-sky-500/12 text-ui-ink"
                                      : "text-ui-muted"
                                  }`}
                                >
                                  {renderInlineSegments(
                                    line.segments,
                                    line.text || "\u00A0",
                                    "rounded-[3px] bg-sky-500/28 px-[1px] text-ui-ink",
                                  )}
                                </div>
                              )}
                            </For>
                          </Show>
                        </div>
                      </div>

                      <div
                        class={`min-w-0 ${
                          currentChoice() === "theirs" || currentChoice() === "both"
                            ? "bg-emerald-500/8"
                            : ""
                        }`}
                      >
                        <div class="border-b border-ui-border/70 bg-ui-surface-low/70 px-3 py-1 text-[0.6875rem] font-semibold tracking-wide text-ui-muted uppercase">
                          {theirsTitle()}
                        </div>
                        <div class="p-2.5 font-mono text-[0.7813rem] leading-[1.55]">
                          <Show
                            when={region.theirsLines.length > 0}
                            fallback={
                              <span class="font-sans text-xs italic text-ui-muted">
                                {props.dict.mergeEmptyBlock}
                              </span>
                            }
                          >
                            <For each={theirsAnnotated()}>
                              {(line) => (
                                <div
                                  class={`rounded px-1.5 py-px whitespace-pre-wrap [overflow-wrap:anywhere] ${
                                    line.kind === "add"
                                      ? "bg-emerald-500/12 text-ui-ink"
                                      : "text-ui-muted"
                                  }`}
                                >
                                  {renderInlineSegments(
                                    line.segments,
                                    line.text || "\u00A0",
                                    "rounded-[3px] bg-emerald-500/28 px-[1px] text-ui-ink",
                                  )}
                                </div>
                              )}
                            </For>
                          </Show>
                        </div>
                      </div>
                    </div>

                    <Show when={isCustom()}>
                      <div class="border-t border-ui-border bg-ui-surface-low/50 p-3">
                        <textarea
                          data-testid={`merge-custom-input-${region.id}`}
                          rows={Math.max(
                            3,
                            Math.min(12, customText().split("\n").length + 1),
                          )}
                          class="w-full resize-y rounded-lg border border-ui-border bg-ui-surface p-2.5 font-mono text-[0.7813rem] leading-[1.55] text-ui-ink outline-none focus:border-ui-primary"
                          value={customText()}
                          onInput={(ev) =>
                            setHunkChoice(region.id, {
                              custom: ev.currentTarget.value,
                            })
                          }
                        />
                      </div>
                    </Show>
                  </div>
                );
              }}
            </For>
          </div>
        </section>
      )}
    </Show>
  );
}
