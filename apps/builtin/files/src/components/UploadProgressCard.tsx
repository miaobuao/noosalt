import { For, Show, createMemo } from "solid-js";
import { NsButton, NsIconButton, XIcon, cn } from "@spacekernel/ui";
import type { FilesDict } from "../locales";
import type {
  FailedUploadTaskItem,
  UploadProgress,
  UploadTaskItem,
  UploadTaskStatus,
} from "../upload/uploadRunner";

export interface UploadProgressCardProps {
  progress: UploadProgress | null;
  expanded: boolean;
  dict: FilesDict;
  onToggleExpand: () => void;
  onCancel: () => void;
  onDismiss: () => void;
}

const FINISHED_STATUS_PRIORITY: Record<UploadTaskStatus, number> = {
  failed: 0,
  cancelled: 1,
  skipped: 2,
  queued: 3,
  uploading: 4,
  done: 5,
};

const TASK_BAR_CLASS: Record<UploadTaskStatus, string> = {
  uploading: "bg-ui-primary",
  queued: "bg-ui-primary",
  done: "bg-ui-success",
  failed: "bg-ui-error",
  skipped: "bg-ui-muted",
  cancelled: "bg-ui-muted",
};

export function UploadProgressCard(props: UploadProgressCardProps) {
  const isActive = () => {
    const p = props.progress?.phase;
    return p === "scanning" || p === "uploading";
  };

  const failedTasks = createMemo(() =>
    (props.progress?.tasks ?? []).filter(
      (t): t is FailedUploadTaskItem => t.status === "failed",
    ),
  );
  const doneTasks = createMemo(() =>
    (props.progress?.tasks ?? []).filter((t) => t.status === "done"),
  );
  const skippedTasks = createMemo(() =>
    (props.progress?.tasks ?? []).filter((t) => t.status === "skipped"),
  );

  const uniqueFailureReasons = createMemo(() =>
    Array.from(new Set(failedTasks().map((t) => t.error).filter(Boolean))),
  );

  const hasIssues = () => {
    const pr = props.progress;
    if (!pr) return false;
    return (
      pr.phase === "error" ||
      failedTasks().length > 0 ||
      pr.errors.length > 0
    );
  };

  const overallPct = () => {
    const pr = props.progress;
    if (!pr) return 0;
    if (pr.phase === "done") return 100;
    const tasks = pr.tasks;
    if (pr.totalBytes > 0 && tasks.length > 0) {
      let weighted = 0;
      for (const t of tasks) {
        if (t.status === "done" || t.status === "skipped" || t.status === "failed") {
          weighted += t.totalBytes;
        } else if (t.status === "uploading") {
          weighted += Math.round(t.totalBytes * (t.percent / 100));
        }
      }
      return Math.min(100, Math.round((weighted / pr.totalBytes) * 100));
    }
    if (tasks.length > 0) {
      const sumPct = tasks.reduce((acc, t) => acc + t.percent, 0);
      return Math.min(100, Math.round(sumPct / tasks.length));
    }
    if (pr.totalDirs > 0) {
      return Math.min(100, Math.round((pr.createdDirs / pr.totalDirs) * 100));
    }
    return 0;
  };

  const overallSegments = createMemo(() => {
    const pr = props.progress;
    if (!pr) return { okPct: 0, errPct: 0 };
    const tasks = pr.tasks;
    const errCount = failedTasks().length;
    if (tasks.length === 0) {
      return errCount > 0 || pr.errors.length > 0
        ? { okPct: 0, errPct: 100 }
        : { okPct: 100, errPct: 0 };
    }
    const okCount = doneTasks().length;
    const total = tasks.length;
    let errPct = errCount > 0 ? Math.max(8, (errCount / total) * 100) : 0;
    let okPct = okCount > 0 ? (okCount / total) * 100 : 0;
    if (okPct + errPct > 100) {
      okPct = Math.max(0, 100 - errPct);
    }
    errPct = Math.min(100, errPct);
    return { okPct, errPct };
  });

  const orderedTasks = createMemo<UploadTaskItem[]>(() => {
    const tasks = props.progress?.tasks ?? [];
    if (isActive()) return tasks;
    return tasks
      .map((item, idx) => ({ item, idx }))
      .sort((a, b) => {
        const diff =
          FINISHED_STATUS_PRIORITY[a.item.status] -
          FINISHED_STATUS_PRIORITY[b.item.status];
        return diff !== 0 ? diff : a.idx - b.idx;
      })
      .map((x) => x.item);
  });

  const titleText = () => {
    const pr = props.progress;
    if (!pr) return "";
    const isExport = pr.direction === "export";
    if (pr.phase === "scanning") {
      return isExport ? props.dict.exportScanning : props.dict.uploadScanning;
    }
    if (pr.phase === "uploading") {
      if (pr.totalFiles > 0) {
        const current = Math.min(
          pr.totalFiles,
          pr.completedFiles + pr.skippedFiles + pr.failedFiles + 1,
        );
        return isExport
          ? props.dict.exportingTitle(current, pr.totalFiles)
          : props.dict.uploadingTitle(current, pr.totalFiles);
      }
      return props.dict.uploadingFoldersOnly(pr.createdDirs, pr.totalDirs);
    }
    if (pr.phase === "cancelled") {
      return isExport
        ? props.dict.exportCancelledTitle(pr.completedFiles, pr.totalFiles)
        : props.dict.uploadCancelledTitle(pr.completedFiles, pr.totalFiles);
    }
    if (pr.phase === "error") {
      return props.dict.opFailed;
    }
    const issueCount = Math.max(failedTasks().length, pr.errors.length);
    const skippedCount = skippedTasks().length;
    if (issueCount > 0 || skippedCount > 0) {
      return isExport
        ? props.dict.exportFinishedWithIssues(
            pr.completedFiles,
            issueCount,
            skippedCount,
          )
        : props.dict.uploadFinishedWithIssues(
            pr.completedFiles,
            issueCount,
            skippedCount,
          );
    }
    return isExport
      ? props.dict.exportDoneTitle(pr.completedFiles, pr.createdDirs)
      : props.dict.uploadDoneTitle(pr.completedFiles, pr.createdDirs);
  };

  const taskStatusLabel = (t: UploadTaskItem): string => {
    switch (t.status) {
      case "uploading":
        return `${t.percent}%`;
      case "queued":
        return props.dict.uploadTaskQueued;
      case "done":
        return t.kind === "dir"
          ? props.dict.folderLabel
          : props.dict.formatSize(t.totalBytes);
      case "skipped":
        return props.dict.uploadTaskSkipped;
      case "failed":
        return props.dict.uploadTaskFailed;
      case "cancelled":
        return props.dict.uploadTaskCancelled;
    }
  };

  return (
    <Show when={props.progress}>
      {(pr) => (
        <aside
          class={cn(
            "files-fade-in absolute right-4 bottom-9 z-40 flex flex-col gap-2 rounded-ui-lg border bg-ui-surface-high/96 px-3.5 py-3 shadow-[0_12px_32px_rgba(15,23,42,0.22)] backdrop-blur-[16px] transition-[width] duration-240 max-[540px]:right-2.5 max-[540px]:bottom-8 max-[540px]:left-2.5 max-[540px]:w-auto",
            props.expanded ? "w-[min(410px,calc(100%-32px))]" : "w-[min(340px,calc(100%-32px))]",
            hasIssues() && !isActive() ? "border-ui-error/46" : "border-ui-border",
          )}
          role="status"
          aria-live="polite"
        >
          <div class="flex min-w-0 items-center gap-2">
            <div
              class="inline-flex h-5 w-5 shrink-0 items-center justify-center"
              aria-hidden="true"
            >
              <Show when={isActive()}>
                <span class="h-[15px] w-[15px] animate-spin rounded-full border-2 border-ui-primary/24 border-t-ui-primary" />
              </Show>
              <Show when={!isActive() && pr().phase === "done" && !hasIssues()}>
                <svg
                  class="text-ui-success"
                  width="16"
                  height="16"
                  viewBox="0 0 24 24"
                  fill="none"
                  stroke="currentColor"
                  stroke-width="2.4"
                  stroke-linecap="round"
                  stroke-linejoin="round"
                >
                  <polyline points="20 6 9 17 4 12" />
                </svg>
              </Show>
              <Show when={!isActive() && hasIssues()}>
                <svg
                  class="text-ui-error"
                  width="16"
                  height="16"
                  viewBox="0 0 24 24"
                  fill="none"
                  stroke="currentColor"
                  stroke-width="2.2"
                  stroke-linecap="round"
                  stroke-linejoin="round"
                >
                  <circle cx="12" cy="12" r="10" />
                  <line x1="12" y1="8" x2="12" y2="12" />
                  <line x1="12" y1="16" x2="12.01" y2="16" />
                </svg>
              </Show>
              <Show when={pr().phase === "cancelled" && !hasIssues()}>
                <svg
                  class="text-ui-muted"
                  width="16"
                  height="16"
                  viewBox="0 0 24 24"
                  fill="none"
                  stroke="currentColor"
                  stroke-width="2.2"
                  stroke-linecap="round"
                  stroke-linejoin="round"
                >
                  <circle cx="12" cy="12" r="10" />
                  <line x1="15" y1="9" x2="9" y2="15" />
                  <line x1="9" y1="9" x2="15" y2="15" />
                </svg>
              </Show>
            </div>

            <div
              class="ns-truncate flex-1 text-[0.8125rem] font-semibold text-ui-ink"
              title={titleText()}
            >
              {titleText()}
            </div>

            <div class="inline-flex shrink-0 items-center gap-0.5">
              <Show when={pr().tasks.length > 0}>
                <NsIconButton
                  size="sm"
                  class="!h-7 !w-7"
                  title={
                    props.expanded
                      ? props.dict.uploadCollapse
                      : props.dict.uploadExpand
                  }
                  aria-label={
                    props.expanded
                      ? props.dict.uploadCollapse
                      : props.dict.uploadExpand
                  }
                  aria-expanded={props.expanded}
                  onClick={() => props.onToggleExpand()}
                >
                  <svg
                    width="14"
                    height="14"
                    viewBox="0 0 24 24"
                    fill="none"
                    stroke="currentColor"
                    stroke-width="2.2"
                    stroke-linecap="round"
                    stroke-linejoin="round"
                    class={cn(
                      "transition-transform duration-140",
                      props.expanded && "rotate-180",
                    )}
                  >
                    <polyline points="18 15 12 9 6 15" />
                  </svg>
                </NsIconButton>
              </Show>
              <Show
                when={isActive()}
                fallback={
                  <NsIconButton
                    size="sm"
                    class="!h-7 !w-7"
                    title={props.dict.close}
                    aria-label={props.dict.close}
                    onClick={() => props.onDismiss()}
                  >
                    <XIcon size={14} strokeWidth={2.2} />
                  </NsIconButton>
                }
              >
                <NsButton
                  variant="text"
                  size="sm"
                  class="!min-h-7 !px-2.5 text-[0.75rem]"
                  onClick={() => props.onCancel()}
                >
                  {props.dict.cancelUpload}
                </NsButton>
              </Show>
            </div>
          </div>

          <div class="relative flex h-[5px] gap-0.5 overflow-hidden rounded-ui-pill bg-ui-surface-container">
            <Show
              when={pr().phase !== "scanning"}
              fallback={
                <div class="files-indeterminate absolute top-0 left-0 h-full w-[42%] rounded-ui-pill bg-ui-primary" />
              }
            >
              <Show
                when={!isActive() && hasIssues()}
                fallback={
                  <div
                    class={cn(
                      "h-full shrink-0 rounded-ui-pill transition-[width] duration-160",
                      pr().phase === "done"
                        ? "bg-ui-success"
                        : pr().phase === "cancelled"
                          ? "bg-ui-muted"
                          : "bg-ui-primary",
                    )}
                    style={{ width: `${overallPct()}%` }}
                  />
                }
              >
                <Show when={overallSegments().okPct > 0}>
                  <div
                    class="h-full shrink-0 rounded-ui-pill bg-ui-success transition-[width] duration-160"
                    style={{ width: `${overallSegments().okPct}%` }}
                  />
                </Show>
                <Show when={overallSegments().errPct > 0}>
                  <div
                    class="h-full shrink-0 rounded-ui-pill bg-ui-error transition-[width] duration-160"
                    style={{ width: `${overallSegments().errPct}%` }}
                  />
                </Show>
              </Show>
            </Show>
          </div>

          <Show when={!props.expanded}>
            <div class="flex min-w-0 items-center justify-between gap-2.5 text-[0.7188rem] text-ui-muted">
              <Show
                when={pr().phase === "scanning"}
                fallback={
                  <>
                    <span
                      class="ns-truncate min-w-0 flex-1"
                      title={pr().currentName || pr().targetLabel}
                    >
                      {pr().currentName || pr().targetLabel}
                    </span>
                    <Show when={pr().totalBytes > 0}>
                      <span class="shrink-0 whitespace-nowrap">
                        {props.dict.formatSize(pr().uploadedBytes)} /{" "}
                        {props.dict.formatSize(pr().totalBytes)}
                      </span>
                    </Show>
                  </>
                }
              >
                <span class="ns-truncate min-w-0 flex-1">
                  {props.dict.uploadScanningCount(
                    pr().totalFiles,
                    pr().totalDirs,
                  )}
                </span>
              </Show>
            </div>

            <Show when={!isActive() && hasIssues()}>
              <Show
                when={failedTasks().length === 1}
                fallback={
                  <Show
                    when={failedTasks().length > 1}
                    fallback={
                      <Show when={pr().errors[0]}>
                        {(err) => (
                          <div class="rounded-ui-sm bg-ui-error-container/56 px-2.5 py-[7px] text-left text-[0.7188rem] leading-[1.4] break-words text-ui-on-error-container">
                            {err().message}
                          </div>
                        )}
                      </Show>
                    }
                  >
                    <button
                      type="button"
                      class="flex w-full cursor-pointer items-center justify-between gap-2 rounded-ui-sm border-0 bg-ui-error-container/56 px-2.5 py-[7px] text-left font-[inherit] text-[0.7188rem] leading-[1.4] break-words text-ui-on-error-container transition hover:brightness-96"
                      onClick={() => props.onToggleExpand()}
                    >
                      <span class="min-w-0 flex-1">
                        {uniqueFailureReasons().join(" · ")}
                      </span>
                      <span class="shrink-0 font-semibold whitespace-nowrap opacity-85">
                        {props.dict.uploadExpandForFiles}
                      </span>
                    </button>
                  </Show>
                }
              >
                <div class="rounded-ui-sm bg-ui-error-container/56 px-2.5 py-[7px] text-left text-[0.7188rem] leading-[1.4] break-words text-ui-on-error-container">
                  <span class="ns-mono font-semibold">
                    {failedTasks()[0]?.relativePath}
                  </span>
                  <Show when={failedTasks()[0]?.error}>
                    {(msg) => <span> — {msg()}</span>}
                  </Show>
                </div>
              </Show>
            </Show>
          </Show>

          <Show when={props.expanded && pr().tasks.length > 0}>
            <div class="ns-anim-slide-down mt-0.5 flex max-h-[min(260px,50dvh)] flex-col gap-1.5 overflow-y-auto pr-0.5">
              <For each={orderedTasks()}>
                {(t) => (
                  <div
                    class={cn(
                      "flex flex-col gap-1 rounded-ui-sm border px-2 py-1.5",
                      t.status === "failed"
                        ? "border-ui-error/30 bg-ui-error-container/34"
                        : "border-transparent bg-ui-surface-low",
                      (t.status === "skipped" || t.status === "cancelled") &&
                        "opacity-72",
                    )}
                  >
                    <div class="flex min-w-0 items-center gap-1.5 text-[0.75rem]">
                      <span
                        class="inline-flex h-3.5 w-3.5 shrink-0 items-center justify-center"
                        aria-hidden="true"
                      >
                        <Show when={t.status === "uploading"}>
                          <span class="h-[11px] w-[11px] animate-spin rounded-full border-[1.8px] border-ui-primary/24 border-t-ui-primary" />
                        </Show>
                        <Show when={t.status === "queued"}>
                          <span class="h-1.5 w-1.5 rounded-full bg-ui-outline-variant" />
                        </Show>
                        <Show when={t.status === "done"}>
                          <svg
                            class="text-ui-success"
                            width="12"
                            height="12"
                            viewBox="0 0 24 24"
                            fill="none"
                            stroke="currentColor"
                            stroke-width="2.5"
                            stroke-linecap="round"
                            stroke-linejoin="round"
                          >
                            <polyline points="20 6 9 17 4 12" />
                          </svg>
                        </Show>
                        <Show when={t.status === "failed"}>
                          <svg
                            class="text-ui-error"
                            width="12"
                            height="12"
                            viewBox="0 0 24 24"
                            fill="none"
                            stroke="currentColor"
                            stroke-width="2.4"
                            stroke-linecap="round"
                            stroke-linejoin="round"
                          >
                            <circle cx="12" cy="12" r="10" />
                            <line x1="12" y1="8" x2="12" y2="12" />
                            <line x1="12" y1="16" x2="12.01" y2="16" />
                          </svg>
                        </Show>
                        <Show when={t.status === "skipped"}>
                          <svg
                            class="text-ui-muted"
                            width="12"
                            height="12"
                            viewBox="0 0 24 24"
                            fill="none"
                            stroke="currentColor"
                            stroke-width="2.4"
                            stroke-linecap="round"
                            stroke-linejoin="round"
                          >
                            <line x1="5" y1="12" x2="19" y2="12" />
                          </svg>
                        </Show>
                        <Show when={t.status === "cancelled"}>
                          <svg
                            class="text-ui-muted"
                            width="12"
                            height="12"
                            viewBox="0 0 24 24"
                            fill="none"
                            stroke="currentColor"
                            stroke-width="2.4"
                            stroke-linecap="round"
                            stroke-linejoin="round"
                          >
                            <line x1="18" y1="6" x2="6" y2="18" />
                            <line x1="6" y1="6" x2="18" y2="18" />
                          </svg>
                        </Show>
                      </span>
                      <span
                        class="ns-truncate min-w-0 flex-1 font-medium text-ui-ink"
                        title={t.relativePath}
                      >
                        {t.relativePath}
                      </span>
                      <span
                        class={cn(
                          "shrink-0 text-[0.6875rem] whitespace-nowrap",
                          t.status === "failed"
                            ? "font-semibold text-ui-error"
                            : "text-ui-muted",
                        )}
                      >
                        {taskStatusLabel(t)}
                      </span>
                    </div>
                    <div class="h-[3px] overflow-hidden rounded-ui-pill bg-ui-surface-container">
                      <div
                        class={cn(
                          "h-full rounded-ui-pill transition-[width] duration-120",
                          TASK_BAR_CLASS[t.status],
                        )}
                        style={{ width: `${t.percent}%` }}
                      />
                    </div>
                    <Show when={t.status === "failed" && t.error}>
                      {(msg) => (
                        <div class="pl-5 text-[0.6875rem] leading-[1.35] break-words text-ui-error">
                          {msg()}
                        </div>
                      )}
                    </Show>
                  </div>
                )}
              </For>
            </div>
          </Show>
        </aside>
      )}
    </Show>
  );
}
