import { For, Show, createMemo } from "solid-js";
import type { FilesDict } from "../locales";
import type {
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

export function UploadProgressCard(props: UploadProgressCardProps) {
  const isActive = () => {
    const p = props.progress?.phase;
    return p === "scanning" || p === "uploading";
  };

  const failedTasks = createMemo(() =>
    (props.progress?.tasks ?? []).filter((t) => t.status === "failed"),
  );
  const doneTasks = createMemo(() =>
    (props.progress?.tasks ?? []).filter((t) => t.status === "done"),
  );
  const skippedTasks = createMemo(() =>
    (props.progress?.tasks ?? []).filter((t) => t.status === "skipped"),
  );

  const uniqueFailureReasons = createMemo(() =>
    Array.from(
      new Set(
        failedTasks()
          .map((t) => t.error)
          .filter((msg): msg is string => Boolean(msg)),
      ),
    ),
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
    if (pr.phase === "scanning") return props.dict.uploadScanning;
    if (pr.phase === "uploading") {
      if (pr.totalFiles > 0) {
        return props.dict.uploadingTitle(
          Math.min(
            pr.totalFiles,
            pr.completedFiles + pr.skippedFiles + pr.failedFiles + 1,
          ),
          pr.totalFiles,
        );
      }
      return props.dict.uploadingFoldersOnly(pr.createdDirs, pr.totalDirs);
    }
    if (pr.phase === "cancelled") {
      return props.dict.uploadCancelledTitle(pr.completedFiles, pr.totalFiles);
    }
    if (pr.phase === "error") {
      return props.dict.opFailed;
    }
    const issueCount = Math.max(failedTasks().length, pr.errors.length);
    const skippedCount = skippedTasks().length;
    if (issueCount > 0 || skippedCount > 0) {
      return props.dict.uploadFinishedWithIssues(
        pr.completedFiles,
        issueCount,
        skippedCount,
      );
    }
    return props.dict.uploadDoneTitle(pr.completedFiles, pr.createdDirs);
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
          class={`upload-card${props.expanded ? " expanded" : ""}${hasIssues() && !isActive() ? " has-issues" : ""}`}
          role="status"
          aria-live="polite"
        >
          <div class="upload-card-head">
            <div class="upload-status-icon" aria-hidden="true">
              <Show when={isActive()}>
                <span class="upload-spinner" />
              </Show>
              <Show when={!isActive() && pr().phase === "done" && !hasIssues()}>
                <svg
                  class="upload-icon-ok"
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
                  class="upload-icon-warn"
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
                  class="upload-icon-muted"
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

            <div class="upload-title ns-truncate" title={titleText()}>
              {titleText()}
            </div>

            <div class="upload-head-controls">
              <Show when={pr().tasks.length > 0}>
                <button
                  type="button"
                  class={`ns-icon-btn upload-head-btn upload-expand-btn${props.expanded ? " expanded" : ""}`}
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
                  >
                    <polyline points="18 15 12 9 6 15" />
                  </svg>
                </button>
              </Show>
              <Show
                when={isActive()}
                fallback={
                  <button
                    type="button"
                    class="ns-icon-btn upload-head-btn"
                    title={props.dict.close}
                    aria-label={props.dict.close}
                    onClick={() => props.onDismiss()}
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
                    >
                      <line x1="18" y1="6" x2="6" y2="18" />
                      <line x1="6" y1="6" x2="18" y2="18" />
                    </svg>
                  </button>
                }
              >
                <button
                  type="button"
                  class="ns-btn ns-btn-text upload-cancel-btn"
                  onClick={() => props.onCancel()}
                >
                  {props.dict.cancelUpload}
                </button>
              </Show>
            </div>
          </div>

          <div class="upload-bar">
            <Show
              when={pr().phase !== "scanning"}
              fallback={<div class="upload-bar-fill indeterminate" />}
            >
              <Show
                when={!isActive() && hasIssues()}
                fallback={
                  <div
                    class={`upload-bar-fill${
                      pr().phase === "done"
                        ? " ok"
                        : pr().phase === "cancelled"
                          ? " muted"
                          : ""
                    }`}
                    style={{ width: `${overallPct()}%` }}
                  />
                }
              >
                <Show when={overallSegments().okPct > 0}>
                  <div
                    class="upload-bar-fill ok"
                    style={{ width: `${overallSegments().okPct}%` }}
                  />
                </Show>
                <Show when={overallSegments().errPct > 0}>
                  <div
                    class="upload-bar-fill error"
                    style={{ width: `${overallSegments().errPct}%` }}
                  />
                </Show>
              </Show>
            </Show>
          </div>

          <Show when={!props.expanded}>
            <div class="upload-meta">
              <Show
                when={pr().phase === "scanning"}
                fallback={
                  <>
                    <span
                      class="upload-current ns-truncate"
                      title={pr().currentName || pr().targetLabel}
                    >
                      {pr().currentName || pr().targetLabel}
                    </span>
                    <Show when={pr().totalBytes > 0}>
                      <span class="upload-bytes">
                        {props.dict.formatSize(pr().uploadedBytes)} /{" "}
                        {props.dict.formatSize(pr().totalBytes)}
                      </span>
                    </Show>
                  </>
                }
              >
                <span class="upload-current ns-truncate">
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
                          <div class="upload-collapse-failure">
                            {err().message}
                          </div>
                        )}
                      </Show>
                    }
                  >
                    <button
                      type="button"
                      class="upload-collapse-failure clickable"
                      onClick={() => props.onToggleExpand()}
                    >
                      <span class="upload-failure-reasons">
                        {uniqueFailureReasons().join(" · ")}
                      </span>
                      <span class="upload-failure-hint">
                        {props.dict.uploadExpandForFiles}
                      </span>
                    </button>
                  </Show>
                }
              >
                <div class="upload-collapse-failure">
                  <span class="upload-failure-name ns-mono">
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
            <div class="upload-task-list">
              <For each={orderedTasks()}>
                {(t) => (
                  <div class={`upload-task-row status-${t.status}`}>
                    <div class="upload-task-head">
                      <span
                        class="upload-task-icon"
                        aria-hidden="true"
                      >
                        <Show when={t.status === "uploading"}>
                          <span class="upload-mini-spinner" />
                        </Show>
                        <Show when={t.status === "queued"}>
                          <span class="upload-task-dot" />
                        </Show>
                        <Show when={t.status === "done"}>
                          <svg
                            class="upload-icon-ok"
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
                            class="upload-icon-warn"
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
                            class="upload-icon-muted"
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
                            class="upload-icon-muted"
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
                        class="upload-task-name ns-truncate"
                        title={t.relativePath}
                      >
                        {t.relativePath}
                      </span>
                      <span class="upload-task-status">
                        {taskStatusLabel(t)}
                      </span>
                    </div>
                    <div class="upload-task-bar">
                      <div
                        class={`upload-task-bar-fill ${t.status}`}
                        style={{ width: `${t.percent}%` }}
                      />
                    </div>
                    <Show when={t.status === "failed" && t.error}>
                      {(msg) => (
                        <div class="upload-task-error">{msg()}</div>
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
