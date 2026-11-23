import { Show, createEffect, createSignal, onCleanup } from "solid-js";
import type { FilesDict } from "../locales";
import type {
  ConflictResolution,
  UploadConflictInfo,
} from "../upload/uploadRunner";

export interface ConflictModalProps {
  conflict: UploadConflictInfo | null;
  dict: FilesDict;
  onResolve: (choice: ConflictResolution) => void;
}

export function ConflictModal(props: ConflictModalProps) {
  const [applyAll, setApplyAll] = createSignal(false);
  let replaceBtnRef: HTMLButtonElement | undefined;

  createEffect(() => {
    if (!props.conflict) return;
    setApplyAll(false);
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        props.onResolve("cancel");
      }
    };
    document.addEventListener("keydown", onKey, true);
    onCleanup(() => document.removeEventListener("keydown", onKey, true));
    requestAnimationFrame(() => {
      replaceBtnRef?.focus();
    });
  });

  return (
    <Show when={props.conflict}>
      {(c) => (
        <div
          class="ns-modal-backdrop"
          onClick={(e) => {
            if (e.target === e.currentTarget) props.onResolve("cancel");
          }}
        >
          <div class="ns-modal" role="dialog" aria-modal="true">
            <h3 class="ns-modal-title">
              {props.dict.overwriteTitle(c().fileName)}
            </h3>
            <div class="ns-modal-body">
              <div>{props.dict.overwriteBody}</div>
              <Show when={c().relativePath !== c().fileName}>
                <div class="conflict-path ns-mono">{c().relativePath}</div>
              </Show>
              <Show when={c().remainingCount > 1}>
                <label class="conflict-apply-all">
                  <input
                    type="checkbox"
                    checked={applyAll()}
                    onChange={(e) => setApplyAll(e.currentTarget.checked)}
                  />
                  <span>{props.dict.applyToAllConflicts}</span>
                </label>
              </Show>
            </div>
            <Show
              when={c().remainingCount > 1}
              fallback={
                <div class="ns-modal-actions">
                  <button
                    type="button"
                    class="ns-btn ns-btn-text"
                    onClick={() => props.onResolve("cancel")}
                  >
                    {props.dict.cancel}
                  </button>
                  <button
                    ref={replaceBtnRef}
                    type="button"
                    class="ns-btn ns-btn-danger"
                    onClick={() => props.onResolve("replace")}
                  >
                    {props.dict.replace}
                  </button>
                </div>
              }
            >
              <div class="conflict-footer">
                <button
                  type="button"
                  class="ns-btn ns-btn-text"
                  onClick={() => props.onResolve("cancel")}
                >
                  {props.dict.cancelUpload}
                </button>
                <div class="conflict-footer-right">
                  <button
                    type="button"
                    class="ns-btn ns-btn-outlined"
                    onClick={() =>
                      props.onResolve(applyAll() ? "skip_all" : "skip")
                    }
                  >
                    {props.dict.skip}
                  </button>
                  <button
                    ref={replaceBtnRef}
                    type="button"
                    class="ns-btn ns-btn-danger"
                    onClick={() =>
                      props.onResolve(applyAll() ? "replace_all" : "replace")
                    }
                  >
                    {props.dict.replace}
                  </button>
                </div>
              </div>
            </Show>
          </div>
        </div>
      )}
    </Show>
  );
}
