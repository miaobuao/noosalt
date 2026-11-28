import { Show, createEffect, createSignal } from "solid-js";
import { Dialog, NsButton, NsSwitch } from "@spacekernel/ui";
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
    if (props.conflict) {
      setApplyAll(false);
    }
  });

  return (
    <Dialog.Root
      open={props.conflict !== null}
      onOpenChange={(open) => {
        if (!open) props.onResolve("cancel");
      }}
    >
      <Show when={props.conflict}>
        {(c) => (
          <Dialog.Portal>
            <Dialog.Overlay class="ns-anim-scrim fixed inset-0 z-999 bg-ui-scrim" />
            <div
              class="fixed inset-0 z-1000 flex items-center justify-center p-4"
              onClick={(e) => {
                if (e.target === e.currentTarget) props.onResolve("cancel");
              }}
            >
              <Dialog.Content
                class="ns-anim-dialog flex max-h-[calc(100dvh-24px)] w-full max-w-[400px] flex-col gap-4 overflow-y-auto rounded-ui-xl bg-ui-surface-high p-[clamp(16px,4vw,24px)] text-ui-ink shadow-[0_12px_36px_rgba(0,0,0,0.22)] outline-none"
                onOpenAutoFocus={(e) => {
                  e.preventDefault();
                  requestAnimationFrame(() => replaceBtnRef?.focus());
                }}
              >
                <Dialog.Title class="m-0 text-[1.125rem] font-semibold text-ui-ink">
                  {props.dict.overwriteTitle(c().fileName)}
                </Dialog.Title>
                <Dialog.Description class="text-[0.7813rem] leading-normal text-ui-muted">
                  <div>{props.dict.overwriteBody}</div>
                  <Show when={c().relativePath !== c().fileName}>
                    <div class="ns-mono mt-2 rounded-ui-xs bg-ui-surface-container px-2.5 py-1.5 text-[0.75rem] break-all text-ui-ink">
                      {c().relativePath}
                    </div>
                  </Show>
                  <Show when={c().remainingCount > 1}>
                    <div class="mt-3.5">
                      <NsSwitch
                        checked={applyAll()}
                        onChange={setApplyAll}
                        label={props.dict.applyToAllConflicts}
                      />
                    </div>
                  </Show>
                </Dialog.Description>
                <Show
                  when={c().remainingCount > 1}
                  fallback={
                    <div class="mt-1 flex justify-end gap-2">
                      <NsButton
                        variant="text"
                        onClick={() => props.onResolve("cancel")}
                      >
                        {props.dict.cancel}
                      </NsButton>
                      <NsButton
                        ref={replaceBtnRef}
                        variant="danger"
                        onClick={() => props.onResolve("replace")}
                      >
                        {props.dict.replace}
                      </NsButton>
                    </div>
                  }
                >
                  <div class="mt-1 flex items-center justify-between gap-2">
                    <NsButton
                      variant="text"
                      onClick={() => props.onResolve("cancel")}
                    >
                      {props.dict.cancelUpload}
                    </NsButton>
                    <div class="flex items-center gap-2">
                      <NsButton
                        variant="outlined"
                        onClick={() =>
                          props.onResolve(applyAll() ? "skip_all" : "skip")
                        }
                      >
                        {props.dict.skip}
                      </NsButton>
                      <NsButton
                        ref={replaceBtnRef}
                        variant="danger"
                        onClick={() =>
                          props.onResolve(applyAll() ? "replace_all" : "replace")
                        }
                      >
                        {props.dict.replace}
                      </NsButton>
                    </div>
                  </div>
                </Show>
              </Dialog.Content>
            </div>
          </Dialog.Portal>
        )}
      </Show>
    </Dialog.Root>
  );
}
