import { Show } from "solid-js";
import { UploadIcon } from "@spacekernel/ui";
import type { FilesDict } from "../locales";

export interface DropOverlayProps {
  visible: boolean;
  targetLabel: string;
  dict: FilesDict;
}

export function DropOverlay(props: DropOverlayProps) {
  return (
    <Show when={props.visible}>
      <div
        class="files-fade-in pointer-events-none absolute inset-2 z-25 flex items-center justify-center rounded-ui-lg border-2 border-dashed border-ui-primary bg-ui-primary-container/34 p-4 backdrop-blur-[2px]"
        aria-hidden="true"
      >
        <div class="flex max-w-[min(360px,100%)] flex-col items-center gap-2 rounded-ui-xl border border-ui-primary/36 bg-ui-surface-high/94 px-7 py-5 text-center shadow-[0_12px_32px_rgba(15,23,42,0.16)]">
          <div class="inline-flex h-[52px] w-[52px] items-center justify-center rounded-ui-md bg-ui-primary-container text-ui-on-primary-container">
            <UploadIcon size={28} strokeWidth={2} />
          </div>
          <div class="text-[0.9063rem] font-semibold break-words text-ui-ink">
            {props.dict.dropIntoFolder(props.targetLabel)}
          </div>
          <div class="text-[0.75rem] text-ui-muted">{props.dict.dropHintSub}</div>
        </div>
      </div>
    </Show>
  );
}
