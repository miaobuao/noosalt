import { Show } from "solid-js";
import {
  CopyIcon,
  CutIcon,
  DownloadIcon,
  NsButton,
  TrashIcon,
  XIcon,
} from "@spacekernel/ui";
import type { FilesDict } from "../locales";

export interface SelectionActionBarProps {
  selectedCount: number;
  totalCount: number;
  canWrite: boolean;
  canTransfer: boolean;
  canExport: boolean;
  canDelete: boolean;
  busy: boolean;
  dict: FilesDict;
  onSelectAll: () => void;
  onCopy: () => void;
  onCut: () => void;
  onExport: () => void;
  onDelete: () => void;
  onClear: () => void;
}

export function SelectionActionBar(props: SelectionActionBarProps) {
  const allSelected = () =>
    props.totalCount > 0 && props.selectedCount >= props.totalCount;

  return (
    <Show when={props.selectedCount > 0}>
      <div
        data-testid="selection-action-bar"
        role="region"
        aria-label={props.dict.selectedCount(props.selectedCount)}
        class="files-fade-in flex shrink-0 flex-wrap items-center justify-between gap-x-2 gap-y-1.5 border-t border-ui-border bg-ui-secondary-container/48 px-3.5 py-1.5 text-[0.7813rem]"
      >
        <div class="flex min-w-0 items-center gap-2">
          <span
            data-testid="selection-count-label"
            class="font-semibold whitespace-nowrap text-ui-on-secondary-container tabular-nums"
          >
            {props.dict.selectedCount(props.selectedCount)}
          </span>
          <NsButton
            size="xs"
            variant="text"
            data-testid="selection-select-all-btn"
            disabled={allSelected()}
            class="!min-h-7 px-2 text-[0.75rem]"
            onClick={() => props.onSelectAll()}
          >
            {props.dict.selectAll}
          </NsButton>
        </div>

        <div class="flex flex-wrap items-center gap-1.5">
          <Show when={props.canTransfer}>
            <NsButton
              size="xs"
              variant="outlined"
              data-testid="selection-copy-btn"
              disabled={props.busy}
              title={props.dict.copyItem}
              aria-label={props.dict.copyItem}
              class="!min-h-8 px-2.5 @max-[540px]:!h-8 @max-[540px]:!w-8 @max-[540px]:!px-0"
              onClick={() => props.onCopy()}
            >
              <CopyIcon size={14} strokeWidth={2} />
              <span class="@max-[540px]:hidden">{props.dict.copyItem}</span>
            </NsButton>
          </Show>

          <Show when={props.canWrite && props.canTransfer}>
            <NsButton
              size="xs"
              variant="outlined"
              data-testid="selection-cut-btn"
              disabled={props.busy}
              title={props.dict.cutItem}
              aria-label={props.dict.cutItem}
              class="!min-h-8 px-2.5 @max-[540px]:!h-8 @max-[540px]:!w-8 @max-[540px]:!px-0"
              onClick={() => props.onCut()}
            >
              <CutIcon size={14} strokeWidth={2} />
              <span class="@max-[540px]:hidden">{props.dict.cutItem}</span>
            </NsButton>
          </Show>

          <Show when={props.canExport}>
            <NsButton
              size="xs"
              variant="outlined"
              data-testid="selection-export-btn"
              disabled={props.busy}
              title={props.dict.exportToDevice}
              aria-label={props.dict.exportToDevice}
              class="!min-h-8 px-2.5 @max-[540px]:!h-8 @max-[540px]:!w-8 @max-[540px]:!px-0"
              onClick={() => props.onExport()}
            >
              <DownloadIcon size={14} strokeWidth={2} />
              <span class="@max-[540px]:hidden">{props.dict.exportToDevice}</span>
            </NsButton>
          </Show>

          <Show when={props.canWrite && props.canDelete}>
            <NsButton
              size="xs"
              variant="danger"
              data-testid="selection-delete-btn"
              disabled={props.busy}
              title={props.dict.delete}
              aria-label={props.dict.delete}
              class="!min-h-8 px-2.5 @max-[540px]:!h-8 @max-[540px]:!w-8 @max-[540px]:!px-0"
              onClick={() => props.onDelete()}
            >
              <TrashIcon size={14} strokeWidth={2} />
              <span class="@max-[540px]:hidden">{props.dict.delete}</span>
            </NsButton>
          </Show>

          <NsButton
            size="xs"
            variant="text"
            data-testid="selection-clear-btn"
            title={props.dict.clearSelection}
            aria-label={props.dict.clearSelection}
            class="!min-h-8 px-2 text-ui-muted hover:text-ui-ink @max-[540px]:!h-8 @max-[540px]:!w-8 @max-[540px]:!px-0"
            onClick={() => props.onClear()}
          >
            <XIcon size={14} strokeWidth={2} />
            <span class="@max-[540px]:hidden">{props.dict.clearSelection}</span>
          </NsButton>
        </div>
      </div>
    </Show>
  );
}
