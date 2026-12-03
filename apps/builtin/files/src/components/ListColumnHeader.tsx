import { Show } from "solid-js";
import { ArrowDownIcon, ArrowUpIcon, CheckIcon, cn } from "@spacekernel/ui";
import type { FilesDict } from "../locales";
import type { FilesSortKey, FilesSortSpec } from "../ops/fileOps";

export interface ListColumnHeaderProps {
  sortSpec: FilesSortSpec;
  allSelected: boolean;
  someSelected: boolean;
  dict: FilesDict;
  onToggleSelectAll: () => void;
  onSortColumn: (key: FilesSortKey) => void;
}

export function ListColumnHeader(props: ListColumnHeaderProps) {
  function renderArrow(key: FilesSortKey) {
    return (
      <Show when={props.sortSpec.key === key}>
        <Show
          when={props.sortSpec.dir === "asc"}
          fallback={<ArrowDownIcon size={11} strokeWidth={2.3} />}
        >
          <ArrowUpIcon size={11} strokeWidth={2.3} />
        </Show>
      </Show>
    );
  }

  return (
    <div
      data-testid="list-column-header"
      class="mx-auto mb-1 flex w-full max-w-[80rem] shrink-0 items-center gap-2 border-b border-ui-border/60 px-2.5 pb-1.5 text-[0.6875rem] font-semibold tracking-[0.04em] text-ui-muted uppercase select-none"
    >
      <div class="flex w-[22px] shrink-0 items-center justify-center">
        <button
          type="button"
          data-testid="list-header-select-all"
          aria-label={
            props.allSelected ? props.dict.clearSelection : props.dict.selectAll
          }
          aria-pressed={props.allSelected}
          class={cn(
            "inline-flex h-[16px] w-[16px] cursor-pointer items-center justify-center rounded-[4px] border transition duration-140 focus-visible:outline-2 focus-visible:outline-offset-1 focus-visible:outline-ui-primary",
            props.allSelected
              ? "border-ui-primary bg-ui-primary text-ui-on-primary"
              : props.someSelected
                ? "border-ui-primary/70 bg-ui-primary-container/70 text-ui-on-primary-container"
                : "border-ui-outline-variant bg-ui-surface text-transparent hover:border-ui-primary",
          )}
          onClick={() => props.onToggleSelectAll()}
        >
          <Show when={props.allSelected}>
            <CheckIcon size={11} strokeWidth={2.75} />
          </Show>
          <Show when={!props.allSelected && props.someSelected}>
            <span class="h-[2px] w-[8px] rounded-full bg-current" />
          </Show>
        </button>
      </div>

      <div class="flex min-w-0 flex-1 items-center">
        <button
          type="button"
          data-testid="sort-col-name"
          class={cn(
            "inline-flex cursor-pointer items-center gap-1 rounded-ui-xs border-0 bg-transparent px-1 py-0.5 text-[inherit] font-[inherit] tracking-[inherit] uppercase transition hover:text-ui-ink",
            props.sortSpec.key === "name" ? "text-ui-ink" : "text-ui-muted",
          )}
          onClick={() => props.onSortColumn("name")}
        >
          <span>{props.dict.columnName}</span>
          {renderArrow("name")}
        </button>
      </div>

      <div class="flex w-[116px] shrink-0 items-center @max-[560px]:hidden">
        <button
          type="button"
          data-testid="sort-col-kind"
          class={cn(
            "inline-flex cursor-pointer items-center gap-1 rounded-ui-xs border-0 bg-transparent px-1 py-0.5 text-[inherit] font-[inherit] tracking-[inherit] uppercase transition hover:text-ui-ink",
            props.sortSpec.key === "kind" ? "text-ui-ink" : "text-ui-muted",
          )}
          onClick={() => props.onSortColumn("kind")}
        >
          <span>{props.dict.columnType}</span>
          {renderArrow("kind")}
        </button>
      </div>

      <div class="flex w-[84px] shrink-0 items-center justify-end @max-[420px]:hidden">
        <button
          type="button"
          data-testid="sort-col-size"
          class={cn(
            "inline-flex cursor-pointer items-center gap-1 rounded-ui-xs border-0 bg-transparent px-1 py-0.5 text-[inherit] font-[inherit] tracking-[inherit] uppercase transition hover:text-ui-ink",
            props.sortSpec.key === "size" ? "text-ui-ink" : "text-ui-muted",
          )}
          onClick={() => props.onSortColumn("size")}
        >
          {renderArrow("size")}
          <span>{props.dict.columnSize}</span>
        </button>
      </div>

      <div class="w-8 shrink-0" aria-hidden="true" />
    </div>
  );
}
