import { Show } from "solid-js";
import type { FsDirEntry } from "@spacekernel/sdk";
import {
  AlertTriangleIcon,
  CheckIcon,
  EllipsisIcon,
  ExternalLinkIcon,
  LockIcon,
  UserIcon,
  cn,
} from "@spacekernel/ui";
import type { FilesDict } from "../locales";
import type { SelectionClickModifiers } from "../ops/fileOps";
import { isCoarsePointer } from "../ops/pointer";
import { FileThumbnail } from "./FileThumbnail";

export interface FileTileProps {
  item: FsDirEntry;
  fullPath: string;
  relativeDir?: string;
  isAppPkg: boolean;
  canWrite: boolean;
  canDrag?: boolean;
  canExternalOpen?: boolean;
  sublabelOverride?: string | null;
  selected: boolean;
  selectionActive: boolean;
  conflictCount?: number;
  isDropTarget?: boolean;
  dict: FilesDict;
  onSelectClick: (fullPath: string, mods: SelectionClickModifiers) => void;
  onToggleSelect: (fullPath: string, shiftKey: boolean) => void;
  onOpenDir: (fullPath: string) => void;
  onOpenFile: (fullPath: string, forceChooser: boolean, item: FsDirEntry) => void;
  onResolveConflict?: (item: FsDirEntry, fullPath: string) => void;
  onContextMenu: (
    e: MouseEvent,
    item: FsDirEntry,
    fullPath: string,
  ) => void;
  onItemDragStart?: (e: DragEvent, fullPath: string) => void;
  onItemDragEnd?: () => void;
  onFolderDragOver?: (e: DragEvent, fullPath: string, name: string) => void;
  onFolderDragLeave?: (e: DragEvent, fullPath: string) => void;
  onFolderDrop?: (e: DragEvent, fullPath: string, name: string) => void;
}

const TILE_ACTION_CLASS =
  "inline-flex h-[26px] w-[26px] shrink-0 cursor-pointer items-center justify-center rounded-ui-pill border border-ui-border bg-ui-surface-elevated/95 p-0 text-ui-muted shadow-xs backdrop-blur-xs transition duration-140 hover:bg-ui-surface-high hover:text-ui-ink focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ui-primary";

export function FileTile(props: FileTileProps) {
  const isDir = () => props.item.kind === "Directory";
  const isAppendLog = () => props.item.kind === "AppendLog";
  const isDraggable = () => Boolean(props.canDrag ?? props.canWrite);

  const policyLabel = () => {
    const policy = props.item.writePolicy;
    if (policy === "managers_only") {
      return props.dict.policyBadgeManagers;
    }
    if (policy === "author_only") {
      return props.dict.policyBadgeAuthor;
    }
    return null;
  };

  const sublabel = () => {
    if (props.sublabelOverride) return props.sublabelOverride;
    if (isAppendLog()) return props.dict.appendLogBadge;
    if (props.isAppPkg) return props.dict.appPackageLabel;
    if (isDir()) return props.dict.folderLabel;
    if (typeof props.item.size === "number") {
      return props.dict.formatSize(props.item.size);
    }
    return "";
  };

  function openSelf() {
    if (isDir()) props.onOpenDir(props.fullPath);
    else props.onOpenFile(props.fullPath, false, props.item);
  }

  return (
    <div
      draggable={isDraggable()}
      data-selected={props.selected ? "true" : undefined}
      class={cn(
        "entry-tile group relative flex flex-col items-center rounded-ui-md border px-2 pt-3.5 pb-2.5 transition duration-140 select-none",
        props.isDropTarget
          ? "border-ui-primary bg-ui-primary-container/62 shadow-[0_0_0_2px_color-mix(in_srgb,var(--ui-primary)_26%,transparent)]"
          : props.selected
            ? "border-ui-primary/48 bg-ui-secondary-container/62"
            : "border-transparent bg-transparent hover:border-ui-border hover:bg-ui-surface-low",
      )}
      onContextMenu={(e) => props.onContextMenu(e, props.item, props.fullPath)}
      onDragStart={(e) => {
        if (!isDraggable()) {
          e.preventDefault();
          return;
        }
        props.onItemDragStart?.(e, props.fullPath);
      }}
      onDragEnd={() => props.onItemDragEnd?.()}
      onDragOver={(e) => {
        if (!isDir()) return;
        props.onFolderDragOver?.(e, props.fullPath, props.item.name);
      }}
      onDragLeave={(e) => {
        if (!isDir()) return;
        const rel = e.relatedTarget as Node | null;
        if (rel && e.currentTarget.contains(rel)) return;
        props.onFolderDragLeave?.(e, props.fullPath);
      }}
      onDrop={(e) => {
        if (!isDir()) return;
        props.onFolderDrop?.(e, props.fullPath, props.item.name);
      }}
    >
      <button
        type="button"
        data-testid={`select-checkbox-${props.item.name}`}
        aria-label={props.dict.selectItem(props.item.name)}
        aria-pressed={props.selected}
        class={cn(
          "entry-checkbox absolute top-1.5 left-1.5 z-10 inline-flex h-[20px] w-[20px] cursor-pointer items-center justify-center rounded-[6px] border shadow-xs backdrop-blur-xs transition duration-140 focus-visible:opacity-100 focus-visible:outline-2 focus-visible:outline-offset-1 focus-visible:outline-ui-primary",
          props.selected
            ? "border-ui-primary bg-ui-primary text-ui-on-primary opacity-100"
            : props.selectionActive
              ? "border-ui-outline-variant bg-ui-surface-elevated/95 text-transparent opacity-90 hover:border-ui-primary hover:opacity-100"
              : "border-ui-outline-variant bg-ui-surface-elevated/95 text-transparent opacity-0 group-focus-within:opacity-100 group-hover:opacity-100 hover:border-ui-primary",
        )}
        onClick={(e) => {
          e.stopPropagation();
          props.onToggleSelect(props.fullPath, e.shiftKey);
        }}
        onDblClick={(e) => e.stopPropagation()}
      >
        <Show when={props.selected}>
          <CheckIcon size={12} strokeWidth={2.75} />
        </Show>
      </button>

      <div class="tile-corner-actions absolute top-[5px] right-[5px] z-10 flex gap-0.5 opacity-0 transition-opacity duration-140 group-focus-within:opacity-100 group-hover:opacity-100">
        <Show when={!isDir() && !isAppendLog() && (props.canExternalOpen ?? true)}>
          <button
            type="button"
            class={TILE_ACTION_CLASS}
            data-open-with={props.item.name}
            title={props.dict.openWith}
            aria-label={props.dict.openWith}
            onClick={(e) => {
              e.stopPropagation();
              props.onOpenFile(props.fullPath, true, props.item);
            }}
            onDblClick={(e) => e.stopPropagation()}
          >
            <ExternalLinkIcon size={13} strokeWidth={2} />
          </button>
        </Show>
        <button
          type="button"
          class={TILE_ACTION_CLASS}
          title={props.dict.moreActions}
          aria-label={props.dict.moreActions}
          onClick={(e) => {
            e.stopPropagation();
            props.onContextMenu(e, props.item, props.fullPath);
          }}
          onDblClick={(e) => e.stopPropagation()}
        >
          <EllipsisIcon size={14} strokeWidth={2.2} />
        </button>
      </div>

      <button
        type="button"
        aria-label={props.item.name}
        class="flex w-full min-w-0 flex-1 cursor-pointer flex-col items-center justify-center gap-2 border-0 bg-transparent p-0 text-center font-[inherit] text-[0.875rem] font-medium text-inherit outline-none focus-visible:rounded-ui-xs focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ui-primary"
        onClick={(e) => {
          if (e.shiftKey || e.metaKey || e.ctrlKey) {
            props.onSelectClick(props.fullPath, {
              shiftKey: e.shiftKey,
              metaKey: e.metaKey,
              ctrlKey: e.ctrlKey,
            });
            return;
          }
          if (isCoarsePointer()) {
            props.onSelectClick(props.fullPath, {});
            openSelf();
            return;
          }
          props.onSelectClick(props.fullPath, {});
        }}
        onDblClick={(e) => {
          if (e.shiftKey || e.metaKey || e.ctrlKey || isCoarsePointer()) return;
          openSelf();
        }}
      >
        <FileThumbnail
          name={props.item.name}
          fullPath={props.fullPath}
          isDir={isDir()}
          isAppPkg={props.isAppPkg}
          sizeBytes={props.item.size}
          versionKey={props.item.entryHex ?? props.item.resourceHex}
          variant="tile"
        />
        <span class="line-clamp-2 max-w-full text-[0.8125rem] leading-[1.3] font-medium break-words">
          {props.item.name}
        </span>
      </button>

      <Show when={props.relativeDir}>
        {(rel) => (
          <span
            class="mt-0.5 max-w-full ns-truncate text-[0.6563rem] text-ui-muted/85"
            title={rel()}
          >
            {rel()}
          </span>
        )}
      </Show>

      <Show when={sublabel() || (props.conflictCount ?? 0) > 1 || policyLabel()}>
        <div class="mt-0.5 flex max-w-full items-center justify-center gap-1">
          <Show when={sublabel()}>
            <span
              class="ns-truncate text-[0.6875rem] tabular-nums whitespace-nowrap text-ui-muted"
              title={
                typeof props.item.size === "number"
                  ? props.dict.bytesExact(props.item.size)
                  : undefined
              }
            >
              {sublabel()}
            </span>
          </Show>
          <Show when={(props.conflictCount ?? 0) > 1}>
            <button
              type="button"
              data-testid={`conflict-badge-${props.item.name}`}
              class="inline-flex shrink-0 cursor-pointer items-center gap-0.5 rounded-full border border-ui-warning/35 bg-ui-warning-container px-1.5 py-px text-[0.625rem] font-semibold text-ui-on-warning-container transition hover:brightness-95"
              title={props.dict.resolveConflict}
              onClick={(e) => {
                e.stopPropagation();
                props.onResolveConflict?.(props.item, props.fullPath);
              }}
              onDblClick={(e) => e.stopPropagation()}
            >
              <AlertTriangleIcon size={10} />
              <span>{props.conflictCount}</span>
            </button>
          </Show>
          <Show when={(props.conflictCount ?? 0) <= 1 ? policyLabel() : null}>
            {(label) => (
              <span
                class={cn(
                  "inline-flex h-[16px] w-[16px] shrink-0 items-center justify-center rounded-full border border-ui-border bg-ui-surface-elevated",
                  props.item.writePolicy === "managers_only"
                    ? "text-ui-primary"
                    : "text-ui-muted",
                )}
                title={label()}
                aria-label={label()}
              >
                <Show
                  when={props.item.writePolicy === "managers_only"}
                  fallback={<UserIcon size={10} strokeWidth={2} />}
                >
                  <LockIcon size={10} strokeWidth={2} />
                </Show>
              </span>
            )}
          </Show>
        </div>
      </Show>
    </div>
  );
}
