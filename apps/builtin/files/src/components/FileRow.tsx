import { Show } from "solid-js";
import type { FsDirEntry } from "@spacekernel/sdk";
import {
  AlertTriangleIcon,
  CheckIcon,
  EditIcon,
  EllipsisIcon,
  ExternalLinkIcon,
  LockIcon,
  NsIconButton,
  TrashIcon,
  UserIcon,
  cn,
} from "@spacekernel/ui";
import type { FilesDict } from "../locales";
import {
  extractFileExtension,
  type SelectionClickModifiers,
} from "../ops/fileOps";
import { isCoarsePointer } from "../ops/pointer";
import { FileThumbnail } from "./FileThumbnail";

export interface FileRowProps {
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
  onRename: (fullPath: string, name: string) => void;
  onDelete: (fullPath: string, name: string, isDir: boolean) => void;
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

export function FileRow(props: FileRowProps) {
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

  const kindLabel = () => {
    if (props.sublabelOverride) return props.sublabelOverride;
    if (isAppendLog()) return props.dict.appendLogBadge;
    if (isDir()) {
      return props.isAppPkg ? props.dict.appPackageLabel : props.dict.folderLabel;
    }
    const ext = extractFileExtension(props.item.name);
    return ext ? ext.toUpperCase() : props.dict.fileLabel;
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
        "entry-row group relative flex min-h-[44px] cursor-pointer items-center gap-2 rounded-ui-sm px-2.5 py-1.5 transition-colors duration-140 select-none",
        props.isDropTarget
          ? "bg-ui-primary-container/62 shadow-[inset_0_0_0_1.5px_var(--ui-primary)]"
          : props.selected
            ? "bg-ui-secondary-container/62 shadow-[inset_0_0_0_1px_color-mix(in_srgb,var(--ui-primary)_32%,transparent)]"
            : "hover:bg-ui-surface-low",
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
      <div class="flex w-[22px] shrink-0 items-center justify-center">
        <button
          type="button"
          data-testid={`select-checkbox-${props.item.name}`}
          aria-label={props.dict.selectItem(props.item.name)}
          aria-pressed={props.selected}
          class={cn(
            "entry-checkbox inline-flex h-[18px] w-[18px] cursor-pointer items-center justify-center rounded-[5px] border transition duration-140 focus-visible:opacity-100 focus-visible:outline-2 focus-visible:outline-offset-1 focus-visible:outline-ui-primary",
            props.selected
              ? "border-ui-primary bg-ui-primary text-ui-on-primary opacity-100"
              : props.selectionActive
                ? "border-ui-outline-variant bg-ui-surface text-transparent opacity-85 hover:border-ui-primary hover:opacity-100"
                : "border-ui-outline-variant bg-ui-surface text-transparent opacity-0 group-focus-within:opacity-100 group-hover:opacity-100 hover:border-ui-primary",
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
      </div>

      <div class="flex min-w-0 flex-1 items-center gap-2">
        <button
          type="button"
          aria-label={props.item.name}
          class="flex min-w-0 flex-1 cursor-pointer items-center gap-2.5 border-0 bg-transparent p-0 text-left font-[inherit] text-[0.875rem] font-medium text-inherit outline-none focus-visible:rounded-ui-xs focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ui-primary"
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
            variant="row"
          />
          <span class="min-w-0 flex-1">
            <span class="flex min-w-0 items-center gap-1.5">
              <span class="ns-truncate">{props.item.name}</span>
              <Show when={isAppendLog()}>
                <span class="shrink-0 rounded bg-ui-warning-container px-1.5 py-0.5 text-[0.625rem] font-semibold tracking-wide text-ui-on-warning-container uppercase">
                  LOG
                </span>
              </Show>
            </span>
            <Show when={props.relativeDir}>
              {(rel) => (
                <span class="block ns-truncate text-[0.6875rem] leading-tight font-normal text-ui-muted">
                  {rel()}
                </span>
              )}
            </Show>
          </span>
        </button>

        <Show when={(props.conflictCount ?? 0) > 1}>
          <button
            type="button"
            data-testid={`conflict-badge-${props.item.name}`}
            class="inline-flex shrink-0 cursor-pointer items-center gap-1 rounded-full border border-ui-warning/35 bg-ui-warning-container px-2 py-0.5 text-[0.6875rem] font-medium text-ui-on-warning-container transition hover:brightness-95"
            title={props.dict.resolveConflict}
            onClick={(e) => {
              e.stopPropagation();
              props.onResolveConflict?.(props.item, props.fullPath);
            }}
            onDblClick={(e) => e.stopPropagation()}
          >
            <AlertTriangleIcon size={11} />
            <span>{props.dict.conflictBadge(props.conflictCount!)}</span>
          </button>
        </Show>

        <Show when={policyLabel()}>
          {(label) => (
            <span
              class={cn(
                "inline-flex h-[22px] w-[22px] shrink-0 items-center justify-center rounded-full border border-ui-border bg-ui-surface-low",
                props.item.writePolicy === "managers_only"
                  ? "text-ui-primary"
                  : "text-ui-muted",
              )}
              title={label()}
              aria-label={label()}
            >
              <Show
                when={props.item.writePolicy === "managers_only"}
                fallback={<UserIcon size={12} strokeWidth={2} />}
              >
                <LockIcon size={12} strokeWidth={2} />
              </Show>
            </span>
          )}
        </Show>
      </div>

      <span class="w-[116px] shrink-0 ns-truncate text-left text-[0.75rem] text-ui-muted @max-[560px]:hidden">
        {kindLabel()}
      </span>

      <span
        class="w-[84px] shrink-0 text-right text-[0.75rem] tabular-nums whitespace-nowrap text-ui-muted @max-[420px]:hidden"
        title={
          !isDir() && !isAppendLog() && typeof props.item.size === "number"
            ? props.dict.bytesExact(props.item.size)
            : undefined
        }
      >
        {!isDir() && !isAppendLog() && typeof props.item.size === "number"
          ? props.dict.formatSize(props.item.size)
          : "—"}
      </span>

      <div class="relative flex w-8 shrink-0 items-center justify-end">
        <div class="pointer-events-none absolute top-1/2 right-8 z-10 flex -translate-y-1/2 items-center gap-0.5 rounded-ui-sm border border-ui-border/80 bg-ui-surface-elevated/96 p-0.5 opacity-0 shadow-xs backdrop-blur-xs transition-opacity duration-140 group-focus-within:pointer-events-auto group-focus-within:opacity-100 group-hover:pointer-events-auto group-hover:opacity-100 max-[540px]:hidden">
          <Show when={!isDir() && !isAppendLog() && (props.canExternalOpen ?? true)}>
            <NsIconButton
              size="xs"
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
            </NsIconButton>
          </Show>
          <Show when={props.canWrite}>
            <NsIconButton
              size="xs"
              title={props.dict.rename}
              aria-label={props.dict.rename}
              onClick={(e) => {
                e.stopPropagation();
                props.onRename(props.fullPath, props.item.name);
              }}
              onDblClick={(e) => e.stopPropagation()}
            >
              <EditIcon size={13} strokeWidth={2} />
            </NsIconButton>
            <NsIconButton
              size="xs"
              variant="danger"
              title={props.dict.delete}
              aria-label={props.dict.delete}
              onClick={(e) => {
                e.stopPropagation();
                props.onDelete(props.fullPath, props.item.name, isDir());
              }}
              onDblClick={(e) => e.stopPropagation()}
            >
              <TrashIcon size={13} strokeWidth={2} />
            </NsIconButton>
          </Show>
        </div>

        <NsIconButton
          size="sm"
          title={props.dict.moreActions}
          aria-label={props.dict.moreActions}
          onClick={(e) => {
            e.stopPropagation();
            props.onContextMenu(e, props.item, props.fullPath);
          }}
          onDblClick={(e) => e.stopPropagation()}
        >
          <EllipsisIcon size={15} strokeWidth={2.2} />
        </NsIconButton>
      </div>
    </div>
  );
}
