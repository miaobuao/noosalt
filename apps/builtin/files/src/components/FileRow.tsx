import { Show } from "solid-js";
import type { VfsDirEntry } from "@spacekernel/sdk";
import {
  AlertTriangleIcon,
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
import { FileThumbnail } from "./FileThumbnail";

export interface FileRowProps {
  item: VfsDirEntry;
  fullPath: string;
  isAppPkg: boolean;
  canWrite: boolean;
  canExternalOpen?: boolean;
  sublabelOverride?: string | null;
  selected: boolean;
  conflictCount?: number;
  isDropTarget?: boolean;
  dict: FilesDict;
  onSelect: (fullPath: string) => void;
  onOpenDir: (fullPath: string) => void;
  onOpenFile: (fullPath: string, forceChooser: boolean, item: VfsDirEntry) => void;
  onResolveConflict?: (item: VfsDirEntry, fullPath: string) => void;
  onRename: (fullPath: string, name: string) => void;
  onDelete: (fullPath: string, name: string, isDir: boolean) => void;
  onContextMenu: (
    e: MouseEvent,
    item: VfsDirEntry,
    fullPath: string,
  ) => void;
  onFolderDragOver?: (e: DragEvent, fullPath: string, name: string) => void;
  onFolderDragLeave?: (e: DragEvent, fullPath: string) => void;
  onFolderDrop?: (e: DragEvent, fullPath: string, name: string) => void;
}

export function FileRow(props: FileRowProps) {
  const isDir = () => props.item.kind === "Directory";
  const isAppendLog = () => props.item.kind === "AppendLog";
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

  return (
    <div
      class={cn(
        "entry-row group flex min-h-[44px] cursor-pointer items-center gap-2 rounded-ui-sm px-2.5 py-1.5 transition-colors duration-140",
        props.isDropTarget
          ? "bg-ui-primary-container/62 shadow-[inset_0_0_0_1.5px_var(--ui-primary)]"
          : props.selected
            ? "bg-ui-secondary-container/56"
            : "hover:bg-ui-surface-low",
      )}
      onContextMenu={(e) => props.onContextMenu(e, props.item, props.fullPath)}
      onDragOver={(e) => {
        if (!isDir() || !props.canWrite) return;
        props.onFolderDragOver?.(e, props.fullPath, props.item.name);
      }}
      onDragLeave={(e) => {
        if (!isDir() || !props.canWrite) return;
        const rel = e.relatedTarget as Node | null;
        if (rel && e.currentTarget.contains(rel)) return;
        props.onFolderDragLeave?.(e, props.fullPath);
      }}
      onDrop={(e) => {
        if (!isDir() || !props.canWrite) return;
        props.onFolderDrop?.(e, props.fullPath, props.item.name);
      }}
    >
      <button
        type="button"
        class="flex min-w-0 flex-1 cursor-pointer items-center gap-2.5 border-0 bg-transparent p-0 text-left font-[inherit] text-[0.875rem] font-medium text-inherit"
        onFocus={() => props.onSelect(props.fullPath)}
        onClick={() => {
          props.onSelect(props.fullPath);
          if (isDir()) props.onOpenDir(props.fullPath);
          else props.onOpenFile(props.fullPath, false, props.item);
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
        <span class="ns-truncate">{props.item.name}</span>
        <Show when={isAppendLog()}>
          <span class="shrink-0 rounded bg-amber-500/15 px-1.5 py-0.5 text-[0.625rem] font-semibold tracking-wide text-amber-700 uppercase dark:text-amber-300">
            LOG
          </span>
        </Show>
      </button>

      <Show when={(props.conflictCount ?? 0) > 1}>
        <button
          type="button"
          data-testid={`conflict-badge-${props.item.name}`}
          class="inline-flex shrink-0 cursor-pointer items-center gap-1 rounded-full border border-amber-500/35 bg-amber-500/12 px-2 py-0.5 text-[0.6875rem] font-medium text-amber-700 transition hover:bg-amber-500/20 dark:text-amber-300"
          title={props.dict.resolveConflict}
          onClick={(e) => {
            e.stopPropagation();
            props.onResolveConflict?.(props.item, props.fullPath);
          }}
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

      <Show when={!isDir() && !isAppendLog() && typeof props.item.size === "number"}>
        <span
          class="shrink-0 text-[0.75rem] whitespace-nowrap text-ui-muted"
          title={props.dict.bytesExact(props.item.size)}
        >
          {props.dict.formatSize(props.item.size)}
        </span>
      </Show>
      <Show when={isAppendLog()}>
        <span class="shrink-0 text-[0.75rem] whitespace-nowrap text-ui-muted">
          {props.dict.appendLogBadge}
        </span>
      </Show>
      <Show when={isDir()}>
        <span class="shrink-0 text-[0.75rem] whitespace-nowrap text-ui-muted">
          {props.sublabelOverride ??
            (props.isAppPkg ? props.dict.appPackageLabel : props.dict.folderLabel)}
        </span>
      </Show>

      <div class="entry-actions pointer-events-none flex max-w-0 shrink-0 items-center gap-0.5 overflow-hidden opacity-0 transition-all duration-140 group-focus-within:pointer-events-auto group-focus-within:max-w-[180px] group-focus-within:opacity-100 group-hover:pointer-events-auto group-hover:max-w-[180px] group-hover:opacity-100 max-[540px]:pointer-events-auto max-[540px]:max-w-[180px] max-[540px]:opacity-100">
        <Show when={!isDir() && !isAppendLog() && (props.canExternalOpen ?? true)}>
          <NsIconButton
            size="sm"
            data-open-with={props.item.name}
            class="max-[540px]:hidden"
            title={props.dict.openWith}
            aria-label={props.dict.openWith}
            onClick={(e) => {
              e.stopPropagation();
              props.onOpenFile(props.fullPath, true, props.item);
            }}
          >
            <ExternalLinkIcon size={14} strokeWidth={2} />
          </NsIconButton>
        </Show>
        <Show when={props.canWrite}>
          <NsIconButton
            size="sm"
            class="max-[540px]:hidden"
            title={props.dict.rename}
            aria-label={props.dict.rename}
            onClick={(e) => {
              e.stopPropagation();
              props.onRename(props.fullPath, props.item.name);
            }}
          >
            <EditIcon size={14} strokeWidth={2} />
          </NsIconButton>
          <NsIconButton
            size="sm"
            variant="danger"
            class="max-[540px]:hidden"
            title={props.dict.delete}
            aria-label={props.dict.delete}
            onClick={(e) => {
              e.stopPropagation();
              props.onDelete(props.fullPath, props.item.name, isDir());
            }}
          >
            <TrashIcon size={14} strokeWidth={2} />
          </NsIconButton>
        </Show>
        <NsIconButton
          size="sm"
          title={props.dict.moreActions}
          aria-label={props.dict.moreActions}
          onClick={(e) => {
            e.stopPropagation();
            props.onContextMenu(e, props.item, props.fullPath);
          }}
        >
          <EllipsisIcon size={15} strokeWidth={2.2} />
        </NsIconButton>
      </div>
    </div>
  );
}
