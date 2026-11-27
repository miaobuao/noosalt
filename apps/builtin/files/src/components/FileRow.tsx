import { Show } from "solid-js";
import type { VfsDirEntry } from "@noosalt/sdk";
import {
  AlertTriangleIcon,
  EditIcon,
  ExternalLinkIcon,
  EyeIcon,
  FileTypeIcon,
  LockIcon,
  NsIconButton,
  TrashIcon,
  UserIcon,
  cn,
} from "@noosalt/ui";
import type { FilesDict } from "../locales";

export interface FileRowProps {
  item: VfsDirEntry;
  fullPath: string;
  isAppPkg: boolean;
  canWrite: boolean;
  selected: boolean;
  conflictCount?: number;
  isDropTarget?: boolean;
  dict: FilesDict;
  onSelect: (fullPath: string) => void;
  onHover: (fullPath: string | null) => void;
  onOpenDir: (fullPath: string) => void;
  onOpenFile: (fullPath: string, forceChooser: boolean) => void;
  onQuickLook: (item: VfsDirEntry, fullPath: string) => void;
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
        "entry-row group flex min-h-[44px] cursor-pointer items-center gap-2 rounded-ns-sm px-2.5 py-1.5 transition-colors duration-140",
        props.isDropTarget
          ? "bg-ns-primary-container/62 shadow-[inset_0_0_0_1.5px_var(--ns-primary)]"
          : props.selected
            ? "bg-ns-secondary-container/56"
            : "hover:bg-ns-surface-low",
      )}
      onContextMenu={(e) => props.onContextMenu(e, props.item, props.fullPath)}
      onMouseEnter={() => props.onHover(props.fullPath)}
      onMouseLeave={() => props.onHover(null)}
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
        class="flex min-w-0 flex-1 cursor-pointer items-center gap-2.5 border-0 bg-transparent p-0 text-left font-[inherit] text-[14px] font-medium text-inherit"
        onFocus={() => props.onSelect(props.fullPath)}
        onClick={() => {
          props.onSelect(props.fullPath);
          if (isDir()) props.onOpenDir(props.fullPath);
          else props.onOpenFile(props.fullPath, false);
        }}
      >
        <FileTypeIcon
          name={props.item.name}
          isDir={isDir()}
          isAppPkg={props.isAppPkg}
          size={32}
        />
        <span class="ns-truncate">{props.item.name}</span>
      </button>

      <Show when={(props.conflictCount ?? 0) > 1}>
        <button
          type="button"
          data-testid={`conflict-badge-${props.item.name}`}
          class="inline-flex shrink-0 cursor-pointer items-center gap-1 rounded-full border border-amber-500/35 bg-amber-500/12 px-2 py-0.5 text-[11px] font-medium text-amber-700 transition hover:bg-amber-500/20 dark:text-amber-300"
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
              "inline-flex h-[22px] w-[22px] shrink-0 items-center justify-center rounded-full border border-ns-border bg-ns-surface-low",
              props.item.writePolicy === "managers_only"
                ? "text-ns-primary"
                : "text-ns-muted",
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

      <Show when={!isDir() && typeof props.item.size === "number"}>
        <span
          class="shrink-0 text-[12px] whitespace-nowrap text-ns-muted"
          title={props.dict.bytesExact(props.item.size)}
        >
          {props.dict.formatSize(props.item.size)}
        </span>
      </Show>
      <Show when={isDir()}>
        <span class="shrink-0 text-[12px] whitespace-nowrap text-ns-muted">
          {props.isAppPkg ? props.dict.appPackageLabel : props.dict.folderLabel}
        </span>
      </Show>

      <Show when={!isDir() || props.canWrite}>
        <div class="entry-actions pointer-events-none flex max-w-0 shrink-0 items-center gap-0.5 overflow-hidden opacity-0 transition-all duration-140 group-focus-within:pointer-events-auto group-focus-within:max-w-[140px] group-focus-within:opacity-100 group-hover:pointer-events-auto group-hover:max-w-[140px] group-hover:opacity-100">
          <Show when={!isDir()}>
            <NsIconButton
              size="sm"
              class="!h-[30px] !w-[30px]"
              title={props.dict.quickLook}
              aria-label={props.dict.quickLook}
              onClick={(e) => {
                e.stopPropagation();
                props.onQuickLook(props.item, props.fullPath);
              }}
            >
              <EyeIcon size={14} strokeWidth={2} />
            </NsIconButton>
            <NsIconButton
              size="sm"
              class="!h-[30px] !w-[30px]"
              data-open-with={props.item.name}
              title={props.dict.openWith}
              aria-label={props.dict.openWith}
              onClick={(e) => {
                e.stopPropagation();
                props.onOpenFile(props.fullPath, true);
              }}
            >
              <ExternalLinkIcon size={14} strokeWidth={2} />
            </NsIconButton>
          </Show>
          <Show when={props.canWrite}>
            <NsIconButton
              size="sm"
              class="!h-[30px] !w-[30px]"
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
              class="!h-[30px] !w-[30px]"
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
        </div>
      </Show>
    </div>
  );
}
