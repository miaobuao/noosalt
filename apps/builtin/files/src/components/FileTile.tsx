import { Show } from "solid-js";
import type { VfsDirEntry } from "@noosalt/sdk";
import {
  AlertTriangleIcon,
  EllipsisIcon,
  ExternalLinkIcon,
  EyeIcon,
  FileTypeIcon,
  LockIcon,
  UserIcon,
  cn,
} from "@noosalt/ui";
import type { FilesDict } from "../locales";

export interface FileTileProps {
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
  onContextMenu: (
    e: MouseEvent,
    item: VfsDirEntry,
    fullPath: string,
  ) => void;
  onFolderDragOver?: (e: DragEvent, fullPath: string, name: string) => void;
  onFolderDragLeave?: (e: DragEvent, fullPath: string) => void;
  onFolderDrop?: (e: DragEvent, fullPath: string, name: string) => void;
}

const TILE_ACTION_CLASS =
  "inline-flex h-[26px] w-[26px] shrink-0 cursor-pointer items-center justify-center rounded-ns-pill border border-ns-border bg-ns-surface/92 p-0 text-ns-muted transition duration-140 hover:bg-ns-surface-high hover:text-ns-ink focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ns-primary";

export function FileTile(props: FileTileProps) {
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

  const sublabel = () => {
    if (props.isAppPkg) return props.dict.appPackageLabel;
    if (isDir()) return props.dict.folderLabel;
    if (typeof props.item.size === "number") {
      return props.dict.formatSize(props.item.size);
    }
    return "";
  };

  return (
    <div
      class={cn(
        "entry-tile group relative flex flex-col items-center rounded-ns-md border px-2 pt-3.5 pb-2.5 transition duration-140",
        props.isDropTarget
          ? "border-ns-primary bg-ns-primary-container/62 shadow-[0_0_0_2px_color-mix(in_srgb,var(--ns-primary)_26%,transparent)]"
          : props.selected
            ? "border-ns-primary/38 bg-ns-secondary-container/56"
            : "border-transparent bg-transparent hover:border-ns-border hover:bg-ns-surface-low",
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
      <Show when={(props.conflictCount ?? 0) > 1}>
        <button
          type="button"
          data-testid={`conflict-badge-${props.item.name}`}
          class="absolute top-1.5 left-1.5 z-10 inline-flex cursor-pointer items-center gap-1 rounded-full border border-amber-500/40 bg-amber-500/15 px-1.5 py-0.5 text-[10px] font-semibold text-amber-700 backdrop-blur-xs hover:bg-amber-500/25 dark:text-amber-300"
          title={props.dict.resolveConflict}
          onClick={(e) => {
            e.stopPropagation();
            props.onResolveConflict?.(props.item, props.fullPath);
          }}
        >
          <AlertTriangleIcon size={10} />
          <span>{props.conflictCount}</span>
        </button>
      </Show>
      <Show when={(props.conflictCount ?? 0) <= 1 ? policyLabel() : null}>
        {(label) => (
          <span
            class={cn(
              "absolute top-1.5 left-1.5 inline-flex h-[22px] w-[22px] shrink-0 items-center justify-center rounded-full border border-ns-border bg-ns-surface-low",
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
      <div class="tile-corner-actions absolute top-[5px] right-[5px] flex gap-0.5 opacity-0 transition-opacity duration-140 group-focus-within:opacity-100 group-hover:opacity-100">
        <Show when={!isDir()}>
          <button
            type="button"
            class={TILE_ACTION_CLASS}
            title={props.dict.quickLook}
            aria-label={props.dict.quickLook}
            onClick={(e) => {
              e.stopPropagation();
              props.onQuickLook(props.item, props.fullPath);
            }}
          >
            <EyeIcon size={14} strokeWidth={2} />
          </button>
          <button
            type="button"
            class={TILE_ACTION_CLASS}
            data-open-with={props.item.name}
            title={props.dict.openWith}
            aria-label={props.dict.openWith}
            onClick={(e) => {
              e.stopPropagation();
              props.onOpenFile(props.fullPath, true);
            }}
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
        >
          <EllipsisIcon size={14} strokeWidth={2.2} />
        </button>
      </div>

      <button
        type="button"
        class="flex w-full min-w-0 flex-1 cursor-pointer flex-col items-center justify-center gap-2 border-0 bg-transparent p-0 text-center font-[inherit] text-[14px] font-medium text-inherit"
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
          size={52}
        />
        <span class="line-clamp-2 max-w-full text-[13px] leading-[1.3] font-medium break-words">
          {props.item.name}
        </span>
      </button>

      <Show when={sublabel()}>
        <span
          class="mt-0.5 text-[11px] whitespace-nowrap text-ns-muted"
          title={
            typeof props.item.size === "number"
              ? props.dict.bytesExact(props.item.size)
              : undefined
          }
        >
          {sublabel()}
        </span>
      </Show>
    </div>
  );
}
