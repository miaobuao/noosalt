import { Show } from "solid-js";
import type { VfsDirEntry } from "@noosalt/sdk";
import { FileTypeIcon } from "@noosalt/ui";
import type { FilesDict } from "../locales";

export interface FileRowProps {
  item: VfsDirEntry;
  fullPath: string;
  isAppPkg: boolean;
  canWrite: boolean;
  selected: boolean;
  isDropTarget?: boolean;
  dict: FilesDict;
  onSelect: (fullPath: string) => void;
  onHover: (fullPath: string | null) => void;
  onOpenDir: (fullPath: string) => void;
  onOpenFile: (fullPath: string, forceChooser: boolean) => void;
  onQuickLook: (item: VfsDirEntry, fullPath: string) => void;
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
    if (props.item.writePolicy === "managers_only") {
      return props.dict.policyBadgeManagers;
    }
    if (props.item.writePolicy === "author_only") {
      return props.dict.policyBadgeAuthor;
    }
    return null;
  };

  return (
    <div
      class={`entry-row${props.selected ? " selected" : ""}${props.isDropTarget ? " drop-target" : ""}`}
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
        class="entry-main"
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

      <Show when={policyLabel()}>
        {(label) => (
          <span
            class={`policy-badge policy-${props.item.writePolicy}`}
            title={label()}
            aria-label={label()}
          >
            <Show
              when={props.item.writePolicy === "managers_only"}
              fallback={
                <svg
                  width="12"
                  height="12"
                  viewBox="0 0 24 24"
                  fill="none"
                  stroke="currentColor"
                  stroke-width="2"
                  stroke-linecap="round"
                  stroke-linejoin="round"
                >
                  <path d="M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2" />
                  <circle cx="12" cy="7" r="4" />
                </svg>
              }
            >
              <svg
                width="12"
                height="12"
                viewBox="0 0 24 24"
                fill="none"
                stroke="currentColor"
                stroke-width="2"
                stroke-linecap="round"
                stroke-linejoin="round"
              >
                <rect x="3" y="11" width="18" height="11" rx="2" ry="2" />
                <path d="M7 11V7a5 5 0 0 1 10 0v4" />
              </svg>
            </Show>
          </span>
        )}
      </Show>

      <Show when={!isDir() && typeof props.item.size === "number"}>
        <span
          class="entry-meta"
          title={props.dict.bytesExact(props.item.size)}
        >
          {props.dict.formatSize(props.item.size)}
        </span>
      </Show>
      <Show when={isDir()}>
        <span class="entry-meta">
          {props.isAppPkg ? props.dict.appPackageLabel : props.dict.folderLabel}
        </span>
      </Show>

      <Show when={!isDir() || props.canWrite}>
        <div class="entry-actions">
          <Show when={!isDir()}>
            <button
              type="button"
              class="ns-icon-btn"
              title={props.dict.quickLook}
              aria-label={props.dict.quickLook}
              onClick={(e) => {
                e.stopPropagation();
                props.onQuickLook(props.item, props.fullPath);
              }}
            >
              <svg
                width="14"
                height="14"
                viewBox="0 0 24 24"
                fill="none"
                stroke="currentColor"
                stroke-width="2"
                stroke-linecap="round"
                stroke-linejoin="round"
              >
                <path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z" />
                <circle cx="12" cy="12" r="3" />
              </svg>
            </button>
            <button
              type="button"
              class="ns-icon-btn"
              data-open-with={props.item.name}
              title={props.dict.openWith}
              aria-label={props.dict.openWith}
              onClick={(e) => {
                e.stopPropagation();
                props.onOpenFile(props.fullPath, true);
              }}
            >
              <svg
                width="14"
                height="14"
                viewBox="0 0 24 24"
                fill="none"
                stroke="currentColor"
                stroke-width="2"
                stroke-linecap="round"
                stroke-linejoin="round"
              >
                <path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6" />
                <polyline points="15 3 21 3 21 9" />
                <line x1="10" y1="14" x2="21" y2="3" />
              </svg>
            </button>
          </Show>
          <Show when={props.canWrite}>
            <button
              type="button"
              class="ns-icon-btn"
              title={props.dict.rename}
              aria-label={props.dict.rename}
              onClick={(e) => {
                e.stopPropagation();
                props.onRename(props.fullPath, props.item.name);
              }}
            >
              <svg
                width="14"
                height="14"
                viewBox="0 0 24 24"
                fill="none"
                stroke="currentColor"
                stroke-width="2"
                stroke-linecap="round"
                stroke-linejoin="round"
              >
                <path d="M12 20h9" />
                <path d="M16.5 3.5a2.121 2.121 0 0 1 3 3L7 19l-4 1 1-4L16.5 3.5z" />
              </svg>
            </button>
            <button
              type="button"
              class="ns-icon-btn danger"
              title={props.dict.delete}
              aria-label={props.dict.delete}
              onClick={(e) => {
                e.stopPropagation();
                props.onDelete(props.fullPath, props.item.name, isDir());
              }}
            >
              <svg
                width="14"
                height="14"
                viewBox="0 0 24 24"
                fill="none"
                stroke="currentColor"
                stroke-width="2"
                stroke-linecap="round"
                stroke-linejoin="round"
              >
                <polyline points="3 6 5 6 21 6" />
                <path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2" />
              </svg>
            </button>
          </Show>
        </div>
      </Show>
    </div>
  );
}
