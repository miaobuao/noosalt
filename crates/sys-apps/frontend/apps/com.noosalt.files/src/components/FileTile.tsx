import { Show } from "solid-js";
import type { VfsDirEntry } from "@noosalt/sdk";
import { FileTypeIcon } from "@noosalt/ui";
import type { FilesDict } from "../locales";

export interface FileTileProps {
  item: VfsDirEntry;
  fullPath: string;
  isAppPkg: boolean;
  canWrite: boolean;
  selected: boolean;
  dict: FilesDict;
  onSelect: (fullPath: string) => void;
  onOpenDir: (fullPath: string) => void;
  onOpenFile: (fullPath: string, forceChooser: boolean) => void;
  onQuickLook: (item: VfsDirEntry, fullPath: string) => void;
  onContextMenu: (
    e: MouseEvent,
    item: VfsDirEntry,
    fullPath: string,
  ) => void;
}

export function FileTile(props: FileTileProps) {
  const isDir = () => props.item.kind === "Directory";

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
      class={`entry-tile${props.selected ? " selected" : ""}`}
      onContextMenu={(e) => props.onContextMenu(e, props.item, props.fullPath)}
      onMouseEnter={() => props.onSelect(props.fullPath)}
    >
      <div class="tile-corner-actions">
        <Show when={!isDir()}>
          <button
            type="button"
            class="ns-icon-btn tile-action-btn"
            title={props.dict.quickLook}
            aria-label={props.dict.quickLook}
            onClick={(e) => {
              e.stopPropagation();
              props.onQuickLook(props.item, props.fullPath);
            }}
          >
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
              <path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z" />
              <circle cx="12" cy="12" r="3" />
            </svg>
          </button>
          <button
            type="button"
            class="ns-icon-btn tile-action-btn"
            data-open-with={props.item.name}
            title={props.dict.openWith}
            aria-label={props.dict.openWith}
            onClick={(e) => {
              e.stopPropagation();
              props.onOpenFile(props.fullPath, true);
            }}
          >
            <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
              <path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6" />
              <polyline points="15 3 21 3 21 9" />
              <line x1="10" y1="14" x2="21" y2="3" />
            </svg>
          </button>
        </Show>
        <button
          type="button"
          class="ns-icon-btn tile-action-btn"
          title={props.dict.moreActions}
          aria-label={props.dict.moreActions}
          onClick={(e) => {
            e.stopPropagation();
            props.onContextMenu(e, props.item, props.fullPath);
          }}
        >
          <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">
            <circle cx="12" cy="12" r="1" />
            <circle cx="19" cy="12" r="1" />
            <circle cx="5" cy="12" r="1" />
          </svg>
        </button>
      </div>

      <button
        type="button"
        class="entry-main tile-main"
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
        <span class="tile-name">{props.item.name}</span>
      </button>

      <Show when={sublabel()}>
        <span
          class="tile-meta"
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
