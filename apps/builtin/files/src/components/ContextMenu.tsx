import { For, createMemo } from "solid-js";
import type { FsDirEntry } from "@spacekernel/sdk";
import { resolveMediaSpec } from "@spacekernel/media-viewer";
import {
  NsDropdownMenu,
  NsDropdownMenuContent,
  NsDropdownMenuItem,
  NsDropdownMenuSeparator,
  NsDropdownMenuTrigger,
  cn,
} from "@spacekernel/ui";
import type { FilesDict } from "../locales";
import {
  isFilesPartitionPath,
  parseVolumePath,
  type TransferMode,
} from "../transfer/crossSpaceTransfer";

export type ContextMenuTarget =
  | { x: number; y: number; kind: "background" }
  | { x: number; y: number; kind: "item"; item: FsDirEntry; fullPath: string };

export interface ClipboardEntry {
  sourcePath: string;
  name: string;
  kind: FsDirEntry["kind"];
}

export interface ClipboardState {
  mode: TransferMode;
  items: ClipboardEntry[];
}

export interface ContextMenuProps {
  target: ContextMenuTarget | null;
  canWrite: boolean;
  canExportCurrentFolder?: boolean;
  selectedCount: number;
  canExportSelected?: boolean;
  canTransferSelected?: boolean;
  clipboard: ClipboardState | null;
  isPinnedFolder?: (fullPath: string) => boolean;
  conflictCountFor?: (fullPath: string) => number;
  dict: FilesDict;
  onDismiss: () => void;
  onOpenDir: (fullPath: string) => void;
  onOpenFile: (fullPath: string, forceChooser: boolean, item: FsDirEntry) => void;
  onExportItem: (item: FsDirEntry, fullPath: string) => void;
  onExportSelection: () => void;
  onExportCurrentFolder: () => void;
  onSetWallpaper: (fullPath: string) => void;
  onResolveConflict: (item: FsDirEntry, fullPath: string) => void;
  onTogglePinFolder: (fullPath: string, name: string) => void;
  onCopy: (item: FsDirEntry, fullPath: string) => void;
  onCut: (item: FsDirEntry, fullPath: string) => void;
  onCopySelection: () => void;
  onCutSelection: () => void;
  onPaste: () => void;
  onRename: (fullPath: string, name: string) => void;
  onDelete: (fullPath: string, name: string, isDir: boolean) => void;
  onDeleteSelection: () => void;
  onNewFile: () => void;
  onNewFolder: () => void;
  onImport: () => void;
  onImportFolder: () => void;
}

type MenuEntry =
  | { kind: "divider" }
  | { kind: "action"; label: string; danger?: boolean; onSelect: () => void };

export function ContextMenu(props: ContextMenuProps) {
  const actions = createMemo<MenuEntry[]>(() => {
    const t = props.target;
    if (!t) return [];
    if (t.kind === "background") {
      const list: MenuEntry[] = [];
      if (props.canWrite) {
        list.push(
          { kind: "action", label: props.dict.newFile, onSelect: () => props.onNewFile() },
          { kind: "action", label: props.dict.newFolder, onSelect: () => props.onNewFolder() },
          { kind: "divider" },
          { kind: "action", label: props.dict.importFile, onSelect: () => props.onImport() },
          { kind: "action", label: props.dict.importFolder, onSelect: () => props.onImportFolder() },
        );
      }
      if (props.canExportCurrentFolder) {
        if (list.length > 0) list.push({ kind: "divider" });
        list.push({
          kind: "action",
          label: props.dict.exportCurrentFolder,
          onSelect: () => props.onExportCurrentFolder(),
        });
      }
      if (props.canWrite && props.clipboard && props.clipboard.items.length > 0) {
        const clip = props.clipboard;
        const label =
          clip.items.length === 1
            ? props.dict.pasteHere(clip.items[0]!.name, clip.mode)
            : props.dict.pasteCountHere(clip.items.length, clip.mode);
        list.push(
          { kind: "divider" },
          {
            kind: "action",
            label,
            onSelect: () => props.onPaste(),
          },
        );
      }
      return list;
    }

    if (props.selectedCount > 1) {
      const count = props.selectedCount;
      const list: MenuEntry[] = [];
      if (props.canExportSelected) {
        list.push({
          kind: "action",
          label: props.dict.exportSelectedCount(count),
          onSelect: () => props.onExportSelection(),
        });
      }
      if (props.canTransferSelected) {
        if (list.length > 0) list.push({ kind: "divider" });
        list.push({
          kind: "action",
          label: props.dict.copySelectedCount(count),
          onSelect: () => props.onCopySelection(),
        });
        if (props.canWrite) {
          list.push({
            kind: "action",
            label: props.dict.cutSelectedCount(count),
            onSelect: () => props.onCutSelection(),
          });
        }
      }
      if (props.canWrite) {
        if (list.length > 0) list.push({ kind: "divider" });
        list.push({
          kind: "action",
          label: props.dict.deleteSelectedCount(count),
          danger: true,
          onSelect: () => props.onDeleteSelection(),
        });
      }
      return list;
    }

    const { item, fullPath } = t;
    const isDir = item.kind === "Directory";
    const isAppendLog = item.kind === "AppendLog";
    const canExternalOpen = !isDir && !isAppendLog && isFilesPartitionPath(fullPath);
    const canPin =
      isDir &&
      parseVolumePath(fullPath)?.relativePath !== "/" &&
      Boolean(parseVolumePath(fullPath));
    const list: MenuEntry[] = [];
    if (isDir) {
      list.push({
        kind: "action",
        label: props.dict.openFolder,
        onSelect: () => props.onOpenDir(fullPath),
      });
      if (canPin) {
        const pinned = props.isPinnedFolder?.(fullPath) ?? false;
        list.push({
          kind: "action",
          label: pinned ? props.dict.unpinFromPlaces : props.dict.pinToPlaces,
          onSelect: () => props.onTogglePinFolder(fullPath, item.name),
        });
      }
    } else if (!canExternalOpen) {
      list.push({
        kind: "action",
        label: props.dict.inspectItem,
        onSelect: () => props.onOpenFile(fullPath, false, item),
      });
    } else {
      const conflicts = props.conflictCountFor?.(fullPath) ?? 0;
      if (conflicts > 1) {
        list.push({
          kind: "action",
          label: props.dict.resolveConflict,
          onSelect: () => props.onResolveConflict(item, fullPath),
        });
      }
      list.push(
        {
          kind: "action",
          label: props.dict.open,
          onSelect: () => props.onOpenFile(fullPath, false, item),
        },
        {
          kind: "action",
          label: props.dict.openWith,
          onSelect: () => props.onOpenFile(fullPath, true, item),
        },
      );
      const mediaSpec = resolveMediaSpec(item.name);
      if (mediaSpec.kind === "image" || mediaSpec.kind === "video") {
        list.push({
          kind: "action",
          label: props.dict.setAsWallpaper,
          onSelect: () => props.onSetWallpaper(fullPath),
        });
      }
    }

    if (!isAppendLog && isFilesPartitionPath(fullPath)) {
      list.push(
        { kind: "divider" },
        {
          kind: "action",
          label: props.dict.exportToDevice,
          onSelect: () => props.onExportItem(item, fullPath),
        },
        {
          kind: "action",
          label: props.dict.copyItem,
          onSelect: () => props.onCopy(item, fullPath),
        },
      );
      if (props.canWrite) {
        list.push({
          kind: "action",
          label: props.dict.cutItem,
          onSelect: () => props.onCut(item, fullPath),
        });
      }
    }

    if (props.canWrite) {
      list.push(
        { kind: "divider" },
        {
          kind: "action",
          label: props.dict.rename,
          onSelect: () => props.onRename(fullPath, item.name),
        },
        {
          kind: "action",
          label: props.dict.delete,
          danger: true,
          onSelect: () => props.onDelete(fullPath, item.name, isDir),
        },
      );
    }
    return list;
  });

  const isOpen = () => props.target !== null && actions().length > 0;

  return (
    <NsDropdownMenu
      open={isOpen()}
      onOpenChange={(open) => {
        if (!open) props.onDismiss();
      }}
      placement="bottom-start"
      getAnchorRect={() => {
        const t = props.target;
        return t ? { x: t.x, y: t.y, width: 0, height: 0 } : undefined;
      }}
    >
      <NsDropdownMenuTrigger
        as="span"
        aria-hidden="true"
        tabIndex={-1}
        class="pointer-events-none fixed h-0 w-0 opacity-0"
        style={{
          left: `${props.target?.x ?? 0}px`,
          top: `${props.target?.y ?? 0}px`,
        }}
      />
      <NsDropdownMenuContent
        class="flex min-w-[min(188px,calc(100vw-16px))] max-w-[calc(100vw-16px)] flex-col gap-0.5 rounded-ui-md border border-ui-border bg-ui-surface-high/94 p-1.5 shadow-[0_12px_32px_rgba(15,23,42,0.22)] backdrop-blur-[16px]"
        onCloseAutoFocus={(e) => e.preventDefault()}
      >
        <For each={actions()}>
          {(entry) =>
            entry.kind === "divider" ? (
              <NsDropdownMenuSeparator class="mx-1.5 my-1" />
            ) : (
              <NsDropdownMenuItem
                class={cn(
                  "rounded-ui-xs px-2.5 py-[7px] text-[0.8125rem] font-medium",
                  entry.danger
                    ? "text-ui-error data-[highlighted]:bg-ui-error-container data-[highlighted]:text-ui-on-error-container"
                    : "text-ui-ink data-[highlighted]:bg-ui-secondary-container data-[highlighted]:text-ui-on-secondary-container",
                )}
                onSelect={() => {
                  props.onDismiss();
                  entry.onSelect();
                }}
              >
                {entry.label}
              </NsDropdownMenuItem>
            )
          }
        </For>
      </NsDropdownMenuContent>
    </NsDropdownMenu>
  );
}
