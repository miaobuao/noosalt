import { For, createMemo } from "solid-js";
import type { VfsDirEntry } from "@noosalt/sdk";
import {
  NsDropdownMenu,
  NsDropdownMenuContent,
  NsDropdownMenuItem,
  NsDropdownMenuSeparator,
  NsDropdownMenuTrigger,
  cn,
} from "@noosalt/ui";
import type { FilesDict } from "../locales";

export interface ContextMenuTarget {
  x: number;
  y: number;
  kind: "item" | "background";
  item?: VfsDirEntry;
  fullPath?: string;
}

export interface ContextMenuProps {
  target: ContextMenuTarget | null;
  canWrite: boolean;
  dict: FilesDict;
  onDismiss: () => void;
  onOpenDir: (fullPath: string) => void;
  onOpenFile: (fullPath: string, forceChooser: boolean) => void;
  onQuickLook: (item: VfsDirEntry, fullPath: string) => void;
  onRename: (fullPath: string, name: string) => void;
  onDelete: (fullPath: string, name: string, isDir: boolean) => void;
  onNewFile: () => void;
  onNewFolder: () => void;
  onImport: () => void;
}

interface MenuEntry {
  kind: "action" | "divider";
  label?: string;
  danger?: boolean;
  onSelect?: () => void;
}

export function ContextMenu(props: ContextMenuProps) {
  const actions = createMemo<MenuEntry[]>(() => {
    const t = props.target;
    if (!t) return [];
    if (t.kind === "background") {
      if (!props.canWrite) return [];
      return [
        { kind: "action", label: props.dict.newFile, onSelect: () => props.onNewFile() },
        { kind: "action", label: props.dict.newFolder, onSelect: () => props.onNewFolder() },
        { kind: "divider" },
        { kind: "action", label: props.dict.importFile, onSelect: () => props.onImport() },
      ];
    }

    const item = t.item;
    const fullPath = t.fullPath;
    if (!item || !fullPath) return [];
    const isDir = item.kind === "Directory";
    const list: MenuEntry[] = [];
    if (isDir) {
      list.push({
        kind: "action",
        label: props.dict.openFolder,
        onSelect: () => props.onOpenDir(fullPath),
      });
    } else {
      list.push(
        {
          kind: "action",
          label: props.dict.open,
          onSelect: () => props.onOpenFile(fullPath, false),
        },
        {
          kind: "action",
          label: props.dict.quickLook,
          onSelect: () => props.onQuickLook(item, fullPath),
        },
        {
          kind: "action",
          label: props.dict.openWith,
          onSelect: () => props.onOpenFile(fullPath, true),
        },
      );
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
        class="flex min-w-[176px] flex-col gap-0.5 rounded-ns-md border border-ns-border bg-ns-surface-high/94 p-1.5 shadow-[0_12px_32px_rgba(15,23,42,0.22)] backdrop-blur-[16px]"
        onCloseAutoFocus={(e) => e.preventDefault()}
      >
        <For each={actions()}>
          {(entry) =>
            entry.kind === "divider" ? (
              <NsDropdownMenuSeparator class="mx-1.5 my-1" />
            ) : (
              <NsDropdownMenuItem
                class={cn(
                  "rounded-ns-xs px-2.5 py-[7px] text-[13px] font-medium",
                  entry.danger
                    ? "text-ns-error data-[highlighted]:bg-ns-error-container data-[highlighted]:text-ns-on-error-container"
                    : "text-ns-ink data-[highlighted]:bg-ns-secondary-container data-[highlighted]:text-ns-on-secondary-container",
                )}
                onSelect={() => {
                  props.onDismiss();
                  entry.onSelect?.();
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
