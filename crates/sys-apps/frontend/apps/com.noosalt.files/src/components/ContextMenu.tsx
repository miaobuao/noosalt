import { For, Show, createEffect, createMemo, onCleanup } from "solid-js";
import type { VfsDirEntry } from "@noosalt/sdk";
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
  let menuEl: HTMLDivElement | undefined;

  createEffect(() => {
    if (!props.target) return;
    const onPointerDown = (e: PointerEvent) => {
      if (menuEl && !menuEl.contains(e.target as Node)) {
        props.onDismiss();
      }
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        props.onDismiss();
      }
    };
    const onBlur = () => props.onDismiss();
    document.addEventListener("pointerdown", onPointerDown, true);
    document.addEventListener("keydown", onKey, true);
    window.addEventListener("blur", onBlur);
    onCleanup(() => {
      document.removeEventListener("pointerdown", onPointerDown, true);
      document.removeEventListener("keydown", onKey, true);
      window.removeEventListener("blur", onBlur);
    });
  });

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

  const position = createMemo(() => {
    const t = props.target;
    if (!t) return { left: "0px", top: "0px" };
    const estW = 186;
    const estH = Math.max(48, actions().length * 34);
    const maxW = typeof window !== "undefined" ? window.innerWidth : 800;
    const maxH = typeof window !== "undefined" ? window.innerHeight : 600;
    const left = Math.max(8, Math.min(t.x, maxW - estW - 8));
    const top = Math.max(8, Math.min(t.y, maxH - estH - 8));
    return { left: `${left}px`, top: `${top}px` };
  });

  return (
    <Show when={props.target && actions().length > 0}>
      <div
        ref={menuEl}
        class="ctx-menu"
        role="menu"
        style={position()}
      >
        <For each={actions()}>
          {(entry) =>
            entry.kind === "divider" ? (
              <div class="ctx-divider" />
            ) : (
              <button
                type="button"
                role="menuitem"
                class={`ctx-item${entry.danger ? " danger" : ""}`}
                onClick={() => {
                  props.onDismiss();
                  entry.onSelect?.();
                }}
              >
                {entry.label}
              </button>
            )
          }
        </For>
      </div>
    </Show>
  );
}
