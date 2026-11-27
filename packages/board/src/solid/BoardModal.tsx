import { onCleanup, onMount } from "solid-js";
import type { BoardExportPngHandler, BoardLabels, BoardSyncAdapter } from "../core/adapter.ts";
import type { BoardBackground } from "../core/model.ts";
import { BoardSurface } from "./BoardSurface.tsx";

export interface BoardModalProps {
  adapter: BoardSyncAdapter;
  title?: string;
  background: BoardBackground;
  isDark: boolean;
  labels?: Partial<BoardLabels>;
  onExportPng?: BoardExportPngHandler;
  onClose: () => void;
}

export function BoardModal(props: BoardModalProps) {
  onMount(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key !== "Escape") return;
      const active = document.activeElement;
      if (active instanceof HTMLTextAreaElement || active instanceof HTMLInputElement) {
        return;
      }
      props.onClose();
    };
    document.addEventListener("keydown", onKeyDown);
    onCleanup(() => {
      document.removeEventListener("keydown", onKeyDown);
    });
  });

  return (
    <div
      class="ns-board-modal-backdrop"
      data-testid="board-modal"
      role="dialog"
      aria-modal="true"
      aria-label={props.title || "Board"}
    >
      <div class="ns-board-modal-sheet">
        <BoardSurface
          adapter={props.adapter}
          title={props.title}
          background={props.background}
          isDark={props.isDark}
          labels={props.labels}
          onExportPng={props.onExportPng}
          onClose={props.onClose}
          showTopBar={true}
        />
      </div>
    </div>
  );
}
