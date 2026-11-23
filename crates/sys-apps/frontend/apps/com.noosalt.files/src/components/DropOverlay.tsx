import { Show } from "solid-js";
import type { FilesDict } from "../locales";

export interface DropOverlayProps {
  visible: boolean;
  targetLabel: string;
  dict: FilesDict;
}

export function DropOverlay(props: DropOverlayProps) {
  return (
    <Show when={props.visible}>
      <div class="drop-overlay" aria-hidden="true">
        <div class="drop-overlay-card">
          <div class="drop-overlay-icon">
            <svg
              width="28"
              height="28"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              stroke-width="2"
              stroke-linecap="round"
              stroke-linejoin="round"
            >
              <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4" />
              <polyline points="17 8 12 3 7 8" />
              <line x1="12" y1="3" x2="12" y2="15" />
            </svg>
          </div>
          <div class="drop-overlay-title">
            {props.dict.dropIntoFolder(props.targetLabel)}
          </div>
          <div class="drop-overlay-sub">{props.dict.dropHintSub}</div>
        </div>
      </div>
    </Show>
  );
}
