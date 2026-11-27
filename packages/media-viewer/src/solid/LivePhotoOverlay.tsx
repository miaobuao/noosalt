import { Show } from "solid-js";
import { buildImageTransformCss } from "../mediaCore";
import { LivePhotoGlyph } from "./LivePhotoGlyph";

export interface LivePhotoOverlayProps {
  motionVideoUrl: string | null | undefined;
  playing: boolean;
  muted: boolean;
  rotationDeg?: number;
  flipX?: boolean;
  variant?: "embedded" | "lightbox";
  liveLabel?: string;
  onVideoRef: (el: HTMLVideoElement | undefined) => void;
  onStop: () => void;
  testId?: string;
}

export function LivePhotoOverlay(props: LivePhotoOverlayProps) {
  return (
    <Show when={props.motionVideoUrl && props.playing}>
      <div
        class={`ns-mv-live-stage${props.variant === "lightbox" ? " is-lightbox" : ""}`}
        data-testid={props.testId ?? "media-live-stage"}
        onPointerDown={(e) => e.stopPropagation()}
        onClick={(e) => {
          e.stopPropagation();
          props.onStop();
        }}
      >
        <Show when={props.liveLabel}>
          <div class="ns-mv-live-icon-floating" aria-hidden="true">
            <LivePhotoGlyph size={18} />
          </div>
        </Show>
        <video
          ref={props.onVideoRef}
          src={props.motionVideoUrl ?? undefined}
          class="ns-mv-live-video"
          style={{
            transform:
              buildImageTransformCss(props.rotationDeg ?? 0, Boolean(props.flipX)) ||
              undefined,
          }}
          muted={props.muted}
          playsinline
          onEnded={props.onStop}
        />
      </div>
    </Show>
  );
}
