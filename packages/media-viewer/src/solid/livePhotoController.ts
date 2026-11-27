import { createSignal, onCleanup, type Accessor } from "solid-js";

export interface LivePhotoController {
  playing: Accessor<boolean>;
  muted: Accessor<boolean>;
  bindVideoEl: (el: HTMLVideoElement | undefined) => void;
  start: () => void;
  stop: () => void;
  toggle: () => void;
  toggleMute: () => void;
  setMuted: (muted: boolean) => void;
  onLongPressStart: (delayMs?: number) => void;
  onLongPressEnd: () => void;
}

export function createLivePhotoController(
  motionUrl: Accessor<string | null | undefined>,
  options?: { initialMuted?: boolean },
): LivePhotoController {
  const [playing, setPlaying] = createSignal(false);
  const [muted, setMutedSignal] = createSignal(Boolean(options?.initialMuted));

  let videoEl: HTMLVideoElement | undefined;
  let longPressTimer: ReturnType<typeof setTimeout> | null = null;

  function clearLongPress() {
    if (longPressTimer) {
      clearTimeout(longPressTimer);
      longPressTimer = null;
    }
  }

  function stop() {
    clearLongPress();
    setPlaying(false);
    if (videoEl) {
      videoEl.pause();
      try {
        videoEl.currentTime = 0;
      } catch {
        // Ignore seek reset errors on unloaded media.
      }
    }
  }

  function start() {
    if (!motionUrl()) return;
    setPlaying(true);
    requestAnimationFrame(() => {
      if (!videoEl) return;
      videoEl.muted = muted();
      try {
        videoEl.currentTime = 0;
      } catch {
        // Ignore seek reset before metadata loads.
      }
      videoEl.play().catch(() => {
        if (!videoEl) return;
        // Retry muted if browser autoplay policy blocks unmuted playback.
        videoEl.muted = true;
        setMutedSignal(true);
        videoEl.play().catch(() => setPlaying(false));
      });
    });
  }

  function toggle() {
    if (playing()) stop();
    else start();
  }

  function setMuted(next: boolean) {
    setMutedSignal(next);
    if (videoEl) {
      videoEl.muted = next;
    }
  }

  function toggleMute() {
    setMuted(!muted());
  }

  function onLongPressStart(delayMs = 300) {
    if (!motionUrl()) return;
    clearLongPress();
    longPressTimer = setTimeout(() => {
      longPressTimer = null;
      start();
    }, delayMs);
  }

  function onLongPressEnd() {
    clearLongPress();
    if (playing()) {
      stop();
    }
  }

  onCleanup(() => {
    stop();
  });

  return {
    playing,
    muted,
    bindVideoEl: (el) => {
      videoEl = el;
    },
    start,
    stop,
    toggle,
    toggleMute,
    setMuted,
    onLongPressStart,
    onLongPressEnd,
  };
}
