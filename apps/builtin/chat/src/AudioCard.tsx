import {
  For,
  Show,
  createEffect,
  createMemo,
  createSignal,
  onCleanup,
  onMount,
  type JSX,
} from "solid-js";
import {
  DEFAULT_WAVEFORM_BARS,
  audioMimeTypeForName,
  computeWaveformPeaks,
  formatAudioDuration,
  isVoiceMessageFileName,
  parseWavMeta,
  resampleWaveformPeaks,
  type ConversationAudioMeta,
} from "./audioCodec";
import { formatByteSize } from "./chatModel";

const PLAYBACK_SPEEDS = [1, 1.5, 2] as const;
const SEEK_STEP_SEC = 5;

// Single active playback coordinator so starting one audio card pauses any other.
let stopActivePlayback: (() => void) | null = null;

export interface AudioCardLabels {
  play: string;
  pause: string;
  rewind: string;
  forward: string;
  speed: string;
  save: string;
  discard: string;
  loading: string;
  loadError: string;
  sliderLabel: string;
}

export interface AudioCardProps {
  fileName: string;
  sizeBytes: number;
  initialMeta?: ConversationAudioMeta;
  /** In-memory bytes for pre-send voice/audio preview. */
  inlineBytes?: Uint8Array;
  /** Lazy byte loader for persisted VFS attachments. */
  loadBytes?: () => Promise<Uint8Array>;
  /** Message attachment mode: save_as callback. */
  onSave?: () => void;
  /** Pre-send preview mode: discard callback. */
  onDiscard?: () => void;
  previewMode?: boolean;
  /** Optional inline message meta (timestamp + delivery tick) placed on the bottom control row. */
  footerSlot?: JSX.Element;
  labels: AudioCardLabels;
}

async function decodePeaksViaAudioContext(
  bytes: Uint8Array,
  barCount: number,
): Promise<ConversationAudioMeta | null> {
  const AudioCtxCtor =
    globalThis.AudioContext ||
    (globalThis as unknown as { webkitAudioContext?: typeof AudioContext })
      .webkitAudioContext;
  if (!AudioCtxCtor) return null;
  const ctx = new AudioCtxCtor();
  try {
    const copy = bytes.slice().buffer;
    const decoded = await ctx.decodeAudioData(copy);
    const channelData = decoded.getChannelData(0);
    return {
      durationMs: Math.round(decoded.duration * 1000),
      peaks: computeWaveformPeaks(channelData, barCount),
    };
  } catch {
    return null;
  } finally {
    ctx.close().catch(() => {});
  }
}

export function AudioCard(props: AudioCardProps) {
  const isVoice = () => isVoiceMessageFileName(props.fileName);

  // Dynamically adapt rendered bar count to the actual measured container width
  // (works seamlessly from ~140px smartwatches to 1600px ultrawide screens).
  const [barCount, setBarCount] = createSignal<number>(28);
  const [rawPeaks, setRawPeaks] = createSignal<number[]>(
    props.initialMeta?.peaks
      ? props.initialMeta.peaks
      : Array.from({ length: DEFAULT_WAVEFORM_BARS }, (_, idx) => {
          const env =
            0.45 +
            0.55 * Math.sin((idx / Math.max(1, DEFAULT_WAVEFORM_BARS - 1)) * Math.PI);
          return (
            Math.round((0.26 + 0.34 * env * (0.6 + 0.4 * Math.sin(idx * 0.7))) * 1000) /
            1000
          );
        }),
  );
  const peaks = createMemo(() => resampleWaveformPeaks(rawPeaks(), barCount()));
  const [durationSec, setDurationSec] = createSignal<number>(
    props.initialMeta ? props.initialMeta.durationMs / 1000 : 0,
  );
  const [currentSec, setCurrentSec] = createSignal<number>(0);
  const [playing, setPlaying] = createSignal<boolean>(false);
  const [loading, setLoading] = createSignal<boolean>(false);
  const [loadFailed, setLoadFailed] = createSignal<boolean>(false);
  const [speedIdx, setSpeedIdx] = createSignal<number>(0);
  const [dragging, setDragging] = createSignal<boolean>(false);
  const [hoverSec, setHoverSec] = createSignal<number | null>(null);

  let audioEl: HTMLAudioElement | null = null;
  let objectUrl: string | null = null;
  let loadPromise: Promise<HTMLAudioElement | null> | null = null;
  let stageEl: HTMLDivElement | undefined;
  let rafId = 0;
  let disposed = false;

  const progressRatio = createMemo(() => {
    const dur = durationSec();
    if (!Number.isFinite(dur) || dur <= 0) return 0;
    return Math.max(0, Math.min(1, currentSec() / dur));
  });

  const litBarCount = createMemo(() =>
    Math.round(progressRatio() * peaks().length),
  );

  function stopRaf() {
    if (rafId) {
      cancelAnimationFrame(rafId);
      rafId = 0;
    }
  }

  function startRaf() {
    stopRaf();
    const step = () => {
      if (disposed || !audioEl || audioEl.paused) {
        rafId = 0;
        return;
      }
      setCurrentSec(audioEl.currentTime || 0);
      if (Number.isFinite(audioEl.duration) && audioEl.duration > 0) {
        setDurationSec(audioEl.duration);
      }
      rafId = requestAnimationFrame(step);
    };
    rafId = requestAnimationFrame(step);
  }

  function pauseLocal() {
    if (audioEl && !audioEl.paused) {
      audioEl.pause();
    }
    stopRaf();
    setPlaying(false);
    if (stopActivePlayback === pauseLocal) {
      stopActivePlayback = null;
    }
  }

  function applyDecodedMeta(bytes: Uint8Array) {
    const parsedWav = parseWavMeta(bytes, DEFAULT_WAVEFORM_BARS);
    if (parsedWav) {
      if (parsedWav.durationMs > 0) {
        setDurationSec(parsedWav.durationMs / 1000);
      }
      setRawPeaks(parsedWav.peaks);
      return;
    }
    if (!props.initialMeta?.peaks) {
      decodePeaksViaAudioContext(bytes, DEFAULT_WAVEFORM_BARS)
        .then((meta) => {
          if (disposed || !meta) return;
          if (meta.durationMs > 0 && durationSec() <= 0) {
            setDurationSec(meta.durationMs / 1000);
          }
          setRawPeaks(meta.peaks);
        })
        .catch(() => {});
    }
  }

  function cleanupAudioResource() {
    pauseLocal();
    if (audioEl) {
      audioEl.src = "";
      audioEl = null;
    }
    if (objectUrl) {
      URL.revokeObjectURL(objectUrl);
      objectUrl = null;
    }
    loadPromise = null;
  }

  async function ensureAudioLoaded(): Promise<HTMLAudioElement | null> {
    if (audioEl) return audioEl;
    if (loadPromise) return loadPromise;

    loadPromise = (async () => {
      setLoading(true);
      setLoadFailed(false);
      try {
        const bytes = props.inlineBytes
          ? props.inlineBytes
          : props.loadBytes
            ? await props.loadBytes()
            : null;
        if (disposed || !bytes) return null;
        if (!props.initialMeta?.peaks) {
          applyDecodedMeta(bytes);
        }
        const mime = audioMimeTypeForName(props.fileName);
        const blob = new Blob([bytes.slice()], { type: mime });
        const url = URL.createObjectURL(blob);
        if (disposed) {
          URL.revokeObjectURL(url);
          return null;
        }
        objectUrl = url;
        const audio = new Audio(url);
        audio.preload = "metadata";
        audio.playbackRate = PLAYBACK_SPEEDS[speedIdx()] ?? 1;
        audio.addEventListener("loadedmetadata", () => {
          if (disposed) return;
          if (Number.isFinite(audio.duration) && audio.duration > 0) {
            setDurationSec(audio.duration);
          }
        });
        audio.addEventListener("timeupdate", () => {
          if (!disposed && !dragging()) {
            setCurrentSec(audio.currentTime || 0);
          }
        });
        audio.addEventListener("ended", () => {
          if (disposed) return;
          stopRaf();
          setPlaying(false);
          setCurrentSec(0);
          audio.currentTime = 0;
          if (stopActivePlayback === pauseLocal) {
            stopActivePlayback = null;
          }
        });
        audio.addEventListener("pause", () => {
          if (disposed) return;
          stopRaf();
          setPlaying(false);
        });
        audio.addEventListener("play", () => {
          if (disposed) return;
          setPlaying(true);
          startRaf();
        });
        audioEl = audio;
        return audio;
      } catch {
        if (!disposed) {
          setLoadFailed(true);
        }
        loadPromise = null;
        return null;
      } finally {
        if (!disposed) {
          setLoading(false);
        }
      }
    })();

    return loadPromise;
  }

  // Eagerly parse inline preview bytes so waveform & duration render immediately.
  createEffect(() => {
    const inline = props.inlineBytes;
    const meta = props.initialMeta;
    cleanupAudioResource();
    setCurrentSec(0);
    setLoadFailed(false);
    if (meta) {
      setDurationSec(meta.durationMs / 1000);
      setRawPeaks(meta.peaks);
    } else if (inline) {
      applyDecodedMeta(inline);
    }
  });

  onMount(() => {
    const el = stageEl;
    if (!el) return;
    const updateFromWidth = (widthPx: number) => {
      const inner = Math.max(48, widthPx - 16);
      // Target ~5.5px pitch per bar (bar + gap) across any display form factor.
      const next = Math.max(10, Math.min(72, Math.floor(inner / 5.5)));
      setBarCount(next);
    };
    updateFromWidth(el.clientWidth || 180);
    if (typeof ResizeObserver !== "undefined") {
      const ro = new ResizeObserver((entries) => {
        const w = entries[0]?.contentRect?.width ?? el.clientWidth;
        if (w > 0) updateFromWidth(w);
      });
      ro.observe(el);
      onCleanup(() => ro.disconnect());
    }
  });

  // For persisted WAV attachments lacking precomputed metadata, parse waveform lazily on mount.
  createEffect(() => {
    if (props.inlineBytes || props.initialMeta?.peaks || !props.loadBytes) return;
    if (props.sizeBytes > 12 * 1024 * 1024) return;
    let cancelled = false;
    props
      .loadBytes()
      .then((bytes) => {
        if (cancelled || disposed) return;
        applyDecodedMeta(bytes);
      })
      .catch(() => {});
    onCleanup(() => {
      cancelled = true;
    });
  });

  async function togglePlay() {
    if (playing()) {
      pauseLocal();
      return;
    }
    const audio = await ensureAudioLoaded();
    if (!audio || disposed) return;
    if (stopActivePlayback && stopActivePlayback !== pauseLocal) {
      stopActivePlayback();
    }
    stopActivePlayback = pauseLocal;
    audio.playbackRate = PLAYBACK_SPEEDS[speedIdx()] ?? 1;
    const dur = Number.isFinite(audio.duration) && audio.duration > 0
      ? audio.duration
      : durationSec();
    const target = currentSec();
    if (dur > 0 && target > 0 && target < dur - 0.05) {
      try {
        audio.currentTime = target;
      } catch {
        // Ignore seek before metadata ready.
      }
    }
    try {
      await audio.play();
    } catch {
      if (!disposed) {
        setPlaying(false);
      }
    }
  }

  async function seekTo(nextSec: number) {
    const dur = durationSec();
    const clamped = dur > 0 ? Math.max(0, Math.min(dur, nextSec)) : Math.max(0, nextSec);
    setCurrentSec(clamped);
    if (audioEl) {
      try {
        audioEl.currentTime = clamped;
      } catch {
        // Ignore if not seekable yet.
      }
    } else if (props.loadBytes || props.inlineBytes) {
      const audio = await ensureAudioLoaded();
      if (audio && !disposed) {
        const realDur =
          Number.isFinite(audio.duration) && audio.duration > 0 ? audio.duration : clamped;
        const safe = Math.max(0, Math.min(realDur, clamped));
        try {
          audio.currentTime = safe;
        } catch {
          // Ignore seek errors.
        }
        setCurrentSec(safe);
      }
    }
  }

  function seekDelta(deltaSec: number) {
    seekTo(currentSec() + deltaSec).catch(() => {});
  }

  function cycleSpeed() {
    const next = (speedIdx() + 1) % PLAYBACK_SPEEDS.length;
    setSpeedIdx(next);
    if (audioEl) {
      audioEl.playbackRate = PLAYBACK_SPEEDS[next] ?? 1;
    }
  }

  function ratioFromClientX(clientX: number): number {
    if (!stageEl) return 0;
    const rect = stageEl.getBoundingClientRect();
    const pad = 8;
    const usable = Math.max(1, rect.width - pad * 2);
    return Math.max(0, Math.min(1, (clientX - (rect.left + pad)) / usable));
  }

  function handlePointerDown(e: PointerEvent) {
    if (e.button !== 0 && e.pointerType === "mouse") return;
    stageEl?.setPointerCapture(e.pointerId);
    setDragging(true);
    const ratio = ratioFromClientX(e.clientX);
    const dur = durationSec();
    if (dur > 0) {
      const target = ratio * dur;
      setHoverSec(target);
      seekTo(target).catch(() => {});
    } else {
      ensureAudioLoaded().catch(() => {});
    }
  }

  function handlePointerMove(e: PointerEvent) {
    const ratio = ratioFromClientX(e.clientX);
    const dur = durationSec();
    if (dur > 0) {
      const target = ratio * dur;
      setHoverSec(target);
      if (dragging()) {
        setCurrentSec(target);
        if (audioEl) {
          try {
            audioEl.currentTime = target;
          } catch {
            // Ignore mid-drag seek error.
          }
        }
      }
    }
  }

  function handlePointerUp(e: PointerEvent) {
    if (!dragging()) return;
    try {
      stageEl?.releasePointerCapture(e.pointerId);
    } catch {
      // Ignore if pointer capture already ended.
    }
    setDragging(false);
    const ratio = ratioFromClientX(e.clientX);
    const dur = durationSec();
    if (dur > 0) {
      seekTo(ratio * dur).catch(() => {});
    }
  }

  function handleStageKeyDown(e: KeyboardEvent) {
    if (e.key === "ArrowLeft") {
      e.preventDefault();
      seekDelta(-2);
    } else if (e.key === "ArrowRight") {
      e.preventDefault();
      seekDelta(2);
    } else if (e.key === " ") {
      e.preventDefault();
      togglePlay().catch(() => {});
    }
  }

  onCleanup(() => {
    disposed = true;
    cleanupAudioResource();
  });

  const needleLeftPct = () => `${(progressRatio() * 100).toFixed(2)}%`;
  const tooltipText = () =>
    formatAudioDuration(hoverSec() ?? currentSec());
  const tooltipLeftPct = () => {
    const dur = durationSec();
    const sec = hoverSec() ?? currentSec();
    const ratio = dur > 0 ? Math.max(0, Math.min(1, sec / dur)) : 0;
    return `${(ratio * 100).toFixed(2)}%`;
  };

  return (
    <div
      class={`audio-card${props.previewMode ? " preview-mode" : ""}`}
      data-testid={props.previewMode ? "voice-preview-card" : "audio-card"}
      data-file-name={props.fileName}
    >
      <div class="audio-card-head">
        <div class="audio-file-info">
          <span class="audio-kind-badge" aria-hidden="true">
            <Show
              when={isVoice()}
              fallback={
                <svg
                  width="13"
                  height="13"
                  viewBox="0 0 24 24"
                  fill="none"
                  stroke="currentColor"
                  stroke-width="2.2"
                  stroke-linecap="round"
                  stroke-linejoin="round"
                >
                  <path d="M9 18V5l12-2v13" />
                  <circle cx="6" cy="18" r="3" />
                  <circle cx="18" cy="16" r="3" />
                </svg>
              }
            >
              <svg
                width="13"
                height="13"
                viewBox="0 0 24 24"
                fill="none"
                stroke="currentColor"
                stroke-width="2.2"
                stroke-linecap="round"
                stroke-linejoin="round"
              >
                <path d="M12 2a3 3 0 0 0-3 3v7a3 3 0 0 0 6 0V5a3 3 0 0 0-3-3Z" />
                <path d="M19 10v2a7 7 0 0 1-14 0v-2" />
                <line x1="12" x2="12" y1="19" y2="22" />
              </svg>
            </Show>
          </span>
          <div class="audio-name-wrap">
            <span class="audio-filename" title={props.fileName}>
              {props.fileName}
            </span>
            <span class="audio-meta-tag">{formatByteSize(props.sizeBytes)}</span>
          </div>
        </div>

        <div class="audio-head-actions">
          <Show when={props.onSave}>
            {(save) => (
              <button
                type="button"
                class="audio-icon-xs"
                data-testid="audio-save-btn"
                title={props.labels.save}
                aria-label={props.labels.save}
                onClick={() => save()()}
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
                  <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4" />
                  <polyline points="7 10 12 15 17 10" />
                  <line x1="12" x2="12" y1="15" y2="3" />
                </svg>
              </button>
            )}
          </Show>
          <Show when={props.onDiscard}>
            {(discard) => (
              <button
                type="button"
                class="audio-icon-xs danger"
                data-testid="audio-discard-btn"
                title={props.labels.discard}
                aria-label={props.labels.discard}
                onClick={() => {
                  pauseLocal();
                  discard()();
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
            )}
          </Show>
        </div>
      </div>

      <div
        ref={stageEl}
        class={`wave-stage${dragging() ? " dragging" : ""}`}
        data-testid="audio-wave-stage"
        role="slider"
        tabIndex={0}
        aria-label={props.labels.sliderLabel}
        aria-valuemin={0}
        aria-valuemax={Math.round(durationSec())}
        aria-valuenow={Math.round(currentSec())}
        onPointerDown={handlePointerDown}
        onPointerMove={handlePointerMove}
        onPointerUp={handlePointerUp}
        onPointerCancel={handlePointerUp}
        onPointerLeave={() => {
          if (!dragging()) setHoverSec(null);
        }}
        onKeyDown={handleStageKeyDown}
      >
        <div class="wave-bars" aria-hidden="true">
          <For each={peaks()}>
            {(amp, idx) => (
              <div
                class={`wave-bar${idx() < litBarCount() ? " played" : ""}`}
                style={{ height: `${Math.round(amp * 100)}%` }}
              />
            )}
          </For>
        </div>
        <div class="scrubber-rail" aria-hidden="true">
          <div class="scrubber-fill-tint" style={{ width: needleLeftPct() }} />
          <div class="scrubber-needle" style={{ left: needleLeftPct() }}>
            <div class="scrubber-thumb" />
          </div>
          <Show when={durationSec() > 0}>
            <div class="scrub-tooltip" style={{ left: tooltipLeftPct() }}>
              {tooltipText()}
            </div>
          </Show>
        </div>
      </div>

      <div class={`audio-controls${props.footerSlot ? " has-footer-slot" : ""}`}>
        <div class="audio-controls-main">
          <div class="audio-transport-group">
            <button
              type="button"
              class="audio-transport-btn"
              data-testid="audio-rewind-btn"
              title={props.labels.rewind}
              aria-label={props.labels.rewind}
              onClick={() => seekDelta(-SEEK_STEP_SEC)}
            >
              <svg
                width="22"
                height="22"
                viewBox="0 0 24 24"
                fill="none"
                stroke="currentColor"
                stroke-width="1.75"
                stroke-linecap="round"
                stroke-linejoin="round"
                aria-hidden="true"
              >
                <path d="M9.5 5H12a8.5 8.5 0 1 1-8.5 8.5" />
                <path d="M12 2.4 9.3 5 12 7.6" />
                <path
                  d="M14.1 10h-3.9v3.1h2.3a2.1 2.1 0 0 1 0 4.2h-2.5"
                  stroke-width="1.65"
                />
              </svg>
            </button>

            <button
              type="button"
              class="audio-transport-btn play-primary"
              data-testid="audio-play-btn"
              title={playing() ? props.labels.pause : props.labels.play}
              aria-label={playing() ? props.labels.pause : props.labels.play}
              disabled={loading()}
              onClick={() => {
                togglePlay().catch(() => {});
              }}
            >
              <Show
                when={playing()}
                fallback={
                  <svg width="14" height="14" viewBox="0 0 24 24" fill="currentColor">
                    <polygon points="7 4 20 12 7 20 7 4" />
                  </svg>
                }
              >
                <svg width="14" height="14" viewBox="0 0 24 24" fill="currentColor">
                  <rect x="6" y="4" width="4" height="16" rx="1" />
                  <rect x="14" y="4" width="4" height="16" rx="1" />
                </svg>
              </Show>
            </button>

            <button
              type="button"
              class="audio-transport-btn"
              data-testid="audio-forward-btn"
              title={props.labels.forward}
              aria-label={props.labels.forward}
              onClick={() => seekDelta(SEEK_STEP_SEC)}
            >
              <svg
                width="22"
                height="22"
                viewBox="0 0 24 24"
                fill="none"
                stroke="currentColor"
                stroke-width="1.75"
                stroke-linecap="round"
                stroke-linejoin="round"
                aria-hidden="true"
              >
                <path d="M14.5 5H12a8.5 8.5 0 1 0 8.5 8.5" />
                <path d="M12 2.4 14.7 5 12 7.6" />
                <path
                  d="M14.1 10h-3.9v3.1h2.3a2.1 2.1 0 0 1 0 4.2h-2.5"
                  stroke-width="1.65"
                />
              </svg>
            </button>

            <button
              type="button"
              class={`audio-speed-btn${(PLAYBACK_SPEEDS[speedIdx()] ?? 1) > 1 ? " is-fast" : ""}`}
              data-testid="audio-speed-btn"
              title={props.labels.speed}
              aria-label={props.labels.speed}
              onClick={cycleSpeed}
            >
              {`${PLAYBACK_SPEEDS[speedIdx()] ?? 1}×`}
            </button>
          </div>

          <div class="audio-time" data-testid="audio-time">
            <Show
              when={!loadFailed()}
              fallback={<span class="audio-err-text">{props.labels.loadError}</span>}
            >
              <Show
                when={!loading()}
                fallback={<span>{props.labels.loading}</span>}
              >
                <strong>{formatAudioDuration(currentSec())}</strong>
                <span class="audio-time-total">/</span>
                <span class="audio-time-total">{formatAudioDuration(durationSec())}</span>
              </Show>
            </Show>
          </div>
        </div>

        <Show when={props.footerSlot}>
          {(slot) => <div class="audio-footer-slot">{slot()}</div>}
        </Show>
      </div>
    </div>
  );
}
