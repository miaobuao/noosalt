import type { ISOFile, MP4BoxBuffer, Movie, Track } from "mp4box";

export interface StreamingMediaFs {
  open(path: string, opts?: { writable?: boolean; signal?: AbortSignal }): Promise<number>;
  readRange(
    handleId: number,
    offset: number,
    len: number,
    opts?: { signal?: AbortSignal },
  ): Promise<{ data: Uint8Array; totalSize: number; eof: boolean }>;
  getReadUrl?: (handleId: number, opts?: { signal?: AbortSignal }) => Promise<string | null>;
  close(handleId: number, opts?: { signal?: AbortSignal }): Promise<void>;
}

export type StreamingMediaMode = "native-http" | "mse-mp4" | "mse-direct" | "blob";

export type StreamContainerKind = "mp4" | "webm" | "mp3" | "aac" | "other";

export interface StreamingMediaSession {
  mode: StreamingMediaMode;
  totalSize: number;
  mime: string;
  /** Populated only in small-file Blob mode so Save As can reuse in-memory bytes. */
  bytes?: Uint8Array;
  width?: number;
  height?: number;
  durationSec?: number;
  dispose(): void;
}

export interface AttachStreamingMediaOptions {
  fs: StreamingMediaFs;
  path: string;
  mime: string;
  mediaEl: HTMLMediaElement;
  signal?: AbortSignal;
  /**
   * Files smaller than this threshold use instant single-shot Blob playback on Web.
   * Defaults to 4 MiB for streamable MP4/WebM/MP3/AAC containers, and 16 MiB for others.
   * Pass `0` to force MSE streaming on Web (useful in tests).
   */
  mseThresholdBytes?: number;
  /**
   * Maximum file size allowed for whole-file Blob fallback when MSE cannot decode a
   * container on Web. Larger non-streamable files fail cleanly with `STREAM_UNSUPPORTED`.
   * Default: 64 MiB.
   */
  maxBlobFallbackBytes?: number;
  onError?: (err: Error) => void;
}

export class StreamingMediaError extends Error {
  readonly code: "STREAM_UNSUPPORTED" | "EMPTY_FILE" | "ABORTED" | "READ_FAILED";
  readonly totalSize: number;

  constructor(
    code: "STREAM_UNSUPPORTED" | "EMPTY_FILE" | "ABORTED" | "READ_FAILED",
    message: string,
    totalSize = 0,
  ) {
    super(message);
    this.name = "StreamingMediaError";
    this.code = code;
    this.totalSize = totalSize;
  }
}

export interface TimeRangeLike {
  readonly length: number;
  start(index: number): number;
  end(index: number): number;
}

const PROBE_CHUNK_BYTES = 512 * 1024;
const STREAM_CHUNK_BYTES = 1024 * 1024;
const DIRECT_MSE_CHUNK_BYTES = 512 * 1024;
const DEFAULT_MSE_THRESHOLD_BYTES = 4 * 1024 * 1024;
const DEFAULT_OTHER_BLOB_THRESHOLD_BYTES = 16 * 1024 * 1024;
const DEFAULT_MAX_BLOB_FALLBACK_BYTES = 64 * 1024 * 1024;
const LOOKAHEAD_SECONDS = 20;
const EVICT_BEHIND_SECONDS = 30;
const MAX_QUEUED_SEGMENT_BYTES = 8 * 1024 * 1024;

function isAbortError(err: unknown): boolean {
  return err instanceof Error && (err.name === "AbortError" || err.message === "Aborted");
}

function makeAbortError(): Error {
  const err = new Error("Aborted");
  err.name = "AbortError";
  return err;
}

function checkAborted(signal?: AbortSignal): void {
  if (signal?.aborted) {
    throw makeAbortError();
  }
}

/**
 * Sniffs the media container from leading header bytes + MIME hint so `.mov` / `.m4a` / `.mp4`
 * and `.webm` vs `.mkv` (which share EBML magic) are classified accurately before opening MSE.
 */
export function sniffStreamContainer(
  headerBytes: Uint8Array,
  mimeHint: string,
): StreamContainerKind {
  const lowerMime = String(mimeHint || "").trim().toLowerCase().split(";")[0] ?? "";

  if (
    headerBytes.byteLength >= 8 &&
    headerBytes[4] === 0x66 && // f
    headerBytes[5] === 0x74 && // t
    headerBytes[6] === 0x79 && // y
    headerBytes[7] === 0x70 // p
  ) {
    return "mp4";
  }

  if (
    headerBytes.byteLength >= 4 &&
    headerBytes[0] === 0x1a &&
    headerBytes[1] === 0x45 &&
    headerBytes[2] === 0xdf &&
    headerBytes[3] === 0xa3
  ) {
    // EBML container: distinguish WebM from Matroska (.mkv) via DocType string in first 64 bytes.
    const probeLen = Math.min(headerBytes.byteLength, 64);
    let ascii = "";
    for (let i = 0; i < probeLen; i++) {
      const b = headerBytes[i] ?? 0;
      ascii += b >= 0x20 && b <= 0x7e ? String.fromCharCode(b) : " ";
    }
    if (ascii.toLowerCase().includes("webm")) {
      return "webm";
    }
    if (ascii.toLowerCase().includes("matroska")) {
      return "other";
    }
    return lowerMime.includes("webm") ? "webm" : "other";
  }

  if (lowerMime === "video/mp4" || lowerMime === "video/quicktime" || lowerMime === "audio/mp4") {
    return "mp4";
  }
  if (lowerMime === "video/webm" || lowerMime === "audio/webm") {
    return "webm";
  }
  if (lowerMime === "audio/mpeg" || lowerMime === "audio/mp3") {
    return "mp3";
  }
  if (lowerMime === "audio/aac") {
    return "aac";
  }
  return "other";
}

export function buildMp4TrackMime(track: Pick<Track, "codec" | "type">): string {
  const prefix = track.type === "audio" ? "audio/mp4" : "video/mp4";
  return `${prefix}; codecs="${track.codec}"`;
}

export function selectMp4Tracks(
  info: Pick<Movie, "videoTracks" | "audioTracks">,
  isTypeSupported: (mime: string) => boolean,
): Array<{ track: Track; mime: string; isVideo: boolean }> {
  const chosen: Array<{ track: Track; mime: string; isVideo: boolean }> = [];

  for (const vt of info.videoTracks ?? []) {
    if (!vt.codec) continue;
    const mime = buildMp4TrackMime({ codec: vt.codec, type: "video" });
    if (isTypeSupported(mime)) {
      chosen.push({ track: vt, mime, isVideo: true });
      break;
    }
  }

  for (const at of info.audioTracks ?? []) {
    if (!at.codec) continue;
    const mime = buildMp4TrackMime({ codec: at.codec, type: "audio" });
    if (isTypeSupported(mime)) {
      chosen.push({ track: at, mime, isVideo: false });
      break;
    }
  }

  return chosen;
}

export function bufferedAheadSeconds(ranges: TimeRangeLike, currentTime: number): number {
  const t = Number.isFinite(currentTime) ? currentTime : 0;
  for (let i = 0; i < ranges.length; i++) {
    const start = ranges.start(i);
    const end = ranges.end(i);
    if (t >= start - 0.5 && t <= end + 0.1) {
      return Math.max(0, end - t);
    }
  }
  return 0;
}

export function isTimeBuffered(ranges: TimeRangeLike, targetTime: number, toleranceSec = 0.25): boolean {
  const t = Number.isFinite(targetTime) ? targetTime : 0;
  for (let i = 0; i < ranges.length; i++) {
    if (t >= ranges.start(i) - toleranceSec && t <= ranges.end(i) + toleranceSec) {
      return true;
    }
  }
  return false;
}

type MediaSourceConstructorLike = typeof MediaSource;

function resolveMediaSourceCtor(): {
  ctor: MediaSourceConstructorLike;
  isManaged: boolean;
} | null {
  const g = globalThis as {
    ManagedMediaSource?: MediaSourceConstructorLike;
    MediaSource?: MediaSourceConstructorLike;
  };
  if (typeof g.ManagedMediaSource === "function") {
    return { ctor: g.ManagedMediaSource, isManaged: true };
  }
  if (typeof g.MediaSource === "function") {
    return { ctor: g.MediaSource, isManaged: false };
  }
  return null;
}

function toMp4BoxBuffer(bytes: Uint8Array, fileStart: number): MP4BoxBuffer {
  const copy = new ArrayBuffer(bytes.byteLength);
  new Uint8Array(copy).set(bytes);
  const ab = copy as MP4BoxBuffer;
  ab.fileStart = fileStart;
  return ab;
}

function attachMediaSourceToElement(
  mediaEl: HTMLMediaElement,
  mediaSource: MediaSource,
  isManaged: boolean,
): string | null {
  if (isManaged) {
    try {
      (mediaEl as HTMLMediaElement & { disableRemotePlayback?: boolean }).disableRemotePlayback = true;
    } catch {
      // Ignore environments where disableRemotePlayback is read-only.
    }
    try {
      (mediaEl as HTMLMediaElement & { srcObject: unknown }).srcObject = mediaSource;
      return null;
    } catch {
      // Fall through to createObjectURL.
    }
  }
  const url = URL.createObjectURL(mediaSource);
  mediaEl.src = url;
  return url;
}

function clearMediaElement(mediaEl: HTMLMediaElement, objectUrl: string | null): void {
  try {
    mediaEl.pause();
  } catch {
    // Ignore pause failures during teardown.
  }
  try {
    if ("srcObject" in mediaEl && mediaEl.srcObject) {
      (mediaEl as HTMLMediaElement & { srcObject: unknown }).srcObject = null;
    }
  } catch {
    // Ignore srcObject reset errors.
  }
  try {
    mediaEl.removeAttribute("src");
    mediaEl.load();
  } catch {
    // Ignore element reset errors.
  }
  if (objectUrl) {
    try {
      URL.revokeObjectURL(objectUrl);
    } catch {
      // Ignore revoke errors.
    }
  }
}

function toBlobPart(u8: Uint8Array): Uint8Array<ArrayBuffer> {
  if (u8.buffer instanceof ArrayBuffer) {
    return u8 as Uint8Array<ArrayBuffer>;
  }
  return new Uint8Array(u8);
}

async function readAllRemainingToBlob(
  fs: StreamingMediaFs,
  handleId: number,
  firstChunk: Uint8Array,
  totalSize: number,
  mime: string,
  mediaEl: HTMLMediaElement,
  signal?: AbortSignal,
): Promise<StreamingMediaSession> {
  const parts: Uint8Array<ArrayBuffer>[] = [];
  let offset = 0;
  if (firstChunk.byteLength > 0) {
    parts.push(toBlobPart(firstChunk));
    offset = firstChunk.byteLength;
  }
  while (offset < totalSize) {
    checkAborted(signal);
    const chunk = await fs.readRange(handleId, offset, STREAM_CHUNK_BYTES, { signal });
    if (chunk.data.byteLength > 0) {
      parts.push(toBlobPart(chunk.data));
      offset += chunk.data.byteLength;
    }
    if (chunk.eof || chunk.data.byteLength === 0) break;
  }
  checkAborted(signal);

  const blob = new Blob(parts, { type: mime });
  parts.length = 0;
  const url = URL.createObjectURL(blob);
  mediaEl.src = url;

  let disposed = false;
  return {
    mode: "blob",
    totalSize: totalSize || offset,
    mime,
    dispose() {
      if (disposed) return;
      disposed = true;
      clearMediaElement(mediaEl, url);
    },
  };
}

interface TrackQueueItem {
  buffer: ArrayBuffer;
  releaseSample?: number;
}

interface Mp4TrackState {
  id: number;
  isVideo: boolean;
  sb: SourceBuffer;
  queue: TrackQueueItem[];
  queuedBytes: number;
  inFlightReleaseSample?: number;
  reachedTrackEof: boolean;
  idleWaiters: Array<() => void>;
}

async function attachMp4MseStream(args: {
  fs: StreamingMediaFs;
  handleId: number;
  firstChunk: Uint8Array;
  totalSize: number;
  mime: string;
  mediaEl: HTMLMediaElement;
  msInfo: { ctor: MediaSourceConstructorLike; isManaged: boolean };
  signal?: AbortSignal;
  onError?: (err: Error) => void;
}): Promise<StreamingMediaSession> {
  const { fs, handleId, firstChunk, totalSize, mime, mediaEl, msInfo, signal, onError } = args;
  checkAborted(signal);

  const mp4box = await import("mp4box");
  checkAborted(signal);

  const isoFile = mp4box.createFile() as ISOFile<Mp4TrackState>;
  const mediaSource = new msInfo.ctor();
  const msUrl = attachMediaSourceToElement(mediaEl, mediaSource, msInfo.isManaged);

  let disposed = false;
  let reachedFileEof = false;
  let pumping = false;
  let pumpScheduled = false;
  let seekingInProgress = false;
  let readCursor = 0;
  let seekGeneration = 0;
  let readAbort = new AbortController();
  const tracks: Mp4TrackState[] = [];

  const cleanupListeners: Array<() => void> = [];

  function totalQueuedBytes(): number {
    let sum = 0;
    for (const t of tracks) sum += t.queuedBytes;
    return sum;
  }

  function allTracksIdleAndEmpty(): boolean {
    return tracks.every((t) => !t.sb.updating && t.queue.length === 0);
  }

  function maybeEndOfStream(): void {
    if (disposed || !reachedFileEof || seekingInProgress) return;
    if (mediaSource.readyState !== "open") return;
    if (mediaEl.readyState < 1) return;
    if (!allTracksIdleAndEmpty()) return;
    try {
      mediaSource.endOfStream();
    } catch {
      // Ignore if MediaSource already closed/ended.
    }
  }

  function waitForTrackIdle(track: Mp4TrackState): Promise<void> {
    if (!track.sb.updating || disposed) return Promise.resolve();
    return new Promise((resolve) => {
      track.idleWaiters.push(resolve);
    });
  }

  function notifyIdleWaiters(track: Mp4TrackState): void {
    if (track.idleWaiters.length === 0) return;
    const waiters = track.idleWaiters.splice(0, track.idleWaiters.length);
    for (const resolve of waiters) resolve();
  }

  function evictTrailingBuffer(track: Mp4TrackState, behindSec: number): boolean {
    if (mediaSource.readyState !== "open" || track.sb.updating) return false;
    try {
      const b = track.sb.buffered;
      const cur = mediaEl.currentTime;
      if (b.length > 0 && Number.isFinite(cur) && cur > behindSec + 2) {
        const start = b.start(0);
        const removeEnd = cur - behindSec;
        if (removeEnd > start + 1) {
          track.sb.remove(start, removeEnd);
          return true;
        }
      }
    } catch {
      // Ignore benign InvalidStateError during media element transitions.
    }
    return false;
  }

  function drainTrackQueue(track: Mp4TrackState): void {
    if (disposed || mediaSource.readyState !== "open" || track.sb.updating) return;

    if (track.inFlightReleaseSample !== undefined) {
      const rel = track.inFlightReleaseSample;
      track.inFlightReleaseSample = undefined;
      try {
        isoFile.releaseUsedSamples(track.id, rel);
      } catch {
        // Ignore release errors after seek/teardown.
      }
    }

    if (evictTrailingBuffer(track, EVICT_BEHIND_SECONDS)) {
      return;
    }

    const next = track.queue.shift();
    if (!next) {
      notifyIdleWaiters(track);
      maybeEndOfStream();
      schedulePump();
      return;
    }
    track.queuedBytes = Math.max(0, track.queuedBytes - next.buffer.byteLength);
    track.inFlightReleaseSample = next.releaseSample;
    try {
      track.sb.appendBuffer(next.buffer);
    } catch (err) {
      if (err instanceof DOMException && err.name === "QuotaExceededError") {
        // Re-queue and aggressively evict behind current playback time before retrying.
        track.queue.unshift(next);
        track.queuedBytes += next.buffer.byteLength;
        track.inFlightReleaseSample = undefined;
        if (evictTrailingBuffer(track, 2)) {
          return;
        }
      }
      if (!disposed) {
        onError?.(err instanceof Error ? err : new Error(String(err)));
      }
    }
  }

  function hasSufficientLookahead(): boolean {
    if (mediaEl.readyState < 2) return false;
    const cur = mediaEl.currentTime;
    const ahead = bufferedAheadSeconds(mediaEl.buffered, cur);
    return ahead >= LOOKAHEAD_SECONDS;
  }

  function schedulePump(): void {
    if (disposed || pumping || pumpScheduled || reachedFileEof || seekingInProgress) return;
    if (totalQueuedBytes() >= MAX_QUEUED_SEGMENT_BYTES) return;
    if (hasSufficientLookahead()) return;
    pumpScheduled = true;
    queueMicrotask(() => {
      pumpScheduled = false;
      void runPumpLoop();
    });
  }

  async function runPumpLoop(): Promise<void> {
    if (disposed || pumping || reachedFileEof || seekingInProgress) return;
    pumping = true;
    const gen = seekGeneration;
    try {
      while (!disposed && !reachedFileEof && !seekingInProgress && gen === seekGeneration) {
        if (totalQueuedBytes() >= MAX_QUEUED_SEGMENT_BYTES) break;
        if (hasSufficientLookahead()) break;
        if (readCursor >= totalSize) {
          isoFile.flush();
          reachedFileEof = true;
          maybeEndOfStream();
          break;
        }

        const want = Math.min(STREAM_CHUNK_BYTES, totalSize - readCursor);
        const chunk = await fs.readRange(handleId, readCursor, want, {
          signal: readAbort.signal,
        });
        if (disposed || gen !== seekGeneration) break;

        if (chunk.data.byteLength === 0) {
          isoFile.flush();
          reachedFileEof = true;
          maybeEndOfStream();
          break;
        }

        const isLast = chunk.eof || readCursor + chunk.data.byteLength >= totalSize;
        const ab = toMp4BoxBuffer(chunk.data, readCursor);
        const nextExpected = isoFile.appendBuffer(ab, false);
        const sequentialNext = readCursor + chunk.data.byteLength;

        if (isLast) {
          isoFile.flush();
          reachedFileEof = true;
          maybeEndOfStream();
          break;
        }

        if (
          typeof nextExpected === "number" &&
          Number.isFinite(nextExpected) &&
          nextExpected > readCursor &&
          nextExpected <= totalSize
        ) {
          readCursor = nextExpected;
        } else {
          readCursor = sequentialNext;
        }

        // Yield once so queued SourceBuffer appends & UI events stay responsive.
        await new Promise<void>((r) => setTimeout(r, 0));
      }
    } catch (err) {
      if (!disposed && !isAbortError(err) && gen === seekGeneration) {
        onError?.(err instanceof Error ? err : new Error(String(err)));
      }
    } finally {
      pumping = false;
      if (!disposed && !reachedFileEof && !seekingInProgress) {
        schedulePump();
      }
    }
  }

  async function handleSeeking(): Promise<void> {
    if (disposed) return;
    const targetTime = mediaEl.currentTime;
    if (isTimeBuffered(mediaEl.buffered, targetTime)) {
      schedulePump();
      return;
    }

    const gen = ++seekGeneration;
    seekingInProgress = true;
    reachedFileEof = false;
    readAbort.abort();
    readAbort = new AbortController();

    for (const t of tracks) {
      t.queue.length = 0;
      t.queuedBytes = 0;
      t.inFlightReleaseSample = undefined;
      t.reachedTrackEof = false;
    }

    try {
      await Promise.all(tracks.map((t) => waitForTrackIdle(t)));
      if (disposed || gen !== seekGeneration) return;

      for (const t of tracks) {
        if (mediaSource.readyState === "open" && !t.sb.updating) {
          try {
            t.sb.abort();
          } catch {
            // Ignore benign abort errors on empty SourceBuffers.
          }
        }
      }

      const seekResult = isoFile.seek(Math.max(0, targetTime), true);
      if (typeof seekResult?.offset === "number" && Number.isFinite(seekResult.offset)) {
        readCursor = Math.max(0, Math.min(totalSize, seekResult.offset));
      }
    } catch (err) {
      if (!disposed && gen === seekGeneration) {
        onError?.(err instanceof Error ? err : new Error(String(err)));
      }
    } finally {
      if (gen === seekGeneration) {
        seekingInProgress = false;
        schedulePump();
      }
    }
  }

  function dispose(): void {
    if (disposed) return;
    disposed = true;
    seekGeneration++;
    readAbort.abort();
    for (const off of cleanupListeners.splice(0, cleanupListeners.length)) {
      off();
    }
    for (const t of tracks) {
      t.queue.length = 0;
      t.queuedBytes = 0;
      notifyIdleWaiters(t);
    }
    try {
      isoFile.stop();
    } catch {
      // Ignore teardown errors.
    }
    clearMediaElement(mediaEl, msUrl);
    void fs.close(handleId).catch(() => {});
  }

  try {
    // 1. Wait for MediaSource `sourceopen`
    await new Promise<void>((resolve, reject) => {
      if (mediaSource.readyState === "open") {
        resolve();
        return;
      }
      const onOpen = () => {
        signal?.removeEventListener("abort", onAbort);
        resolve();
      };
      const onAbort = () => {
        mediaSource.removeEventListener("sourceopen", onOpen);
        reject(makeAbortError());
      };
      mediaSource.addEventListener("sourceopen", onOpen, { once: true });
      signal?.addEventListener("abort", onAbort, { once: true });
    });
    checkAborted(signal);

    // 2. Discover `moov` header via O(1) range jumps (handles both faststart and moov-at-end GB MP4s)
    let movieInfo: Movie | null = null;
    let mp4ParseError: string | null = null;
    isoFile.onReady = (info: Movie) => {
      movieInfo = info;
    };
    isoFile.onError = (_module: string, message: string) => {
      mp4ParseError = message || "MP4 container parse error";
    };

    let headerCursor = 0;
    let firstUsed = false;
    let guardSteps = 0;
    const maxHeaderSteps = 512;

    while (!movieInfo && !mp4ParseError && !disposed && guardSteps < maxHeaderSteps) {
      checkAborted(signal);
      guardSteps++;

      let bytes: Uint8Array;
      let isLast = false;
      if (!firstUsed) {
        firstUsed = true;
        bytes = firstChunk;
        isLast = firstChunk.byteLength >= totalSize;
      } else {
        if (headerCursor >= totalSize) break;
        const stepSize = isoFile.moovStartSent ? STREAM_CHUNK_BYTES : PROBE_CHUNK_BYTES;
        const want = Math.min(stepSize, totalSize - headerCursor);
        const chunk = await fs.readRange(handleId, headerCursor, want, { signal });
        if (chunk.data.byteLength === 0) break;
        bytes = chunk.data;
        isLast = chunk.eof || headerCursor + bytes.byteLength >= totalSize;
      }

      const nextPos = isoFile.appendBuffer(toMp4BoxBuffer(bytes, headerCursor), false);
      if (movieInfo || mp4ParseError) {
        if (typeof nextPos === "number" && Number.isFinite(nextPos)) {
          readCursor = nextPos;
        } else {
          readCursor = headerCursor + bytes.byteLength;
        }
        break;
      }
      if (isLast) break;

      if (
        typeof nextPos === "number" &&
        Number.isFinite(nextPos) &&
        nextPos >= 0 &&
        nextPos < totalSize &&
        nextPos !== headerCursor
      ) {
        headerCursor = nextPos;
      } else {
        headerCursor += bytes.byteLength;
      }
    }

    if (mp4ParseError || !movieInfo) {
      throw new StreamingMediaError(
        "STREAM_UNSUPPORTED",
        mp4ParseError ?? "Could not locate MP4 movie header (moov)",
        totalSize,
      );
    }

    const readyInfo = movieInfo as Movie;
    const selected = selectMp4Tracks(readyInfo, (m) => msInfo.ctor.isTypeSupported(m));
    if (selected.length === 0) {
      throw new StreamingMediaError(
        "STREAM_UNSUPPORTED",
        "No browser-supported video/audio codecs in MP4 container",
        totalSize,
      );
    }

    // 3. Configure MediaSource duration and per-track SourceBuffers
    let durationSec: number | undefined;
    if (readyInfo.isFragmented && readyInfo.fragment_duration?.den) {
      durationSec = readyInfo.fragment_duration.num / readyInfo.fragment_duration.den;
    } else if (readyInfo.duration > 0 && readyInfo.timescale > 0) {
      durationSec = readyInfo.duration / readyInfo.timescale;
    }
    if (
      durationSec !== undefined &&
      Number.isFinite(durationSec) &&
      durationSec > 0 &&
      mediaSource.readyState === "open"
    ) {
      try {
        mediaSource.duration = durationSec;
      } catch {
        // Ignore duration assignment restrictions if browser clamps it.
      }
    }

    for (const sel of selected) {
      const sb = mediaSource.addSourceBuffer(sel.mime);
      const trackState: Mp4TrackState = {
        id: sel.track.id,
        isVideo: sel.isVideo,
        sb,
        queue: [],
        queuedBytes: 0,
        reachedTrackEof: false,
        idleWaiters: [],
      };
      const onUpdateEnd = () => drainTrackQueue(trackState);
      sb.addEventListener("updateend", onUpdateEnd);
      cleanupListeners.push(() => sb.removeEventListener("updateend", onUpdateEnd));
      tracks.push(trackState);

      isoFile.setSegmentOptions(sel.track.id, trackState, {
        nbSamples: 60,
        rapAlignement: true,
        normalizeAudioSampleEntriesForMSE: true,
      });
    }

    isoFile.onSegment = (
      _id: number,
      user: Mp4TrackState,
      buffer: ArrayBuffer,
      nextSample: number,
      last: boolean,
    ) => {
      if (disposed || !user) return;
      user.queue.push({ buffer, releaseSample: nextSample });
      user.queuedBytes += buffer.byteLength;
      if (last) {
        user.reachedTrackEof = true;
      }
      drainTrackQueue(user);
    };

    const initSegs = isoFile.initializeSegmentation("per-track");
    for (const seg of initSegs) {
      const trackState = seg.user;
      if (!trackState || !seg.buffer) continue;
      trackState.queue.push({ buffer: seg.buffer });
      trackState.queuedBytes += seg.buffer.byteLength;
      drainTrackQueue(trackState);
    }

    if (!readyInfo.isFragmented) {
      const seek0 = isoFile.seek(0, true);
      if (typeof seek0?.offset === "number" && Number.isFinite(seek0.offset)) {
        readCursor = Math.max(0, Math.min(totalSize, seek0.offset));
      }
    }

    isoFile.start();

    // 4. Hook playback events for demand-driven streaming & instant seeking
    const onTimeUpdate = () => schedulePump();
    const onWaiting = () => schedulePump();
    const onLoadedMetadata = () => maybeEndOfStream();
    const onSeeking = () => {
      void handleSeeking();
    };
    mediaEl.addEventListener("timeupdate", onTimeUpdate);
    mediaEl.addEventListener("waiting", onWaiting);
    mediaEl.addEventListener("loadedmetadata", onLoadedMetadata);
    mediaEl.addEventListener("seeking", onSeeking);
    cleanupListeners.push(
      () => mediaEl.removeEventListener("timeupdate", onTimeUpdate),
      () => mediaEl.removeEventListener("waiting", onWaiting),
      () => mediaEl.removeEventListener("loadedmetadata", onLoadedMetadata),
      () => mediaEl.removeEventListener("seeking", onSeeking),
    );

    if (signal) {
      const onAbort = () => dispose();
      signal.addEventListener("abort", onAbort, { once: true });
      cleanupListeners.push(() => signal.removeEventListener("abort", onAbort));
    }

    schedulePump();

    const firstVideo = selected.find((s) => s.isVideo)?.track;
    return {
      mode: "mse-mp4",
      totalSize,
      mime,
      width: firstVideo?.video?.width ?? (firstVideo?.track_width || undefined),
      height: firstVideo?.video?.height ?? (firstVideo?.track_height || undefined),
      durationSec,
      dispose,
    };
  } catch (err) {
    // Tear down MSE cleanly, WITHOUT closing handleId so caller can try Blob fallback if eligible.
    disposed = true;
    readAbort.abort();
    for (const off of cleanupListeners.splice(0, cleanupListeners.length)) {
      off();
    }
    try {
      isoFile.stop();
    } catch {
      // Ignore teardown errors.
    }
    clearMediaElement(mediaEl, msUrl);
    throw err;
  }
}

async function attachDirectMseStream(args: {
  fs: StreamingMediaFs;
  handleId: number;
  firstChunk: Uint8Array;
  totalSize: number;
  mime: string;
  mediaEl: HTMLMediaElement;
  msInfo: { ctor: MediaSourceConstructorLike; isManaged: boolean };
  signal?: AbortSignal;
  onError?: (err: Error) => void;
}): Promise<StreamingMediaSession> {
  const { fs, handleId, firstChunk, totalSize, mime, mediaEl, msInfo, signal, onError } = args;
  checkAborted(signal);

  const mediaSource = new msInfo.ctor();
  const msUrl = attachMediaSourceToElement(mediaEl, mediaSource, msInfo.isManaged);

  let disposed = false;
  let reachedEof = false;
  let pumping = false;
  let seekingInProgress = false;
  let hasEvictedPrefix = false;
  let seekGeneration = 0;
  let readCursor = 0;
  let firstPending: Uint8Array | null = firstChunk;
  let readAbort = new AbortController();
  const cleanupListeners: Array<() => void> = [];

  function dispose(): void {
    if (disposed) return;
    disposed = true;
    seekGeneration++;
    readAbort.abort();
    for (const off of cleanupListeners.splice(0, cleanupListeners.length)) {
      off();
    }
    clearMediaElement(mediaEl, msUrl);
    void fs.close(handleId).catch(() => {});
  }

  try {
    await new Promise<void>((resolve, reject) => {
      if (mediaSource.readyState === "open") {
        resolve();
        return;
      }
      const onOpen = () => {
        signal?.removeEventListener("abort", onAbort);
        resolve();
      };
      const onAbort = () => {
        mediaSource.removeEventListener("sourceopen", onOpen);
        reject(makeAbortError());
      };
      mediaSource.addEventListener("sourceopen", onOpen, { once: true });
      signal?.addEventListener("abort", onAbort, { once: true });
    });
    checkAborted(signal);

    const sb = mediaSource.addSourceBuffer(mime);

    const waitUpdateEnd = () =>
      new Promise<void>((resolve) => {
        if (!sb.updating || disposed) {
          resolve();
          return;
        }
        sb.addEventListener("updateend", () => resolve(), { once: true });
      });

    async function appendWithQuotaRecovery(copy: ArrayBuffer): Promise<boolean> {
      try {
        sb.appendBuffer(copy);
        await waitUpdateEnd();
        return true;
      } catch (err) {
        if (err instanceof DOMException && err.name === "QuotaExceededError") {
          const cur = mediaEl.currentTime;
          if (sb.buffered.length > 0 && Number.isFinite(cur) && cur > 4) {
            const start = sb.buffered.start(0);
            const removeEnd = cur - 2;
            if (removeEnd > start + 0.5) {
              sb.remove(start, removeEnd);
              hasEvictedPrefix = true;
              await waitUpdateEnd();
              if (disposed || mediaSource.readyState !== "open") return false;
              sb.appendBuffer(copy);
              await waitUpdateEnd();
              return true;
            }
          }
        }
        throw err;
      }
    }

    async function pump(): Promise<void> {
      if (disposed || pumping || reachedEof || seekingInProgress) return;
      pumping = true;
      const gen = seekGeneration;
      try {
        while (!disposed && !reachedEof && !seekingInProgress && gen === seekGeneration && mediaSource.readyState === "open") {
          if (mediaEl.readyState >= 2) {
            const ahead = bufferedAheadSeconds(mediaEl.buffered, mediaEl.currentTime);
            if (ahead >= LOOKAHEAD_SECONDS) break;
          }

          await waitUpdateEnd();
          if (disposed || gen !== seekGeneration || mediaSource.readyState !== "open") break;

          // Keep the full prefix buffered in direct MSE mode (no container byte-offset seek index)
          // so backward seeks remain instant; trailing eviction runs only on QuotaExceededError.
          let bytes: Uint8Array;
          let eof = false;
          if (firstPending) {
            bytes = firstPending;
            firstPending = null;
            readCursor = bytes.byteLength;
            eof = readCursor >= totalSize;
          } else {
            if (readCursor >= totalSize) {
              reachedEof = true;
              break;
            }
            const chunk = await fs.readRange(
              handleId,
              readCursor,
              Math.min(DIRECT_MSE_CHUNK_BYTES, totalSize - readCursor),
              { signal: readAbort.signal },
            );
            if (disposed || gen !== seekGeneration) break;
            bytes = chunk.data;
            readCursor += bytes.byteLength;
            eof = chunk.eof || readCursor >= totalSize || bytes.byteLength === 0;
          }

          if (bytes.byteLength > 0 && !disposed && gen === seekGeneration && mediaSource.readyState === "open") {
            const copy = new ArrayBuffer(bytes.byteLength);
            new Uint8Array(copy).set(bytes);
            const appended = await appendWithQuotaRecovery(copy);
            if (!appended || disposed || gen !== seekGeneration) break;
          }

          if (eof) {
            reachedEof = true;
            if (!disposed && gen === seekGeneration && mediaSource.readyState === "open" && !sb.updating) {
              try {
                mediaSource.endOfStream();
              } catch {
                // Ignore endOfStream race.
              }
            }
            break;
          }
        }
      } catch (err) {
        if (!disposed && !isAbortError(err) && gen === seekGeneration) {
          onError?.(err instanceof Error ? err : new Error(String(err)));
        }
      } finally {
        pumping = false;
        if (!disposed && !reachedEof && !seekingInProgress && gen === seekGeneration) {
          if (mediaEl.readyState < 2 || bufferedAheadSeconds(mediaEl.buffered, mediaEl.currentTime) < LOOKAHEAD_SECONDS) {
            queueMicrotask(() => {
              void pump();
            });
          }
        }
      }
    }

    async function handleDirectSeeking(): Promise<void> {
      if (disposed) return;
      const targetTime = mediaEl.currentTime;
      if (isTimeBuffered(mediaEl.buffered, targetTime)) {
        void pump();
        return;
      }

      const needsRewind =
        hasEvictedPrefix &&
        Number.isFinite(targetTime) &&
        (sb.buffered.length === 0 || targetTime < sb.buffered.start(0));

      if (!needsRewind) {
        // Forward seek beyond current buffered tail: pump sequentially until target is buffered.
        void pump();
        return;
      }

      // Backward seek into a previously quota-evicted region: rewind to byte 0 and re-stream.
      const gen = ++seekGeneration;
      seekingInProgress = true;
      reachedEof = false;
      readAbort.abort();
      readAbort = new AbortController();

      try {
        await waitUpdateEnd();
        if (disposed || gen !== seekGeneration) return;
        if (mediaSource.readyState === "open") {
          try {
            sb.abort();
          } catch {
            // Ignore benign abort errors.
          }
          if (sb.buffered.length > 0) {
            const end = sb.buffered.end(sb.buffered.length - 1);
            if (end > 0) {
              sb.remove(0, end + 1);
              await waitUpdateEnd();
            }
          }
        }
        if (disposed || gen !== seekGeneration) return;
        hasEvictedPrefix = false;
        readCursor = 0;
        firstPending = firstChunk;
      } catch (err) {
        if (!disposed && gen === seekGeneration) {
          onError?.(err instanceof Error ? err : new Error(String(err)));
        }
      } finally {
        if (gen === seekGeneration) {
          seekingInProgress = false;
          void pump();
        }
      }
    }

    const trigger = () => {
      void pump();
    };
    const onSeeking = () => {
      void handleDirectSeeking();
    };
    mediaEl.addEventListener("timeupdate", trigger);
    mediaEl.addEventListener("waiting", trigger);
    mediaEl.addEventListener("seeking", onSeeking);
    cleanupListeners.push(
      () => mediaEl.removeEventListener("timeupdate", trigger),
      () => mediaEl.removeEventListener("waiting", trigger),
      () => mediaEl.removeEventListener("seeking", onSeeking),
    );

    if (signal) {
      const onAbort = () => dispose();
      signal.addEventListener("abort", onAbort, { once: true });
      cleanupListeners.push(() => signal.removeEventListener("abort", onAbort));
    }

    void pump();

    return {
      mode: "mse-direct",
      totalSize,
      mime,
      dispose,
    };
  } catch (err) {
    disposed = true;
    readAbort.abort();
    for (const off of cleanupListeners.splice(0, cleanupListeners.length)) {
      off();
    }
    clearMediaElement(mediaEl, msUrl);
    throw err;
  }
}

/**
 * Unified, platform-agnostic GB-scale streaming media loader for video and audio:
 * - Native hosts: attaches handle-backed HTTP 206 URL (OS hardware decode, all containers).
 * - Web hosts: uses `fs.readRange` + lazy `mp4box` MSE/ManagedMediaSource (MP4/MOV/M4A)
 *   or direct chunked MSE (WebM/MP3/AAC) with O(1) RAM and instant seek, falling back to
 *   bounded Blob playback for small files or containers outside browser MSE.
 */
export async function attachStreamingMedia(
  opts: AttachStreamingMediaOptions,
): Promise<StreamingMediaSession> {
  const { fs, path, mime, mediaEl, signal, onError } = opts;
  const maxBlobFallbackBytes = opts.maxBlobFallbackBytes ?? DEFAULT_MAX_BLOB_FALLBACK_BYTES;
  checkAborted(signal);

  const handleId = await fs.open(path, { writable: false, signal });
  let handleOwnedBySession = false;

  try {
    checkAborted(signal);

    // 1. Native HTTP 206 fast-path (handle-backed, version-pinned, revoked on fs.close)
    if (fs.getReadUrl) {
      const [nativeUrl, probe] = await Promise.all([
        fs.getReadUrl(handleId, { signal }).catch(() => null),
        fs.readRange(handleId, 0, 1, { signal }),
      ]);
      checkAborted(signal);
      if (nativeUrl) {
        const totalSize = probe.totalSize || probe.data.byteLength;
        if (totalSize === 0) {
          throw new StreamingMediaError("EMPTY_FILE", "Media file is empty", 0);
        }
        mediaEl.src = nativeUrl;
        handleOwnedBySession = true;
        let disposed = false;
        return {
          mode: "native-http",
          totalSize,
          mime,
          dispose() {
            if (disposed) return;
            disposed = true;
            clearMediaElement(mediaEl, null);
            void fs.close(handleId).catch(() => {});
          },
        };
      }
    }

    // 2. Web initial probe chunk (gives totalSize + container magic in one roundtrip)
    const first = await fs.readRange(handleId, 0, PROBE_CHUNK_BYTES, { signal });
    checkAborted(signal);
    const totalSize = first.totalSize || first.data.byteLength;
    if (totalSize === 0) {
      throw new StreamingMediaError("EMPTY_FILE", "Media file is empty", 0);
    }

    const container = sniffStreamContainer(first.data, mime);
    const msInfo = resolveMediaSourceCtor();
    const isStreamable =
      container === "mp4" ||
      ((container === "webm" || container === "mp3" || container === "aac") &&
        msInfo !== null &&
        msInfo.ctor.isTypeSupported(mime));

    const smallBlobThreshold =
      opts.mseThresholdBytes !== undefined
        ? opts.mseThresholdBytes
        : isStreamable
          ? DEFAULT_MSE_THRESHOLD_BYTES
          : DEFAULT_OTHER_BLOB_THRESHOLD_BYTES;

    // 3. Small-file fast Blob path (instant native playback for clips, WAV, FLAC, OGG)
    if (totalSize < smallBlobThreshold || (!isStreamable && totalSize <= maxBlobFallbackBytes)) {
      return await readAllRemainingToBlob(
        fs,
        handleId,
        first.data,
        totalSize,
        mime,
        mediaEl,
        signal,
      );
    }

    // 4. Web GB-scale MSE streaming path
    if (msInfo) {
      if (container === "mp4") {
        try {
          const session = await attachMp4MseStream({
            fs,
            handleId,
            firstChunk: first.data,
            totalSize,
            mime,
            mediaEl,
            msInfo,
            signal,
            onError,
          });
          handleOwnedBySession = true;
          return session;
        } catch (err) {
          if (isAbortError(err)) throw err;
          if (totalSize <= maxBlobFallbackBytes) {
            return await readAllRemainingToBlob(
              fs,
              handleId,
              first.data,
              totalSize,
              mime,
              mediaEl,
              signal,
            );
          }
          throw err instanceof StreamingMediaError
            ? err
            : new StreamingMediaError(
                "STREAM_UNSUPPORTED",
                err instanceof Error ? err.message : String(err),
                totalSize,
              );
        }
      }

      if (
        (container === "webm" || container === "mp3" || container === "aac") &&
        msInfo.ctor.isTypeSupported(mime)
      ) {
        try {
          const session = await attachDirectMseStream({
            fs,
            handleId,
            firstChunk: first.data,
            totalSize,
            mime,
            mediaEl,
            msInfo,
            signal,
            onError,
          });
          handleOwnedBySession = true;
          return session;
        } catch (err) {
          if (isAbortError(err)) throw err;
          if (totalSize <= maxBlobFallbackBytes) {
            return await readAllRemainingToBlob(
              fs,
              handleId,
              first.data,
              totalSize,
              mime,
              mediaEl,
              signal,
            );
          }
          throw err;
        }
      }
    }

    // 5. Fallback if MSE unavailable or container unsupported on Web
    if (totalSize <= maxBlobFallbackBytes) {
      return await readAllRemainingToBlob(
        fs,
        handleId,
        first.data,
        totalSize,
        mime,
        mediaEl,
        signal,
      );
    }

    throw new StreamingMediaError(
      "STREAM_UNSUPPORTED",
      `Container ${mime} (${totalSize} bytes) cannot be streamed in this browser`,
      totalSize,
    );
  } finally {
    if (!handleOwnedBySession) {
      void fs.close(handleId).catch(() => {});
    }
  }
}
