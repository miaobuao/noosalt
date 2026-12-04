import { HostClientError } from "../transport/types.ts";

function bytesToBase64(bytes: Uint8Array): string {
  let out = "";
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    out += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(out);
}

function encodePcm16Wav(chunks: Float32Array[], totalSamples: number, inputRate: number): Uint8Array {
  const targetRate = 16000;
  const merged = new Float32Array(totalSamples);
  let offset = 0;
  for (const c of chunks) {
    merged.set(c, offset);
    offset += c.length;
  }
  const ratio = inputRate > 0 ? inputRate / targetRate : 1.0;
  const outLen = Math.max(1, Math.round(merged.length / ratio));
  const down = new Float32Array(outLen);
  if (ratio > 1.0) {
    for (let i = 0; i < outLen; i++) {
      const start = Math.floor(i * ratio);
      const end = Math.min(merged.length, Math.max(start + 1, Math.floor((i + 1) * ratio)));
      let sum = 0;
      for (let j = start; j < end; j++) {
        sum += merged[j]!;
      }
      down[i] = sum / (end - start);
    }
  } else {
    for (let i = 0; i < outLen; i++) {
      const pos = i * ratio;
      const lo = Math.floor(pos);
      const hi = Math.min(merged.length - 1, lo + 1);
      const frac = pos - lo;
      down[i] = merged[lo]! * (1.0 - frac) + merged[hi]! * frac;
    }
  }

  const dataBytes = down.length * 2;
  const buf = new ArrayBuffer(44 + dataBytes);
  const view = new DataView(buf);
  const writeAscii = (off: number, s: string) => {
    for (let i = 0; i < s.length; i++) {
      view.setUint8(off + i, s.charCodeAt(i));
    }
  };
  writeAscii(0, "RIFF");
  view.setUint32(4, 36 + dataBytes, true);
  writeAscii(8, "WAVE");
  writeAscii(12, "fmt ");
  view.setUint32(16, 16, true);
  view.setUint16(20, 1, true);
  view.setUint16(22, 1, true);
  view.setUint32(24, targetRate, true);
  view.setUint32(28, targetRate * 2, true);
  view.setUint16(32, 2, true);
  view.setUint16(34, 16, true);
  writeAscii(36, "data");
  view.setUint32(40, dataBytes, true);

  let pos = 44;
  for (let i = 0; i < down.length; i++) {
    const s = Math.max(-1, Math.min(1, down[i]!));
    const i16 = s < 0 ? Math.round(s * 0x8000) : Math.round(s * 0x7fff);
    view.setInt16(pos, i16, true);
    pos += 2;
  }
  return new Uint8Array(buf);
}

function formatVoiceFileName(): string {
  const now = new Date();
  const p2 = (n: number) => String(n).padStart(2, "0");
  return (
    `voice-${now.getFullYear()}${p2(now.getMonth() + 1)}${p2(now.getDate())}-` +
    `${p2(now.getHours())}${p2(now.getMinutes())}${p2(now.getSeconds())}.wav`
  );
}

export const MAX_AUDIO_CAPTURE_DURATION_MS = 5 * 60 * 1000;
export const MAX_AUDIO_CAPTURE_SAMPLES = 48_000 * 60 * 5;

export class WebAudioCaptureController {
  private capturePid: number | null = null;
  private startingPid: number | null = null;
  private stream: MediaStream | null = null;
  private audioCtx: AudioContext | null = null;
  private source: MediaStreamAudioSourceNode | null = null;
  private processor: ScriptProcessorNode | null = null;
  private muteGain: GainNode | null = null;
  private levelTimer: number | null = null;
  private chunks: Float32Array[] = [];
  private totalSamples = 0;
  private inputSampleRate = 48000;
  private startedAtMs = 0;
  private lastLevel = 0.18;
  private limitReached = false;
  private readonly pushEventToPid: (
    pid: number,
    eventName: string,
    payload: Record<string, unknown>,
  ) => void;
  private readonly isSurfaceAlive: (pid: number) => boolean;

  constructor(
    pushEventToPid: (
      pid: number,
      eventName: string,
      payload: Record<string, unknown>,
    ) => void,
    isSurfaceAlive: (pid: number) => boolean,
  ) {
    this.pushEventToPid = pushEventToPid;
    this.isSurfaceAlive = isSurfaceAlive;
  }

  private stopLiveCaptureHardware(): void {
    if (this.levelTimer !== null) {
      clearInterval(this.levelTimer);
      this.levelTimer = null;
    }
    if (this.processor) {
      this.processor.onaudioprocess = null;
      try {
        this.processor.disconnect();
      } catch {
        // Ignore disconnect failure.
      }
      this.processor = null;
    }
    if (this.source) {
      try {
        this.source.disconnect();
      } catch {
        // Ignore disconnect failure.
      }
      this.source = null;
    }
    if (this.muteGain) {
      try {
        this.muteGain.disconnect();
      } catch {
        // Ignore disconnect failure.
      }
      this.muteGain = null;
    }
    if (this.audioCtx) {
      void this.audioCtx.close().catch(() => {});
      this.audioCtx = null;
    }
    if (this.stream) {
      for (const track of this.stream.getTracks()) {
        try {
          track.stop();
        } catch {
          // Ignore stop failure.
        }
      }
      this.stream = null;
    }
  }

  async start(pid: number): Promise<{ sampleRate: number }> {
    if (
      (this.capturePid !== null && this.capturePid !== pid) ||
      (this.startingPid !== null && this.startingPid !== pid)
    ) {
      throw new HostClientError(
        "Conflict",
        "Microphone capture is already active for another process",
      );
    }
    this.teardown();
    this.startingPid = pid;
    if (!navigator.mediaDevices?.getUserMedia) {
      this.startingPid = null;
      throw new HostClientError(
        "Unavailable",
        "Microphone capture is unavailable in this browser context",
      );
    }
    const AudioCtx =
      window.AudioContext ||
      (window as unknown as { webkitAudioContext?: typeof AudioContext }).webkitAudioContext;
    if (!AudioCtx) {
      this.startingPid = null;
      throw new HostClientError("Unavailable", "Web Audio API is unavailable in this browser");
    }

    let stream: MediaStream;
    try {
      stream = await navigator.mediaDevices.getUserMedia({
        audio: {
          channelCount: 1,
          echoCancellation: true,
          noiseSuppression: true,
          autoGainControl: true,
        },
      });
    } catch (err) {
      if (this.startingPid === pid) this.startingPid = null;
      throw new HostClientError(
        "PermissionDenied",
        `Microphone permission denied or unavailable: ${err instanceof Error ? err.message : String(err)}`,
      );
    }

    if (this.startingPid !== pid || !this.isSurfaceAlive(pid)) {
      if (this.startingPid === pid) this.startingPid = null;
      for (const track of stream.getTracks()) track.stop();
      throw new HostClientError("Cancelled", "surface closed");
    }

    const audioCtx = new AudioCtx();
    if (audioCtx.state === "suspended") {
      await audioCtx.resume().catch(() => {});
    }
    const source = audioCtx.createMediaStreamSource(stream);
    const processor = audioCtx.createScriptProcessor(4096, 1, 1);
    const muteGain = audioCtx.createGain();
    muteGain.gain.value = 0;

    this.startingPid = null;
    this.capturePid = pid;
    this.stream = stream;
    this.audioCtx = audioCtx;
    this.source = source;
    this.processor = processor;
    this.muteGain = muteGain;
    this.chunks = [];
    this.totalSamples = 0;
    this.inputSampleRate = Math.round(audioCtx.sampleRate || 48000);
    this.startedAtMs = Date.now();
    this.lastLevel = 0.18;
    this.limitReached = false;

    const maxSamples = Math.min(
      MAX_AUDIO_CAPTURE_SAMPLES,
      Math.max(16_000, Math.round((this.inputSampleRate * MAX_AUDIO_CAPTURE_DURATION_MS) / 1000)),
    );

    processor.onaudioprocess = (ev) => {
      if (this.capturePid !== pid || this.limitReached) return;
      const channel = ev.inputBuffer.getChannelData(0);
      if (!channel || channel.length === 0) return;
      const elapsed = Date.now() - this.startedAtMs;
      const remaining = maxSamples - this.totalSamples;
      if (remaining <= 0 || elapsed >= MAX_AUDIO_CAPTURE_DURATION_MS) {
        this.limitReached = true;
        this.stopLiveCaptureHardware();
        this.pushEventToPid(pid, "media-capture-limit", {
          elapsedMs: Math.min(elapsed, MAX_AUDIO_CAPTURE_DURATION_MS),
          maxDurationMs: MAX_AUDIO_CAPTURE_DURATION_MS,
        });
        return;
      }
      const take = Math.min(channel.length, remaining);
      const copy = new Float32Array(take);
      copy.set(channel.subarray(0, take));
      this.chunks.push(copy);
      this.totalSamples += copy.length;
      let sumSq = 0;
      for (let i = 0; i < copy.length; i++) {
        sumSq += copy[i]! * copy[i]!;
      }
      const rms = Math.sqrt(sumSq / copy.length);
      const norm = Math.min(1, rms * 5.2);
      this.lastLevel = Math.max(0.16, Math.min(1, 0.16 + Math.pow(norm, 0.72) * 0.84));
      if (this.totalSamples >= maxSamples) {
        this.limitReached = true;
        this.stopLiveCaptureHardware();
        this.pushEventToPid(pid, "media-capture-limit", {
          elapsedMs: Math.min(elapsed, MAX_AUDIO_CAPTURE_DURATION_MS),
          maxDurationMs: MAX_AUDIO_CAPTURE_DURATION_MS,
        });
      }
    };

    source.connect(processor);
    processor.connect(muteGain);
    muteGain.connect(audioCtx.destination);

    this.levelTimer = window.setInterval(() => {
      if (this.capturePid !== pid || this.limitReached) return;
      const elapsed = Date.now() - this.startedAtMs;
      if (elapsed >= MAX_AUDIO_CAPTURE_DURATION_MS) {
        this.limitReached = true;
        this.stopLiveCaptureHardware();
        this.pushEventToPid(pid, "media-capture-limit", {
          elapsedMs: MAX_AUDIO_CAPTURE_DURATION_MS,
          maxDurationMs: MAX_AUDIO_CAPTURE_DURATION_MS,
        });
        return;
      }
      this.pushEventToPid(pid, "media-capture-level", {
        elapsedMs: elapsed,
        level: this.lastLevel,
      });
    }, 100);

    return { sampleRate: 16000 };
  }

  stop(pid: number): Record<string, unknown> | null {
    if (this.capturePid !== pid) return null;
    const chunks = this.chunks.slice();
    const totalSamples = this.totalSamples;
    const inputRate = this.inputSampleRate;
    const elapsedMs = Math.min(MAX_AUDIO_CAPTURE_DURATION_MS, Date.now() - this.startedAtMs);
    this.teardown();

    if (totalSamples === 0) {
      const fallbackSamples = Math.min(
        16_000 * 300,
        Math.max(1600, Math.round((elapsedMs / 1000) * 16000)),
      );
      const wavBytes = encodePcm16Wav([new Float32Array(fallbackSamples)], fallbackSamples, 16000);
      return {
        name: formatVoiceFileName(),
        mime: "audio/wav",
        sampleRate: 16000,
        durationMs: Math.max(100, elapsedMs),
        bytes: bytesToBase64(wavBytes),
      };
    }

    const wavBytes = encodePcm16Wav(chunks, totalSamples, inputRate);
    const downsampledFrames = Math.max(0, Math.floor((wavBytes.length - 44) / 2));
    const durationMs = Math.max(100, Math.round((downsampledFrames / 16000) * 1000));
    return {
      name: formatVoiceFileName(),
      mime: "audio/wav",
      sampleRate: 16000,
      durationMs,
      bytes: bytesToBase64(wavBytes),
    };
  }

  cancel(pid: number): void {
    if (this.startingPid === pid) {
      this.startingPid = null;
    }
    if (this.capturePid === pid) {
      this.teardown();
    }
  }

  teardown(): void {
    this.stopLiveCaptureHardware();
    this.capturePid = null;
    this.startingPid = null;
    this.chunks = [];
    this.totalSamples = 0;
    this.limitReached = false;
  }
}
