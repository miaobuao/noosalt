export const DEFAULT_VOICE_SAMPLE_RATE = 16000;
export const DEFAULT_WAVEFORM_BARS = 48;
export const MAX_WAVEFORM_BARS = 96;

export interface ConversationAudioMeta {
  durationMs: number;
  peaks: number[];
}

const AUDIO_MIME_BY_EXT: Record<string, string> = {
  ".wav": "audio/wav",
  ".wave": "audio/wav",
  ".mp3": "audio/mpeg",
  ".m4a": "audio/mp4",
  ".aac": "audio/aac",
  ".ogg": "audio/ogg",
  ".oga": "audio/ogg",
  ".opus": "audio/ogg",
  ".webm": "audio/webm",
  ".flac": "audio/flac",
};

export function fileExtensionLower(fileName: string): string {
  const clean = String(fileName || "").trim().toLowerCase();
  const dot = clean.lastIndexOf(".");
  return dot >= 0 ? clean.slice(dot) : "";
}

export function isAudioFileName(fileName: string): boolean {
  return fileExtensionLower(fileName) in AUDIO_MIME_BY_EXT;
}

export function isVoiceMessageFileName(fileName: string): boolean {
  const base = String(fileName || "").split(/[\\/]/).pop()?.toLowerCase() ?? "";
  return base.startsWith("voice-") && base.endsWith(".wav");
}

export function audioMimeTypeForName(fileName: string): string {
  return AUDIO_MIME_BY_EXT[fileExtensionLower(fileName)] ?? "audio/wav";
}

export function formatVoiceFileName(now = new Date()): string {
  const pad = (n: number) => String(n).padStart(2, "0");
  const y = now.getFullYear();
  const mo = pad(now.getMonth() + 1);
  const d = pad(now.getDate());
  const h = pad(now.getHours());
  const mi = pad(now.getMinutes());
  const s = pad(now.getSeconds());
  return `voice-${y}${mo}${d}-${h}${mi}${s}.wav`;
}

export function formatAudioDuration(seconds: number): string {
  if (!Number.isFinite(seconds) || seconds < 0) return "0:00";
  const total = Math.floor(seconds);
  const mins = Math.floor(total / 60);
  const secs = total % 60;
  return `${mins}:${String(secs).padStart(2, "0")}`;
}

/**
 * Linear-interpolation downsampler producing mono Float32 PCM at `targetSampleRate`.
 */
export function downsamplePcm(
  samples: Float32Array,
  inputSampleRate: number,
  targetSampleRate = DEFAULT_VOICE_SAMPLE_RATE,
): Float32Array {
  if (samples.length === 0) return new Float32Array(0);
  if (
    !Number.isFinite(inputSampleRate) ||
    inputSampleRate <= 0 ||
    !Number.isFinite(targetSampleRate) ||
    targetSampleRate <= 0 ||
    Math.round(inputSampleRate) === Math.round(targetSampleRate)
  ) {
    return new Float32Array(samples);
  }
  const ratio = inputSampleRate / targetSampleRate;
  const outLength = Math.max(1, Math.round(samples.length / ratio));
  const out = new Float32Array(outLength);
  if (ratio > 1) {
    // Box-filter averaging when downsampling to prevent aliasing.
    for (let i = 0; i < outLength; i += 1) {
      const start = Math.floor(i * ratio);
      const end = Math.min(samples.length, Math.max(start + 1, Math.floor((i + 1) * ratio)));
      let sum = 0;
      for (let j = start; j < end; j += 1) {
        sum += samples[j] ?? 0;
      }
      out[i] = sum / (end - start);
    }
    return out;
  }
  for (let i = 0; i < outLength; i += 1) {
    const pos = i * ratio;
    const lo = Math.floor(pos);
    const hi = Math.min(samples.length - 1, lo + 1);
    const frac = pos - lo;
    out[i] = (samples[lo] ?? 0) * (1 - frac) + (samples[hi] ?? 0) * frac;
  }
  return out;
}

/**
 * Encodes mono Float32 PCM samples (`[-1, 1]`) as a standard 16-bit PCM RIFF/WAVE file.
 */
export function encodePcm16Wav(
  samples: Float32Array,
  sampleRate = DEFAULT_VOICE_SAMPLE_RATE,
): Uint8Array {
  const safeRate = Math.max(8000, Math.min(192000, Math.round(sampleRate)));
  const numChannels = 1;
  const bitsPerSample = 16;
  const blockAlign = (numChannels * bitsPerSample) / 8;
  const byteRate = safeRate * blockAlign;
  const dataBytes = samples.length * 2;
  const buffer = new ArrayBuffer(44 + dataBytes);
  const view = new DataView(buffer);

  const writeAscii = (offset: number, str: string) => {
    for (let i = 0; i < str.length; i += 1) {
      view.setUint8(offset + i, str.charCodeAt(i));
    }
  };

  writeAscii(0, "RIFF");
  view.setUint32(4, 36 + dataBytes, true);
  writeAscii(8, "WAVE");
  writeAscii(12, "fmt ");
  view.setUint32(16, 16, true); // PCM fmt chunk size
  view.setUint16(20, 1, true); // AudioFormat = 1 (PCM)
  view.setUint16(22, numChannels, true);
  view.setUint32(24, safeRate, true);
  view.setUint32(28, byteRate, true);
  view.setUint16(32, blockAlign, true);
  view.setUint16(34, bitsPerSample, true);
  writeAscii(36, "data");
  view.setUint32(40, dataBytes, true);

  let offset = 44;
  for (let i = 0; i < samples.length; i += 1) {
    const clamped = Math.max(-1, Math.min(1, samples[i] ?? 0));
    const int16 = clamped < 0 ? Math.round(clamped * 0x8000) : Math.round(clamped * 0x7fff);
    view.setInt16(offset, int16, true);
    offset += 2;
  }

  return new Uint8Array(buffer);
}

/**
 * Extracts `barCount` normalized waveform amplitude bars (`0.18..1.0`) from PCM samples.
 */
export function computeWaveformPeaks(
  samples: Float32Array,
  barCount = DEFAULT_WAVEFORM_BARS,
): number[] {
  const safeCount = Math.max(8, Math.min(MAX_WAVEFORM_BARS, Math.floor(barCount)));
  if (samples.length === 0) {
    return Array.from({ length: safeCount }, () => 0.22);
  }
  const raw = new Float32Array(safeCount);
  let maxVal = 0;
  const bucketSize = samples.length / safeCount;

  for (let i = 0; i < safeCount; i += 1) {
    const start = Math.floor(i * bucketSize);
    const end = Math.min(samples.length, Math.max(start + 1, Math.floor((i + 1) * bucketSize)));
    let sumSq = 0;
    let peak = 0;
    for (let j = start; j < end; j += 1) {
      const v = Math.abs(samples[j] ?? 0);
      sumSq += v * v;
      if (v > peak) peak = v;
    }
    const rms = Math.sqrt(sumSq / Math.max(1, end - start));
    const blended = rms * 0.65 + peak * 0.35;
    raw[i] = blended;
    if (blended > maxVal) maxVal = blended;
  }

  const normalizer = maxVal > 0.005 ? maxVal : 1;
  const out: number[] = [];
  for (let i = 0; i < safeCount; i += 1) {
    const norm = Math.min(1, (raw[i] ?? 0) / normalizer);
    // Lift quiet speech passages gently with gamma 0.72 while keeping visual dynamics crisp.
    const shaped = maxVal > 0.005 ? 0.2 + 0.8 * Math.pow(norm, 0.72) : 0.22;
    out.push(Math.round(shaped * 1000) / 1000);
  }
  return out;
}

/**
 * Resamples an existing normalized peak array to a target number of visual bars.
 */
export function resampleWaveformPeaks(peaks: number[], targetCount: number): number[] {
  const safeTarget = Math.max(8, Math.min(MAX_WAVEFORM_BARS, Math.floor(targetCount)));
  if (!Array.isArray(peaks) || peaks.length === 0) {
    return Array.from({ length: safeTarget }, () => 0.24);
  }
  if (peaks.length === safeTarget) {
    return peaks.map((p) => Math.max(0.18, Math.min(1, Number(p) || 0.2)));
  }
  const out: number[] = [];
  const lastIdx = peaks.length - 1;
  for (let i = 0; i < safeTarget; i += 1) {
    const pos = (i / (safeTarget - 1)) * lastIdx;
    const lo = Math.floor(pos);
    const hi = Math.min(lastIdx, lo + 1);
    const frac = pos - lo;
    const v = (Number(peaks[lo]) || 0.2) * (1 - frac) + (Number(peaks[hi]) || 0.2) * frac;
    out.push(Math.max(0.18, Math.min(1, Math.round(v * 1000) / 1000)));
  }
  return out;
}

export interface ParsedWavInfo {
  sampleRate: number;
  channels: number;
  bitsPerSample: number;
  durationMs: number;
  peaks: number[];
}

/**
 * Fast pure-JS parser for standard PCM (format 1) and IEEE-Float (format 3) RIFF/WAVE files.
 * Extracts exact duration and real acoustic waveform peaks without requiring AudioContext.
 */
export function parseWavMeta(
  bytes: Uint8Array,
  barCount = DEFAULT_WAVEFORM_BARS,
): ParsedWavInfo | null {
  if (bytes.byteLength < 44) return null;
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const tag = (off: number) =>
    String.fromCharCode(
      view.getUint8(off),
      view.getUint8(off + 1),
      view.getUint8(off + 2),
      view.getUint8(off + 3),
    );
  if (tag(0) !== "RIFF" || tag(8) !== "WAVE") return null;

  let audioFormat = 0;
  let channels = 0;
  let sampleRate = 0;
  let bitsPerSample = 0;
  let dataOffset = -1;
  let dataSize = 0;

  let pos = 12;
  while (pos + 8 <= bytes.byteLength) {
    const chunkId = tag(pos);
    const chunkSize = view.getUint32(pos + 4, true);
    const bodyStart = pos + 8;
    if (bodyStart > bytes.byteLength) break;
    const availSize = Math.min(chunkSize, bytes.byteLength - bodyStart);

    if (chunkId === "fmt " && availSize >= 16) {
      audioFormat = view.getUint16(bodyStart, true);
      channels = view.getUint16(bodyStart + 2, true);
      sampleRate = view.getUint32(bodyStart + 4, true);
      bitsPerSample = view.getUint16(bodyStart + 14, true);
    } else if (chunkId === "data") {
      dataOffset = bodyStart;
      dataSize = availSize;
      break;
    }

    // RIFF chunks are word-aligned (padded to even byte size).
    const step = 8 + chunkSize + (chunkSize % 2);
    if (step <= 8) break;
    pos += step;
  }

  if (
    (audioFormat !== 1 && audioFormat !== 3) ||
    channels < 1 ||
    channels > 8 ||
    sampleRate < 1000 ||
    dataOffset < 0
  ) {
    return null;
  }

  const bytesPerSample = bitsPerSample / 8;
  if (
    (audioFormat === 1 && bitsPerSample !== 8 && bitsPerSample !== 16 && bitsPerSample !== 24 && bitsPerSample !== 32) ||
    (audioFormat === 3 && bitsPerSample !== 32)
  ) {
    return null;
  }

  const frameBytes = bytesPerSample * channels;
  const totalFrames = Math.floor(dataSize / frameBytes);
  const durationMs = Math.round((totalFrames / sampleRate) * 1000);

  // Downsample directly while decoding to cap peak memory on huge WAV files.
  const stride = Math.max(1, Math.floor(totalFrames / 24000));
  const sampledLen = totalFrames === 0 ? 0 : Math.ceil(totalFrames / stride);
  const mono = new Float32Array(sampledLen);

  let outIdx = 0;
  for (let frame = 0; frame < totalFrames && outIdx < sampledLen; frame += stride) {
    const base = dataOffset + frame * frameBytes;
    let sum = 0;
    for (let ch = 0; ch < channels; ch += 1) {
      const sOff = base + ch * bytesPerSample;
      let val = 0;
      if (audioFormat === 3) {
        val = view.getFloat32(sOff, true);
      } else if (bitsPerSample === 8) {
        val = (view.getUint8(sOff) - 128) / 128;
      } else if (bitsPerSample === 16) {
        val = view.getInt16(sOff, true) / 32768;
      } else if (bitsPerSample === 24) {
        const b0 = view.getUint8(sOff);
        const b1 = view.getUint8(sOff + 1);
        const b2 = view.getUint8(sOff + 2);
        let raw24 = b0 | (b1 << 8) | (b2 << 16);
        if (raw24 & 0x800000) raw24 |= ~0xffffff;
        val = raw24 / 8388608;
      } else if (bitsPerSample === 32) {
        val = view.getInt32(sOff, true) / 2147483648;
      }
      sum += val;
    }
    mono[outIdx] = sum / channels;
    outIdx += 1;
  }

  return {
    sampleRate,
    channels,
    bitsPerSample,
    durationMs,
    peaks: computeWaveformPeaks(mono, barCount),
  };
}

export function sanitizeAudioMeta(raw: unknown): ConversationAudioMeta | undefined {
  if (!raw || typeof raw !== "object") return undefined;
  const obj = raw as Record<string, unknown>;
  const durationMs = Number(obj.durationMs);
  if (!Number.isFinite(durationMs) || durationMs < 0 || durationMs > 24 * 60 * 60 * 1000) {
    return undefined;
  }
  const peaksRaw = Array.isArray(obj.peaks) ? obj.peaks : [];
  if (peaksRaw.length === 0) return undefined;
  const clampedCount = Math.min(MAX_WAVEFORM_BARS, peaksRaw.length);
  const peaks: number[] = [];
  for (let i = 0; i < clampedCount; i += 1) {
    const v = Number(peaksRaw[i]);
    if (!Number.isFinite(v)) continue;
    peaks.push(Math.max(0.15, Math.min(1, Math.round(v * 1000) / 1000)));
  }
  if (peaks.length === 0) return undefined;
  return {
    durationMs: Math.round(durationMs),
    peaks,
  };
}

/**
 * Generates a deterministic synthetic demo/test tone WAV for unit tests and browser previews.
 */
export function synthesizeToneWav(
  durationSec: number,
  sampleRate = DEFAULT_VOICE_SAMPLE_RATE,
  freqHz = 440,
): Uint8Array {
  const safeDuration = Math.max(0.1, Math.min(60, durationSec));
  const totalSamples = Math.round(safeDuration * sampleRate);
  const samples = new Float32Array(totalSamples);
  for (let i = 0; i < totalSamples; i += 1) {
    const t = i / sampleRate;
    const env = Math.sin((i / Math.max(1, totalSamples - 1)) * Math.PI);
    const syllable = 0.45 + 0.55 * Math.abs(Math.sin(t * 4.5));
    samples[i] = 0.42 * env * syllable * Math.sin(2 * Math.PI * freqHz * t);
  }
  return encodePcm16Wav(samples, sampleRate);
}
