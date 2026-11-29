import { spacekernel } from "@spacekernel/sdk";
import {
  DEFAULT_WAVEFORM_BARS,
  parseWavMeta,
  type ConversationAudioMeta,
} from "./audioCodec";
import type { ChatAttachmentFile } from "./draftStore";

export interface RecordedVoiceResult {
  file: ChatAttachmentFile;
  audioMeta: ConversationAudioMeta;
}

export interface VoiceRecorderCallbacks {
  onTick: (elapsedMs: number, liveLevels: number[]) => void;
}

const LIVE_METER_HISTORY = 64;

export class VoiceRecorderController {
  private active = false;
  private unsubscribeLevel: (() => void) | null = null;
  private liveLevels: number[] = Array.from(
    { length: LIVE_METER_HISTORY },
    () => 0.18,
  );

  isRecording(): boolean {
    return this.active;
  }

  async start(callbacks: VoiceRecorderCallbacks): Promise<void> {
    if (this.active) return;
    this.liveLevels = Array.from({ length: LIVE_METER_HISTORY }, () => 0.18);
    this.unsubscribeLevel?.();
    this.unsubscribeLevel = spacekernel.media.onAudioCaptureLevel((ev) => {
      if (!this.active) return;
      const shaped = Math.max(0.16, Math.min(1, ev.level));
      this.liveLevels.push(shaped);
      if (this.liveLevels.length > LIVE_METER_HISTORY) {
        this.liveLevels.shift();
      }
      callbacks.onTick(ev.elapsedMs, [...this.liveLevels]);
    });

    try {
      await spacekernel.media.startAudioCapture();
      this.active = true;
      callbacks.onTick(0, [...this.liveLevels]);
    } catch (err) {
      this.unsubscribeLevel?.();
      this.unsubscribeLevel = null;
      this.active = false;
      throw err;
    }
  }

  cancel(): void {
    const wasActive = this.active;
    this.active = false;
    this.unsubscribeLevel?.();
    this.unsubscribeLevel = null;
    if (wasActive) {
      spacekernel.media.cancelAudioCapture().catch(() => {});
    }
  }

  async stop(): Promise<RecordedVoiceResult | null> {
    if (!this.active) return null;
    this.active = false;
    this.unsubscribeLevel?.();
    this.unsubscribeLevel = null;

    const captured = await spacekernel.media.stopAudioCapture();
    if (!captured || captured.bytes.byteLength <= 44) {
      return null;
    }

    const parsed = parseWavMeta(captured.bytes, DEFAULT_WAVEFORM_BARS);
    const durationMs =
      parsed?.durationMs && parsed.durationMs > 0
        ? parsed.durationMs
        : Math.max(100, captured.durationMs);
    const peaks =
      parsed?.peaks && parsed.peaks.length > 0
        ? parsed.peaks
        : Array.from({ length: DEFAULT_WAVEFORM_BARS }, () => 0.25);

    return {
      file: {
        name: captured.name,
        bytes: captured.bytes,
      },
      audioMeta: {
        durationMs,
        peaks,
      },
    };
  }
}
