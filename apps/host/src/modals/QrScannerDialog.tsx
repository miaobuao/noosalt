import { createEffect, createMemo, createSignal, onCleanup, Show } from "solid-js";
import { Camera } from "lucide-solid";
import type { HostMessageDict } from "../i18n/en.ts";
import { encodeQrMatrix, qrMatrixToSvgPath } from "./qrCode.ts";
import { TopLayerDialog } from "./TopLayerDialog.tsx";

export function QrCodeSvg(props: { value: string; size?: number; label?: string }) {
  const encoded = createMemo(() => {
    const matrix = encodeQrMatrix(props.value);
    return matrix ? qrMatrixToSvgPath(matrix, 4) : null;
  });

  return (
    <Show when={encoded()}>
      {(svg) => (
        <div
          class="inline-flex items-center justify-center rounded-xl border p-2.5 bg-white"
          style={{ "border-color": "var(--ui-border)" }}
          data-testid="qr-code-svg"
        >
          <svg
            width={props.size ?? 180}
            height={props.size ?? 180}
            viewBox={svg().viewBox}
            shape-rendering="crispEdges"
            role="img"
            aria-label={props.label ?? "QR code"}
          >
            <rect width="100%" height="100%" fill="#ffffff" />
            <path d={svg().path} fill="#111111" />
          </svg>
        </div>
      )}
    </Show>
  );
}

interface DetectedBarcode {
  rawValue?: string;
}

interface BarcodeDetectorLike {
  detect(source: HTMLVideoElement): Promise<DetectedBarcode[]>;
}

interface BarcodeDetectorCtor {
  new (options?: { formats?: string[] }): BarcodeDetectorLike;
}

export interface QrScannerDialogProps {
  open: boolean;
  messages: HostMessageDict;
  onDetected: (value: string) => void;
  onClose: () => void;
}

export function isCameraQrScanSupported(): boolean {
  if (typeof window === "undefined" || typeof navigator === "undefined") return false;
  const ctor = (window as unknown as { BarcodeDetector?: BarcodeDetectorCtor }).BarcodeDetector;
  return Boolean(ctor && navigator.mediaDevices?.getUserMedia);
}

export function QrScannerDialog(props: QrScannerDialogProps) {
  let videoEl: HTMLVideoElement | undefined;
  const [statusError, setStatusError] = createSignal<string | null>(null);

  createEffect(() => {
    if (!props.open) {
      setStatusError(null);
      return;
    }
    const Detector = (window as unknown as { BarcodeDetector?: BarcodeDetectorCtor })
      .BarcodeDetector;
    if (!Detector || !navigator.mediaDevices?.getUserMedia) {
      setStatusError(props.messages.qrScanUnsupported);
      return;
    }

    let stopped = false;
    let stream: MediaStream | null = null;
    let rafId: number | null = null;
    const detector = new Detector({ formats: ["qr_code"] });

    const cleanup = () => {
      stopped = true;
      if (rafId !== null) {
        cancelAnimationFrame(rafId);
        rafId = null;
      }
      if (stream) {
        for (const track of stream.getTracks()) track.stop();
        stream = null;
      }
    };

    onCleanup(cleanup);

    void navigator.mediaDevices
      .getUserMedia({ video: { facingMode: { ideal: "environment" } }, audio: false })
      .then(async (media) => {
        if (stopped) {
          for (const track of media.getTracks()) track.stop();
          return;
        }
        stream = media;
        if (videoEl) {
          videoEl.srcObject = media;
          await videoEl.play().catch(() => {});
        }
        const scanTick = async () => {
          if (stopped) return;
          try {
            if (videoEl && videoEl.readyState >= 2) {
              const codes = await detector.detect(videoEl);
              const raw = codes[0]?.rawValue?.trim();
              if (raw) {
                cleanup();
                props.onDetected(raw);
                return;
              }
            }
          } catch {
            // Keep scanning on transient decode frames.
          }
          if (!stopped) {
            rafId = requestAnimationFrame(() => {
              void scanTick();
            });
          }
        };
        rafId = requestAnimationFrame(() => {
          void scanTick();
        });
      })
      .catch(() => {
        if (!stopped) {
          setStatusError(props.messages.qrScanCameraDenied);
        }
      });
  });

  return (
    <TopLayerDialog
      open={props.open}
      dismissible={true}
      onClose={props.onClose}
      closeLabel={props.messages.close}
      testId="qr-scanner-dialog"
      title={props.messages.qrScanTitle}
    >
      <div class="space-y-3.5">
        <p class="text-sm leading-relaxed m-0" style={{ color: "var(--ui-muted)" }}>
          {props.messages.qrScanHint}
        </p>
        <Show
          when={!statusError()}
          fallback={
            <div
              class="rounded-xl border p-4 text-sm flex items-start gap-2.5"
              style={{
                background: "var(--ui-surface-low)",
                "border-color": "var(--ui-border)",
                color: "var(--ui-muted)",
              }}
            >
              <Camera size={16} class="shrink-0 mt-0.5" />
              <span>{statusError()}</span>
            </div>
          }
        >
          <div
            class="relative aspect-[4/3] w-full overflow-hidden rounded-xl border bg-black"
            style={{ "border-color": "var(--ui-border)" }}
          >
            <video
              ref={(el) => {
                videoEl = el;
              }}
              playsinline
              muted
              class="h-full w-full object-cover"
            />
          </div>
        </Show>
      </div>
    </TopLayerDialog>
  );
}
