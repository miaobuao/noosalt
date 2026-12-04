import { Show, createMemo, createSignal } from "solid-js";
import { XIcon } from "@spacekernel/ui";
import {
  formatAspectRatioLabel,
  formatMediaBytes,
  getFileFormatLabel,
  type ExifMetadata,
  type ImageHistogram,
} from "@spacekernel/media-viewer";
import type { MediaViewerDict } from "./locales";

type HistogramChannel = "rgb" | "luma" | "r" | "g" | "b";

export interface MediaInspectorProps {
  open: boolean;
  fileName: string;
  filePath?: string;
  mime: string;
  kind: "image" | "video" | "audio";
  sizeBytes: number;
  width?: number;
  height?: number;
  durationSec?: number;
  motionVideoSizeBytes?: number;
  exif: ExifMetadata | null;
  histogram: ImageHistogram | null;
  histogramLoading?: boolean;
  dict: MediaViewerDict;
  onClose: () => void;
}

function buildHistogramPath(
  bins: Uint32Array,
  peak: number,
  width = 256,
  height = 96,
): string {
  const safePeak = Math.max(1, peak);
  const parts: string[] = [`M 0 ${height}`];
  for (let i = 0; i < 256; i++) {
    const raw = bins[i] ?? 0;
    const norm = Math.min(1, raw / safePeak);
    const x = (i / 255) * width;
    const y = height - norm * (height - 4);
    parts.push(`L ${x.toFixed(1)} ${y.toFixed(1)}`);
  }
  parts.push(`L ${width} ${height} Z`);
  return parts.join(" ");
}

function buildHistogramLine(
  bins: Uint32Array,
  peak: number,
  width = 256,
  height = 96,
): string {
  const safePeak = Math.max(1, peak);
  const parts: string[] = [];
  for (let i = 0; i < 256; i++) {
    const raw = bins[i] ?? 0;
    const norm = Math.min(1, raw / safePeak);
    const x = (i / 255) * width;
    const y = height - norm * (height - 4);
    parts.push(`${i === 0 ? "M" : "L"} ${x.toFixed(1)} ${y.toFixed(1)}`);
  }
  return parts.join(" ");
}

function formatDuration(sec?: number): string {
  if (typeof sec !== "number" || !Number.isFinite(sec) || sec <= 0) return "";
  const totalSec = Math.floor(sec);
  const mins = Math.floor(totalSec / 60);
  const remSec = totalSec % 60;
  const tenths = Math.floor((sec - totalSec) * 10);
  return `${mins}:${String(remSec).padStart(2, "0")}.${tenths}`;
}

function formatCameraName(make?: string, model?: string): string {
  const mk = (make ?? "").trim();
  const md = (model ?? "").trim();
  if (!mk) return md;
  if (!md) return mk;
  if (md.toLowerCase().startsWith(mk.toLowerCase())) return md;
  const firstWord = mk.split(/\s+/)[0] ?? "";
  if (firstWord.length >= 3 && md.toLowerCase().startsWith(firstWord.toLowerCase())) {
    return md;
  }
  return `${mk} ${md}`;
}

function describeOrientation(value: number | undefined, d: MediaViewerDict): string {
  switch (value) {
    case 1:
      return d.exifOrientationNormal;
    case 3:
      return d.exifOrientation180;
    case 6:
      return d.exifOrientation90Cw;
    case 8:
      return d.exifOrientation90Ccw;
    case 2:
    case 4:
    case 5:
    case 7:
      return d.exifOrientationFlipped;
    default:
      return value ? `#${value}` : "";
  }
}

function describeMetering(value: number | undefined, d: MediaViewerDict): string {
  switch (value) {
    case 1:
      return d.exifMeteringAverage;
    case 2:
      return d.exifMeteringCenter;
    case 3:
      return d.exifMeteringSpot;
    case 4:
      return d.exifMeteringMultiSpot;
    case 5:
      return d.exifMeteringPattern;
    case 6:
      return d.exifMeteringPartial;
    default:
      return "";
  }
}

function describeProgram(value: number | undefined, d: MediaViewerDict): string {
  switch (value) {
    case 1:
      return d.exifProgramManual;
    case 2:
      return d.exifProgramNormal;
    case 3:
      return d.exifProgramAperture;
    case 4:
      return d.exifProgramShutter;
    case 5:
      return d.exifProgramCreative;
    case 6:
      return d.exifProgramAction;
    case 7:
      return d.exifProgramPortrait;
    case 8:
      return d.exifProgramLandscape;
    default:
      return "";
  }
}

export function MediaInspector(props: MediaInspectorProps) {
  const [channel, setChannel] = createSignal<HistogramChannel>("rgb");

  const histogramPaths = createMemo(() => {
    const h = props.histogram;
    if (!h) return null;
    return {
      rFill: buildHistogramPath(h.r, h.rgbScalePeak),
      gFill: buildHistogramPath(h.g, h.rgbScalePeak),
      bFill: buildHistogramPath(h.b, h.rgbScalePeak),
      lumaFill: buildHistogramPath(h.luma, h.lumaScalePeak),
      rLine: buildHistogramLine(h.r, h.rgbScalePeak),
      gLine: buildHistogramLine(h.g, h.rgbScalePeak),
      bLine: buildHistogramLine(h.b, h.rgbScalePeak),
      lumaLine: buildHistogramLine(h.luma, h.lumaScalePeak),
    };
  });

  const cameraHeadline = createMemo(() =>
    formatCameraName(props.exif?.make, props.exif?.model),
  );

  const hasExposureStrip = createMemo(() => {
    const e = props.exif;
    return Boolean(
      e && (e.focalLengthLabel || e.fNumberLabel || e.exposureTimeLabel || e.iso),
    );
  });

  const megapixelsLabel = createMemo(() => {
    if (!props.width || !props.height) return "";
    const mp = (props.width * props.height) / 1_000_000;
    return mp >= 10 ? `${mp.toFixed(1)} MP` : `${mp.toFixed(2)} MP`;
  });

  const aspectLabel = createMemo(() =>
    props.width && props.height
      ? formatAspectRatioLabel(props.width, props.height)
      : "",
  );

  return (
    <Show when={props.open}>
      <aside
        class="mv-inspector"
        data-testid="mv-inspector"
        aria-label={props.dict.inspectorTitle}
      >
        <div class="mv-inspector-header">
          <span class="mv-inspector-title">{props.dict.inspectorTitle}</span>
          <button
            type="button"
            class="mv-btn mv-inspector-close"
            title={props.dict.closeInspector}
            aria-label={props.dict.closeInspector}
            data-testid="mv-inspector-close"
            onClick={() => props.onClose()}
          >
            <XIcon size={14} />
          </button>
        </div>

        <div class="mv-inspector-body">
          {/* Histogram Chart (images only) */}
          <Show when={props.kind === "image"}>
            <section class="mv-inspector-section" data-testid="mv-histogram-section">
              <div class="mv-section-head">
                <h3 class="mv-section-title">{props.dict.histogramTitle}</h3>
                <div class="mv-channel-tabs" role="tablist" aria-label={props.dict.histogramTitle}>
                  {(
                    [
                      ["rgb", "RGB"],
                      ["luma", "L"],
                      ["r", "R"],
                      ["g", "G"],
                      ["b", "B"],
                    ] as const
                  ).map(([id, label]) => (
                    <button
                      type="button"
                      role="tab"
                      aria-selected={channel() === id}
                      class={`mv-channel-tab ch-${id}${channel() === id ? " active" : ""}`}
                      data-testid={`mv-hist-ch-${id}`}
                      onClick={() => setChannel(id)}
                    >
                      {label}
                    </button>
                  ))}
                </div>
              </div>

              <div class="mv-histogram-well" data-testid="mv-histogram-chart">
                <Show
                  when={histogramPaths()}
                  fallback={
                    <div class="mv-histogram-empty">
                      {props.histogramLoading
                        ? props.dict.histogramComputing
                        : props.dict.histogramUnavailable}
                    </div>
                  }
                >
                  {(p) => (
                    <svg
                      class="mv-histogram-svg"
                      viewBox="0 0 256 96"
                      preserveAspectRatio="none"
                      aria-hidden="true"
                    >
                      <line x1="64" y1="0" x2="64" y2="96" class="mv-hist-grid" />
                      <line x1="128" y1="0" x2="128" y2="96" class="mv-hist-grid" />
                      <line x1="192" y1="0" x2="192" y2="96" class="mv-hist-grid" />

                      <Show when={channel() === "rgb"}>
                        <path d={p().rFill} class="mv-hist-fill-r" />
                        <path d={p().gFill} class="mv-hist-fill-g" />
                        <path d={p().bFill} class="mv-hist-fill-b" />
                        <path d={p().lumaLine} class="mv-hist-line-luma-subtle" />
                      </Show>
                      <Show when={channel() === "luma"}>
                        <path d={p().lumaFill} class="mv-hist-fill-luma" />
                        <path d={p().lumaLine} class="mv-hist-line-luma" />
                      </Show>
                      <Show when={channel() === "r"}>
                        <path d={p().rFill} class="mv-hist-fill-r-solo" />
                        <path d={p().rLine} class="mv-hist-line-r" />
                      </Show>
                      <Show when={channel() === "g"}>
                        <path d={p().gFill} class="mv-hist-fill-g-solo" />
                        <path d={p().gLine} class="mv-hist-line-g" />
                      </Show>
                      <Show when={channel() === "b"}>
                        <path d={p().bFill} class="mv-hist-fill-b-solo" />
                        <path d={p().bLine} class="mv-hist-line-b" />
                      </Show>
                    </svg>
                  )}
                </Show>
              </div>

              <Show when={props.histogram}>
                {(h) => (
                  <div class="mv-hist-stats" data-testid="mv-histogram-stats">
                    <div class="mv-hist-stat">
                      <span class="mv-hist-stat-label">{props.dict.histShadows}</span>
                      <span class="mv-hist-stat-val">{h().shadowPct}%</span>
                    </div>
                    <div class="mv-hist-stat">
                      <span class="mv-hist-stat-label">{props.dict.histMidtones}</span>
                      <span class="mv-hist-stat-val">{h().midtonePct}%</span>
                    </div>
                    <div class="mv-hist-stat">
                      <span class="mv-hist-stat-label">{props.dict.histHighlights}</span>
                      <span class="mv-hist-stat-val">{h().highlightPct}%</span>
                    </div>
                    <div class="mv-hist-stat">
                      <span class="mv-hist-stat-label">{props.dict.histMeanLuma}</span>
                      <span class="mv-hist-stat-val">{h().meanLuma}</span>
                    </div>
                  </div>
                )}
              </Show>
            </section>
          </Show>

          {/* EXIF Shooting & Camera Section (images only) */}
          <Show when={props.kind === "image"}>
            <section class="mv-inspector-section" data-testid="mv-exif-section">
              <div class="mv-section-head">
                <h3 class="mv-section-title">{props.dict.exifTitle}</h3>
              </div>

              <Show
                when={props.exif}
                fallback={
                  <div class="mv-inspector-empty-note" data-testid="mv-exif-empty">
                    {props.dict.exifNone}
                  </div>
                }
              >
                {(e) => (
                  <>
                    <Show when={cameraHeadline() || e().lensModel}>
                      <div class="mv-camera-card" data-testid="mv-exif-camera">
                        <Show when={cameraHeadline()}>
                          <div class="mv-camera-model">{cameraHeadline()}</div>
                        </Show>
                        <Show when={e().lensModel}>
                          <div class="mv-camera-lens">{e().lensModel}</div>
                        </Show>
                      </div>
                    </Show>

                    <Show when={hasExposureStrip()}>
                      <div class="mv-exposure-grid" data-testid="mv-exif-exposure">
                        <Show when={e().focalLengthLabel}>
                          <div class="mv-exposure-pill">
                            <span class="mv-exposure-val">{e().focalLengthLabel}</span>
                            <span class="mv-exposure-key">{props.dict.exifFocal}</span>
                          </div>
                        </Show>
                        <Show when={e().fNumberLabel}>
                          <div class="mv-exposure-pill">
                            <span class="mv-exposure-val">{e().fNumberLabel}</span>
                            <span class="mv-exposure-key">{props.dict.exifAperture}</span>
                          </div>
                        </Show>
                        <Show when={e().exposureTimeLabel}>
                          <div class="mv-exposure-pill">
                            <span class="mv-exposure-val">{e().exposureTimeLabel}</span>
                            <span class="mv-exposure-key">{props.dict.exifShutter}</span>
                          </div>
                        </Show>
                        <Show when={e().iso !== undefined}>
                          <div class="mv-exposure-pill">
                            <span class="mv-exposure-val">ISO {e().iso}</span>
                            <span class="mv-exposure-key">ISO</span>
                          </div>
                        </Show>
                      </div>
                    </Show>

                    <dl class="mv-kv-list">
                      <Show when={e().dateTimeOriginal}>
                        <div class="mv-kv-row">
                          <dt>{props.dict.exifCaptured}</dt>
                          <dd>{e().dateTimeOriginal}</dd>
                        </div>
                      </Show>
                      <Show when={e().focalLength35mm}>
                        <div class="mv-kv-row">
                          <dt>{props.dict.exifFocal35}</dt>
                          <dd>{e().focalLength35mm} mm</dd>
                        </div>
                      </Show>
                      <Show when={e().exposureBiasLabel}>
                        <div class="mv-kv-row">
                          <dt>{props.dict.exifExposureBias}</dt>
                          <dd>{e().exposureBiasLabel}</dd>
                        </div>
                      </Show>
                      <Show when={describeProgram(e().exposureProgram, props.dict)}>
                        {(txt) => (
                          <div class="mv-kv-row">
                            <dt>{props.dict.exifProgram}</dt>
                            <dd>{txt()}</dd>
                          </div>
                        )}
                      </Show>
                      <Show when={describeMetering(e().meteringMode, props.dict)}>
                        {(txt) => (
                          <div class="mv-kv-row">
                            <dt>{props.dict.exifMetering}</dt>
                            <dd>{txt()}</dd>
                          </div>
                        )}
                      </Show>
                      <Show when={e().whiteBalance !== undefined}>
                        <div class="mv-kv-row">
                          <dt>{props.dict.exifWhiteBalance}</dt>
                          <dd>
                            {e().whiteBalance === 0
                              ? props.dict.exifWbAuto
                              : props.dict.exifWbManual}
                          </dd>
                        </div>
                      </Show>
                      <Show when={e().flash !== undefined}>
                        <div class="mv-kv-row">
                          <dt>{props.dict.exifFlash}</dt>
                          <dd>
                            {(e().flash! & 1) === 1
                              ? props.dict.exifFlashFired
                              : props.dict.exifFlashOff}
                          </dd>
                        </div>
                      </Show>
                      <Show when={e().colorSpace !== undefined}>
                        <div class="mv-kv-row">
                          <dt>{props.dict.exifColorSpace}</dt>
                          <dd>
                            {e().colorSpace === 1
                              ? "sRGB"
                              : props.dict.exifColorUncalibrated}
                          </dd>
                        </div>
                      </Show>
                      <Show when={describeOrientation(e().orientation, props.dict)}>
                        {(txt) => (
                          <div class="mv-kv-row">
                            <dt>{props.dict.exifOrientation}</dt>
                            <dd>{txt()}</dd>
                          </div>
                        )}
                      </Show>
                      <Show when={e().software}>
                        <div class="mv-kv-row">
                          <dt>{props.dict.exifSoftware}</dt>
                          <dd>{e().software}</dd>
                        </div>
                      </Show>
                      <Show when={e().artist}>
                        <div class="mv-kv-row">
                          <dt>{props.dict.exifArtist}</dt>
                          <dd>{e().artist}</dd>
                        </div>
                      </Show>
                      <Show when={e().gpsLabel}>
                        <div class="mv-kv-row">
                          <dt>{props.dict.exifLocation}</dt>
                          <dd>
                            {e().gpsLabel}
                            <Show when={e().gpsAltitudeM !== undefined}>
                              {` (${e().gpsAltitudeM} m)`}
                            </Show>
                          </dd>
                        </div>
                      </Show>
                    </dl>
                  </>
                )}
              </Show>
            </section>
          </Show>

          {/* File & Media Metadata Section */}
          <section class="mv-inspector-section" data-testid="mv-metadata-section">
            <div class="mv-section-head">
              <h3 class="mv-section-title">{props.dict.metaTitle}</h3>
            </div>
            <dl class="mv-kv-list">
              <div class="mv-kv-row">
                <dt>{props.dict.metaFileName}</dt>
                <dd title={props.fileName}>{props.fileName}</dd>
              </div>
              <div class="mv-kv-row">
                <dt>{props.dict.metaFormat}</dt>
                <dd>
                  {getFileFormatLabel(props.fileName)} · {props.mime}
                </dd>
              </div>
              <div class="mv-kv-row">
                <dt>{props.dict.metaFileSize}</dt>
                <dd>
                  {formatMediaBytes(props.sizeBytes)} ({props.sizeBytes.toLocaleString()} B)
                </dd>
              </div>
              <Show when={props.width && props.height}>
                <div class="mv-kv-row">
                  <dt>{props.dict.metaDimensions}</dt>
                  <dd>
                    {props.width} × {props.height} px
                    <Show when={megapixelsLabel()}> · {megapixelsLabel()}</Show>
                  </dd>
                </div>
              </Show>
              <Show when={aspectLabel()}>
                <div class="mv-kv-row">
                  <dt>{props.dict.metaAspectRatio}</dt>
                  <dd>{aspectLabel()}</dd>
                </div>
              </Show>
              <Show when={props.kind === "image" && props.histogram}>
                {(h) => (
                  <div class="mv-kv-row">
                    <dt>{props.dict.metaAlpha}</dt>
                    <dd>{h().hasAlpha ? props.dict.metaYes : props.dict.metaNo}</dd>
                  </div>
                )}
              </Show>
              <Show when={props.motionVideoSizeBytes}>
                {(clipBytes) => (
                  <div class="mv-kv-row">
                    <dt>{props.dict.livePlay}</dt>
                    <dd>
                      {props.dict.metaYes} · {formatMediaBytes(clipBytes())} MP4
                    </dd>
                  </div>
                )}
              </Show>
              <Show
                when={
                  (props.kind === "video" || props.kind === "audio") &&
                  formatDuration(props.durationSec)
                }
              >
                {(dur) => (
                  <div class="mv-kv-row">
                    <dt>{props.dict.metaDuration}</dt>
                    <dd>{dur()}</dd>
                  </div>
                )}
              </Show>
              <Show when={props.filePath}>
                <div class="mv-kv-row">
                  <dt>{props.dict.metaPath}</dt>
                  <dd title={props.filePath}>{props.filePath}</dd>
                </div>
              </Show>
            </dl>
          </section>
        </div>
      </aside>
    </Show>
  );
}
