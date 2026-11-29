import { Show, createMemo } from "solid-js";

export interface AppIconProps {
  appId: string;
  iconDataUrl?: string | null;
  accent?: string | null;
  size?: number;
  radius?: number;
  class?: string;
}

const PALETTES: ReadonlyArray<readonly [string, string]> = [
  ["#3B82F6", "#1D4ED8"],
  ["#EE7252", "#C24124"],
  ["#18B981", "#047857"],
  ["#7C6CF6", "#4338CA"],
  ["#E4426B", "#9F1239"],
  ["#EDA22E", "#B8620B"],
];

function hashAppId(appId: string): number {
  let h = 0;
  for (let i = 0; i < appId.length; i++) {
    h = (h * 31 + appId.charCodeAt(i)) >>> 0;
  }
  return h;
}

export function resolveAppAccent(appId: string, accent?: string | null): string {
  if (accent && /^#[0-9a-fA-F]{6}$/.test(accent)) {
    return accent;
  }
  const palette = PALETTES[hashAppId(appId) % PALETTES.length] ?? PALETTES[0]!;
  return palette[0];
}

function fallbackGradient(appId: string, accent?: string | null): string {
  if (accent && /^#[0-9a-fA-F]{6}$/.test(accent)) {
    return `linear-gradient(155deg, color-mix(in srgb, ${accent} 82%, #ffffff), ${accent} 55%, color-mix(in srgb, ${accent} 78%, #000000))`;
  }
  const palette =
    PALETTES[hashAppId(appId) % PALETTES.length] ?? PALETTES[0] ?? ["#3B82F6", "#1D4ED8"];
  const [from, to] = palette;
  return `linear-gradient(155deg, ${from}, ${to})`;
}

function FallbackAppGlyph(props: { size: number }) {
  const glyphSize = () => Math.round(props.size * 0.56);
  return (
    <svg
      width={glyphSize()}
      height={glyphSize()}
      viewBox="0 0 24 24"
      fill="none"
      stroke="#ffffff"
      stroke-width="2"
      stroke-linecap="round"
      stroke-linejoin="round"
    >
      <rect x="4" y="4" width="6.5" height="6.5" rx="2" fill="rgba(255,255,255,0.28)" />
      <rect x="13.5" y="4" width="6.5" height="6.5" rx="2" />
      <rect x="4" y="13.5" width="6.5" height="6.5" rx="2" />
      <rect x="13.5" y="13.5" width="6.5" height="6.5" rx="2" fill="rgba(255,255,255,0.28)" />
    </svg>
  );
}

export function AppIcon(props: AppIconProps) {
  const size = () => props.size ?? 30;
  const radius = () => props.radius ?? Math.round(size() * 0.25);
  const sizeTier = () => {
    const s = size();
    if (s <= 20) return "sm";
    if (s <= 38) return "md";
    return "lg";
  };
  const safeSrc = createMemo(() => {
    const url = props.iconDataUrl;
    if (
      typeof url === "string" &&
      /^data:image\/(?:svg\+xml|png|jpeg|webp);base64,[A-Za-z0-9+/=]+$/.test(url)
    ) {
      return url;
    }
    return null;
  });

  return (
    <span
      class={`ns-app-icon${props.class ? ` ${props.class}` : ""}`}
      data-icon-size={sizeTier()}
      aria-hidden="true"
      style={{
        width: `${size()}px`,
        height: `${size()}px`,
        "border-radius": `${radius()}px`,
        background: safeSrc() ? "transparent" : fallbackGradient(props.appId, props.accent),
      }}
    >
      <Show when={safeSrc()} fallback={<FallbackAppGlyph size={size()} />}>
        {(src) => <img src={src()} alt="" draggable={false} />}
      </Show>
    </span>
  );
}
