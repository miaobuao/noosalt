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
  ["#60A5FA", "#2563EB"],
  ["#FBBF24", "#EA580C"],
  ["#34D399", "#059669"],
  ["#A78BFA", "#6D28D9"],
  ["#FB7185", "#E11D48"],
  ["#38BDF8", "#0284C7"],
];

function fallbackGradient(appId: string, accent?: string | null): string {
  if (accent && /^#[0-9a-fA-F]{6}$/.test(accent)) {
    return `linear-gradient(145deg, color-mix(in srgb, ${accent} 80%, #ffffff), ${accent})`;
  }
  let h = 0;
  for (let i = 0; i < appId.length; i++) {
    h = (h * 31 + appId.charCodeAt(i)) >>> 0;
  }
  const palette = PALETTES[h % PALETTES.length] ?? PALETTES[0] ?? ["#1d4ed8", "#1e3a8a"];
  const [from, to] = palette;
  return `linear-gradient(145deg, ${from}, ${to})`;
}

export function AppIcon(props: AppIconProps) {
  const size = () => props.size ?? 30;
  const radius = () => props.radius ?? Math.round(size() * 0.28);
  const safeSrc = createMemo(() => {
    const url = props.iconDataUrl;
    if (
      typeof url === "string" &&
      /^data:image\/(?:svg\+xml|png|webp);base64,[A-Za-z0-9+/=]+$/.test(url)
    ) {
      return url;
    }
    return null;
  });

  return (
    <span
      class={`ns-app-icon${props.class ? ` ${props.class}` : ""}`}
      aria-hidden="true"
      style={{
        width: `${size()}px`,
        height: `${size()}px`,
        "border-radius": `${radius()}px`,
        background: safeSrc() ? "transparent" : fallbackGradient(props.appId, props.accent),
      }}
    >
      <Show
        when={safeSrc()}
        fallback={
          <svg
            width={Math.round(size() * 0.56)}
            height={Math.round(size() * 0.56)}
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
        }
      >
        {(src) => <img src={src()} alt="" draggable={false} />}
      </Show>
    </span>
  );
}
