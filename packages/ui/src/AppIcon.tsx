import { Show, createMemo } from "solid-js";
import {
  PKG_AGENT,
  PKG_APP_STORE,
  PKG_CHAT,
  PKG_FILES,
  PKG_MARKDOWN,
  PKG_MEDIA_VIEWER,
  PKG_MEMBERS,
  PKG_SETTINGS,
  PKG_TERMINAL,
  PKG_TEXT_EDITOR,
  PKG_WORKBENCH,
} from "@spacekernel/sdk";
import {
  AppWindowIcon,
  FileTextIcon,
  FolderIcon,
  Grid2x2PlusIcon,
  ImageIcon,
  MessageSquareIcon,
  SlidersIcon,
  SparklesIcon,
  SquareTerminalIcon,
  UsersIcon,
} from "./icons";

export interface AppIconProps {
  appId: string;
  iconDataUrl?: string | null;
  accent?: string | null;
  size?: number;
  radius?: number;
  class?: string;
}

const BUILTIN_ACCENTS: Record<string, string> = {
  [PKG_WORKBENCH]: "#3145D2",
  [PKG_FILES]: "#2563EB",
  [PKG_CHAT]: "#0D9468",
  [PKG_MEMBERS]: "#DC5B3C",
  [PKG_APP_STORE]: "#4F46E5",
  [PKG_TERMINAL]: "#38BDF8",
  [PKG_MARKDOWN]: "#3145D2",
  [PKG_TEXT_EDITOR]: "#D67C12",
  [PKG_MEDIA_VIEWER]: "#D9335E",
  [PKG_AGENT]: "#8B5CF6",
  [PKG_SETTINGS]: "#64748B",
};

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
  const effectiveAccent = accent ?? BUILTIN_ACCENTS[appId];
  if (effectiveAccent && /^#[0-9a-fA-F]{6}$/.test(effectiveAccent)) {
    return effectiveAccent;
  }
  const palette = PALETTES[hashAppId(appId) % PALETTES.length] ?? PALETTES[0]!;
  return palette[0];
}

function fallbackGradient(appId: string, accent?: string | null): string {
  const effectiveAccent = accent ?? BUILTIN_ACCENTS[appId];
  if (effectiveAccent && /^#[0-9a-fA-F]{6}$/.test(effectiveAccent)) {
    return `linear-gradient(155deg, color-mix(in srgb, ${effectiveAccent} 82%, #ffffff), ${effectiveAccent} 55%, color-mix(in srgb, ${effectiveAccent} 78%, #000000))`;
  }
  const palette = PALETTES[hashAppId(appId) % PALETTES.length] ?? PALETTES[0] ?? ["#3B82F6", "#1D4ED8"];
  const [from, to] = palette;
  return `linear-gradient(155deg, ${from}, ${to})`;
}

function BuiltinFallbackGlyph(props: { appId: string; size: number }) {
  const glyphSize = () => Math.round(props.size * 0.54);

  if (props.appId === PKG_FILES) {
    return <FolderIcon size={glyphSize()} color="#ffffff" strokeWidth={2} />;
  }
  if (props.appId === PKG_CHAT) {
    return <MessageSquareIcon size={glyphSize()} color="#ffffff" strokeWidth={2} />;
  }
  if (props.appId === PKG_MEMBERS) {
    return <UsersIcon size={glyphSize()} color="#ffffff" strokeWidth={2} />;
  }
  if (props.appId === PKG_APP_STORE) {
    return <Grid2x2PlusIcon size={glyphSize()} color="#ffffff" strokeWidth={2} />;
  }
  if (props.appId === PKG_TERMINAL) {
    return <SquareTerminalIcon size={glyphSize()} color="#ffffff" strokeWidth={2} />;
  }
  if (props.appId === PKG_TEXT_EDITOR) {
    return <FileTextIcon size={glyphSize()} color="#ffffff" strokeWidth={2} />;
  }
  if (props.appId === PKG_MEDIA_VIEWER) {
    return <ImageIcon size={glyphSize()} color="#ffffff" strokeWidth={2} />;
  }
  if (props.appId === PKG_WORKBENCH) {
    return <AppWindowIcon size={glyphSize()} color="#ffffff" strokeWidth={2} />;
  }
  if (props.appId === PKG_AGENT) {
    return <SparklesIcon size={glyphSize()} color="#ffffff" strokeWidth={2} />;
  }
  if (props.appId === PKG_SETTINGS) {
    return <SlidersIcon size={glyphSize()} color="#ffffff" strokeWidth={2} />;
  }
  if (props.appId === PKG_MARKDOWN) {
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
        <rect x="3" y="5" width="18" height="14" rx="2.5" />
        <path d="M6.5 15V9l3 3.5L12.5 9v6" />
        <path d="M16.5 9v6m0 0-2-2m2 2 2-2" />
      </svg>
    );
  }
  return (
    <svg
      width={Math.round(props.size * 0.56)}
      height={Math.round(props.size * 0.56)}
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
      <Show
        when={safeSrc()}
        fallback={<BuiltinFallbackGlyph appId={props.appId} size={size()} />}
      >
        {(src) => <img src={src()} alt="" draggable={false} />}
      </Show>
    </span>
  );
}
