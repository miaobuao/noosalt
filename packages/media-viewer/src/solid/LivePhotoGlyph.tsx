export interface LivePhotoGlyphProps {
  size?: number;
  class?: string;
}

export function LivePhotoGlyph(props: LivePhotoGlyphProps) {
  const sz = () => props.size ?? 14;
  return (
    <svg
      width={sz()}
      height={sz()}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      stroke-width="2.1"
      class={props.class}
      aria-hidden="true"
    >
      <circle cx="12" cy="12" r="9" stroke-dasharray="2.4 2.4" />
      <circle cx="12" cy="12" r="5.2" />
      <circle cx="12" cy="12" r="2" fill="currentColor" stroke="none" />
    </svg>
  );
}
