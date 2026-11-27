export function ProviderLogoMask(props: { dataUrl: string; size?: number }) {
  const s = () => props.size ?? 14;
  return (
    <span
      class="provider-svg-mask"
      aria-hidden="true"
      style={{
        width: `${s()}px`,
        height: `${s()}px`,
        "mask-image": `url("${props.dataUrl}")`,
        "-webkit-mask-image": `url("${props.dataUrl}")`,
      }}
    />
  );
}
