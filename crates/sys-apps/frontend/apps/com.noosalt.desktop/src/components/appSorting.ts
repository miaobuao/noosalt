const APP_NAME_COLLATOR = new Intl.Collator("zh-Hans-CN-u-co-pinyin", {
  usage: "sort",
  sensitivity: "base",
  numeric: true,
});

/**
 * Lexicographic comparator for app display names across Latin and CJK (Pinyin for Han).
 */
export function compareDisplayNames(a: string, b: string): number {
  return APP_NAME_COLLATOR.compare(a, b) || a.localeCompare(b, "en");
}
