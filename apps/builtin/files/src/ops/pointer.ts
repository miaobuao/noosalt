/**
 * Detects whether the active viewport uses a coarse (touch) pointer so touch
 * users keep effortless single-tap opening while fine-pointer desktop users
 * get single-click selection and double-click opening.
 */
export function isCoarsePointer(): boolean {
  if (
    typeof document !== "undefined" &&
    document.documentElement.dataset.pointer === "coarse"
  ) {
    return true;
  }
  if (
    typeof window !== "undefined" &&
    typeof window.matchMedia === "function"
  ) {
    return window.matchMedia("(pointer: coarse)").matches;
  }
  return false;
}
