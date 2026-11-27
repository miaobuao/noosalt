export interface ScrollStickSnapshot {
  scrollTop: number;
  scrollHeight: number;
  clientHeight: number;
  lastScrollTop: number;
  wasSticking: boolean;
}

export const STICK_REENGAGE_THRESHOLD_PX = 32;
export const STICK_BREAKOUT_THRESHOLD_PX = 24;

/**
 * Pure state transition for chat auto-follow stickiness.
 *
 * Invariants:
 * 1. When sticking (`wasSticking === true`):
 *    - If the user scrolls upward (`scrollTop < lastScrollTop - 1`) past the
 *      breakout margin (`distance > 24px`), immediately detach so streaming
 *      never fights the user.
 *    - If content grows during streaming (`scrollHeight` increases while
 *      `scrollTop` did not decrease), stay sticking — a large streaming chunk
 *      or newly mounted card must never accidentally detach auto-follow.
 * 2. When detached (`wasSticking === false`):
 *    - Stay detached until the user intentionally scrolls DOWN
 *      (`scrollTop > lastScrollTop + 1`) back within `STICK_REENGAGE_THRESHOLD_PX`
 *      of the bottom. A transient content/virtualizer height shrink (where
 *      `scrollTop` stays flat or is clamped downward) must NEVER silently
 *      re-engage auto-follow and yank the user to the bottom.
 */
export function computeNextStickState(snap: ScrollStickSnapshot): boolean {
  const distance = Math.max(
    0,
    snap.scrollHeight - snap.scrollTop - snap.clientHeight,
  );
  const scrolledUp = snap.scrollTop < snap.lastScrollTop - 1;
  const scrolledDown = snap.scrollTop > snap.lastScrollTop + 1;

  if (snap.wasSticking) {
    if (scrolledUp && distance > STICK_BREAKOUT_THRESHOLD_PX) {
      return false;
    }
    return true;
  }

  if (scrolledDown && distance <= STICK_REENGAGE_THRESHOLD_PX) {
    return true;
  }
  return false;
}
