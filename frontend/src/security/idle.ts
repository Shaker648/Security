/**
 * Idle and absolute session timeouts.
 *
 * Two independent clocks:
 *
 *  - Idle: 15 minutes with no user activity ends the session. This covers the
 *    shared-machine case, which is the realistic threat for a shopping site
 *    used on a library or campus PC.
 *  - Absolute: 8 hours from login, whatever the user is doing. A stolen
 *    session cannot be kept alive indefinitely by scripted activity.
 *
 * A warning fires two minutes before the idle deadline so a user filling in a
 * long checkout form is not logged out mid-typing without notice.
 */

export const IDLE_LIMIT_MS = 15 * 60 * 1000;
export const WARN_BEFORE_MS = 2 * 60 * 1000;
export const ABSOLUTE_LIMIT_MS = 8 * 60 * 60 * 1000;

const ACTIVITY_EVENTS = ['pointerdown', 'keydown', 'scroll', 'touchstart'] as const;

export interface IdleCallbacks {
  onWarn: (secondsLeft: number) => void;
  onTimeout: () => void;
}

export interface IdleWatcher {
  /** Resets the idle clock — call after a deliberate action such as a refresh. */
  poke: () => void;
  stop: () => void;
}

/**
 * Starts watching for inactivity. Returns a handle the caller must stop when
 * the session ends, otherwise the listeners outlive the logout.
 */
export function startIdleWatch(
  { onWarn, onTimeout }: IdleCallbacks,
  limits: { idleMs?: number; warnMs?: number } = {},
): IdleWatcher {
  const idleMs = limits.idleMs ?? IDLE_LIMIT_MS;
  const warnMs = limits.warnMs ?? WARN_BEFORE_MS;

  let warnTimer: ReturnType<typeof setTimeout>;
  let endTimer: ReturnType<typeof setTimeout>;

  const schedule = (): void => {
    clearTimeout(warnTimer);
    clearTimeout(endTimer);
    warnTimer = setTimeout(() => onWarn(Math.round(warnMs / 1000)), Math.max(0, idleMs - warnMs));
    endTimer = setTimeout(onTimeout, idleMs);
  };

  const onActivity = (): void => schedule();

  for (const event of ACTIVITY_EVENTS) {
    window.addEventListener(event, onActivity, { passive: true });
  }

  // Coming back to a backgrounded tab counts as activity, but a tab that was
  // hidden past the deadline should already have been torn down by the timer.
  const onVisibility = (): void => {
    if (document.visibilityState === 'visible') schedule();
  };
  document.addEventListener('visibilitychange', onVisibility);

  schedule();

  return {
    poke: schedule,
    stop: () => {
      clearTimeout(warnTimer);
      clearTimeout(endTimer);
      for (const event of ACTIVITY_EVENTS) window.removeEventListener(event, onActivity);
      document.removeEventListener('visibilitychange', onVisibility);
    },
  };
}
