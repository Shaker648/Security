import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';

import {
  clearSession,
  getAccessToken,
  getSession,
  isAuthenticated,
  isExpired,
  needsRefresh,
  setSession,
  subscribe,
  updateSession,
  type Session,
} from '../src/security/tokenStore';
import { startIdleWatch } from '../src/security/idle';

function makeSession(overrides: Partial<Session> = {}): Session {
  const now = Date.now();
  return {
    userId: 'usr-1',
    email: 'passenger@skygate.local',
    role: 'passenger',
    expiresAt: now + 600_000,
    hardExpiresAt: now + 3_600_000,
    mfaVerified: true,
    ...overrides,
  };
}

afterEach(() => {
  clearSession();
  vi.useRealTimers();
});

describe('token storage', () => {
  it('holds the access token in memory and nowhere else', () => {
    setSession('tok', 'secret', makeSession());

    expect(getAccessToken()).toBe('tok');
    // The whole point of the design: a token in web storage survives the tab
    // and is readable by any injected script.
    expect(window.localStorage.getItem('tok')).toBeNull();
    expect(JSON.stringify(window.localStorage)).not.toContain('tok');
    expect(JSON.stringify(window.sessionStorage)).not.toContain('tok');
    expect(document.cookie).not.toContain('tok');
  });

  it('drops everything on clear', () => {
    setSession('tok', 'secret', makeSession());
    clearSession();

    expect(getAccessToken()).toBeNull();
    expect(getSession()).toBeNull();
    expect(isAuthenticated()).toBe(false);
  });

  it('notifies subscribers on sign in and sign out', () => {
    const seen: Array<Session | null> = [];
    const unsubscribe = subscribe((s) => seen.push(s));

    setSession('tok', 'secret', makeSession());
    clearSession();
    unsubscribe();
    setSession('tok2', 'secret', makeSession());

    expect(seen).toHaveLength(2);
    expect(seen[0]).not.toBeNull();
    expect(seen[1]).toBeNull();
  });

  it('merges a partial update without dropping other fields', () => {
    setSession('tok', 'secret', makeSession());
    updateSession({ mfaVerified: false });

    expect(getSession()?.mfaVerified).toBe(false);
    expect(getSession()?.email).toBe('passenger@skygate.local');
  });
});

describe('expiry', () => {
  it('treats a lapsed access token as expired', () => {
    const now = Date.now();
    setSession('tok', 'secret', makeSession({ expiresAt: now - 1 }));
    expect(isExpired(now)).toBe(true);
    expect(isAuthenticated()).toBe(false);
  });

  it('honours the absolute limit even when the access token is fresh', () => {
    const now = Date.now();
    setSession(
      'tok',
      'secret',
      makeSession({ expiresAt: now + 600_000, hardExpiresAt: now - 1 }),
    );
    expect(isExpired(now)).toBe(true);
  });

  it('asks for a refresh shortly before expiry, not after', () => {
    const now = Date.now();
    setSession('tok', 'secret', makeSession({ expiresAt: now + 10_000 }));

    expect(needsRefresh(now, 30_000)).toBe(true);
    expect(isExpired(now)).toBe(false);
  });

  it('does not ask for a refresh past the absolute limit', () => {
    const now = Date.now();
    setSession('tok', 'secret', makeSession({ expiresAt: now + 10_000, hardExpiresAt: now - 1 }));
    expect(needsRefresh(now)).toBe(false);
  });

  it('reports expired when there is no session at all', () => {
    expect(isExpired()).toBe(true);
  });
});

describe('idle watch', () => {
  beforeEach(() => vi.useFakeTimers());

  it('warns before it signs the user out', () => {
    const onWarn = vi.fn();
    const onTimeout = vi.fn();
    const watcher = startIdleWatch({ onWarn, onTimeout }, { idleMs: 1000, warnMs: 400 });

    vi.advanceTimersByTime(600);
    expect(onWarn).toHaveBeenCalledTimes(1);
    expect(onTimeout).not.toHaveBeenCalled();

    vi.advanceTimersByTime(400);
    expect(onTimeout).toHaveBeenCalledTimes(1);

    watcher.stop();
  });

  it('restarts the clock on user activity', () => {
    const onTimeout = vi.fn();
    const watcher = startIdleWatch({ onWarn: vi.fn(), onTimeout }, { idleMs: 1000, warnMs: 400 });

    vi.advanceTimersByTime(900);
    window.dispatchEvent(new Event('keydown'));
    vi.advanceTimersByTime(900);

    expect(onTimeout).not.toHaveBeenCalled();

    vi.advanceTimersByTime(200);
    expect(onTimeout).toHaveBeenCalledTimes(1);

    watcher.stop();
  });

  it('stops firing once the watcher is torn down', () => {
    const onTimeout = vi.fn();
    const watcher = startIdleWatch({ onWarn: vi.fn(), onTimeout }, { idleMs: 500, warnMs: 100 });

    watcher.stop();
    vi.advanceTimersByTime(5000);

    expect(onTimeout).not.toHaveBeenCalled();
  });
});

/**
 * Guards the design decision itself. Someone adding a "remember me" feature by
 * reaching for localStorage would otherwise quietly undo the reason the token
 * lives in a closure.
 */
describe('no web storage of credentials anywhere in src', () => {
  function sources(dir: string, found: string[] = []): string[] {
    for (const entry of readdirSync(dir)) {
      const full = join(dir, entry);
      if (statSync(full).isDirectory()) sources(full, found);
      else if (/\.(ts|tsx)$/.test(entry)) found.push(full);
    }
    return found;
  }

  it('never writes to localStorage or sessionStorage', () => {
    const offenders = sources(join(__dirname, '..', 'src')).filter((file) => {
      const code = readFileSync(file, 'utf8')
        .split('\n')
        .filter((line) => !line.trim().startsWith('*') && !line.trim().startsWith('//'))
        .join('\n');
      return /(localStorage|sessionStorage)\s*\.\s*setItem/.test(code);
    });

    expect(offenders).toEqual([]);
  });
});
