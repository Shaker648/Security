import { describe, expect, it } from 'vitest';

import { CSRF_COOKIE, issueCsrfToken, readCsrfCookie, requiresCsrfToken } from '../src/security/csrf';

describe('requiresCsrfToken', () => {
  it('covers every state-changing method', () => {
    for (const method of ['POST', 'PUT', 'PATCH', 'DELETE', 'post', 'delete']) {
      expect(requiresCsrfToken(method)).toBe(true);
    }
  });

  it('leaves safe methods alone', () => {
    for (const method of ['GET', 'HEAD', 'OPTIONS']) {
      expect(requiresCsrfToken(method)).toBe(false);
    }
  });
});

describe('readCsrfCookie', () => {
  it('finds the token among other cookies', () => {
    const token = 'a'.repeat(32);
    expect(readCsrfCookie(`theme=dark; ${CSRF_COOKIE}=${token}; lang=en`)).toBe(token);
  });

  it('returns null when the cookie is absent', () => {
    expect(readCsrfCookie('theme=dark')).toBeNull();
  });

  it('rejects an empty value rather than sending a blank header', () => {
    expect(readCsrfCookie(`${CSRF_COOKIE}=`)).toBeNull();
  });

  it('rejects a value that is too short to be a real token', () => {
    expect(readCsrfCookie(`${CSRF_COOKIE}=abc`)).toBeNull();
  });

  it('rejects a value containing characters a token never has', () => {
    expect(readCsrfCookie(`${CSRF_COOKIE}=${'a'.repeat(20)}<script>`)).toBeNull();
  });

  it('does not match a cookie whose name merely ends with the token name', () => {
    expect(readCsrfCookie(`not_${CSRF_COOKIE}=${'a'.repeat(32)}`)).toBeNull();
  });
});

describe('issueCsrfToken', () => {
  it('produces a value the reader accepts', () => {
    const token = issueCsrfToken();
    expect(readCsrfCookie(`${CSRF_COOKIE}=${token}`)).toBe(token);
  });

  it('produces a different token every time', () => {
    const tokens = new Set(Array.from({ length: 50 }, () => issueCsrfToken()));
    expect(tokens.size).toBe(50);
  });

  it('is long enough that guessing is not practical', () => {
    expect(issueCsrfToken().length).toBeGreaterThanOrEqual(64);
  });
});
