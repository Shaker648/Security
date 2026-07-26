/**
 * CSRF protection: the double-submit cookie pattern.
 *
 * The refresh token is an HttpOnly cookie, and cookies ride along with any
 * request the browser makes to our origin — including one triggered by a form
 * on an attacker's page. So a cookie alone cannot prove the request came from
 * our own UI.
 *
 * The backend therefore issues a second, deliberately *readable* cookie
 * (`sg_csrf`). Our client reads it and echoes it in the `X-CSRF-Token` header
 * on every state-changing request. An attacker's page can cause the cookie to
 * be sent, but the same-origin policy stops it reading the value, so it cannot
 * produce the matching header. The server rejects any mismatch.
 *
 * SameSite=Strict on the session cookies already blocks most of this class of
 * attack; the token is kept as a second layer because SameSite behaviour still
 * varies between browsers and does not help against a same-site subdomain.
 */

import { randomToken } from './crypto';

export const CSRF_COOKIE = 'sg_csrf';
export const CSRF_HEADER = 'X-CSRF-Token';

/** Methods that change state and therefore need the token. */
const PROTECTED_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

export function requiresCsrfToken(method: string): boolean {
  return PROTECTED_METHODS.has(method.toUpperCase());
}

export function readCsrfCookie(cookieString = typeof document === 'undefined' ? '' : document.cookie): string | null {
  for (const part of cookieString.split(';')) {
    const [name, ...rest] = part.trim().split('=');
    if (name === CSRF_COOKIE) {
      const value = decodeURIComponent(rest.join('='));
      // A blank or malformed value is treated as absent rather than sent on;
      // an empty header would otherwise look like a valid match to a sloppy
      // server-side comparison.
      return /^[A-Za-z0-9._-]{16,128}$/.test(value) ? value : null;
    }
  }
  return null;
}

/**
 * Used only by the mock backend and the tests — in the real deployment the
 * server mints this value and sets the cookie itself.
 */
export function issueCsrfToken(): string {
  return randomToken(32);
}
