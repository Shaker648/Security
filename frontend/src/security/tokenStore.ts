/**
 * Where the access token lives.
 *
 * It lives in a module-scoped variable and nowhere else. Not localStorage, not
 * sessionStorage, not a readable cookie. Anything in web storage is readable
 * by any script that runs on the origin, so a single XSS becomes a stolen
 * token that keeps working after the tab is closed. Holding it in a closure
 * means an injected script has to run *while the tab is open* to get anything,
 * and what it gets dies with the page.
 *
 * The refresh token is never visible to this code at all: the backend sets it
 * as HttpOnly + Secure + SameSite=Strict on /auth/*, so JavaScript cannot read
 * it even in principle.
 */

import type { Role } from './rbac';

export interface Session {
  userId: string;
  email: string;
  role: Role;
  /** Epoch milliseconds at which the access token stops being accepted. */
  expiresAt: number;
  /** Absolute end of the session regardless of activity. */
  hardExpiresAt: number;
  mfaVerified: boolean;
}

type Listener = (session: Session | null) => void;

let accessToken: string | null = null;
let session: Session | null = null;
const listeners = new Set<Listener>();

/** Signing secret for the per-request HMAC; issued with the access token. */
let signingSecret: string | null = null;

function notify(): void {
  for (const listener of listeners) listener(session);
}

export function subscribe(listener: Listener): () => void {
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}

export function setSession(token: string, secret: string, next: Session): void {
  accessToken = token;
  signingSecret = secret;
  session = next;
  notify();
}

export function updateSession(patch: Partial<Session>): void {
  if (!session) return;
  session = { ...session, ...patch };
  notify();
}

export function getSession(): Session | null {
  return session;
}

export function getAccessToken(): string | null {
  return accessToken;
}

export function getSigningSecret(): string | null {
  return signingSecret;
}

export function isAuthenticated(): boolean {
  return session !== null && accessToken !== null && !isExpired();
}

export function isExpired(now = Date.now()): boolean {
  if (!session) return true;
  return now >= session.expiresAt || now >= session.hardExpiresAt;
}

/**
 * True a little before the real expiry so the client can refresh proactively
 * rather than after a request has already failed.
 */
export function needsRefresh(now = Date.now(), skewMs = 30_000): boolean {
  if (!session) return false;
  if (now >= session.hardExpiresAt) return false;
  return now + skewMs >= session.expiresAt;
}

/**
 * Drops everything held in memory. Called on logout, on idle timeout, and
 * whenever a refresh fails.
 */
export function clearSession(): void {
  accessToken = null;
  signingSecret = null;
  session = null;
  notify();
}
