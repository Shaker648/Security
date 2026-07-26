/**
 * The one place the application is allowed to talk to the network.
 *
 * No component calls fetch() directly. Routing every call through here means
 * the transport rules — TLS, CSRF token, request signing, timeouts, retry
 * policy, response validation — are applied by construction rather than
 * remembered by whoever writes the next feature.
 *
 * Controls implemented here, in the order they run:
 *   1. Transport check      — refuse plaintext HTTP for anything but localhost
 *   2. Credential attach    — bearer token from memory, never from storage
 *   3. CSRF                 — double-submit header on state-changing methods
 *   4. Request signing      — HMAC over method/path/timestamp/nonce/body hash
 *   5. Timeout              — AbortController, no request hangs forever
 *   6. Response screening   — content type, size cap, then schema validation
 *   7. Recovery             — single-flight refresh on 401, backoff on 429
 */

import { hmacSha256Hex, randomToken, sha256Hex } from '../security/crypto';
import { CSRF_HEADER, readCsrfCookie, requiresCsrfToken } from '../security/csrf';
import {
  clearSession,
  getAccessToken,
  getSigningSecret,
  setSession,
  type Session,
} from '../security/tokenStore';
import { ApiError, kindForStatus, parseFieldErrors } from './errors';
import type { Validator } from '../security/validate';

export const API_BASE = import.meta.env?.VITE_API_BASE ?? 'https://api.skygate.local';

const DEFAULT_TIMEOUT_MS = 10_000;
/** Anything larger than this is not a response we asked for. */
const MAX_RESPONSE_BYTES = 512 * 1024;
const MAX_RATE_LIMIT_RETRIES = 2;

export interface RequestOptions<T> {
  method?: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';
  body?: unknown;
  /** Schema the response body must satisfy. Omit only for 204 endpoints. */
  schema?: Validator<T>;
  /** Set false for the public endpoints (login, register, flight search). */
  authenticated?: boolean;
  timeoutMs?: number;
  signal?: AbortSignal;
}

/* ------------------------------------------------------------------ */
/* 1. Transport                                                        */
/* ------------------------------------------------------------------ */

/**
 * Localhost is exempt because browsers already treat it as a secure context
 * and the group needs to run the stack without certificates during
 * development. Every other host must be https — an accidental http:// base URL
 * in a build config would otherwise put bearer tokens on the wire in clear.
 */
export function assertSecureTransport(url: string): void {
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    throw new ApiError('network');
  }

  const isLoopback =
    parsed.hostname === 'localhost' ||
    parsed.hostname === '127.0.0.1' ||
    parsed.hostname === '[::1]';

  if (parsed.protocol !== 'https:' && !isLoopback) {
    throw new ApiError('insecure-transport');
  }
}

/* ------------------------------------------------------------------ */
/* 4. Request signing                                                  */
/* ------------------------------------------------------------------ */

/**
 * Builds the canonical string that gets signed. Binding the signature to the
 * method, path and body hash means a captured request cannot be replayed
 * against a different endpoint or with an edited body; the timestamp and nonce
 * mean it cannot be replayed against the same one either — the server keeps
 * seen nonces for the length of the accepted clock skew window and rejects
 * repeats. See docs/api-contract.md section 3 for the server side.
 */
export function canonicalRequest(
  method: string,
  path: string,
  timestamp: number,
  nonce: string,
  bodyHash: string,
): string {
  return [method.toUpperCase(), path, String(timestamp), nonce, bodyHash].join('\n');
}

async function signRequest(
  method: string,
  path: string,
  bodyText: string,
): Promise<Record<string, string>> {
  const secret = getSigningSecret();
  if (!secret) return {};

  const timestamp = Date.now();
  const nonce = randomToken(16);
  const bodyHash = await sha256Hex(bodyText);
  const signature = await hmacSha256Hex(
    secret,
    canonicalRequest(method, path, timestamp, nonce, bodyHash),
  );

  return {
    'X-SG-Timestamp': String(timestamp),
    'X-SG-Nonce': nonce,
    'X-SG-Signature': signature,
  };
}

/* ------------------------------------------------------------------ */
/* 7. Refresh, single-flight                                           */
/* ------------------------------------------------------------------ */

let refreshInFlight: Promise<boolean> | null = null;

/**
 * Several requests can hit 401 at the same moment. Without this guard each one
 * fires its own refresh; the backend rotates the refresh token on every use,
 * so the second call presents an already-spent token, which it correctly
 * treats as replay and kills the whole session. One shared promise avoids
 * logging the user out for being too quick.
 */
export function refreshSession(): Promise<boolean> {
  if (refreshInFlight) return refreshInFlight;

  refreshInFlight = (async () => {
    try {
      const response = await fetch(`${API_BASE}/auth/refresh`, {
        method: 'POST',
        credentials: 'include',
        headers: {
          Accept: 'application/json',
          [CSRF_HEADER]: readCsrfCookie() ?? '',
        },
      });
      if (!response.ok) return false;

      const data = (await response.json()) as {
        accessToken?: unknown;
        signingSecret?: unknown;
        session?: unknown;
      };
      if (typeof data.accessToken !== 'string' || typeof data.signingSecret !== 'string') {
        return false;
      }
      setSession(data.accessToken, data.signingSecret, data.session as Session);
      return true;
    } catch {
      return false;
    } finally {
      refreshInFlight = null;
    }
  })();

  return refreshInFlight;
}

/* ------------------------------------------------------------------ */
/* Main entry point                                                    */
/* ------------------------------------------------------------------ */

export async function request<T>(path: string, options: RequestOptions<T> = {}): Promise<T> {
  const {
    method = 'GET',
    body,
    schema,
    authenticated = true,
    timeoutMs = DEFAULT_TIMEOUT_MS,
    signal,
  } = options;

  const url = `${API_BASE}${path}`;
  assertSecureTransport(url);

  return send<T>(url, path, method, body, schema, authenticated, timeoutMs, signal, 0, true);
}

async function send<T>(
  url: string,
  path: string,
  method: string,
  body: unknown,
  schema: Validator<T> | undefined,
  authenticated: boolean,
  timeoutMs: number,
  externalSignal: AbortSignal | undefined,
  rateLimitAttempt: number,
  mayRefresh: boolean,
): Promise<T> {
  const bodyText = body === undefined ? '' : JSON.stringify(body);

  const headers: Record<string, string> = {
    Accept: 'application/json',
  };
  if (bodyText) headers['Content-Type'] = 'application/json';

  if (authenticated) {
    const token = getAccessToken();
    if (!token) throw new ApiError('unauthenticated');
    headers.Authorization = `Bearer ${token}`;
    Object.assign(headers, await signRequest(method, path, bodyText));
  }

  if (requiresCsrfToken(method)) {
    const csrf = readCsrfCookie();
    // Failing closed here is deliberate: sending the request without the
    // header would just produce a 403 from the server, but stopping locally
    // makes the missing-token bug obvious during development.
    if (!csrf && authenticated) throw new ApiError('forbidden');
    if (csrf) headers[CSRF_HEADER] = csrf;
  }

  const timeoutController = new AbortController();
  const timer = setTimeout(() => timeoutController.abort(), timeoutMs);
  const onExternalAbort = (): void => timeoutController.abort();
  externalSignal?.addEventListener('abort', onExternalAbort);

  let response: Response;
  try {
    response = await fetch(url, {
      method,
      headers,
      // Needed for the HttpOnly refresh cookie. The backend's CORS policy
      // names our origin explicitly — a wildcard is not permitted alongside
      // credentials, and we would not want one.
      credentials: 'include',
      // Never let the browser follow a redirect: a 30x from an API endpoint
      // means something is wrong, and following it could replay our
      // Authorization header to another host.
      redirect: 'error',
      referrerPolicy: 'no-referrer',
      cache: 'no-store',
      mode: 'cors',
      body: bodyText || undefined,
      signal: timeoutController.signal,
    });
  } catch (error) {
    if (timeoutController.signal.aborted) throw new ApiError('timeout');
    throw new ApiError('network');
  } finally {
    clearTimeout(timer);
    externalSignal?.removeEventListener('abort', onExternalAbort);
  }

  /* --- 401: try exactly one refresh, then give up ------------------ */
  if (response.status === 401 && authenticated && mayRefresh) {
    const refreshed = await refreshSession();
    if (!refreshed) {
      clearSession();
      throw new ApiError('unauthenticated', { status: 401 });
    }
    return send<T>(url, path, method, body, schema, authenticated, timeoutMs, externalSignal, rateLimitAttempt, false);
  }

  /* --- 429: honour Retry-After, bounded ---------------------------- */
  if (response.status === 429 && rateLimitAttempt < MAX_RATE_LIMIT_RETRIES) {
    const retryAfter = parseRetryAfter(response.headers.get('Retry-After'));
    await delay(retryAfter * 1000 || 2 ** rateLimitAttempt * 500);
    return send<T>(url, path, method, body, schema, authenticated, timeoutMs, externalSignal, rateLimitAttempt + 1, mayRefresh);
  }

  if (!response.ok) {
    const kind = kindForStatus(response.status);
    const payload = await readJsonSafely(response);
    throw new ApiError(kind, {
      status: response.status,
      fieldErrors: kind === 'validation' ? parseFieldErrors((payload as { fields?: unknown })?.fields) : {},
      retryAfter: parseRetryAfter(response.headers.get('Retry-After')),
    });
  }

  if (response.status === 204 || !schema) {
    return undefined as T;
  }

  const payload = await readJsonSafely(response);
  try {
    return schema(payload);
  } catch {
    // A well-formed response of the wrong shape is treated as hostile, not as
    // a bug to render around.
    throw new ApiError('malformed-response', { status: response.status });
  }
}

/* ------------------------------------------------------------------ */
/* Helpers                                                             */
/* ------------------------------------------------------------------ */

async function readJsonSafely(response: Response): Promise<unknown> {
  const contentType = response.headers.get('Content-Type') ?? '';
  if (!contentType.toLowerCase().includes('application/json')) {
    throw new ApiError('malformed-response', { status: response.status });
  }

  const declaredLength = Number(response.headers.get('Content-Length') ?? '0');
  if (declaredLength > MAX_RESPONSE_BYTES) {
    throw new ApiError('malformed-response', { status: response.status });
  }

  const text = await response.text();
  if (text.length > MAX_RESPONSE_BYTES) {
    throw new ApiError('malformed-response', { status: response.status });
  }

  try {
    return JSON.parse(text) as unknown;
  } catch {
    throw new ApiError('malformed-response', { status: response.status });
  }
}

export function parseRetryAfter(header: string | null): number {
  if (!header) return 0;
  const seconds = Number(header);
  if (Number.isFinite(seconds) && seconds >= 0) return Math.min(seconds, 60);

  const date = Date.parse(header);
  if (Number.isFinite(date)) return Math.min(Math.max(0, (date - Date.now()) / 1000), 60);
  return 0;
}

function delay(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}
