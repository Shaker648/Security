import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import {
  API_BASE,
  assertSecureTransport,
  canonicalRequest,
  parseRetryAfter,
  request,
} from '../src/api/client';
import { ApiError } from '../src/api/errors';
import { CSRF_COOKIE, CSRF_HEADER, readCsrfCookie } from '../src/security/csrf';
import { clearSession, getSession, setSession } from '../src/security/tokenStore';
import { hmacSha256Hex, sha256Hex } from '../src/security/crypto';
import { number, object, string } from '../src/security/validate';

const SIGNING_SECRET = 'a'.repeat(64);
const TOKEN = 'access-token-value';

function jsonResponse(body: unknown, init: ResponseInit = {}): Response {
  // Headers are merged rather than replaced — an earlier version of this
  // helper spread `init` over the defaults and silently dropped the
  // Content-Type whenever a test set Retry-After.
  return new Response(JSON.stringify(body), {
    status: 200,
    ...init,
    headers: { 'Content-Type': 'application/json', ...(init.headers as Record<string, string>) },
  });
}

function signIn(): void {
  const now = Date.now();
  setSession(TOKEN, SIGNING_SECRET, {
    userId: 'usr-1',
    email: 'passenger@skygate.local',
    role: 'passenger',
    expiresAt: now + 600_000,
    hardExpiresAt: now + 3_600_000,
    mfaVerified: true,
  });
}

beforeEach(() => {
  document.cookie = `${CSRF_COOKIE}=${'c'.repeat(32)}; path=/`;
  signIn();
});

afterEach(() => {
  clearSession();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

describe('transport enforcement', () => {
  it('accepts https', () => {
    expect(() => assertSecureTransport('https://api.skygate.local/bookings')).not.toThrow();
  });

  it('accepts plain http on loopback so the stack runs locally', () => {
    expect(() => assertSecureTransport('http://localhost:8080/bookings')).not.toThrow();
    expect(() => assertSecureTransport('http://127.0.0.1:8080/bookings')).not.toThrow();
  });

  it('refuses plain http to any other host', () => {
    expect(() => assertSecureTransport('http://api.skygate.local/bookings')).toThrow(ApiError);
    try {
      assertSecureTransport('http://example.org/bookings');
    } catch (error) {
      expect((error as ApiError).kind).toBe('insecure-transport');
    }
  });

  it('refuses a malformed URL rather than guessing', () => {
    expect(() => assertSecureTransport('not-a-url')).toThrow(ApiError);
  });
});

describe('outgoing request shape', () => {
  it('attaches the bearer token, CSRF header and signature headers', async () => {
    const fetchMock = vi.fn().mockResolvedValue(jsonResponse({ ok: true }));
    vi.stubGlobal('fetch', fetchMock);

    await request('/bookings', { method: 'POST', body: { sku: 'SC-1' } });

    const [, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    const headers = init.headers as Record<string, string>;

    expect(headers.Authorization).toBe(`Bearer ${TOKEN}`);
    expect(headers[CSRF_HEADER]).toBe(readCsrfCookie());
    expect(headers['X-SG-Nonce']).toMatch(/^[0-9a-f]{32}$/);
    expect(Number(headers['X-SG-Timestamp'])).toBeGreaterThan(0);
    expect(headers['X-SG-Signature']).toMatch(/^[0-9a-f]{64}$/);
    expect(init.credentials).toBe('include');
    expect(init.redirect).toBe('error');
    expect(init.cache).toBe('no-store');
  });

  it('produces a signature the server can recompute', async () => {
    const fetchMock = vi.fn().mockResolvedValue(jsonResponse({ ok: true }));
    vi.stubGlobal('fetch', fetchMock);

    const body = { sku: 'SC-1' };
    await request('/bookings', { method: 'POST', body });

    const [, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    const headers = init.headers as Record<string, string>;

    const expected = await hmacSha256Hex(
      SIGNING_SECRET,
      canonicalRequest(
        'POST',
        '/bookings',
        Number(headers['X-SG-Timestamp']),
        headers['X-SG-Nonce'],
        await sha256Hex(JSON.stringify(body)),
      ),
    );
    expect(headers['X-SG-Signature']).toBe(expected);
  });

  it('uses a fresh nonce on every request', async () => {
    const fetchMock = vi.fn().mockResolvedValue(jsonResponse({ ok: true }));
    vi.stubGlobal('fetch', fetchMock);

    await request('/bookings', { method: 'POST', body: {} });
    await request('/bookings', { method: 'POST', body: {} });

    const first = (fetchMock.mock.calls[0][1] as RequestInit).headers as Record<string, string>;
    const second = (fetchMock.mock.calls[1][1] as RequestInit).headers as Record<string, string>;
    expect(first['X-SG-Nonce']).not.toBe(second['X-SG-Nonce']);
  });

  it('binds the signature to the method and path', async () => {
    const canonicalA = canonicalRequest('POST', '/bookings', 1, 'n', 'h');
    const canonicalB = canonicalRequest('GET', '/bookings', 1, 'n', 'h');
    const canonicalC = canonicalRequest('POST', '/admin/audit', 1, 'n', 'h');

    expect(await hmacSha256Hex('k', canonicalA)).not.toBe(await hmacSha256Hex('k', canonicalB));
    expect(await hmacSha256Hex('k', canonicalA)).not.toBe(await hmacSha256Hex('k', canonicalC));
  });

  it('does not send the CSRF header on a safe method', async () => {
    const fetchMock = vi.fn().mockResolvedValue(jsonResponse({ ok: true }));
    vi.stubGlobal('fetch', fetchMock);

    await request('/bookings');
    const headers = (fetchMock.mock.calls[0][1] as RequestInit).headers as Record<string, string>;
    expect(headers[CSRF_HEADER]).toBeUndefined();
  });

  it('refuses to send a state-changing request when the CSRF cookie is missing', async () => {
    document.cookie = `${CSRF_COOKIE}=; path=/; expires=Thu, 01 Jan 1970 00:00:00 GMT`;
    const fetchMock = vi.fn().mockResolvedValue(jsonResponse({ ok: true }));
    vi.stubGlobal('fetch', fetchMock);

    await expect(request('/bookings', { method: 'POST', body: {} })).rejects.toMatchObject({
      kind: 'forbidden',
    });
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('refuses an authenticated call with no token in memory', async () => {
    clearSession();
    const fetchMock = vi.fn();
    vi.stubGlobal('fetch', fetchMock);

    await expect(request('/bookings')).rejects.toMatchObject({ kind: 'unauthenticated' });
    expect(fetchMock).not.toHaveBeenCalled();
  });
});

describe('response screening', () => {
  const schema = object({ orderId: string(), totalMinor: number() });

  it('returns the parsed body when it matches the schema', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue(jsonResponse({ orderId: 'ord-1', totalMinor: 100 })),
    );
    await expect(request('/orders/ord-1', { schema })).resolves.toEqual({
      orderId: 'ord-1',
      totalMinor: 100,
    });
  });

  it('discards a body of the wrong shape instead of handing it to the UI', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue(jsonResponse({ orderId: 'ord-1', totalMinor: 'lots' })),
    );
    await expect(request('/orders/ord-1', { schema })).rejects.toMatchObject({
      kind: 'malformed-response',
    });
  });

  it('rejects a response that is not JSON', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue(
        new Response('<html>login page</html>', {
          status: 200,
          headers: { 'Content-Type': 'text/html' },
        }),
      ),
    );
    await expect(request('/bookings', { schema })).rejects.toMatchObject({
      kind: 'malformed-response',
    });
  });

  it('rejects an oversized response', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue(
        new Response(JSON.stringify({ pad: 'x'.repeat(600 * 1024) }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        }),
      ),
    );
    await expect(request('/bookings', { schema })).rejects.toMatchObject({
      kind: 'malformed-response',
    });
  });

  it('rejects malformed JSON', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue(
        new Response('{not json', { status: 200, headers: { 'Content-Type': 'application/json' } }),
      ),
    );
    await expect(request('/bookings', { schema })).rejects.toMatchObject({
      kind: 'malformed-response',
    });
  });
});

describe('error handling', () => {
  it('maps status codes to safe messages that do not echo the server text', async () => {
    const cases: Array<[number, string]> = [
      [403, 'forbidden'],
      [404, 'not-found'],
      [409, 'conflict'],
      [500, 'server'],
    ];

    for (const [status, kind] of cases) {
      vi.stubGlobal(
        'fetch',
        vi.fn().mockResolvedValue(
          jsonResponse({ error: 'duplicate key value violates constraint users_email_key' }, { status }),
        ),
      );
      const error = await request('/bookings').catch((e: unknown) => e);
      expect(error).toBeInstanceOf(ApiError);
      expect((error as ApiError).kind).toBe(kind);
      expect((error as ApiError).message).not.toContain('users_email_key');
    }
  });

  it('keeps only well-formed field errors from a validation failure', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue(
        jsonResponse(
          {
            fields: {
              email: 'already registered',
              'bad key': 'dropped',
              note: '<img src=x onerror=alert(1)>',
              long: 'x'.repeat(500),
            },
          },
          { status: 422 },
        ),
      ),
    );

    const error = (await request('/auth/register', { method: 'POST', body: {} }).catch(
      (e: unknown) => e,
    )) as ApiError;

    expect(error.kind).toBe('validation');
    expect(error.fieldErrors).toEqual({ email: 'already registered' });
  });

  it('reports a timeout distinctly from a network failure', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockImplementation((_url: string, init: RequestInit) => {
        return new Promise((_resolve, reject) => {
          init.signal?.addEventListener('abort', () => reject(new DOMException('aborted', 'AbortError')));
        });
      }),
    );

    await expect(request('/bookings', { timeoutMs: 20 })).rejects.toMatchObject({ kind: 'timeout' });
  });

  it('reports a rejected fetch as a network error', async () => {
    vi.stubGlobal('fetch', vi.fn().mockRejectedValue(new TypeError('Failed to fetch')));
    await expect(request('/bookings')).rejects.toMatchObject({ kind: 'network' });
  });
});

describe('recovery behaviour', () => {
  it('refreshes once on 401 and replays the original request', async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(jsonResponse({ error: 'expired' }, { status: 401 }))
      .mockResolvedValueOnce(
        jsonResponse({
          accessToken: 'new-token',
          signingSecret: 'b'.repeat(64),
          session: getSession(),
        }),
      )
      .mockResolvedValueOnce(jsonResponse({ ok: true }));
    vi.stubGlobal('fetch', fetchMock);

    await request('/bookings', { schema: object({ ok: () => true }) });

    expect(fetchMock).toHaveBeenCalledTimes(3);
    expect(fetchMock.mock.calls[1][0]).toBe(`${API_BASE}/auth/refresh`);

    const replay = (fetchMock.mock.calls[2][1] as RequestInit).headers as Record<string, string>;
    expect(replay.Authorization).toBe('Bearer new-token');
  });

  it('clears the session and gives up when the refresh fails', async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(jsonResponse({ error: 'expired' }, { status: 401 }))
      .mockResolvedValueOnce(jsonResponse({ error: 'no' }, { status: 401 }));
    vi.stubGlobal('fetch', fetchMock);

    await expect(request('/bookings')).rejects.toMatchObject({ kind: 'unauthenticated' });
    expect(getSession()).toBeNull();
  });

  it('does not loop when the replayed request is also rejected', async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(jsonResponse({ error: 'expired' }, { status: 401 }))
      .mockResolvedValueOnce(
        jsonResponse({ accessToken: 'new-token', signingSecret: 'b'.repeat(64), session: getSession() }),
      )
      .mockResolvedValueOnce(jsonResponse({ error: 'still expired' }, { status: 401 }));
    vi.stubGlobal('fetch', fetchMock);

    await expect(request('/bookings')).rejects.toMatchObject({ kind: 'unauthenticated' });
    expect(fetchMock).toHaveBeenCalledTimes(3);
  });

  it('issues a single refresh when several requests hit 401 together', async () => {
    let refreshCalls = 0;
    const fetchMock = vi.fn().mockImplementation(async (url: string) => {
      if (url.endsWith('/auth/refresh')) {
        refreshCalls++;
        await new Promise((r) => setTimeout(r, 5));
        return jsonResponse({
          accessToken: 'new-token',
          signingSecret: 'b'.repeat(64),
          session: getSession(),
        });
      }
      const headers = new Headers();
      return refreshCalls === 0
        ? jsonResponse({ error: 'expired' }, { status: 401, headers })
        : jsonResponse({ ok: true });
    });
    vi.stubGlobal('fetch', fetchMock);

    await Promise.all([request('/bookings'), request('/flights'), request('/payments/gateway-key')]);

    // Rotating refresh tokens means a second concurrent refresh would present
    // an already-spent token and kill the session.
    expect(refreshCalls).toBe(1);
  });

  it('waits and retries on 429, bounded', async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(
        jsonResponse({ error: 'slow down' }, { status: 429, headers: { 'Retry-After': '0' } }),
      )
      .mockResolvedValueOnce(jsonResponse({ ok: true }));
    vi.stubGlobal('fetch', fetchMock);

    await request('/bookings');
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });

  it('surfaces the rate limit after the retry budget is spent', async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValue(
        jsonResponse({ error: 'slow down' }, { status: 429, headers: { 'Retry-After': '0' } }),
      );
    vi.stubGlobal('fetch', fetchMock);

    await expect(request('/bookings')).rejects.toMatchObject({ kind: 'rate-limited' });
    expect(fetchMock).toHaveBeenCalledTimes(3);
  });
});

describe('parseRetryAfter', () => {
  it('reads a delay in seconds', () => {
    expect(parseRetryAfter('30')).toBe(30);
  });

  it('caps an absurd value so a hostile header cannot stall the UI', () => {
    expect(parseRetryAfter('99999')).toBe(60);
  });

  it('reads an HTTP date', () => {
    const soon = new Date(Date.now() + 10_000).toUTCString();
    expect(parseRetryAfter(soon)).toBeGreaterThan(5);
  });

  it('returns 0 for a missing or unparseable header', () => {
    expect(parseRetryAfter(null)).toBe(0);
    expect(parseRetryAfter('soon')).toBe(0);
    expect(parseRetryAfter('-5')).toBe(0);
  });
});
