/**
 * In-browser stand-in for the backend and payment gateway.
 *
 * The three roles are being built in parallel, so the frontend cannot wait for
 * a running server to be demonstrable. This module installs a fetch
 * interceptor that implements docs/api-contract.md exactly — including the
 * server-side halves of the controls the client depends on:
 *
 *   - the CSRF token check
 *   - HMAC signature verification with nonce replay rejection
 *   - login rate limiting with Retry-After
 *   - the merchant-side dual-signature verification
 *   - refresh-token rotation, and session kill on reuse of a spent token
 *
 * Implementing the server side here is what makes the negative tests possible:
 * a test can strip a header and assert the request is refused. When the
 * backend role's service is ready this whole module is dropped by setting
 * VITE_USE_MOCK=false — nothing outside src/mock imports it.
 *
 * Everything is in memory: refreshing the page resets the world. Passwords are
 * PBKDF2-hashed anyway so the code shows the right shape.
 */

import { canonicalRequest } from '../api/client';
import { hmacSha256Hex, randomToken, sha256Hex } from '../security/crypto';
import { toBase64, utf8ToBytes } from '../security/encoding';
import { CSRF_COOKIE, CSRF_HEADER } from '../security/csrf';
import { importPublicJwk } from '../security/crypto';
import { verifyAsMerchant, type DualSignedPayment } from '../security/payment';
import { generateTotp, verifyTotp } from './totp';
import type { Role } from '../security/rbac';

const CLOCK_SKEW_MS = 60_000;
const LOGIN_WINDOW_MS = 60_000;
const LOGIN_MAX_ATTEMPTS = 5;
const ACCESS_TTL_MS = 10 * 60 * 1000;
const SESSION_TTL_MS = 8 * 60 * 60 * 1000;

/** Shown on the dev panel so a marker can complete the 2FA step. */
export const DEMO_TOTP_SECRET = 'JBSWY3DPEHPK3PXP';

interface MockUser {
  userId: string;
  email: string;
  salt: string;
  passwordHash: string;
  role: Role;
  publicKeyJwk: JsonWebKey | null;
  totpSecret: string;
}

interface MockSession {
  token: string;
  signingSecret: string;
  userId: string;
  expiresAt: number;
  hardExpiresAt: number;
}

/** Keyed by e-mail. Use findUserById when you have a userId instead. */
const users = new Map<string, MockUser>();
const sessionsByToken = new Map<string, MockSession>();
const refreshTokens = new Map<string, { userId: string; used: boolean }>();
const challenges = new Map<string, { userId: string; expiresAt: number }>();
const seenNonces = new Map<string, number>();
const loginAttempts = new Map<string, number[]>();
const orders: OrderRecord[] = [];
const auditLog: AuditRecord[] = [];

interface OrderRecord {
  orderId: string;
  ownerId: string;
  status: 'pending' | 'authorised' | 'declined' | 'refunded';
  totalMinor: number;
  currency: 'EGP' | 'USD' | 'EUR';
  placedAt: string;
  cardLast4: string;
}

interface AuditRecord {
  eventId: string;
  at: string;
  actor: string;
  action: string;
  outcome: 'allowed' | 'denied';
  detail: string;
}

let gatewayKeyPair: CryptoKeyPair | null = null;
let csrfToken = '';

/* ------------------------------------------------------------------ */
/* Helpers                                                             */
/* ------------------------------------------------------------------ */

function json(body: unknown, status = 200, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json', ...headers },
  });
}

function record(actor: string, action: string, outcome: 'allowed' | 'denied', detail: string): void {
  auditLog.unshift({
    eventId: randomToken(8),
    at: new Date().toISOString(),
    actor,
    action,
    outcome,
    detail,
  });
  if (auditLog.length > 200) auditLog.length = 200;
}

async function pbkdf2(password: string, saltHex: string): Promise<string> {
  const key = await crypto.subtle.importKey('raw', utf8ToBytes(password) as BufferSource, 'PBKDF2', false, [
    'deriveBits',
  ]);
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt: utf8ToBytes(saltHex) as BufferSource, iterations: 120_000, hash: 'SHA-256' },
    key,
    256,
  );
  return toBase64(bits);
}

function findUserById(userId: string): MockUser | null {
  for (const user of users.values()) {
    if (user.userId === userId) return user;
  }
  return null;
}

function currentUser(headers: Headers): MockUser | null {
  const auth = headers.get('Authorization') ?? '';
  const token = auth.startsWith('Bearer ') ? auth.slice(7) : '';
  const session = sessionsByToken.get(token);
  if (!session) return null;
  if (Date.now() > session.expiresAt || Date.now() > session.hardExpiresAt) {
    sessionsByToken.delete(token);
    return null;
  }
  return findUserById(session.userId);
}

/** Server half of the request-signing scheme in api/client.ts. */
async function signatureValid(
  headers: Headers,
  method: string,
  path: string,
  bodyText: string,
): Promise<{ ok: true } | { ok: false; reason: string }> {
  const auth = headers.get('Authorization') ?? '';
  const session = sessionsByToken.get(auth.startsWith('Bearer ') ? auth.slice(7) : '');
  if (!session) return { ok: false, reason: 'no session' };

  const timestamp = Number(headers.get('X-SC-Timestamp'));
  const nonce = headers.get('X-SC-Nonce') ?? '';
  const signature = headers.get('X-SC-Signature') ?? '';

  if (!Number.isFinite(timestamp) || !nonce || !signature) {
    return { ok: false, reason: 'missing signature headers' };
  }
  if (Math.abs(Date.now() - timestamp) > CLOCK_SKEW_MS) {
    return { ok: false, reason: 'timestamp outside window' };
  }
  if (seenNonces.has(nonce)) return { ok: false, reason: 'nonce replay' };

  const expected = await hmacSha256Hex(
    session.signingSecret,
    canonicalRequest(method, path, timestamp, nonce, await sha256Hex(bodyText)),
  );
  if (expected !== signature) return { ok: false, reason: 'bad signature' };

  seenNonces.set(nonce, timestamp);
  // Nonces only need keeping for as long as a replayed timestamp would still
  // be accepted.
  for (const [key, ts] of seenNonces) {
    if (Date.now() - ts > CLOCK_SKEW_MS * 2) seenNonces.delete(key);
  }
  return { ok: true };
}

function rateLimited(key: string): number | null {
  const now = Date.now();
  const hits = (loginAttempts.get(key) ?? []).filter((t) => now - t < LOGIN_WINDOW_MS);
  loginAttempts.set(key, hits);
  if (hits.length >= LOGIN_MAX_ATTEMPTS) {
    return Math.ceil((LOGIN_WINDOW_MS - (now - hits[0])) / 1000);
  }
  return null;
}

function noteAttempt(key: string): void {
  const hits = loginAttempts.get(key) ?? [];
  hits.push(Date.now());
  loginAttempts.set(key, hits);
}

function issueSession(user: MockUser): {
  accessToken: string;
  signingSecret: string;
  session: Record<string, unknown>;
} {
  const accessToken = randomToken(32);
  const signingSecret = randomToken(32);
  const now = Date.now();
  const session: MockSession = {
    token: accessToken,
    signingSecret,
    userId: user.userId,
    expiresAt: now + ACCESS_TTL_MS,
    hardExpiresAt: now + SESSION_TTL_MS,
  };
  sessionsByToken.set(accessToken, session);

  const refresh = randomToken(32);
  refreshTokens.set(refresh, { userId: user.userId, used: false });
  setCookie('sc_refresh', refresh);

  return {
    accessToken,
    signingSecret,
    session: {
      userId: user.userId,
      email: user.email,
      role: user.role,
      expiresAt: session.expiresAt,
      hardExpiresAt: session.hardExpiresAt,
      mfaVerified: true,
    },
  };
}

/**
 * The real backend sets sc_refresh as HttpOnly, which a document.cookie write
 * cannot reproduce. The mock keeps it readable purely because it has no other
 * way to persist it; the client code never reads it, which is the point.
 */
function setCookie(name: string, value: string): void {
  document.cookie = `${name}=${encodeURIComponent(value)}; path=/; SameSite=Strict`;
}

/* ------------------------------------------------------------------ */
/* Seed data                                                           */
/* ------------------------------------------------------------------ */

const CATALOG = [
  {
    sku: 'SC-1001',
    name: 'Hardware security key (USB-C)',
    description: 'FIDO2 / WebAuthn authenticator with tamper-evident housing.',
    priceMinor: 129000,
    currency: 'EGP' as const,
    supplierNote: 'Ships in 2 days',
  },
  {
    sku: 'SC-1002',
    name: 'Privacy screen filter 14"',
    description: 'Reduces shoulder-surfing on laptops used in public spaces.',
    priceMinor: 48500,
    currency: 'EGP' as const,
    // Deliberately hostile value. It is served as-is so the stored-XSS test in
    // tests/xss.test.ts has something real to assert against, and so the demo
    // can show it rendering as text rather than executing.
    supplierNote: '<img src=x onerror="alert(document.cookie)">Best seller',
  },
  {
    sku: 'SC-1003',
    name: 'Encrypted USB drive 64GB',
    description: 'AES-256 hardware encryption with on-device keypad.',
    priceMinor: 215000,
    currency: 'EGP' as const,
  },
  {
    sku: 'SC-1004',
    name: 'RFID-blocking card sleeve (5 pack)',
    description: 'Blocks contactless reads of payment and ID cards.',
    priceMinor: 12000,
    currency: 'EGP' as const,
  },
];

async function seed(): Promise<void> {
  if (users.size > 0) return;

  for (const [email, role] of [
    ['customer@safecart.local', 'customer'],
    ['support@safecart.local', 'support'],
    ['admin@safecart.local', 'admin'],
  ] as const) {
    const salt = randomToken(16);
    users.set(email, {
      userId: randomToken(8),
      email,
      salt,
      passwordHash: await pbkdf2('correct-horse-battery-staple', salt),
      role,
      publicKeyJwk: null,
      totpSecret: DEMO_TOTP_SECRET,
    });
  }

  gatewayKeyPair = (await crypto.subtle.generateKey(
    {
      name: 'RSA-OAEP',
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: 'SHA-256',
    },
    true,
    ['encrypt', 'decrypt'],
  )) as CryptoKeyPair;

  csrfToken = randomToken(32);
  setCookie(CSRF_COOKIE, csrfToken);
}

/* ------------------------------------------------------------------ */
/* Router                                                              */
/* ------------------------------------------------------------------ */

async function route(path: string, method: string, headers: Headers, bodyText: string): Promise<Response> {
  await seed();
  const body = bodyText ? (JSON.parse(bodyText) as Record<string, unknown>) : {};

  // CSRF check runs before anything else for state-changing methods.
  if (['POST', 'PUT', 'PATCH', 'DELETE'].includes(method)) {
    if (headers.get(CSRF_HEADER) !== csrfToken) {
      record('anonymous', `${method} ${path}`, 'denied', 'CSRF token missing or wrong');
      return json({ error: 'csrf' }, 403);
    }
  }

  /* --- public endpoints ------------------------------------------- */

  if (path === '/catalog' && method === 'GET') {
    return json({ products: CATALOG });
  }

  if (path === '/auth/register' && method === 'POST') {
    const email = String(body.email ?? '').toLowerCase();
    const salt = randomToken(16);
    if (!users.has(email)) {
      users.set(email, {
        userId: randomToken(8),
        email,
        salt,
        passwordHash: await pbkdf2(String(body.password ?? ''), salt),
        role: 'customer',
        publicKeyJwk: (body.publicKeyJwk as JsonWebKey) ?? null,
        totpSecret: DEMO_TOTP_SECRET,
      });
    }
    // Same response whether or not the address was already registered, so the
    // endpoint cannot be used to enumerate accounts.
    record(email, 'register', 'allowed', 'registration accepted');
    return new Response(null, { status: 204 });
  }

  if (path === '/auth/login' && method === 'POST') {
    const email = String(body.email ?? '').toLowerCase();
    const wait = rateLimited(email);
    if (wait !== null) {
      record(email, 'login', 'denied', 'rate limit exceeded');
      return json({ error: 'rate_limited' }, 429, { 'Retry-After': String(wait) });
    }
    noteAttempt(email);

    const user = users.get(email);
    const hash = user ? await pbkdf2(String(body.password ?? ''), user.salt) : null;
    if (!user || hash !== user.passwordHash) {
      record(email, 'login', 'denied', 'invalid credentials');
      return json({ error: 'invalid_credentials' }, 401);
    }

    const challengeId = randomToken(16);
    challenges.set(challengeId, { userId: user.userId, expiresAt: Date.now() + 5 * 60 * 1000 });
    record(email, 'login', 'allowed', 'password accepted, second factor required');
    return json({ mfaRequired: true, challengeId });
  }

  if (path === '/auth/mfa/verify' && method === 'POST') {
    const challenge = challenges.get(String(body.challengeId ?? ''));
    if (!challenge || challenge.expiresAt < Date.now()) {
      return json({ error: 'invalid_challenge' }, 401);
    }
    const user = findUserById(challenge.userId);
    if (!user || !(await verifyTotp(user.totpSecret, String(body.code ?? '')))) {
      record(user?.email ?? 'unknown', 'mfa', 'denied', 'wrong or expired code');
      return json({ error: 'invalid_code' }, 401);
    }
    // One challenge, one session — the id cannot be spent twice.
    challenges.delete(String(body.challengeId));
    record(user.email, 'mfa', 'allowed', 'second factor verified');
    return json(issueSession(user));
  }

  if (path === '/auth/refresh' && method === 'POST') {
    const cookie = /sc_refresh=([^;]+)/.exec(document.cookie);
    const token = cookie ? decodeURIComponent(cookie[1]) : '';
    const entry = refreshTokens.get(token);
    if (!entry) return json({ error: 'invalid_refresh' }, 401);

    if (entry.used) {
      // Reuse of a rotated token means either a replay or a stolen cookie.
      // Everything for that user is revoked rather than just refusing.
      for (const [t, s] of sessionsByToken) if (s.userId === entry.userId) sessionsByToken.delete(t);
      for (const [t, r] of refreshTokens) if (r.userId === entry.userId) refreshTokens.delete(t);
      record('unknown', 'refresh', 'denied', 'refresh token reuse — all sessions revoked');
      return json({ error: 'token_reuse' }, 401);
    }

    entry.used = true;
    const user = findUserById(entry.userId);
    if (!user) return json({ error: 'invalid_refresh' }, 401);
    return json(issueSession(user));
  }

  /* --- authenticated endpoints ------------------------------------ */

  const user = currentUser(headers);
  if (!user) return json({ error: 'unauthenticated' }, 401);

  const signature = await signatureValid(headers, method, path, bodyText);
  if (!signature.ok) {
    record(user.email, `${method} ${path}`, 'denied', signature.reason);
    return json({ error: 'bad_signature' }, 401);
  }

  if (path === '/auth/device-key' && method === 'POST') {
    const jwk = body.publicKeyJwk as JsonWebKey | undefined;
    // Only an EC P-256 public key is accepted, and only after the second
    // factor — enrolment inherits the strength of the login it happened under.
    if (!jwk || jwk.kty !== 'EC' || jwk.crv !== 'P-256' || !jwk.x || !jwk.y || jwk.d) {
      record(user.email, 'device-key', 'denied', 'malformed or non-public key offered');
      return json({ error: 'invalid_key' }, 400);
    }
    user.publicKeyJwk = jwk;
    record(user.email, 'device-key', 'allowed', 'signing key enrolled for this browser');
    return new Response(null, { status: 204 });
  }

  if (path === '/auth/logout' && method === 'POST') {
    for (const [t, s] of sessionsByToken) if (s.userId === user.userId) sessionsByToken.delete(t);
    record(user.email, 'logout', 'allowed', 'session ended');
    return new Response(null, { status: 204 });
  }

  if (path === '/payments/gateway-key' && method === 'GET') {
    const spki = await crypto.subtle.exportKey('spki', gatewayKeyPair!.publicKey);
    return json({
      keyId: 'gw-2026-01',
      spki: toBase64(spki),
      expiresAt: new Date(Date.now() + 30 * 86400_000).toISOString(),
    });
  }

  if (path === '/orders' && method === 'POST') {
    const payload = body as unknown as DualSignedPayment;

    if (!user.publicKeyJwk) {
      return json({ error: 'no_registered_key' }, 409);
    }
    const verified = await verifyAsMerchant(payload, await importPublicJwk(user.publicKeyJwk));
    if (!verified) {
      record(user.email, 'order:create', 'denied', 'dual signature did not verify');
      return json({ error: 'signature_mismatch' }, 400);
    }

    // Merchant side: decrypt nothing. Only the gateway opens PI, and it checks
    // that the OI digest sealed inside matches the one the merchant published.
    const opened = await openAtGateway(payload);
    if (!opened) {
      record(user.email, 'order:create', 'denied', 'gateway rejected payment envelope');
      return json({ error: 'payment_declined' }, 400);
    }

    const order: OrderRecord = {
      orderId: randomToken(8),
      ownerId: user.userId,
      status: 'authorised',
      totalMinor: payload.orderInfo.totalMinor,
      currency: payload.orderInfo.currency,
      placedAt: new Date().toISOString(),
      cardLast4: opened.last4,
    };
    orders.unshift(order);
    record(user.email, 'order:create', 'allowed', `order ${order.orderId} authorised`);
    return json(order);
  }

  if (path === '/orders' && method === 'GET') {
    const visible =
      user.role === 'customer' ? orders.filter((o) => o.ownerId === user.userId) : orders;
    return json({ orders: visible });
  }

  if (path === '/admin/audit' && method === 'GET') {
    if (user.role !== 'admin') {
      record(user.email, 'audit:view', 'denied', 'role does not carry audit:view');
      return json({ error: 'forbidden' }, 403);
    }
    return json({ events: auditLog });
  }

  return json({ error: 'not_found' }, 404);
}

/** Stands in for the payment gateway: opens PI and cross-checks the OI digest. */
async function openAtGateway(payload: DualSignedPayment): Promise<{ last4: string } | null> {
  try {
    const { encryptedKey, iv, ciphertext } = payload.sealedPaymentInfo;
    const rawKey = await crypto.subtle.decrypt(
      { name: 'RSA-OAEP' },
      gatewayKeyPair!.privateKey,
      base64ToBytes(encryptedKey) as BufferSource,
    );
    const contentKey = await crypto.subtle.importKey('raw', rawKey, 'AES-GCM', false, ['decrypt']);
    const plaintext = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: base64ToBytes(iv) as BufferSource },
      contentKey,
      base64ToBytes(ciphertext) as BufferSource,
    );
    const pi = JSON.parse(new TextDecoder().decode(plaintext)) as {
      pan: string;
      oiDigest: string;
      amountMinor: number;
    };

    // The gateway's half of the dual signature check: the basket the merchant
    // is claiming must be the one the customer signed against this card.
    if (pi.oiDigest !== payload.oiDigest) return null;
    if (pi.amountMinor !== payload.orderInfo.totalMinor) return null;

    return { last4: pi.pan.slice(-4) };
  } catch {
    return null;
  }
}

function base64ToBytes(value: string): Uint8Array {
  const binary = atob(value);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
  return out;
}

/* ------------------------------------------------------------------ */
/* Installation                                                        */
/* ------------------------------------------------------------------ */

export function installMockBackend(apiBase: string): void {
  const realFetch = globalThis.fetch.bind(globalThis);

  globalThis.fetch = async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
    if (!url.startsWith(apiBase)) return realFetch(input as RequestInfo, init);

    const path = url.slice(apiBase.length).split('?')[0];
    const method = (init?.method ?? 'GET').toUpperCase();
    const headers = new Headers(init?.headers as HeadersInit);
    const bodyText = typeof init?.body === 'string' ? init.body : '';

    try {
      return await route(path, method, headers, bodyText);
    } catch (error) {
      // A crash in the mock should look like a 500, not like a network error,
      // so the client's error handling is exercised the same way.
      return json({ error: 'mock_failure', detail: String(error) }, 500);
    }
  };
}

/** Used by the dev panel to display a working code during the demo. */
export function currentDemoCode(): Promise<string> {
  return generateTotp(DEMO_TOTP_SECRET);
}
