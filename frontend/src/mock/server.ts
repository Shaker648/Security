/**
 * In-browser stand-in for the airline backend, the payment gateway, and the
 * boarding-pass signing service.
 *
 * The three roles are being built in parallel, so the frontend cannot wait for
 * a running server to be demonstrable. This module installs a fetch
 * interceptor that implements docs/api-contract.md exactly — including the
 * server-side halves of the controls the client depends on:
 *
 *   - the CSRF token check
 *   - HMAC signature verification with nonce replay rejection
 *   - login rate limiting with Retry-After
 *   - the airline-side dual-signature verification
 *   - refresh-token rotation, and session kill on reuse of a spent token
 *   - the permission check on every authorised endpoint
 *   - ECDSA signing of boarding passes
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
import { hmacSha256Hex, randomToken, sha256Hex, signMessage } from '../security/crypto';
import { toBase64, utf8ToBytes } from '../security/encoding';
import { CSRF_COOKIE, CSRF_HEADER } from '../security/csrf';
import { importPublicJwk } from '../security/crypto';
import { verifyAsAirline, type DualSignedPayment } from '../security/payment';
import { boardingPassPayload, type UnsignedBoardingPass } from '../security/boardingPass';
import { can, canCheckIn, canOpenBooking, type Permission, type Role } from '../security/rbac';
import { generateTotp, verifyTotp } from './totp';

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

interface BookingRecord {
  pnr: string;
  ownerId: string;
  flightNo: string;
  origin: string;
  destination: string;
  departsAt: string;
  passengerName: string;
  status: 'confirmed' | 'checked_in' | 'boarded' | 'cancelled';
  seat?: string;
  totalMinor: number;
  currency: 'EGP' | 'USD' | 'EUR';
  bookedAt: string;
  cardLast4: string;
  passportLast3?: string;
}

interface AuditRecord {
  eventId: string;
  at: string;
  actor: string;
  action: string;
  outcome: 'allowed' | 'denied';
  detail: string;
}

/** Keyed by e-mail. Use findUserById when you have a userId instead. */
const users = new Map<string, MockUser>();
const sessionsByToken = new Map<string, MockSession>();
const refreshTokens = new Map<string, { userId: string; used: boolean }>();
const challenges = new Map<string, { userId: string; expiresAt: number }>();
const seenNonces = new Map<string, number>();
const loginAttempts = new Map<string, number[]>();
const bookings: BookingRecord[] = [];
const boardingPasses = new Map<string, UnsignedBoardingPass & { signature: string }>();
const auditLog: AuditRecord[] = [];

let gatewayKeyPair: CryptoKeyPair | null = null;
let airlineKeyPair: CryptoKeyPair | null = null;
let csrfToken = '';
let checkInSequence = 0;

const GATEWAY_KEY_ID = 'gw-2026-01';
const AIRLINE_KEY_ID = 'sg-bp-2026-01';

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

/**
 * The server-side permission check.
 *
 * It deliberately shares the grant table with the client rather than keeping a
 * second copy: two tables drift, and a drifted authorisation table is worse
 * than one table in the wrong place. In the real system the table lives on the
 * server and the client mirrors it — see docs/api-contract.md, section 6, which
 * is the version the backend role implements against.
 */
function denyUnless(user: MockUser, permission: Permission, action: string): Response | null {
  if (can(user.role, permission)) return null;
  record(user.email, action, 'denied', `role ${user.role} does not carry ${permission}`);
  return json({ error: 'forbidden' }, 403);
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

  const timestamp = Number(headers.get('X-SG-Timestamp'));
  const nonce = headers.get('X-SG-Nonce') ?? '';
  const signature = headers.get('X-SG-Signature') ?? '';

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
  setCookie('sg_refresh', refresh);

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
 * The real backend sets sg_refresh as HttpOnly, which a document.cookie write
 * cannot reproduce. The mock keeps it readable purely because it has no other
 * way to persist it; the client code never reads it, which is the point.
 */
function setCookie(name: string, value: string): void {
  document.cookie = `${name}=${encodeURIComponent(value)}; path=/; SameSite=Strict`;
}

const PNR_ALPHABET = 'ABCDEFGHIJKLMNPQRSTUVWXYZ23456789';

/** Six characters, with the visually confusable ones left out. */
function newPnr(): string {
  let out = '';
  for (const byte of crypto.getRandomValues(new Uint8Array(6))) {
    out += PNR_ALPHABET[byte % PNR_ALPHABET.length];
  }
  return bookings.some((b) => b.pnr === out) ? newPnr() : out;
}

function assignSeat(sequence: number): string {
  const row = 1 + Math.floor((sequence - 1) / 6);
  return `${row}${'ABCDEF'[(sequence - 1) % 6]}`;
}

/** Deterministic so a flight always shows the same gate across a demo. */
function gateFor(flightNo: string): string {
  let hash = 0;
  for (const ch of flightNo) hash = (hash * 31 + ch.charCodeAt(0)) % 997;
  return `${'ABCD'[hash % 4]}${(hash % 12) + 1}`;
}

/** Timestamps must match the schema's millisecond format exactly. */
function isoAt(ms: number): string {
  return new Date(ms).toISOString().replace(/\.\d{3}Z$/, '.000Z');
}

/* ------------------------------------------------------------------ */
/* Seed data                                                           */
/* ------------------------------------------------------------------ */

/** Departures relative to now, so the demo never shows a schedule in the past. */
function inHours(hours: number): string {
  return isoAt(Date.now() + hours * 3600_000);
}

const FLIGHTS = [
  {
    flightNo: 'SG204',
    origin: 'CAI',
    destination: 'DXB',
    departsAt: inHours(6),
    arrivesAt: inHours(9.5),
    aircraft: 'Airbus A320neo',
    fareMinor: 742000,
    currency: 'EGP' as const,
    seatsAvailable: 42,
    operatorNote: 'Gate closes 20 minutes before departure',
  },
  {
    flightNo: 'SG311',
    origin: 'CAI',
    destination: 'LHR',
    departsAt: inHours(11),
    arrivesAt: inHours(16),
    aircraft: 'Boeing 787-9',
    fareMinor: 1435000,
    currency: 'EGP' as const,
    seatsAvailable: 18,
    // Deliberately hostile value. It is served as-is so the stored-XSS test in
    // tests/xss.test.tsx has something real to assert against, and so the demo
    // can show it rendering as text rather than executing.
    operatorNote: '<img src=x onerror="alert(document.cookie)">Extra legroom available',
  },
  {
    flightNo: 'SG118',
    origin: 'HRG',
    destination: 'CAI',
    departsAt: inHours(3),
    arrivesAt: inHours(4.25),
    aircraft: 'Embraer E195',
    fareMinor: 218000,
    currency: 'EGP' as const,
    seatsAvailable: 63,
  },
  {
    flightNo: 'SG907',
    origin: 'DXB',
    destination: 'CAI',
    departsAt: inHours(20),
    arrivesAt: inHours(23.5),
    aircraft: 'Airbus A321',
    fareMinor: 688000,
    currency: 'EGP' as const,
    seatsAvailable: 7,
  },
  {
    flightNo: 'SG455',
    origin: 'CAI',
    destination: 'JED',
    departsAt: inHours(30),
    arrivesAt: inHours(32),
    aircraft: 'Airbus A320',
    fareMinor: 395000,
    currency: 'EGP' as const,
    seatsAvailable: 0,
  },
];

async function seed(): Promise<void> {
  if (users.size > 0) return;

  for (const [email, role] of [
    ['passenger@skygate.local', 'passenger'],
    ['checkin@skygate.local', 'checkin_agent'],
    ['gate@skygate.local', 'gate_agent'],
    ['security@skygate.local', 'security_officer'],
    ['admin@skygate.local', 'admin'],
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

  // The boarding-pass signing key. Only the public half is ever served.
  airlineKeyPair = (await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, [
    'sign',
    'verify',
  ])) as CryptoKeyPair;

  csrfToken = randomToken(32);
  setCookie(CSRF_COOKIE, csrfToken);
}

/* ------------------------------------------------------------------ */
/* Router                                                              */
/* ------------------------------------------------------------------ */

/** Matches `/bookings/:pnr/checkin` style paths without pulling in a router. */
function match(path: string, template: string): string | null {
  const pathParts = path.split('/');
  const templateParts = template.split('/');
  if (pathParts.length !== templateParts.length) return null;

  let param: string | null = null;
  for (let i = 0; i < templateParts.length; i++) {
    if (templateParts[i] === ':pnr') {
      param = decodeURIComponent(pathParts[i]);
      // The parameter is validated here rather than at the point of use: a
      // lookup key that reached a store un-checked is how path traversal and
      // injection bugs start, even when the store is a Map.
      if (!/^[A-Z0-9]{6}$/.test(param)) return null;
    } else if (templateParts[i] !== pathParts[i]) {
      return null;
    }
  }
  return param;
}

async function route(
  path: string,
  search: string,
  method: string,
  headers: Headers,
  bodyText: string,
): Promise<Response> {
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

  if (path === '/flights' && method === 'GET') {
    const params = new URLSearchParams(search);
    const origin = params.get('origin');
    const destination = params.get('destination');
    const flights = FLIGHTS.filter(
      (f) => (!origin || f.origin === origin) && (!destination || f.destination === destination),
    );
    return json({ flights });
  }

  if (path === '/airline/signing-key' && method === 'GET') {
    const spki = await crypto.subtle.exportKey('spki', airlineKeyPair!.publicKey);
    return json({
      keyId: AIRLINE_KEY_ID,
      spki: toBase64(spki),
      expiresAt: isoAt(Date.now() + 90 * 86400_000),
    });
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
        // Self-registration only ever produces a passenger. A staff role is
        // assigned out of band — an endpoint that could mint a gate agent from
        // an anonymous request is the whole privilege-escalation story in one
        // line.
        role: 'passenger',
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
    const cookie = /sg_refresh=([^;]+)/.exec(document.cookie);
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
      keyId: GATEWAY_KEY_ID,
      spki: toBase64(spki),
      expiresAt: isoAt(Date.now() + 30 * 86400_000),
    });
  }

  /* --- bookings ---------------------------------------------------- */

  if (path === '/bookings' && method === 'POST') {
    const denied = denyUnless(user, 'booking:create', 'booking:create');
    if (denied) return denied;

    const payload = body as unknown as DualSignedPayment;

    if (!user.publicKeyJwk) {
      return json({ error: 'no_registered_key' }, 409);
    }
    const verified = await verifyAsAirline(payload, await importPublicJwk(user.publicKeyJwk));
    if (!verified) {
      record(user.email, 'booking:create', 'denied', 'dual signature did not verify');
      return json({ error: 'signature_mismatch' }, 400);
    }

    const legs = payload.orderInfo?.itinerary ?? [];
    const leg = legs[0];
    if (!leg) return json({ error: 'empty_itinerary' }, 400);

    // The authoritative total is recomputed from the published fares, never
    // taken from the client. A tampered total is refused rather than charged.
    const known = FLIGHTS.filter((f) => legs.some((l) => l.flightNo === f.flightNo));
    if (known.length !== legs.length) {
      record(user.email, 'booking:create', 'denied', 'itinerary contains an unknown flight');
      return json({ error: 'unknown_flight' }, 400);
    }
    const expectedTotal =
      known.reduce((sum, f) => sum + f.fareMinor, 0) * payload.orderInfo.passengers;
    if (expectedTotal !== payload.orderInfo.totalMinor) {
      record(user.email, 'booking:create', 'denied', 'client total did not match published fares');
      return json({ error: 'total_mismatch' }, 400);
    }

    // Airline side: decrypt nothing. Only the gateway opens PI, and it checks
    // that the OI digest sealed inside matches the one the airline published.
    const opened = await openAtGateway(payload);
    if (!opened) {
      record(user.email, 'booking:create', 'denied', 'gateway rejected payment envelope');
      return json({ error: 'payment_declined' }, 400);
    }

    const booking: BookingRecord = {
      pnr: newPnr(),
      ownerId: user.userId,
      flightNo: leg.flightNo,
      origin: leg.origin,
      destination: leg.destination,
      departsAt: leg.departsAt,
      passengerName: payload.orderInfo.passengerName,
      status: 'confirmed',
      totalMinor: payload.orderInfo.totalMinor,
      currency: payload.orderInfo.currency,
      bookedAt: isoAt(Date.now()),
      cardLast4: opened.last4,
    };
    bookings.unshift(booking);
    record(user.email, 'booking:create', 'allowed', `booking ${booking.pnr} confirmed`);
    return json(booking);
  }

  if (path === '/bookings' && method === 'GET') {
    const visible = bookings.filter((b) => canOpenBooking(user.role, user.userId, b.ownerId));
    return json({ bookings: visible });
  }

  const checkInPnr = match(path, '/bookings/:pnr/checkin');
  if (checkInPnr && method === 'POST') {
    const booking = bookings.find((b) => b.pnr === checkInPnr);
    if (!booking) return json({ error: 'not_found' }, 404);

    if (!canCheckIn(user.role, user.userId, booking.ownerId)) {
      record(user.email, 'checkin', 'denied', `not permitted to check in ${checkInPnr}`);
      return json({ error: 'forbidden' }, 403);
    }
    if (booking.status !== 'confirmed') {
      return json({ error: 'wrong_status' }, 409);
    }

    const passportNumber = String(body.passportNumber ?? '');
    if (!/^[A-Z0-9]{6,9}$/.test(passportNumber)) {
      record(user.email, 'checkin', 'denied', `malformed travel document for ${checkInPnr}`);
      return json({ error: 'invalid_passport' }, 400);
    }

    checkInSequence += 1;
    booking.status = 'checked_in';
    booking.seat = assignSeat(checkInSequence);
    // Only the tail of the document number is retained against the booking.
    booking.passportLast3 = passportNumber.slice(-3);

    const unsigned: UnsignedBoardingPass = {
      pnr: booking.pnr,
      flightNo: booking.flightNo,
      passengerName: booking.passengerName,
      origin: booking.origin,
      destination: booking.destination,
      seat: booking.seat,
      gate: gateFor(booking.flightNo),
      boardingTime: isoAt(Date.parse(booking.departsAt) - 40 * 60_000),
      sequence: checkInSequence,
      issuedAt: isoAt(Date.now()),
      keyId: AIRLINE_KEY_ID,
    };
    const pass = {
      ...unsigned,
      signature: await signMessage(airlineKeyPair!.privateKey, boardingPassPayload(unsigned)),
    };
    boardingPasses.set(booking.pnr, pass);

    record(user.email, 'checkin', 'allowed', `${booking.pnr} checked in, seat ${booking.seat}`);
    return json(pass);
  }

  const passPnr = match(path, '/bookings/:pnr/boarding-pass');
  if (passPnr && method === 'GET') {
    const booking = bookings.find((b) => b.pnr === passPnr);
    if (!booking) return json({ error: 'not_found' }, 404);
    if (!canOpenBooking(user.role, user.userId, booking.ownerId)) {
      record(user.email, 'boarding-pass', 'denied', `not permitted to read ${passPnr}`);
      return json({ error: 'forbidden' }, 403);
    }
    const pass = boardingPasses.get(passPnr);
    if (!pass) return json({ error: 'not_checked_in' }, 404);
    return json(pass);
  }

  const boardPnr = match(path, '/bookings/:pnr/board');
  if (boardPnr && method === 'POST') {
    const denied = denyUnless(user, 'boarding:board', 'boarding:board');
    if (denied) return denied;

    const booking = bookings.find((b) => b.pnr === boardPnr);
    if (!booking) return json({ error: 'not_found' }, 404);
    if (booking.status !== 'checked_in') {
      record(user.email, 'boarding:board', 'denied', `${boardPnr} is ${booking.status}`);
      return json({ error: 'wrong_status' }, 409);
    }
    booking.status = 'boarded';
    record(user.email, 'boarding:board', 'allowed', `${boardPnr} boarded`);
    return json(booking);
  }

  const cancelPnr = match(path, '/bookings/:pnr/cancel');
  if (cancelPnr && method === 'POST') {
    const denied = denyUnless(user, 'booking:cancel', 'booking:cancel');
    if (denied) return denied;

    const booking = bookings.find((b) => b.pnr === cancelPnr);
    if (!booking) return json({ error: 'not_found' }, 404);
    booking.status = 'cancelled';
    boardingPasses.delete(cancelPnr);
    record(user.email, 'booking:cancel', 'allowed', `${cancelPnr} cancelled`);
    return json(booking);
  }

  if (path === '/admin/audit' && method === 'GET') {
    const denied = denyUnless(user, 'audit:view', 'audit:view');
    if (denied) return denied;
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

    // The gateway's half of the dual signature check: the itinerary the airline
    // is claiming must be the one the passenger signed against this card.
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

    const [path, search = ''] = url.slice(apiBase.length).split('?');
    const method = (init?.method ?? 'GET').toUpperCase();
    const headers = new Headers(init?.headers as HeadersInit);
    const bodyText = typeof init?.body === 'string' ? init.body : '';

    try {
      return await route(path, search, method, headers, bodyText);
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
