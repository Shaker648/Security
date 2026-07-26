/**
 * Typed wrappers over the endpoints in docs/api-contract.md. Components import
 * from here rather than calling request() with a raw path, so a route change
 * is a one-line edit and every call site gets the right response schema.
 */

import { request } from './client';
import {
  airlineKeySchema,
  auditLogSchema,
  authenticatedSessionSchema,
  boardingPassSchema,
  bookingListSchema,
  bookingSchema,
  gatewayKeySchema,
  loginResultSchema,
  scheduleSchema,
} from './schemas';
import { clearSession, setSession } from '../security/tokenStore';
import type { DualSignedPayment } from '../security/payment';

export async function register(input: {
  email: string;
  password: string;
  publicKeyJwk: JsonWebKey;
}): Promise<void> {
  await request('/auth/register', {
    method: 'POST',
    body: input,
    authenticated: false,
  });
}

export async function login(email: string, password: string) {
  return request('/auth/login', {
    method: 'POST',
    body: { email, password },
    schema: loginResultSchema,
    authenticated: false,
  });
}

/**
 * Second factor. The challenge id ties the code to the password step, so a
 * valid TOTP alone is not enough to get a session.
 */
export async function verifyMfa(challengeId: string, code: string) {
  const result = await request('/auth/mfa/verify', {
    method: 'POST',
    body: { challengeId, code },
    schema: authenticatedSessionSchema,
    authenticated: false,
  });
  setSession(result.accessToken, result.signingSecret, result.session);
  return result.session;
}

/**
 * Enrols this browser's signing public key against the authenticated session.
 *
 * The key pair is created at registration, but a passenger signing in from a
 * second browser has no key there — the private half never leaves the machine
 * that made it. Rather than block booking, the client generates a fresh pair
 * after the second factor succeeds and registers the public half. Enrolment is
 * therefore gated on a completed MFA login, which is what the key ends up
 * attesting to.
 */
export async function registerDeviceKey(publicKeyJwk: JsonWebKey): Promise<void> {
  await request('/auth/device-key', { method: 'POST', body: { publicKeyJwk } });
}

export async function logout(): Promise<void> {
  try {
    // Best effort: the server revokes the refresh token and clears the
    // cookies. Even if it fails we still drop everything held locally.
    await request('/auth/logout', { method: 'POST' });
  } finally {
    clearSession();
  }
}

export async function searchFlights(params: { origin?: string; destination?: string } = {}) {
  const query = new URLSearchParams();
  if (params.origin) query.set('origin', params.origin);
  if (params.destination) query.set('destination', params.destination);
  const suffix = query.toString() ? `?${query}` : '';

  const { flights } = await request(`/flights${suffix}`, {
    schema: scheduleSchema,
    authenticated: false,
  });
  return flights;
}

export async function fetchGatewayKey() {
  return request('/payments/gateway-key', { schema: gatewayKeySchema });
}

/** The airline's boarding-pass verification key. Public by design. */
export async function fetchAirlineKey() {
  return request('/airline/signing-key', { schema: airlineKeySchema, authenticated: false });
}

export async function createBooking(payload: DualSignedPayment) {
  return request('/bookings', { method: 'POST', body: payload, schema: bookingSchema });
}

export async function fetchBookings() {
  const { bookings } = await request('/bookings', { schema: bookingListSchema });
  return bookings;
}

/**
 * Check-in. The passport number goes over TLS to the airline and is not kept
 * client-side after this call returns — see docs/frontend-security-design.md,
 * section 6, on why it is not put through the payment envelope instead.
 */
export async function checkIn(pnr: string, input: { passportNumber: string; nationality: string }) {
  return request(`/bookings/${encodeURIComponent(pnr)}/checkin`, {
    method: 'POST',
    body: input,
    schema: boardingPassSchema,
  });
}

export async function fetchBoardingPass(pnr: string) {
  return request(`/bookings/${encodeURIComponent(pnr)}/boarding-pass`, {
    schema: boardingPassSchema,
  });
}

/** Gate action: record that a verified pass was accepted at the door. */
export async function markBoarded(pnr: string) {
  return request(`/bookings/${encodeURIComponent(pnr)}/board`, {
    method: 'POST',
    schema: bookingSchema,
  });
}

export async function cancelBooking(pnr: string) {
  return request(`/bookings/${encodeURIComponent(pnr)}/cancel`, {
    method: 'POST',
    schema: bookingSchema,
  });
}

export async function fetchAuditLog() {
  const { events } = await request('/admin/audit', { schema: auditLogSchema });
  return events;
}
