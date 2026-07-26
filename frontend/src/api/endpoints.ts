/**
 * Typed wrappers over the endpoints in docs/api-contract.md. Components import
 * from here rather than calling request() with a raw path, so a route change
 * is a one-line edit and every call site gets the right response schema.
 */

import { request } from './client';
import {
  auditLogSchema,
  authenticatedSessionSchema,
  catalogSchema,
  gatewayKeySchema,
  loginResultSchema,
  orderListSchema,
  orderSchema,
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
 * The key pair is created at registration, but a user signing in from a second
 * browser has no key there — the private half never leaves the machine that
 * made it. Rather than block checkout, the client generates a fresh pair after
 * the second factor succeeds and registers the public half. Enrolment is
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

export async function fetchCatalog() {
  const { products } = await request('/catalog', {
    schema: catalogSchema,
    authenticated: false,
  });
  return products;
}

export async function fetchGatewayKey() {
  return request('/payments/gateway-key', { schema: gatewayKeySchema });
}

export async function placeOrder(payload: DualSignedPayment) {
  return request('/orders', { method: 'POST', body: payload, schema: orderSchema });
}

export async function fetchOrders() {
  const { orders } = await request('/orders', { schema: orderListSchema });
  return orders;
}

export async function fetchAuditLog() {
  const { events } = await request('/admin/audit', { schema: auditLogSchema });
  return events;
}
