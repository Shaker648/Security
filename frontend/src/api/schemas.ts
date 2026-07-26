/**
 * Response schemas. Every endpoint the UI calls has one — see the note in
 * security/validate.ts about why responses are validated and not just inputs.
 */

import { array, boolean, literalUnion, number, object, optional, string } from '../security/validate';
import { ROLES } from '../security/rbac';

/** Opaque server identifiers: no path characters, no markup, bounded length. */
const id = string({ min: 1, max: 64, pattern: /^[A-Za-z0-9_-]+$/, patternMessage: 'invalid id' });

const isoTimestamp = string({
  min: 20,
  max: 30,
  pattern: /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,3})?Z$/,
  patternMessage: 'invalid timestamp',
});

export const sessionSchema = object({
  userId: id,
  email: string({ max: 254 }),
  role: literalUnion(ROLES),
  expiresAt: number({ integer: true, min: 0 }),
  hardExpiresAt: number({ integer: true, min: 0 }),
  mfaVerified: boolean(),
});

export const loginResultSchema = object({
  /** When true the caller must complete step-up before a session is issued. */
  mfaRequired: boolean(),
  challengeId: optional(id),
  accessToken: optional(string({ max: 4096 })),
  signingSecret: optional(string({ max: 256 })),
  session: optional(sessionSchema),
});

export const authenticatedSessionSchema = object({
  accessToken: string({ min: 10, max: 4096 }),
  signingSecret: string({ min: 32, max: 256 }),
  session: sessionSchema,
});

export const productSchema = object({
  sku: id,
  name: string({ max: 120 }),
  description: string({ max: 400 }),
  priceMinor: number({ integer: true, min: 0, max: 100_000_000 }),
  currency: literalUnion(['EGP', 'USD', 'EUR'] as const),
  /** Free-text supplier note. Rendered through the sanitiser — the catalog is
   *  supplier-editable, so it is the most likely stored-XSS vector we have. */
  supplierNote: optional(string({ max: 200 })),
});

export const catalogSchema = object({
  products: array(productSchema, { max: 200 }),
});

export const gatewayKeySchema = object({
  keyId: id,
  /** Base64 SPKI RSA-2048 public key. */
  spki: string({ min: 100, max: 2000, pattern: /^[A-Za-z0-9+/=]+$/, patternMessage: 'invalid key' }),
  expiresAt: isoTimestamp,
});

export const orderSchema = object({
  orderId: id,
  ownerId: id,
  status: literalUnion(['pending', 'authorised', 'declined', 'refunded'] as const),
  totalMinor: number({ integer: true, min: 0 }),
  currency: literalUnion(['EGP', 'USD', 'EUR'] as const),
  placedAt: isoTimestamp,
  /** Last four digits only. The full PAN is never returned to any client. */
  cardLast4: string({ min: 4, max: 4, pattern: /^[0-9]{4}$/, patternMessage: 'invalid' }),
});

export const orderListSchema = object({
  orders: array(orderSchema, { max: 100 }),
});

export const auditEventSchema = object({
  eventId: id,
  at: isoTimestamp,
  actor: string({ max: 254 }),
  action: string({ max: 60 }),
  outcome: literalUnion(['allowed', 'denied'] as const),
  detail: string({ max: 300 }),
});

export const auditLogSchema = object({
  events: array(auditEventSchema, { max: 200 }),
});

export type Product = ReturnType<typeof productSchema>;
export type Order = ReturnType<typeof orderSchema>;
export type AuditEvent = ReturnType<typeof auditEventSchema>;
export type GatewayKey = ReturnType<typeof gatewayKeySchema>;
