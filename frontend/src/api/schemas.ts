/**
 * Response schemas. Every endpoint the UI calls has one — see the note in
 * security/validate.ts about why responses are validated and not just inputs.
 */

import { array, boolean, literalUnion, number, object, optional, string } from '../security/validate';
import { ROLES } from '../security/rbac';

/** Opaque server identifiers: no path characters, no markup, bounded length. */
const id = string({ min: 1, max: 64, pattern: /^[A-Za-z0-9_-]+$/, patternMessage: 'invalid id' });

/** IATA record locator: six upper-case letters and digits. */
const pnr = string({
  min: 6,
  max: 6,
  pattern: /^[A-Z0-9]{6}$/,
  patternMessage: 'invalid booking reference',
});

/** IATA airport code. */
const airportCode = string({
  min: 3,
  max: 3,
  pattern: /^[A-Z]{3}$/,
  patternMessage: 'invalid airport code',
});

const flightNumber = string({
  min: 3,
  max: 7,
  pattern: /^[A-Z]{2}[0-9]{1,4}$/,
  patternMessage: 'invalid flight number',
});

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

export const flightSchema = object({
  flightNo: flightNumber,
  origin: airportCode,
  destination: airportCode,
  departsAt: isoTimestamp,
  arrivesAt: isoTimestamp,
  aircraft: string({ max: 40 }),
  fareMinor: number({ integer: true, min: 0, max: 100_000_000 }),
  currency: literalUnion(['EGP', 'USD', 'EUR'] as const),
  seatsAvailable: number({ integer: true, min: 0, max: 900 }),
  /** Free-text operational note. Rendered through the sanitiser — the schedule
   *  is airline-editable, so it is the most likely stored-XSS vector we have. */
  operatorNote: optional(string({ max: 200 })),
});

export const scheduleSchema = object({
  flights: array(flightSchema, { max: 200 }),
});

export const gatewayKeySchema = object({
  keyId: id,
  /** Base64 SPKI RSA-2048 public key. */
  spki: string({ min: 100, max: 2000, pattern: /^[A-Za-z0-9+/=]+$/, patternMessage: 'invalid key' }),
  expiresAt: isoTimestamp,
});

/**
 * The airline's boarding-pass signing key. Unlike the gateway key this one is
 * for *verification* — the client checks a signature the server produced,
 * rather than producing one the server checks.
 */
export const airlineKeySchema = object({
  keyId: id,
  /** Base64 SPKI ECDSA P-256 public key. */
  spki: string({ min: 40, max: 1000, pattern: /^[A-Za-z0-9+/=]+$/, patternMessage: 'invalid key' }),
  expiresAt: isoTimestamp,
});

export const bookingSchema = object({
  pnr,
  ownerId: id,
  flightNo: flightNumber,
  origin: airportCode,
  destination: airportCode,
  departsAt: isoTimestamp,
  passengerName: string({ max: 120 }),
  status: literalUnion(['confirmed', 'checked_in', 'boarded', 'cancelled'] as const),
  seat: optional(string({ max: 4, pattern: /^[0-9]{1,3}[A-K]$/, patternMessage: 'invalid seat' })),
  totalMinor: number({ integer: true, min: 0 }),
  currency: literalUnion(['EGP', 'USD', 'EUR'] as const),
  bookedAt: isoTimestamp,
  /** Last four digits only. The full PAN is never returned to any client. */
  cardLast4: string({ min: 4, max: 4, pattern: /^[0-9]{4}$/, patternMessage: 'invalid' }),
  /** Last three characters only, and only once check-in has captured one. */
  passportLast3: optional(string({ min: 3, max: 3 })),
});

export const bookingListSchema = object({
  bookings: array(bookingSchema, { max: 100 }),
});

/**
 * A boarding pass is the one object in this system that travels *out* of the
 * browser and is presented back at a gate, possibly offline. Everything a gate
 * needs to trust it has to be inside the structure, which is why the signature
 * covers every field below except itself.
 */
export const boardingPassSchema = object({
  pnr,
  flightNo: flightNumber,
  passengerName: string({ max: 120 }),
  origin: airportCode,
  destination: airportCode,
  seat: string({ max: 4, pattern: /^[0-9]{1,3}[A-K]$/, patternMessage: 'invalid seat' }),
  gate: string({ max: 4, pattern: /^[A-Z][0-9]{1,2}$/, patternMessage: 'invalid gate' }),
  boardingTime: isoTimestamp,
  /** Check-in sequence number, as printed on a real pass. */
  sequence: number({ integer: true, min: 1, max: 999 }),
  issuedAt: isoTimestamp,
  /** Key that signed it, so a gate can pick the right key after a rotation. */
  keyId: id,
  /** ECDSA P-256 signature over the canonical form of every field above. */
  signature: string({ min: 40, max: 200, pattern: /^[A-Za-z0-9+/=]+$/, patternMessage: 'invalid signature' }),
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

export type Flight = ReturnType<typeof flightSchema>;
export type Booking = ReturnType<typeof bookingSchema>;
export type BoardingPass = ReturnType<typeof boardingPassSchema>;
export type AuditEvent = ReturnType<typeof auditEventSchema>;
export type GatewayKey = ReturnType<typeof gatewayKeySchema>;
export type AirlineKey = ReturnType<typeof airlineKeySchema>;
