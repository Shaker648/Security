/**
 * Role-based access control for the client.
 *
 * Important framing for the report: this module decides what the UI *draws*,
 * not what the user is *allowed to do*. Every permission here is enforced
 * again by the backend on the endpoint itself. Hiding the gate console stops an
 * ordinary passenger stumbling into a page that will only error, but it is not
 * a security boundary — anyone can edit the bundle in devtools. The boundary
 * is the API.
 *
 * An airport is a good setting for this control because the staff roles are
 * genuinely separated in practice, not nested. A gate agent boards passengers
 * but has no business cancelling a booking; a check-in agent does the reverse;
 * a security officer reads the audit trail and the watchlist but must not be
 * able to alter a booking to cover their tracks. The grant table below is
 * written to preserve exactly those separations.
 */

export const ROLES = [
  'passenger',
  'checkin_agent',
  'gate_agent',
  'security_officer',
  'admin',
] as const;
export type Role = (typeof ROLES)[number];

/** Human-readable role names for the UI. Never used for an access decision. */
export const ROLE_LABELS: Record<Role, string> = {
  passenger: 'Passenger',
  checkin_agent: 'Check-in agent',
  gate_agent: 'Gate agent',
  security_officer: 'Security officer',
  admin: 'Administrator',
};

export const PERMISSIONS = [
  'flight:search',
  'booking:create',
  'booking:view-own',
  'booking:view-any',
  'booking:cancel',
  /** Check in yourself, for a booking you own. */
  'checkin:self',
  /** Check in any passenger at a desk. */
  'checkin:any',
  /** Verify a presented boarding pass signature at the gate. */
  'boardingpass:verify',
  /** Mark a verified passenger as boarded. */
  'boarding:board',
  'watchlist:view',
  'audit:view',
  'user:manage',
] as const;
export type Permission = (typeof PERMISSIONS)[number];

/**
 * Permissions are granted per role, with no inheritance chain. A hierarchy
 * (admin ⊃ security ⊃ agent ⊃ passenger) is tidier to write but makes it easy
 * to widen a low role by accident, so each role is listed in full — least
 * privilege is easier to audit when it is explicit.
 *
 * Two separations are deliberate and worth pointing at in the discussion:
 *   - `boarding:board` is held only by the gate, and `booking:cancel` only by
 *     the check-in desk and admin. Neither can do the other's job.
 *   - `security_officer` can read everything and change nothing. An officer who
 *     abuses their access leaves a trail they cannot edit.
 */
const GRANTS: Record<Role, readonly Permission[]> = {
  passenger: ['flight:search', 'booking:create', 'booking:view-own', 'checkin:self'],
  checkin_agent: ['flight:search', 'booking:view-any', 'booking:cancel', 'checkin:any'],
  gate_agent: ['flight:search', 'booking:view-any', 'boardingpass:verify', 'boarding:board'],
  security_officer: ['booking:view-any', 'boardingpass:verify', 'watchlist:view', 'audit:view'],
  admin: ['booking:view-any', 'booking:cancel', 'watchlist:view', 'audit:view', 'user:manage'],
};

export function isRole(value: unknown): value is Role {
  return typeof value === 'string' && (ROLES as readonly string[]).includes(value);
}

export function can(role: Role | null | undefined, permission: Permission): boolean {
  if (!role || !isRole(role)) return false;
  return GRANTS[role].includes(permission);
}

export function canAll(role: Role | null | undefined, permissions: Permission[]): boolean {
  return permissions.every((p) => can(role, p));
}

export function permissionsFor(role: Role): readonly Permission[] {
  return GRANTS[role];
}

/**
 * Ownership check for the "view own bookings" case. The passenger role may only
 * open a booking belonging to them; staff roles holding `booking:view-any` may
 * open any. The server repeats this check — see GET /bookings/:pnr in the API
 * contract.
 */
export function canOpenBooking(
  role: Role | null | undefined,
  viewerId: string | null,
  bookingOwnerId: string,
): boolean {
  if (can(role, 'booking:view-any')) return true;
  return can(role, 'booking:view-own') && !!viewerId && viewerId === bookingOwnerId;
}

/**
 * Check-in has two routes to the same action, and they are not equivalent:
 * a passenger checking themselves in must own the booking, while a desk agent
 * may check in anybody. Keeping this in one function stops a caller reaching
 * for `checkin:any` when it only meant to allow self-service.
 */
export function canCheckIn(
  role: Role | null | undefined,
  viewerId: string | null,
  bookingOwnerId: string,
): boolean {
  if (can(role, 'checkin:any')) return true;
  return can(role, 'checkin:self') && !!viewerId && viewerId === bookingOwnerId;
}
