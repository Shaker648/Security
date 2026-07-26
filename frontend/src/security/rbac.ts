/**
 * Role-based access control for the client.
 *
 * Important framing for the report: this module decides what the UI *draws*,
 * not what the user is *allowed to do*. Every permission here is enforced
 * again by the backend on the endpoint itself. Hiding the admin link stops an
 * ordinary customer stumbling into a page that will only error, but it is not
 * a security boundary — anyone can edit the bundle in devtools. The boundary
 * is the API.
 */

export const ROLES = ['customer', 'support', 'admin'] as const;
export type Role = (typeof ROLES)[number];

export const PERMISSIONS = [
  'catalog:view',
  'order:create',
  'order:view-own',
  'order:view-any',
  'order:refund',
  'audit:view',
  'user:manage',
] as const;
export type Permission = (typeof PERMISSIONS)[number];

/**
 * Permissions are granted per role, with no inheritance chain. A hierarchy
 * (admin ⊃ support ⊃ customer) is tidier to write but makes it easy to widen
 * a low role by accident, so each role is listed in full — least privilege is
 * easier to audit when it is explicit.
 */
const GRANTS: Record<Role, readonly Permission[]> = {
  customer: ['catalog:view', 'order:create', 'order:view-own'],
  support: ['catalog:view', 'order:view-any', 'order:refund'],
  admin: ['catalog:view', 'order:view-any', 'order:refund', 'audit:view', 'user:manage'],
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
 * Ownership check for the "view own orders" case. The customer role may only
 * open an order belonging to them; support and admin may open any. The server
 * repeats this check — see GET /orders/:id in the API contract.
 */
export function canOpenOrder(
  role: Role | null | undefined,
  viewerId: string | null,
  orderOwnerId: string,
): boolean {
  if (can(role, 'order:view-any')) return true;
  return can(role, 'order:view-own') && !!viewerId && viewerId === orderOwnerId;
}
