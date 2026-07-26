import { describe, expect, it } from 'vitest';

import {
  can,
  canAll,
  canCheckIn,
  canOpenBooking,
  permissionsFor,
  PERMISSIONS,
  ROLES,
} from '../src/security/rbac';

describe('permission grants', () => {
  it('gives a passenger only their own bookings', () => {
    expect(can('passenger', 'booking:view-own')).toBe(true);
    expect(can('passenger', 'booking:view-any')).toBe(false);
  });

  it('keeps user management to admins', () => {
    for (const role of ['passenger', 'checkin_agent', 'gate_agent', 'security_officer'] as const) {
      expect(can(role, 'user:manage')).toBe(false);
    }
    expect(can('admin', 'user:manage')).toBe(true);
  });

  it('keeps the audit log to the security officer and the admin', () => {
    expect(canAll('security_officer', ['audit:view', 'watchlist:view'])).toBe(true);
    expect(can('admin', 'audit:view')).toBe(true);
    for (const role of ['passenger', 'checkin_agent', 'gate_agent'] as const) {
      expect(can(role, 'audit:view')).toBe(false);
    }
  });

  it('does not let staff book a seat on a passenger behalf', () => {
    for (const role of ['checkin_agent', 'gate_agent', 'security_officer', 'admin'] as const) {
      expect(can(role, 'booking:create')).toBe(false);
    }
  });

  /*
   * Separation of duties. These four assertions are the reason the grant table
   * is written out per role instead of as a hierarchy: under an inheritance
   * chain every one of them would silently become false the first time a role
   * was widened.
   */
  it('separates boarding from cancelling', () => {
    expect(can('gate_agent', 'boarding:board')).toBe(true);
    expect(can('gate_agent', 'booking:cancel')).toBe(false);

    expect(can('checkin_agent', 'booking:cancel')).toBe(true);
    expect(can('checkin_agent', 'boarding:board')).toBe(false);
  });

  it('lets a security officer read everything and change nothing', () => {
    expect(can('security_officer', 'booking:view-any')).toBe(true);
    expect(can('security_officer', 'boardingpass:verify')).toBe(true);

    for (const permission of ['booking:cancel', 'boarding:board', 'checkin:any', 'user:manage'] as const) {
      expect(can('security_officer', permission)).toBe(false);
    }
  });

  it('denies everything for a missing or unknown role', () => {
    for (const permission of PERMISSIONS) {
      expect(can(null, permission)).toBe(false);
      expect(can(undefined, permission)).toBe(false);
      expect(can('root' as never, permission)).toBe(false);
    }
  });

  it('grants no role a permission outside the declared list', () => {
    for (const role of ROLES) {
      for (const granted of permissionsFor(role)) {
        expect(PERMISSIONS).toContain(granted);
      }
    }
  });
});

describe('canOpenBooking', () => {
  it('lets a passenger open their own booking only', () => {
    expect(canOpenBooking('passenger', 'usr-1', 'usr-1')).toBe(true);
    expect(canOpenBooking('passenger', 'usr-1', 'usr-2')).toBe(false);
  });

  it('lets staff holding view-any open anyone booking', () => {
    expect(canOpenBooking('checkin_agent', 'stf-1', 'usr-2')).toBe(true);
    expect(canOpenBooking('gate_agent', 'stf-2', 'usr-2')).toBe(true);
    expect(canOpenBooking('security_officer', 'sec-1', 'usr-2')).toBe(true);
    expect(canOpenBooking('admin', 'adm-1', 'usr-2')).toBe(true);
  });

  it('denies when the viewer id is unknown', () => {
    expect(canOpenBooking('passenger', null, 'usr-1')).toBe(false);
  });

  it('denies when the ids merely look similar', () => {
    expect(canOpenBooking('passenger', 'usr-1', 'usr-10')).toBe(false);
  });
});

describe('canCheckIn', () => {
  it('lets a passenger check in only their own booking', () => {
    expect(canCheckIn('passenger', 'usr-1', 'usr-1')).toBe(true);
    expect(canCheckIn('passenger', 'usr-1', 'usr-2')).toBe(false);
  });

  it('lets a desk agent check in anybody', () => {
    expect(canCheckIn('checkin_agent', 'stf-1', 'usr-2')).toBe(true);
  });

  /*
   * A gate agent can see every booking but cannot check anyone in — reading a
   * record and altering it are separate grants. `booking:view-any` must never
   * be mistaken for a general write permission.
   */
  it('does not let a gate agent or security officer check anyone in', () => {
    expect(canCheckIn('gate_agent', 'stf-2', 'usr-2')).toBe(false);
    expect(canCheckIn('security_officer', 'sec-1', 'usr-2')).toBe(false);
  });
});
