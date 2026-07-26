import { describe, expect, it } from 'vitest';

import { can, canAll, canOpenOrder, permissionsFor, PERMISSIONS, ROLES } from '../src/security/rbac';

describe('permission grants', () => {
  it('gives a customer only their own orders', () => {
    expect(can('customer', 'order:view-own')).toBe(true);
    expect(can('customer', 'order:view-any')).toBe(false);
  });

  it('keeps the audit log and user management to admins', () => {
    for (const role of ['customer', 'support'] as const) {
      expect(can(role, 'audit:view')).toBe(false);
      expect(can(role, 'user:manage')).toBe(false);
    }
    expect(canAll('admin', ['audit:view', 'user:manage'])).toBe(true);
  });

  it('does not let support place orders on a customer behalf', () => {
    expect(can('support', 'order:create')).toBe(false);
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

describe('canOpenOrder', () => {
  it('lets a customer open their own order only', () => {
    expect(canOpenOrder('customer', 'usr-1', 'usr-1')).toBe(true);
    expect(canOpenOrder('customer', 'usr-1', 'usr-2')).toBe(false);
  });

  it('lets support and admin open anyone order', () => {
    expect(canOpenOrder('support', 'stf-1', 'usr-2')).toBe(true);
    expect(canOpenOrder('admin', 'adm-1', 'usr-2')).toBe(true);
  });

  it('denies when the viewer id is unknown', () => {
    expect(canOpenOrder('customer', null, 'usr-1')).toBe(false);
  });

  it('denies when the ids merely look similar', () => {
    expect(canOpenOrder('customer', 'usr-1', 'usr-10')).toBe(false);
  });
});
