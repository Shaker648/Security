import { describe, expect, it } from 'vitest';

import {
  array,
  emailField,
  expiryValid,
  literalUnion,
  luhnValid,
  number,
  object,
  optional,
  string,
  totpField,
  ValidationError,
} from '../src/security/validate';
import { orderSchema, productSchema } from '../src/api/schemas';

describe('primitive validators', () => {
  it('rejects a value of the wrong type with the field path in the message', () => {
    const schema = object({ name: string({ min: 2 }) });
    expect(() => schema({ name: 42 })).toThrow(ValidationError);
    expect(() => schema({ name: 42 })).toThrow(/name/);
  });

  it('enforces length bounds', () => {
    expect(() => string({ max: 3 })('abcd')).toThrow(/at most 3/);
    expect(() => string({ min: 3 })('ab')).toThrow(/at least 3/);
  });

  it('rejects a non-finite number', () => {
    expect(() => number()(Number.NaN)).toThrow(ValidationError);
    expect(() => number()(Number.POSITIVE_INFINITY)).toThrow(ValidationError);
  });

  it('rejects a value outside a literal union', () => {
    const role = literalUnion(['customer', 'admin'] as const);
    expect(role('admin')).toBe('admin');
    expect(() => role('superuser')).toThrow(ValidationError);
  });

  it('caps list length so a huge response cannot be rendered', () => {
    const list = array(number(), { max: 3 });
    expect(list([1, 2, 3])).toEqual([1, 2, 3]);
    expect(() => list([1, 2, 3, 4])).toThrow(/at most 3/);
  });

  it('treats null and undefined as absent for optional fields', () => {
    const opt = optional(string());
    expect(opt(undefined)).toBeUndefined();
    expect(opt(null)).toBeUndefined();
  });
});

describe('object validator drops unexpected keys', () => {
  it('does not pass through fields the schema did not ask for', () => {
    const schema = object({ sku: string() });
    const result = schema({ sku: 'SC-1', isAdmin: true }) as Record<string, unknown>;
    expect(result).toEqual({ sku: 'SC-1' });
    expect(result.isAdmin).toBeUndefined();
  });

  it('rejects an array where an object was expected', () => {
    expect(() => object({ a: string() })([])).toThrow(ValidationError);
  });
});

describe('response schemas', () => {
  const validProduct = {
    sku: 'SC-1001',
    name: 'Security key',
    description: 'A key',
    priceMinor: 129000,
    currency: 'EGP',
  };

  it('accepts a well-formed product', () => {
    expect(productSchema(validProduct).sku).toBe('SC-1001');
  });

  it('rejects a price sent as a string', () => {
    expect(() => productSchema({ ...validProduct, priceMinor: '129000' })).toThrow(ValidationError);
  });

  it('rejects an unexpected currency', () => {
    expect(() => productSchema({ ...validProduct, currency: 'XYZ' })).toThrow(ValidationError);
  });

  it('rejects a sku containing path characters', () => {
    expect(() => productSchema({ ...validProduct, sku: '../../admin' })).toThrow(ValidationError);
  });

  it('rejects an order carrying more than the last four card digits', () => {
    const order = {
      orderId: 'ord1',
      ownerId: 'usr1',
      status: 'authorised',
      totalMinor: 1000,
      currency: 'EGP',
      placedAt: '2026-03-01T10:00:00.000Z',
      cardLast4: '4111111111111111',
    };
    expect(() => orderSchema(order)).toThrow(ValidationError);
  });
});

describe('field rules', () => {
  it('accepts ordinary e-mail addresses', () => {
    for (const address of ['a@b.co', 'first.last+tag@sub.example.org']) {
      expect(emailField(address)).toBe(address);
    }
  });

  it('rejects malformed addresses', () => {
    for (const address of ['no-at-sign', 'a@b', '@example.org', 'a b@example.org', 'a@b..co']) {
      expect(() => emailField(address)).toThrow(ValidationError);
    }
  });

  it('requires exactly six digits for a TOTP code', () => {
    expect(totpField('012345')).toBe('012345');
    expect(() => totpField('12345')).toThrow(ValidationError);
    expect(() => totpField('12345a')).toThrow(ValidationError);
  });
});

describe('luhnValid', () => {
  it('accepts known-good test numbers', () => {
    expect(luhnValid('4111111111111111')).toBe(true);
    expect(luhnValid('5500 0000 0000 0004')).toBe(true);
  });

  it('rejects a single-digit typo', () => {
    expect(luhnValid('4111111111111112')).toBe(false);
  });

  it('rejects non-numeric or wrong-length input', () => {
    expect(luhnValid('4111-1111-1111-111a')).toBe(false);
    expect(luhnValid('411')).toBe(false);
  });
});

describe('expiryValid', () => {
  const now = new Date('2026-03-15T12:00:00Z');

  it('accepts a future date in either year format', () => {
    expect(expiryValid('09/28', now)).toBe(true);
    expect(expiryValid('09/2028', now)).toBe(true);
  });

  it('accepts the current month', () => {
    expect(expiryValid('03/26', now)).toBe(true);
  });

  it('rejects a past month', () => {
    expect(expiryValid('02/26', now)).toBe(false);
  });

  it('rejects a nonsense month or an implausible year', () => {
    expect(expiryValid('13/28', now)).toBe(false);
    expect(expiryValid('09/99', now)).toBe(false);
  });
});
