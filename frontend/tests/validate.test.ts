import { describe, expect, it } from 'vitest';

import {
  array,
  emailField,
  expiryValid,
  literalUnion,
  luhnValid,
  passportValid,
  number,
  object,
  optional,
  string,
  totpField,
  ValidationError,
} from '../src/security/validate';
import { bookingSchema, flightSchema } from '../src/api/schemas';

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
    const role = literalUnion(['passenger', 'admin'] as const);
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
  const validFlight = {
    flightNo: 'SG204',
    origin: 'CAI',
    destination: 'DXB',
    departsAt: '2026-03-08T04:30:00.000Z',
    arrivesAt: '2026-03-08T08:00:00.000Z',
    aircraft: 'Airbus A320neo',
    fareMinor: 742000,
    currency: 'EGP',
    seatsAvailable: 42,
  };

  const validBooking = {
    pnr: 'K7M2QX',
    ownerId: 'usr1',
    flightNo: 'SG204',
    origin: 'CAI',
    destination: 'DXB',
    departsAt: '2026-03-08T04:30:00.000Z',
    passengerName: 'A Student',
    status: 'confirmed',
    totalMinor: 742000,
    currency: 'EGP',
    bookedAt: '2026-03-01T10:00:00.000Z',
    cardLast4: '1111',
  };

  it('accepts a well-formed flight', () => {
    expect(flightSchema(validFlight).flightNo).toBe('SG204');
  });

  it('rejects a fare sent as a string', () => {
    expect(() => flightSchema({ ...validFlight, fareMinor: '742000' })).toThrow(ValidationError);
  });

  it('rejects an unexpected currency', () => {
    expect(() => flightSchema({ ...validFlight, currency: 'XYZ' })).toThrow(ValidationError);
  });

  it('rejects an airport code that is not three letters', () => {
    expect(() => flightSchema({ ...validFlight, origin: '../../admin' })).toThrow(ValidationError);
    expect(() => flightSchema({ ...validFlight, destination: 'DXBX' })).toThrow(ValidationError);
  });

  it('accepts a well-formed booking', () => {
    expect(bookingSchema(validBooking).pnr).toBe('K7M2QX');
  });

  it('rejects a booking reference that is not a six-character record locator', () => {
    expect(() => bookingSchema({ ...validBooking, pnr: 'k7m2qx' })).toThrow(ValidationError);
    expect(() => bookingSchema({ ...validBooking, pnr: '../adm' })).toThrow(ValidationError);
  });

  it('rejects a booking carrying more than the last four card digits', () => {
    expect(() => bookingSchema({ ...validBooking, cardLast4: '4111111111111111' })).toThrow(
      ValidationError,
    );
  });

  it('rejects a status outside the declared set', () => {
    expect(() => bookingSchema({ ...validBooking, status: 'refunded' })).toThrow(ValidationError);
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

describe('passportValid', () => {
  it('accepts document numbers in the ICAO range', () => {
    for (const value of ['AB1234', 'A12345678', '123456789']) {
      expect(passportValid(value)).toBe(true);
    }
  });

  it('normalises case and spacing first', () => {
    expect(passportValid('a1 2345 678')).toBe(true);
  });

  it('rejects values that are too short or too long', () => {
    expect(passportValid('AB123')).toBe(false);
    expect(passportValid('A123456789')).toBe(false);
  });

  it('rejects anything outside letters and digits', () => {
    for (const value of ['AB-1234', "AB'1234", '<AB1234>', 'AB 12/34']) {
      expect(passportValid(value)).toBe(false);
    }
  });
});
