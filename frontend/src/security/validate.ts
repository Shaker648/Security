/**
 * Minimal schema validator.
 *
 * It is used in two directions, and that is deliberate:
 *
 *  1. On input, before anything is sent to the API. Client-side validation is
 *     a usability feature and cannot be trusted — an attacker just calls the
 *     endpoint directly — but it keeps malformed data out of the request in
 *     the normal case.
 *  2. On output, on every response body the API returns. This one *is* a
 *     security control: it stops a compromised or spoofed API from feeding the
 *     UI values of the wrong shape (a number where a string was expected, an
 *     unexpected role string, an object where a list was expected) and having
 *     the render path do something we never designed for.
 *
 * We wrote this instead of pulling in a validation library so the group can
 * explain every line of it in the discussion.
 */

export type Validator<T> = (value: unknown, path?: string) => T;

export class ValidationError extends Error {
  readonly path: string;

  constructor(path: string, message: string) {
    super(path ? `${path}: ${message}` : message);
    this.name = 'ValidationError';
    this.path = path;
  }
}

const fail = (path: string, message: string): never => {
  throw new ValidationError(path, message);
};

export interface StringRules {
  min?: number;
  max?: number;
  pattern?: RegExp;
  /** Human-readable requirement shown to the user when `pattern` fails. */
  patternMessage?: string;
  trim?: boolean;
}

export function string(rules: StringRules = {}): Validator<string> {
  return (value, path = '') => {
    if (typeof value !== 'string') return fail(path, 'expected text');
    const out = rules.trim === false ? value : value.trim();
    if (rules.min !== undefined && out.length < rules.min) {
      return fail(path, `must be at least ${rules.min} characters`);
    }
    if (rules.max !== undefined && out.length > rules.max) {
      return fail(path, `must be at most ${rules.max} characters`);
    }
    if (rules.pattern && !rules.pattern.test(out)) {
      return fail(path, rules.patternMessage ?? 'has an invalid format');
    }
    return out;
  };
}

export function number(rules: { min?: number; max?: number; integer?: boolean } = {}): Validator<number> {
  return (value, path = '') => {
    if (typeof value !== 'number' || !Number.isFinite(value)) {
      return fail(path, 'expected a number');
    }
    if (rules.integer && !Number.isInteger(value)) return fail(path, 'expected a whole number');
    if (rules.min !== undefined && value < rules.min) return fail(path, `must be at least ${rules.min}`);
    if (rules.max !== undefined && value > rules.max) return fail(path, `must be at most ${rules.max}`);
    return value;
  };
}

export function boolean(): Validator<boolean> {
  return (value, path = '') =>
    typeof value === 'boolean' ? value : fail(path, 'expected true or false');
}

export function literalUnion<const T extends readonly string[]>(
  allowed: T,
): Validator<T[number]> {
  return (value, path = '') => {
    if (typeof value === 'string' && (allowed as readonly string[]).includes(value)) {
      return value as T[number];
    }
    return fail(path, `must be one of: ${allowed.join(', ')}`);
  };
}

export function array<T>(item: Validator<T>, rules: { max?: number } = {}): Validator<T[]> {
  return (value, path = '') => {
    if (!Array.isArray(value)) return fail(path, 'expected a list');
    // A response with an unbounded list is a cheap way to lock up the render
    // loop, so callers can cap it.
    if (rules.max !== undefined && value.length > rules.max) {
      return fail(path, `must contain at most ${rules.max} items`);
    }
    return value.map((entry, i) => item(entry, `${path}[${i}]`));
  };
}

export function optional<T>(inner: Validator<T>): Validator<T | undefined> {
  return (value, path = '') => (value === undefined || value === null ? undefined : inner(value, path));
}

export type Shape = Record<string, Validator<unknown>>;

type Output<V> = V extends Validator<infer T> ? T : never;

/** Keys whose validator can produce undefined, i.e. those wrapped in optional(). */
type OptionalKeys<S extends Shape> = {
  [K in keyof S]: undefined extends Output<S[K]> ? K : never;
}[keyof S];

export type Infer<S extends Shape> = {
  [K in Exclude<keyof S, OptionalKeys<S>>]: Output<S[K]>;
} & {
  [K in OptionalKeys<S>]?: Output<S[K]>;
};

/**
 * Validates an object against a shape. Unknown keys are dropped rather than
 * passed through — if the API starts returning a field we did not ask for, it
 * should not silently reach a component.
 */
export function object<S extends Shape>(shape: S): Validator<Infer<S>> {
  return (value, path = '') => {
    if (typeof value !== 'object' || value === null || Array.isArray(value)) {
      return fail(path, 'expected an object');
    }
    const source = value as Record<string, unknown>;
    const out: Record<string, unknown> = {};
    for (const [key, validator] of Object.entries(shape)) {
      out[key] = validator(source[key], path ? `${path}.${key}` : key);
    }
    return out as Infer<S>;
  };
}

/* ------------------------------------------------------------------ */
/* Field rules shared by the forms                                     */
/* ------------------------------------------------------------------ */

/**
 * Pragmatic e-mail rule. RFC 5322 allows far more than this, but a permissive
 * regex is a classic ReDoS source and we would rather reject an exotic-but-
 * legal address than hand the parser something pathological. Final say belongs
 * to the confirmation e-mail the backend sends.
 */
export const EMAIL_PATTERN = /^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(\.[A-Za-z0-9-]{1,63}){1,4}$/;

export const emailField = string({
  max: 254,
  pattern: EMAIL_PATTERN,
  patternMessage: 'enter a valid e-mail address',
});

/** Six digits, exactly — matches the TOTP code length the backend issues. */
export const totpField = string({
  min: 6,
  max: 6,
  pattern: /^[0-9]{6}$/,
  patternMessage: 'the code is six digits',
});

/** Luhn check. Catches typos; it is not an authorisation check. */
export function luhnValid(pan: string): boolean {
  const digits = pan.replace(/\s|-/g, '');
  if (!/^[0-9]{12,19}$/.test(digits)) return false;

  let sum = 0;
  let double = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let d = digits.charCodeAt(i) - 48;
    if (double) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    double = !double;
  }
  return sum % 10 === 0;
}

/**
 * Passport number rule.
 *
 * ICAO 9303 allows 1–9 alphanumeric characters and no more, which is looser
 * than most people expect — there is no checksum to lean on and no national
 * format we could rely on. This catches an obvious typo and bounds the field;
 * it is emphatically not a validity check on the document, which only the
 * border system can make.
 */
export const PASSPORT_PATTERN = /^[A-Z0-9]{6,9}$/;

export function passportValid(value: string): boolean {
  return PASSPORT_PATTERN.test(value.replace(/\s/g, '').toUpperCase());
}

/** Accepts MM/YY or MM/YYYY and rejects anything already expired. */
export function expiryValid(value: string, now = new Date()): boolean {
  const m = /^(0[1-9]|1[0-2])\s*\/\s*(\d{2}|\d{4})$/.exec(value.trim());
  if (!m) return false;

  const month = Number(m[1]);
  const year = m[2].length === 2 ? 2000 + Number(m[2]) : Number(m[2]);
  if (year > now.getFullYear() + 20) return false;

  // A card is valid through the last day of its expiry month.
  const endOfMonth = new Date(year, month, 1);
  return endOfMonth > now;
}
