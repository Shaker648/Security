/**
 * Output-encoding helpers.
 *
 * React escapes anything interpolated into JSX, so the main XSS risk in this
 * app is not the ordinary render path — it is the places where a string ends
 * up somewhere React does not escape: an href/src attribute, a style value, a
 * window.open target, or a value we hand to a third-party widget. Those are
 * the cases covered here.
 */

const HTML_ESCAPES: Record<string, string> = {
  '&': '&amp;',
  '<': '&lt;',
  '>': '&gt;',
  '"': '&quot;',
  "'": '&#39;',
  '/': '&#x2F;',
};

export function escapeHtml(value: unknown): string {
  return String(value).replace(/[&<>"'/]/g, (ch) => HTML_ESCAPES[ch] ?? ch);
}

/** Schemes that are safe to put in an href or src. */
const ALLOWED_SCHEMES = new Set(['http:', 'https:', 'mailto:']);

/** Characters a browser strips while parsing a URL scheme. */
const SCHEME_NOISE = /[\u0000-\u0020\u00a0\u1680\u2000-\u200d\u2028-\u2029\u202f\u205f\u3000\ufeff]/g;

/** Control characters that should never survive into an outgoing field. */
const CONTROL_CHARS = /[\u0000-\u001f\u007f-\u009f]/g;

/**
 * Returns the URL if it is safe to navigate to, otherwise '#'.
 *
 * Blocks javascript:, data: and vbscript: URLs, including the obfuscated forms
 * (leading whitespace, embedded control characters, mixed case) that browsers
 * still resolve — "java\tscript:alert(1)" is a real bypass against a naive
 * startsWith check. Relative URLs are allowed and resolved against the current
 * origin.
 */
export function safeUrl(raw: string | null | undefined): string {
  if (!raw) return '#';

  const cleaned = raw.replace(SCHEME_NOISE, '');
  if (cleaned === '') return '#';

  try {
    const base = typeof window === 'undefined' ? 'https://skygate.local/' : window.location.href;
    const parsed = new URL(cleaned, base);
    return ALLOWED_SCHEMES.has(parsed.protocol) ? parsed.toString() : '#';
  } catch {
    return '#';
  }
}

/** True when a link points off-site and therefore needs rel="noopener". */
export function isExternal(url: string): boolean {
  try {
    const base = typeof window === 'undefined' ? 'https://skygate.local/' : window.location.href;
    return new URL(url, base).origin !== new URL(base).origin;
  } catch {
    return false;
  }
}

/**
 * Normalises free-text input before it is sent to the API: drops control
 * characters, collapses runs of whitespace, trims and caps the length.
 *
 * This is defence in depth, not the primary control — the backend validates
 * independently (docs/api-contract.md, section 4). Its real job is to stop the
 * client sending values that would trip the server's validator and produce a
 * confusing error for the user.
 */
export function cleanText(value: string, maxLength = 500): string {
  return value
    .replace(CONTROL_CHARS, '')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, maxLength);
}

/**
 * Masks a card number for display. Only the last four digits are ever shown,
 * and this runs on a value that is about to be discarded anyway — the full PAN
 * never reaches our own server (see security/payment.ts).
 */
export function maskPan(pan: string): string {
  const digits = pan.replace(/\D/g, '');
  if (digits.length < 4) return '****';
  return `**** **** **** ${digits.slice(-4)}`;
}

/**
 * Masks a passport number for display, on the same principle as maskPan: the
 * check-in screen has to confirm to the passenger that the right document was
 * entered, and showing the last three characters does that without putting the
 * whole number on a screen in a public departures hall.
 *
 * The stored value follows the same rule — see `passportLast3` in
 * api/schemas.ts. The full number is used for the border check and is not
 * retained by us afterwards.
 */
export function maskPassport(passport: string): string {
  const clean = passport.replace(/[^A-Za-z0-9]/g, '').toUpperCase();
  if (clean.length < 3) return '******';
  return `${'*'.repeat(Math.max(3, clean.length - 3))}${clean.slice(-3)}`;
}
