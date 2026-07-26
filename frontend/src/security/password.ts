/**
 * Password policy for the registration and password-change forms.
 *
 * The policy follows NIST SP 800-63B rather than the older "one upper, one
 * digit, one symbol, expires every 90 days" rules: length is what matters,
 * composition rules mostly push users towards predictable substitutions. We
 * therefore enforce a long minimum, screen against a list of known-common
 * passwords, block values derived from the user's own e-mail, and score the
 * rest by estimated entropy.
 */

export interface PasswordVerdict {
  acceptable: boolean;
  /** 0-4, drives the strength meter. */
  score: 0 | 1 | 2 | 3 | 4;
  label: 'very weak' | 'weak' | 'fair' | 'strong' | 'very strong';
  /** Rough entropy in bits, after penalising repetition and sequences. */
  bits: number;
  problems: string[];
}

export const MIN_LENGTH = 12;
export const MAX_LENGTH = 128;

/**
 * Short offline screening list. The production build swaps this for the
 * server-side check against the leaked-credential corpus the backend role
 * loads (POST /auth/password/screen) — that lookup is authoritative, this list
 * just gives instant feedback while typing.
 */
const COMMON = new Set([
  'password',
  'password1',
  'passw0rd',
  '123456',
  '12345678',
  '123456789',
  'qwerty',
  'qwertyuiop',
  'letmein',
  'welcome',
  'iloveyou',
  'admin',
  'administrator',
  'football',
  'monkey',
  'dragon',
  'sunshine',
  'princess',
  'abc123',
  'trustno1',
  'changeme',
  'secret',
]);

const SEQUENCES = ['abcdefghijklmnopqrstuvwxyz', '01234567890', 'qwertyuiop', 'asdfghjkl'];

function charsetSize(pw: string): number {
  let size = 0;
  if (/[a-z]/.test(pw)) size += 26;
  if (/[A-Z]/.test(pw)) size += 26;
  if (/[0-9]/.test(pw)) size += 10;
  if (/[^A-Za-z0-9]/.test(pw)) size += 33;
  return size || 1;
}

/** Counts characters that repeat the previous one, e.g. "aaa" -> 2. */
function repeatPenalty(pw: string): number {
  let repeats = 0;
  for (let i = 1; i < pw.length; i++) {
    if (pw[i] === pw[i - 1]) repeats++;
  }
  return repeats;
}

/** Counts characters that continue a keyboard or alphabet run of 3+. */
function sequencePenalty(pw: string): number {
  const lower = pw.toLowerCase();
  let hits = 0;
  for (const seq of SEQUENCES) {
    for (let i = 0; i + 3 <= lower.length; i++) {
      const window = lower.slice(i, i + 3);
      if (seq.includes(window) || [...seq].reverse().join('').includes(window)) hits++;
    }
  }
  return hits;
}

function looksLikeCommon(pw: string): boolean {
  const lower = pw.toLowerCase();
  if (COMMON.has(lower)) return true;

  // "Password123!" — digits and symbols bolted onto a known-bad root.
  const letters = lower.replace(/[^a-z]/g, '');
  if (letters.length >= 5 && COMMON.has(letters)) return true;

  // "passwordpassword" — repeating or padding a weak word does not make it
  // stronger, because a cracking dictionary generates those variants too.
  for (const word of COMMON) {
    if (word.length < 5) continue;
    const remainder = lower.split(word).join('');
    if (remainder.length < lower.length && remainder.length < 4) return true;
  }
  return false;
}

function derivedFromIdentity(pw: string, email?: string): boolean {
  if (!email) return false;
  const local = email.split('@')[0]?.toLowerCase() ?? '';
  if (local.length < 3) return false;
  return pw.toLowerCase().includes(local);
}

export function assessPassword(password: string, email?: string): PasswordVerdict {
  const problems: string[] = [];

  if (password.length < MIN_LENGTH) {
    problems.push(`Use at least ${MIN_LENGTH} characters.`);
  }
  if (password.length > MAX_LENGTH) {
    problems.push(`Keep it under ${MAX_LENGTH} characters.`);
  }
  if (looksLikeCommon(password)) {
    problems.push('This is on the list of most-guessed passwords.');
  }
  if (derivedFromIdentity(password, email)) {
    problems.push('Do not build the password out of your e-mail address.');
  }
  if (password.length > 0 && new Set(password).size <= 3) {
    problems.push('Too few distinct characters.');
  }

  const effectiveLength = Math.max(
    0,
    password.length - repeatPenalty(password) - sequencePenalty(password),
  );
  const bits = Math.round(effectiveLength * Math.log2(charsetSize(password)));

  let score: PasswordVerdict['score'];
  if (problems.length > 0 || bits < 40) score = bits < 28 ? 0 : 1;
  else if (bits < 60) score = 2;
  else if (bits < 80) score = 3;
  else score = 4;

  const labels: PasswordVerdict['label'][] = ['very weak', 'weak', 'fair', 'strong', 'very strong'];

  return {
    acceptable: problems.length === 0 && bits >= 40,
    score,
    label: labels[score],
    bits,
    problems,
  };
}
