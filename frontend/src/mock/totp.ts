/**
 * RFC 6238 TOTP, used by the mock backend so the second-factor step can be
 * demonstrated without an external authenticator service.
 *
 * In the real system this code lives on the backend only — the client never
 * holds the shared secret. It is here because the mock has to stand in for the
 * server, and because implementing it made the group's discussion of why a
 * TOTP is phishable (the code is a bearer value with a 30-second life) much
 * more concrete than reading about it.
 */

import { toHex } from '../security/encoding';

const DIGITS = 6;
const PERIOD_SECONDS = 30;

/** RFC 4648 base32 decode, no padding required. */
export function base32Decode(input: string): Uint8Array {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  const clean = input.toUpperCase().replace(/=+$/, '').replace(/\s/g, '');

  let bits = 0;
  let value = 0;
  const out: number[] = [];
  for (const ch of clean) {
    const index = alphabet.indexOf(ch);
    if (index === -1) throw new Error('invalid base32');
    value = (value << 5) | index;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return new Uint8Array(out);
}

export async function generateTotp(
  secretBase32: string,
  atMs: number = Date.now(),
): Promise<string> {
  const counter = Math.floor(atMs / 1000 / PERIOD_SECONDS);

  // Counter as a big-endian 64-bit value.
  const counterBytes = new Uint8Array(8);
  const view = new DataView(counterBytes.buffer);
  view.setUint32(0, Math.floor(counter / 2 ** 32));
  view.setUint32(4, counter >>> 0);

  const key = await crypto.subtle.importKey(
    'raw',
    base32Decode(secretBase32) as BufferSource,
    { name: 'HMAC', hash: 'SHA-1' },
    false,
    ['sign'],
  );
  const mac = new Uint8Array(await crypto.subtle.sign('HMAC', key, counterBytes as BufferSource));

  // Dynamic truncation (RFC 4226 section 5.3).
  const offset = mac[mac.length - 1] & 0x0f;
  const binary =
    ((mac[offset] & 0x7f) << 24) |
    ((mac[offset + 1] & 0xff) << 16) |
    ((mac[offset + 2] & 0xff) << 8) |
    (mac[offset + 3] & 0xff);

  return String(binary % 10 ** DIGITS).padStart(DIGITS, '0');
}

/**
 * Accepts the current step plus one either side, which absorbs clock drift
 * between the phone and the server. Widening this window is the usual quiet
 * mistake — every extra step multiplies the odds of a blind guess.
 */
export async function verifyTotp(
  secretBase32: string,
  code: string,
  atMs: number = Date.now(),
): Promise<boolean> {
  if (!/^[0-9]{6}$/.test(code)) return false;

  for (const step of [-1, 0, 1]) {
    const expected = await generateTotp(secretBase32, atMs + step * PERIOD_SECONDS * 1000);
    // Constant-time-ish comparison; both strings are always six digits here.
    let diff = 0;
    for (let i = 0; i < DIGITS; i++) diff |= expected.charCodeAt(i) ^ code.charCodeAt(i);
    if (diff === 0) return true;
  }
  return false;
}

/** Convenience for the dev panel so the demo does not need a phone. */
export function secretToHex(secretBase32: string): string {
  return toHex(base32Decode(secretBase32));
}
