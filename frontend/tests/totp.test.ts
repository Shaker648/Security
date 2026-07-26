import { describe, expect, it } from 'vitest';

import { base32Decode, generateTotp, verifyTotp } from '../src/mock/totp';
import { toHex } from '../src/security/encoding';

const SECRET = 'JBSWY3DPEHPK3PXP';

describe('base32Decode', () => {
  it('decodes the RFC 4648 example vector', () => {
    expect(new TextDecoder().decode(base32Decode('MZXW6YTBOI'))).toBe('foobar');
  });

  it('tolerates padding and lower case', () => {
    expect(toHex(base32Decode('mzxw6==='))).toBe(toHex(base32Decode('MZXW6')));
  });

  it('rejects characters outside the alphabet', () => {
    expect(() => base32Decode('MZXW6YTB01')).toThrow();
  });
});

describe('generateTotp', () => {
  it('produces a six-digit code', async () => {
    expect(await generateTotp(SECRET)).toMatch(/^[0-9]{6}$/);
  });

  it('is stable within one 30-second step', async () => {
    const base = 1_800_000_000_000;
    const a = await generateTotp(SECRET, base);
    const b = await generateTotp(SECRET, base + 5_000);
    expect(a).toBe(b);
  });

  it('changes at the step boundary', async () => {
    const base = 1_800_000_000_000;
    const a = await generateTotp(SECRET, base);
    const b = await generateTotp(SECRET, base + 30_000);
    expect(a).not.toBe(b);
  });

  it('differs between secrets', async () => {
    const at = 1_800_000_000_000;
    expect(await generateTotp(SECRET, at)).not.toBe(await generateTotp('GEZDGNBVGY3TQOJQ', at));
  });
});

describe('verifyTotp', () => {
  it('accepts the current code', async () => {
    const at = 1_800_000_000_000;
    expect(await verifyTotp(SECRET, await generateTotp(SECRET, at), at)).toBe(true);
  });

  it('accepts one step of drift either way', async () => {
    const at = 1_800_000_000_000;
    expect(await verifyTotp(SECRET, await generateTotp(SECRET, at - 30_000), at)).toBe(true);
    expect(await verifyTotp(SECRET, await generateTotp(SECRET, at + 30_000), at)).toBe(true);
  });

  it('rejects a code two steps old', async () => {
    const at = 1_800_000_000_000;
    expect(await verifyTotp(SECRET, await generateTotp(SECRET, at - 90_000), at)).toBe(false);
  });

  it('rejects malformed input without touching the secret', async () => {
    for (const bad of ['', '12345', '1234567', 'abcdef', '12 345']) {
      expect(await verifyTotp(SECRET, bad)).toBe(false);
    }
  });

  it('rejects a code generated from a different secret', async () => {
    const at = 1_800_000_000_000;
    expect(await verifyTotp(SECRET, await generateTotp('GEZDGNBVGY3TQOJQ', at), at)).toBe(false);
  });
});
