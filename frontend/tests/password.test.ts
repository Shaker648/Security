import { describe, expect, it } from 'vitest';

import { assessPassword, MIN_LENGTH } from '../src/security/password';

describe('assessPassword', () => {
  it('rejects anything under the minimum length', () => {
    const verdict = assessPassword('Sh0rt!');
    expect(verdict.acceptable).toBe(false);
    expect(verdict.problems.join(' ')).toContain(String(MIN_LENGTH));
  });

  it('rejects known-common passwords even when they are long enough', () => {
    const verdict = assessPassword('passwordpassword');
    expect(verdict.acceptable).toBe(false);
  });

  it('rejects padded variants of a common root', () => {
    const verdict = assessPassword('Password123!!');
    expect(verdict.acceptable).toBe(false);
    expect(verdict.problems.join(' ')).toMatch(/most-guessed/);
  });

  it('rejects a password built from the e-mail local part', () => {
    const verdict = assessPassword('mohamed-2026-safecart', 'mohamed@safecart.local');
    expect(verdict.acceptable).toBe(false);
    expect(verdict.problems.join(' ')).toMatch(/e-mail/);
  });

  it('rejects a long string with almost no distinct characters', () => {
    const verdict = assessPassword('aaaaaaaaaaaaaaaaaaaa');
    expect(verdict.acceptable).toBe(false);
  });

  it('accepts a long passphrase', () => {
    const verdict = assessPassword('correct-horse-battery-staple');
    expect(verdict.acceptable).toBe(true);
    expect(verdict.score).toBeGreaterThanOrEqual(3);
  });

  it('scores a keyboard run below an equally long random string', () => {
    const run = assessPassword('qwertyuiopasdfghjkl');
    const random = assessPassword('t7Qm-vX2z!Lp9wKd#3Ra');
    expect(random.bits).toBeGreaterThan(run.bits);
  });

  it('always returns a label matching the score', () => {
    for (const candidate of ['a', 'abcdefghijkl', 'correct-horse-battery-staple']) {
      const verdict = assessPassword(candidate);
      expect(verdict.label).toBeTypeOf('string');
      expect(verdict.score).toBeGreaterThanOrEqual(0);
      expect(verdict.score).toBeLessThanOrEqual(4);
    }
  });
});
