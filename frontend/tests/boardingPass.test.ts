import { beforeAll, describe, expect, it } from 'vitest';

import {
  boardingPassPayload,
  decodeBarcode,
  encodeBarcode,
  verifyBoardingPass,
  type UnsignedBoardingPass,
} from '../src/security/boardingPass';
import { toBase64, utf8ToBytes } from '../src/security/encoding';
import type { BoardingPass } from '../src/api/schemas';

const KEY_ID = 'sg-bp-2026-01';
const NOW = new Date('2026-03-08T03:00:00Z');

const UNSIGNED: UnsignedBoardingPass = {
  pnr: 'K7M2QX',
  flightNo: 'SG204',
  passengerName: 'A Student',
  origin: 'CAI',
  destination: 'DXB',
  seat: '12C',
  gate: 'B7',
  boardingTime: '2026-03-08T03:50:00.000Z',
  sequence: 42,
  issuedAt: '2026-03-07T20:00:00.000Z',
  keyId: KEY_ID,
};

let airlineKeys: CryptoKeyPair;
let airlineSpki: string;
let pass: BoardingPass;

async function sign(unsigned: UnsignedBoardingPass, key = airlineKeys.privateKey): Promise<BoardingPass> {
  const signature = await crypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' },
    key,
    utf8ToBytes(boardingPassPayload(unsigned)) as BufferSource,
  );
  return { ...unsigned, signature: toBase64(signature) };
}

beforeAll(async () => {
  airlineKeys = (await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, [
    'sign',
    'verify',
  ])) as CryptoKeyPair;
  airlineSpki = toBase64(await crypto.subtle.exportKey('spki', airlineKeys.publicKey));
  pass = await sign(UNSIGNED);
});

function verify(candidate: BoardingPass, now = NOW) {
  return verifyBoardingPass(candidate, { airlineKeySpki: airlineSpki, keyId: KEY_ID, now });
}

describe('the signed payload', () => {
  it('does not include the signature itself', () => {
    expect(boardingPassPayload(UNSIGNED)).not.toContain('signature');
  });

  it('is stable regardless of property insertion order', () => {
    const shuffled = {
      keyId: UNSIGNED.keyId,
      seat: UNSIGNED.seat,
      pnr: UNSIGNED.pnr,
      gate: UNSIGNED.gate,
      issuedAt: UNSIGNED.issuedAt,
      sequence: UNSIGNED.sequence,
      destination: UNSIGNED.destination,
      boardingTime: UNSIGNED.boardingTime,
      origin: UNSIGNED.origin,
      passengerName: UNSIGNED.passengerName,
      flightNo: UNSIGNED.flightNo,
    };
    expect(boardingPassPayload(shuffled)).toBe(boardingPassPayload(UNSIGNED));
  });

  it('changes when any signed field changes', () => {
    for (const field of ['seat', 'flightNo', 'passengerName', 'gate', 'pnr'] as const) {
      const altered = { ...UNSIGNED, [field]: 'ZZZZZZ' };
      expect(boardingPassPayload(altered)).not.toBe(boardingPassPayload(UNSIGNED));
    }
  });
});

describe('verification at the gate', () => {
  it('accepts a pass the airline actually issued', async () => {
    const verdict = await verify(pass);
    expect(verdict.valid).toBe(true);
  });

  /*
   * The core property. Each of these is a change a passenger might plausibly
   * want to make to their own pass — a better seat, an earlier flight, someone
   * else's name — and every one of them has to break the signature.
   */
  it.each([
    ['seat', { seat: '1A' }],
    ['flight', { flightNo: 'SG311' }],
    ['passenger name', { passengerName: 'B Student' }],
    ['destination', { destination: 'LHR' }],
    ['gate', { gate: 'A1' }],
    ['sequence', { sequence: 1 }],
  ])('refuses a pass with an altered %s', async (_label, override) => {
    const verdict = await verify({ ...pass, ...override } as BoardingPass);
    expect(verdict.valid).toBe(false);
    if (!verdict.valid) expect(verdict.reason).toMatch(/altered/i);
  });

  it('refuses a pass signed by somebody else', async () => {
    const impostor = (await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, [
      'sign',
      'verify',
    ])) as CryptoKeyPair;

    const forged = await sign(UNSIGNED, impostor.privateKey);
    const verdict = await verify(forged);
    expect(verdict.valid).toBe(false);
  });

  it('refuses a pass signed under a key the console does not hold', async () => {
    const rotated = await sign({ ...UNSIGNED, keyId: 'sg-bp-2025-04' });
    const verdict = await verify(rotated);

    expect(verdict.valid).toBe(false);
    // Distinguished from a forgery on purpose: this one means "update the
    // console", not "call security".
    if (!verdict.valid) expect(verdict.reason).toMatch(/does not hold/i);
  });

  it('refuses a pass whose flight has long departed', async () => {
    const verdict = await verify(pass, new Date('2026-03-09T12:00:00Z'));
    expect(verdict.valid).toBe(false);
    if (!verdict.valid) expect(verdict.reason).toMatch(/already departed/i);
  });

  it('still accepts a pass during the boarding grace window', async () => {
    const verdict = await verify(pass, new Date('2026-03-08T05:00:00Z'));
    expect(verdict.valid).toBe(true);
  });

  it('reports a forgery as a forgery even when it is also out of date', async () => {
    const tampered = { ...pass, seat: '1A' };
    const verdict = await verify(tampered, new Date('2026-03-09T12:00:00Z'));

    expect(verdict.valid).toBe(false);
    if (!verdict.valid) expect(verdict.reason).toMatch(/altered/i);
  });
});

describe('barcode transport', () => {
  it('round-trips a pass unchanged', () => {
    const decoded = decodeBarcode(encodeBarcode(pass));
    expect(decoded).toEqual(pass);
  });

  it('survives the round trip with the signature still verifying', async () => {
    const decoded = decodeBarcode(encodeBarcode(pass));
    expect(decoded).not.toBeNull();
    const verdict = await verify(decoded as BoardingPass);
    expect(verdict.valid).toBe(true);
  });

  it('refuses input that is not base64', () => {
    expect(decodeBarcode('not a barcode!')).toBeNull();
  });

  it('refuses an empty scan', () => {
    expect(decodeBarcode('   ')).toBeNull();
  });

  it('refuses base64 that is not JSON', () => {
    expect(decodeBarcode(toBase64(utf8ToBytes('hello there')))).toBeNull();
  });

  /*
   * A scan is attacker-controlled input, so it goes through the response schema
   * before any field is read. These two would otherwise reach the signature
   * check — and a malformed field reaching the render path is exactly the class
   * of bug the schema exists to stop.
   */
  it('refuses JSON that is not a boarding pass', () => {
    expect(decodeBarcode(toBase64(utf8ToBytes(JSON.stringify({ hello: 'world' }))))).toBeNull();
  });

  it('refuses a pass with a field of the wrong shape', () => {
    const bad = JSON.stringify({ ...pass, sequence: 'forty-two' });
    expect(decodeBarcode(toBase64(utf8ToBytes(bad)))).toBeNull();
  });

  it('refuses an oversized payload without parsing it', () => {
    const huge = toBase64(utf8ToBytes('A'.repeat(8192)));
    expect(decodeBarcode(huge)).toBeNull();
  });
});
