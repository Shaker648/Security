import { beforeAll, describe, expect, it } from 'vitest';

import {
  buildDualSignedPayment,
  canonicalise,
  CardValidationError,
  checkCard,
  verifyAsAirline,
  type CardDetails,
  type OrderInfo,
} from '../src/security/payment';
import { generateSigningKeyPair, importPublicJwk, sha256Hex } from '../src/security/crypto';
import { fromBase64, toBase64 } from '../src/security/encoding';

const ORDER: OrderInfo = {
  itinerary: [
    {
      flightNo: 'SG204',
      origin: 'CAI',
      destination: 'DXB',
      departsAt: '2026-03-08T04:30:00.000Z',
      fareMinor: 742000,
    },
  ],
  passengers: 1,
  totalMinor: 742000,
  currency: 'EGP',
  passengerName: 'A Student',
  contactEmail: 'a.student@example.edu',
  placedAt: '2026-03-01T10:00:00.000Z',
};

const CARD: CardDetails = {
  pan: '4111 1111 1111 1111',
  expiry: '09/28',
  cvv: '123',
  // Deliberately different from the passenger name: the passenger name is part
  // of OI and is meant to be readable by the airline, whereas the cardholder
  // name belongs to PI and must not appear anywhere outside the sealed
  // envelope. Reusing one name for both would make the leak assertion below
  // pass for the wrong reason.
  holder: 'M Cardholder',
};

let gatewayKeys: CryptoKeyPair;
let clientKeys: CryptoKeyPair;
let gatewaySpki: string;

beforeAll(async () => {
  gatewayKeys = (await crypto.subtle.generateKey(
    { name: 'RSA-OAEP', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
    true,
    ['encrypt', 'decrypt'],
  )) as CryptoKeyPair;
  gatewaySpki = toBase64(await crypto.subtle.exportKey('spki', gatewayKeys.publicKey));
  clientKeys = await generateSigningKeyPair();
});

async function build(overrides: Partial<{ order: OrderInfo; card: CardDetails }> = {}) {
  return buildDualSignedPayment({
    orderInfo: overrides.order ?? ORDER,
    card: overrides.card ?? CARD,
    gatewayPublicKeySpki: gatewaySpki,
    signingKey: clientKeys.privateKey,
    now: new Date('2026-03-01T10:00:00Z'),
  });
}

/** Mirrors what the payment gateway does with the sealed envelope. */
async function openAtGateway(sealed: {
  encryptedKey: string;
  iv: string;
  ciphertext: string;
}): Promise<Record<string, unknown>> {
  const rawKey = await crypto.subtle.decrypt(
    { name: 'RSA-OAEP' },
    gatewayKeys.privateKey,
    fromBase64(sealed.encryptedKey) as BufferSource,
  );
  const key = await crypto.subtle.importKey('raw', rawKey, 'AES-GCM', false, ['decrypt']);
  const plaintext = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: fromBase64(sealed.iv) as BufferSource },
    key,
    fromBase64(sealed.ciphertext) as BufferSource,
  );
  return JSON.parse(new TextDecoder().decode(plaintext)) as Record<string, unknown>;
}

describe('canonicalise', () => {
  it('produces the same string regardless of key insertion order', () => {
    expect(canonicalise({ b: 1, a: 2 })).toBe(canonicalise({ a: 2, b: 1 }));
  });

  it('preserves array order, which is significant', () => {
    expect(canonicalise([1, 2])).not.toBe(canonicalise([2, 1]));
  });

  it('drops undefined values instead of emitting them', () => {
    expect(canonicalise({ a: 1, b: undefined })).toBe('{"a":1}');
  });

  it('produces digests that differ when any field changes', async () => {
    const a = await sha256Hex(canonicalise(ORDER));
    const b = await sha256Hex(canonicalise({ ...ORDER, totalMinor: 1 }));
    expect(a).not.toBe(b);
  });
});

describe('card checks before anything is encrypted', () => {
  it('rejects a failing Luhn check', () => {
    expect(() => checkCard({ ...CARD, pan: '4111111111111112' })).toThrow(CardValidationError);
  });

  it('rejects an expired card', () => {
    expect(() => checkCard(CARD, new Date('2030-01-01'))).toThrow(CardValidationError);
  });

  it('rejects a malformed security code', () => {
    expect(() => checkCard({ ...CARD, cvv: '12' })).toThrow(CardValidationError);
    expect(() => checkCard({ ...CARD, cvv: 'abc' })).toThrow(CardValidationError);
  });
});

describe('dual-signed payment payload', () => {
  it('never puts the card number anywhere the airline can read it', async () => {
    const payload = await build();
    const asJson = JSON.stringify(payload);

    expect(asJson).not.toContain('4111111111111111');
    expect(asJson).not.toContain('4111 1111 1111 1111');
    expect(asJson).not.toContain('123'.padStart(3, '0') + '"'); // the cvv as a JSON value
    expect(asJson).not.toContain('M Cardholder');
  });

  it('lets the airline verify the passenger signed this exact itinerary', async () => {
    const payload = await build();
    const verified = await verifyAsAirline(
      payload,
      await importPublicJwk(await crypto.subtle.exportKey('jwk', clientKeys.publicKey)),
    );
    expect(verified).toBe(true);
  });

  it('fails verification when the airline tampers with the itinerary', async () => {
    const payload = await build();
    const tampered = {
      ...payload,
      orderInfo: { ...payload.orderInfo, totalMinor: 1 },
    };
    const verified = await verifyAsAirline(
      tampered,
      await importPublicJwk(await crypto.subtle.exportKey('jwk', clientKeys.publicKey)),
    );
    expect(verified).toBe(false);
  });

  it('fails verification when the payment digest is swapped for another', async () => {
    const payload = await build();
    const other = await build({ card: { ...CARD, pan: '5500000000000004' } });
    const spliced = { ...payload, piDigest: other.piDigest };

    const verified = await verifyAsAirline(
      spliced,
      await importPublicJwk(await crypto.subtle.exportKey('jwk', clientKeys.publicKey)),
    );
    expect(verified).toBe(false);
  });

  it('fails verification under a different passenger key', async () => {
    const payload = await build();
    const impostor = await generateSigningKeyPair();
    const verified = await verifyAsAirline(
      payload,
      await importPublicJwk(await crypto.subtle.exportKey('jwk', impostor.publicKey)),
    );
    expect(verified).toBe(false);
  });

  it('gives the gateway the card data and the order digest, but not the itinerary', async () => {
    const payload = await build();
    const pi = await openAtGateway(payload.sealedPaymentInfo);

    expect(pi.pan).toBe('4111111111111111');
    expect(pi.oiDigest).toBe(payload.oiDigest);
    expect(pi).not.toHaveProperty('itinerary');
    expect(pi).not.toHaveProperty('passengerName');
    expect(pi).not.toHaveProperty('contactEmail');
  });

  it('produces a different ciphertext each time for the same card', async () => {
    const first = await build();
    const second = await build();
    // A fresh content key and IV per envelope: identical input must not give
    // identical output, or the ciphertext itself becomes a card identifier.
    expect(first.sealedPaymentInfo.ciphertext).not.toBe(second.sealedPaymentInfo.ciphertext);
    expect(first.sealedPaymentInfo.iv).not.toBe(second.sealedPaymentInfo.iv);
  });

  it('refuses to decrypt if the ciphertext is altered (GCM tag check)', async () => {
    const payload = await build();
    const bytes = fromBase64(payload.sealedPaymentInfo.ciphertext);
    bytes[0] ^= 0xff;

    await expect(
      openAtGateway({ ...payload.sealedPaymentInfo, ciphertext: toBase64(bytes) }),
    ).rejects.toThrow();
  });

  it('names the algorithm so a downgrade can be rejected', async () => {
    const payload = await build();
    expect(payload.sealedPaymentInfo.alg).toBe('RSA-OAEP-256+A256GCM');
  });
});
