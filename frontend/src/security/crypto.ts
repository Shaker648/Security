/**
 * Thin wrapper over the Web Crypto API.
 *
 * Everything here uses the browser's native implementation — we never ship a
 * hand-rolled cipher. The point of the wrapper is to fix the algorithm
 * parameters in one place so a page cannot accidentally request something weak
 * (e.g. AES-CBC without a MAC, or SHA-1).
 */

import { fromBase64, toBase64, toHex, utf8ToBytes } from './encoding';

const AES_KEY_BITS = 256;
const GCM_IV_BYTES = 12; // 96 bits, the size recommended for GCM
const GCM_TAG_BITS = 128;

function subtle(): SubtleCrypto {
  const c = globalThis.crypto;
  if (!c?.subtle) {
    // Browsers only expose SubtleCrypto in secure contexts. If this throws in
    // the browser it means the page was served over plain HTTP.
    throw new Error('Web Crypto unavailable — the page must be served over HTTPS');
  }
  return c.subtle;
}

export function randomBytes(length: number): Uint8Array {
  const buf = new Uint8Array(length);
  globalThis.crypto.getRandomValues(buf);
  return buf;
}

/** Hex nonce for anti-replay headers and CSRF tokens. */
export function randomToken(byteLength = 16): string {
  return toHex(randomBytes(byteLength));
}

export async function sha256Hex(data: string | Uint8Array): Promise<string> {
  const bytes = typeof data === 'string' ? utf8ToBytes(data) : data;
  const digest = await subtle().digest('SHA-256', bytes as BufferSource);
  return toHex(digest);
}

export async function hmacSha256Hex(secret: string, message: string): Promise<string> {
  const key = await subtle().importKey(
    'raw',
    utf8ToBytes(secret) as BufferSource,
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const sig = await subtle().sign('HMAC', key, utf8ToBytes(message) as BufferSource);
  return toHex(sig);
}

/* ------------------------------------------------------------------ */
/* Hybrid encryption (AES-GCM content key wrapped with RSA-OAEP)       */
/* ------------------------------------------------------------------ */

export interface SealedEnvelope {
  /** Algorithm identifier so the receiving side can reject downgrades. */
  alg: 'RSA-OAEP-256+A256GCM';
  /** Base64 RSA-OAEP encryption of the raw AES key. */
  encryptedKey: string;
  iv: string;
  ciphertext: string;
  /** SHA-256 of the plaintext, so the recipient can prove integrity end to end. */
  digest: string;
}

/** Imports a base64 SPKI RSA public key published by the payment gateway. */
export async function importRsaPublicKey(spkiBase64: string): Promise<CryptoKey> {
  return subtle().importKey(
    'spki',
    fromBase64(spkiBase64) as BufferSource,
    { name: 'RSA-OAEP', hash: 'SHA-256' },
    false,
    ['encrypt'],
  );
}

/**
 * Encrypts an object so that only the holder of `recipientKey`'s private half
 * can read it. RSA on its own cannot carry an arbitrary-length message, so the
 * body goes under AES-GCM and only the 32-byte content key is wrapped.
 */
export async function seal(recipientKey: CryptoKey, payload: unknown): Promise<SealedEnvelope> {
  const plaintext = JSON.stringify(payload);
  const plaintextBytes = utf8ToBytes(plaintext);

  const contentKey = await subtle().generateKey(
    { name: 'AES-GCM', length: AES_KEY_BITS },
    true,
    ['encrypt'],
  );
  const iv = randomBytes(GCM_IV_BYTES);

  const ciphertext = await subtle().encrypt(
    { name: 'AES-GCM', iv: iv as BufferSource, tagLength: GCM_TAG_BITS },
    contentKey,
    plaintextBytes as BufferSource,
  );
  const rawContentKey = await subtle().exportKey('raw', contentKey);
  const encryptedKey = await subtle().encrypt({ name: 'RSA-OAEP' }, recipientKey, rawContentKey);

  return {
    alg: 'RSA-OAEP-256+A256GCM',
    encryptedKey: toBase64(encryptedKey),
    iv: toBase64(iv),
    ciphertext: toBase64(ciphertext),
    digest: await sha256Hex(plaintextBytes),
  };
}

/* ------------------------------------------------------------------ */
/* Client signing key (ECDSA P-256)                                    */
/* ------------------------------------------------------------------ */

/**
 * The private key is generated with `extractable = false`, so even a script
 * running on the page cannot read it out — an XSS payload could ask for a
 * signature but could not steal the key itself. A production deployment would
 * move this to WebAuthn so the key lives in hardware; see the limitations
 * section of docs/frontend-security-design.md.
 */
export async function generateSigningKeyPair(): Promise<CryptoKeyPair> {
  return subtle().generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, [
    'sign',
    'verify',
  ]) as Promise<CryptoKeyPair>;
}

export async function exportPublicJwk(key: CryptoKey): Promise<JsonWebKey> {
  return subtle().exportKey('jwk', key);
}

export async function importPublicJwk(jwk: JsonWebKey): Promise<CryptoKey> {
  return subtle().importKey('jwk', jwk, { name: 'ECDSA', namedCurve: 'P-256' }, true, ['verify']);
}

/**
 * Imports a base64 SPKI ECDSA public key published by the airline, used to
 * verify boarding passes. Import is restricted to ['verify'] so a key fetched
 * for checking a signature can never be used to make one.
 */
export async function importEcdsaPublicKey(spkiBase64: string): Promise<CryptoKey> {
  return subtle().importKey(
    'spki',
    fromBase64(spkiBase64) as BufferSource,
    { name: 'ECDSA', namedCurve: 'P-256' },
    false,
    ['verify'],
  );
}

export async function signMessage(privateKey: CryptoKey, message: string): Promise<string> {
  const sig = await subtle().sign(
    { name: 'ECDSA', hash: 'SHA-256' },
    privateKey,
    utf8ToBytes(message) as BufferSource,
  );
  return toBase64(sig);
}

export async function verifyMessage(
  publicKey: CryptoKey,
  message: string,
  signatureBase64: string,
): Promise<boolean> {
  return subtle().verify(
    { name: 'ECDSA', hash: 'SHA-256' },
    publicKey,
    fromBase64(signatureBase64) as BufferSource,
    utf8ToBytes(message) as BufferSource,
  );
}
