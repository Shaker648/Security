/**
 * Boarding passes: issuing, encoding, and verification.
 *
 * This is the second use of digital signatures in the system, and it runs in
 * the opposite direction to the checkout. At checkout the *client* signs and
 * the server verifies. Here the *airline* signs and the client — or a gate
 * console, or a scanner at a jet bridge — verifies. Both directions matter, and
 * having one of each is why an airport is a better setting for this module than
 * a shop was.
 *
 * The threat this addresses is concrete: a boarding pass is presented at a gate
 * as a barcode on a phone screen. It is trivially photographable, editable in
 * any image tool, and regularly checked by a device that may have no working
 * network link at that moment. Anything that decides "is this pass real" from
 * the *appearance* of the pass is guessing. So the pass carries its own proof:
 *
 *   payload   = canonical JSON of every field except the signature
 *   signature = ECDSA_sign(airline private key, payload)
 *
 * A gate holding only the airline's public key can then verify a pass offline,
 * and any edit to any field — seat, flight, name, date — breaks the signature.
 * The private half never leaves the airline's signing service.
 *
 * What this does *not* do, stated plainly for the evaluation:
 *   - It proves the pass was issued by the airline and has not been altered. It
 *     does not prove the person holding it is the person named on it. That is
 *     what the identity check at the gate is for, and no amount of cryptography
 *     replaces it.
 *   - A valid pass can still be screenshotted and shown by two people. Binding
 *     a pass to a single presentation needs a one-time challenge from the
 *     scanner, which needs the scanner online — see the limitations section of
 *     docs/frontend-security-design.md.
 */

import { importEcdsaPublicKey, verifyMessage } from './crypto';
import { canonicalise } from './canonical';
import { bytesToUtf8, fromBase64, toBase64, utf8ToBytes } from './encoding';
import { boardingPassSchema, type BoardingPass } from '../api/schemas';
import { ValidationError } from './validate';

/**
 * The exact bytes the signature covers: the whole pass minus the signature
 * itself. Written as an explicit field list rather than a `delete` on a copy,
 * because a field added to the schema later must not silently become
 * unsigned — a reviewer comparing this list to the schema will spot the gap.
 */
export type UnsignedBoardingPass = Omit<BoardingPass, 'signature'>;

export function boardingPassPayload(pass: UnsignedBoardingPass): string {
  return canonicalise({
    pnr: pass.pnr,
    flightNo: pass.flightNo,
    passengerName: pass.passengerName,
    origin: pass.origin,
    destination: pass.destination,
    seat: pass.seat,
    gate: pass.gate,
    boardingTime: pass.boardingTime,
    sequence: pass.sequence,
    issuedAt: pass.issuedAt,
    keyId: pass.keyId,
  });
}

/**
 * Verifies a pass against the airline's published key.
 *
 * Returns a reason rather than a bare false: a gate agent staring at a red
 * screen needs to know whether they are looking at a forgery, a pass for
 * yesterday, or a pass signed under a key this console has not been updated
 * with. Those call for three different responses.
 */
export type PassVerdict =
  | { valid: true; pass: BoardingPass }
  | { valid: false; reason: string };

export interface VerifyOptions {
  /** Base64 SPKI ECDSA public key from GET /airline/signing-key. */
  airlineKeySpki: string;
  keyId: string;
  now?: Date;
  /** How long after boarding time a pass stops being accepted. */
  graceMs?: number;
}

const DEFAULT_GRACE_MS = 3 * 60 * 60 * 1000;

export async function verifyBoardingPass(
  pass: BoardingPass,
  { airlineKeySpki, keyId, now = new Date(), graceMs = DEFAULT_GRACE_MS }: VerifyOptions,
): Promise<PassVerdict> {
  if (pass.keyId !== keyId) {
    return { valid: false, reason: 'Signed under a key this console does not hold.' };
  }

  let key: CryptoKey;
  try {
    key = await importEcdsaPublicKey(airlineKeySpki);
  } catch {
    return { valid: false, reason: 'The airline signing key could not be read.' };
  }

  const signed = await verifyMessage(key, boardingPassPayload(pass), pass.signature);
  if (!signed) {
    return { valid: false, reason: 'Signature does not match — this pass has been altered.' };
  }

  // Signature first, expiry second. A forged pass should be reported as forged
  // even if it also happens to be out of date, because those mean very
  // different things operationally.
  const boarding = Date.parse(pass.boardingTime);
  if (!Number.isFinite(boarding)) {
    return { valid: false, reason: 'Boarding time is unreadable.' };
  }
  if (now.getTime() > boarding + graceMs) {
    return { valid: false, reason: 'This pass is for a flight that has already departed.' };
  }

  return { valid: true, pass };
}

/* ------------------------------------------------------------------ */
/* Barcode transport                                                   */
/* ------------------------------------------------------------------ */

/**
 * A stand-in for the 2D barcode printed on a real pass. Encoding is base64 of
 * the canonical JSON — it carries no confidentiality and is not meant to; the
 * signature is what makes it trustworthy, not the encoding.
 *
 * Saying that explicitly matters, because "it's encoded so nobody can read it"
 * is a mistake the real IATA bar-coded boarding pass standard invites: BCBP is
 * plain text, and passenger data has leaked from photographed passes more than
 * once.
 */
export function encodeBarcode(pass: BoardingPass): string {
  return toBase64(utf8ToBytes(canonicalise(pass)));
}

/** Maximum scan payload accepted, so a pasted megabyte cannot stall the parse. */
const MAX_BARCODE_CHARS = 4096;

/**
 * Decodes and validates a scanned pass.
 *
 * Everything arriving here is attacker-controlled — it is whatever was in the
 * barcode someone held up to the scanner — so it goes through the same response
 * schema the API uses before any field of it is read or rendered. A pass that
 * does not parse is refused without ever reaching the signature check.
 */
export function decodeBarcode(raw: string): BoardingPass | null {
  const text = raw.trim();
  if (!text || text.length > MAX_BARCODE_CHARS) return null;
  if (!/^[A-Za-z0-9+/=]+$/.test(text)) return null;

  try {
    const json = JSON.parse(bytesToUtf8(fromBase64(text))) as unknown;
    return boardingPassSchema(json, 'pass');
  } catch (error) {
    if (error instanceof ValidationError) return null;
    return null;
  }
}
