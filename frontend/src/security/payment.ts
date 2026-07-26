/**
 * Checkout payload construction, modelled on the dual-signature idea from the
 * SET (Secure Electronic Transaction) protocol covered in the module.
 *
 * The problem SET solves: the merchant needs to know *what* was ordered but
 * has no business knowing the card number, and the payment gateway needs the
 * card number but has no business knowing the shopping basket. Sending both to
 * the merchant and trusting them to forward the card data is exactly what we
 * want to avoid — it is also what puts a merchant in PCI-DSS scope.
 *
 * What the client builds:
 *
 *   OI  = order information   (basket, total, delivery address)
 *   PI  = payment information (PAN, expiry, CVV, cardholder)
 *
 *   OIMD = SHA-256(OI)
 *   PIMD = SHA-256(PI)
 *   POMD = SHA-256(PIMD || OIMD)      <- the "payment-order message digest"
 *   dual signature = ECDSA_sign(client private key, POMD)
 *
 * The merchant receives OI in the clear (over TLS), PIMD, and the signature.
 * It can recompute OIMD itself, concatenate with the PIMD it was given, hash,
 * and verify the signature — proving the customer authorised *this* basket,
 * without ever seeing the card data. PI itself is sealed under the payment
 * gateway's RSA public key, so only the gateway can open it, and the gateway
 * performs the mirror-image check with OIMD.
 *
 * Deviations from the real protocol, stated plainly because they matter for
 * the evaluation:
 *   - Real SET binds the signature to an X.509 certificate issued to the
 *     cardholder by their bank. We have no CA in the project, so the client
 *     key pair is generated in the browser and registered at sign-up. That
 *     authenticates the *session*, not the cardholder's bank identity.
 *   - Real SET uses RSA throughout; we use ECDSA P-256 for the signature
 *     because Web Crypto supports it natively with a much smaller key.
 */

import {
  importRsaPublicKey,
  seal,
  sha256Hex,
  signMessage,
  verifyMessage,
  type SealedEnvelope,
} from './crypto';
import { luhnValid, expiryValid } from './validate';

export interface BasketLine {
  sku: string;
  name: string;
  quantity: number;
  unitPriceMinor: number;
}

export interface OrderInfo {
  basket: BasketLine[];
  totalMinor: number;
  currency: 'EGP' | 'USD' | 'EUR';
  deliveryAddress: string;
  placedAt: string;
}

export interface CardDetails {
  pan: string;
  expiry: string;
  cvv: string;
  holder: string;
}

export interface DualSignedPayment {
  orderInfo: OrderInfo;
  /** SHA-256 of the canonical OI, so the gateway can verify without seeing OI. */
  oiDigest: string;
  /** SHA-256 of the canonical PI, so the merchant can verify without seeing PI. */
  piDigest: string;
  /** SHA-256(PIMD || OIMD). */
  dualDigest: string;
  /** ECDSA signature over dualDigest, base64. */
  dualSignature: string;
  /** PI encrypted to the payment gateway. The merchant cannot open this. */
  sealedPaymentInfo: SealedEnvelope;
}

/**
 * JSON key order is not guaranteed across engines, and a digest over a
 * differently ordered serialisation will not match. Both sides hash this
 * canonical form: keys sorted, no insignificant whitespace.
 */
export function canonicalise(value: unknown): string {
  if (value === null || typeof value !== 'object') return JSON.stringify(value) ?? 'null';
  if (Array.isArray(value)) return `[${value.map(canonicalise).join(',')}]`;

  const entries = Object.entries(value as Record<string, unknown>)
    .filter(([, v]) => v !== undefined)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    .map(([k, v]) => `${JSON.stringify(k)}:${canonicalise(v)}`);
  return `{${entries.join(',')}}`;
}

export class CardValidationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'CardValidationError';
  }
}

/**
 * Checks the card fields before anything is encrypted. Once PI is sealed we
 * cannot inspect it again, and a typo would surface as an opaque gateway
 * decline several seconds later.
 */
export function checkCard(card: CardDetails, now = new Date()): void {
  if (!luhnValid(card.pan)) throw new CardValidationError('Card number is not valid.');
  if (!expiryValid(card.expiry, now)) throw new CardValidationError('Expiry date is not valid.');
  if (!/^[0-9]{3,4}$/.test(card.cvv)) throw new CardValidationError('Security code must be 3 or 4 digits.');
  if (card.holder.trim().length < 2) throw new CardValidationError('Enter the cardholder name.');
}

export interface BuildPaymentInput {
  orderInfo: OrderInfo;
  card: CardDetails;
  /** Base64 SPKI key published by the payment gateway at GET /payments/gateway-key. */
  gatewayPublicKeySpki: string;
  /** Non-extractable private key created at registration. */
  signingKey: CryptoKey;
  now?: Date;
}

export async function buildDualSignedPayment({
  orderInfo,
  card,
  gatewayPublicKeySpki,
  signingKey,
  now = new Date(),
}: BuildPaymentInput): Promise<DualSignedPayment> {
  checkCard(card, now);

  const paymentInfo = {
    pan: card.pan.replace(/\s|-/g, ''),
    expiry: card.expiry.replace(/\s/g, ''),
    cvv: card.cvv,
    holder: card.holder.trim(),
    amountMinor: orderInfo.totalMinor,
    currency: orderInfo.currency,
  };

  const oiDigest = await sha256Hex(canonicalise(orderInfo));
  const piDigest = await sha256Hex(canonicalise(paymentInfo));
  const dualDigest = await sha256Hex(piDigest + oiDigest);
  const dualSignature = await signMessage(signingKey, dualDigest);

  const gatewayKey = await importRsaPublicKey(gatewayPublicKeySpki);
  // The gateway needs OIMD to run the mirror-image check, but not OI.
  const sealedPaymentInfo = await seal(gatewayKey, { ...paymentInfo, oiDigest });

  return { orderInfo, oiDigest, piDigest, dualDigest, dualSignature, sealedPaymentInfo };
}

/**
 * The merchant-side check, implemented here so the test suite can demonstrate
 * that the property actually holds. The real check runs on the backend role's
 * server; this is the same arithmetic.
 */
export async function verifyAsMerchant(
  payload: DualSignedPayment,
  customerPublicKey: CryptoKey,
): Promise<boolean> {
  const recomputedOiDigest = await sha256Hex(canonicalise(payload.orderInfo));
  if (recomputedOiDigest !== payload.oiDigest) return false;

  const recomputedDual = await sha256Hex(payload.piDigest + recomputedOiDigest);
  if (recomputedDual !== payload.dualDigest) return false;

  return verifyMessage(customerPublicKey, payload.dualDigest, payload.dualSignature);
}
