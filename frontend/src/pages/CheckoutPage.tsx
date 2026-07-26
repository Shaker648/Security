import { useState, type FormEvent } from 'react';
import { useNavigate } from 'react-router-dom';

import { Field } from '../components/Field';
import { formatMoney, useBasket } from '../app/BasketContext';
import { useAuth } from '../app/AuthContext';
import * as api from '../api/endpoints';
import { ApiError } from '../api/errors';
import { buildDualSignedPayment, CardValidationError, type OrderInfo } from '../security/payment';
import { cleanText, maskPan } from '../security/sanitize';

/**
 * Checkout.
 *
 * The card fields exist only inside this component's state, for as long as the
 * form is open. They are never put in the basket context, never logged, never
 * sent to our own API in the clear, and the state is cleared as soon as the
 * envelope is built. What leaves the browser is the dual-signed structure
 * described in security/payment.ts: the merchant gets the basket and a digest,
 * the gateway gets the card data, and neither gets both.
 */
export function CheckoutPage() {
  const { lines, totalMinor, clear } = useBasket();
  const { signingKey } = useAuth();
  const navigate = useNavigate();

  const [pan, setPan] = useState('');
  const [expiry, setExpiry] = useState('');
  const [cvv, setCvv] = useState('');
  const [holder, setHolder] = useState('');
  const [address, setAddress] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [stage, setStage] = useState<string | null>(null);

  const currency = 'EGP' as const;

  async function submit(event: FormEvent) {
    event.preventDefault();
    setError(null);

    if (lines.length === 0) {
      setError('Your basket is empty.');
      return;
    }
    if (!signingKey) {
      setError('No signing key is available for this session. Sign in again to continue.');
      return;
    }
    if (cleanText(address, 200).length < 10) {
      setError('Enter a delivery address.');
      return;
    }

    setBusy(true);
    try {
      setStage('Fetching the payment gateway key…');
      const gatewayKey = await api.fetchGatewayKey();

      const orderInfo: OrderInfo = {
        basket: lines,
        totalMinor,
        currency,
        deliveryAddress: cleanText(address, 200),
        placedAt: new Date().toISOString(),
      };

      setStage('Encrypting card details and signing the order…');
      const payload = await buildDualSignedPayment({
        orderInfo,
        card: { pan, expiry, cvv, holder },
        gatewayPublicKeySpki: gatewayKey.spki,
        signingKey,
      });

      // Card data has been sealed; drop the plaintext copies immediately
      // rather than waiting for the component to unmount.
      setPan('');
      setExpiry('');
      setCvv('');
      setHolder('');

      setStage('Sending to SafeCart…');
      const order = await api.placeOrder(payload);

      clear();
      navigate('/orders', { replace: true, state: { justPlaced: order.orderId } });
    } catch (err) {
      if (err instanceof CardValidationError) setError(err.message);
      else if (err instanceof ApiError) setError(err.message);
      else setError('The order could not be completed.');
    } finally {
      setBusy(false);
      setStage(null);
    }
  }

  return (
    <section className="panel">
      <h2>Checkout</h2>

      <table className="basket">
        <thead>
          <tr>
            <th scope="col">Item</th>
            <th scope="col">Qty</th>
            <th scope="col">Line total</th>
          </tr>
        </thead>
        <tbody>
          {lines.map((line) => (
            <tr key={line.sku}>
              <td>{line.name}</td>
              <td>{line.quantity}</td>
              <td>{formatMoney(line.unitPriceMinor * line.quantity, currency)}</td>
            </tr>
          ))}
        </tbody>
        <tfoot>
          <tr>
            <th scope="row" colSpan={2}>
              Total
            </th>
            <td>{formatMoney(totalMinor, currency)}</td>
          </tr>
        </tfoot>
      </table>

      <form onSubmit={submit} noValidate autoComplete="off">
        <Field
          label="Delivery address"
          value={address}
          autoComplete="street-address"
          onChange={(e) => setAddress(e.target.value)}
          required
        />

        <fieldset>
          <legend>Card details</legend>
          <p className="muted">
            These fields are encrypted in your browser to the payment gateway&rsquo;s public key.
            SafeCart only ever sees the last four digits.
          </p>

          <Field
            label="Card number"
            inputMode="numeric"
            autoComplete="cc-number"
            value={pan}
            onChange={(e) => setPan(e.target.value.replace(/[^\d ]/g, ''))}
            hint={pan.replace(/\D/g, '').length >= 4 ? `Will be stored as ${maskPan(pan)}` : undefined}
            required
          />
          <Field
            label="Expiry (MM/YY)"
            inputMode="numeric"
            autoComplete="cc-exp"
            placeholder="09/28"
            value={expiry}
            onChange={(e) => setExpiry(e.target.value)}
            required
          />
          <Field
            label="Security code"
            inputMode="numeric"
            /* off, not cc-csc: the CVV must never be filled from a saved
               profile or retained by the browser. */
            autoComplete="off"
            maxLength={4}
            value={cvv}
            onChange={(e) => setCvv(e.target.value.replace(/\D/g, ''))}
            required
          />
          <Field
            label="Name on card"
            autoComplete="cc-name"
            value={holder}
            onChange={(e) => setHolder(e.target.value)}
            required
          />
        </fieldset>

        {error && (
          <p className="error" role="alert">
            {error}
          </p>
        )}
        {stage && (
          <p className="notice" role="status">
            {stage}
          </p>
        )}

        <button type="submit" disabled={busy || lines.length === 0}>
          {busy ? 'Processing…' : `Pay ${formatMoney(totalMinor, currency)}`}
        </button>
      </form>
    </section>
  );
}
