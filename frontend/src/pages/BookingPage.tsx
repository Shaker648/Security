import { useState, type FormEvent } from 'react';
import { useNavigate } from 'react-router-dom';

import { Field } from '../components/Field';
import { useItinerary } from '../app/ItineraryContext';
import { formatMoney, formatTime } from '../app/format';
import { useAuth } from '../app/AuthContext';
import * as api from '../api/endpoints';
import { ApiError } from '../api/errors';
import { buildDualSignedPayment, CardValidationError, type OrderInfo } from '../security/payment';
import { cleanText, maskPan } from '../security/sanitize';
import { EMAIL_PATTERN } from '../security/validate';

/**
 * Booking and payment.
 *
 * The card fields exist only inside this component's state, for as long as the
 * form is open. They are never put in the itinerary context, never logged,
 * never sent to our own API in the clear, and the state is cleared as soon as
 * the envelope is built. What leaves the browser is the dual-signed structure
 * described in security/payment.ts: the airline gets the itinerary and a
 * digest, the gateway gets the card data, and neither gets both.
 *
 * Note what is *absent* from this form: passport and nationality. They belong
 * to check-in, not to payment, so they never touch the gateway envelope at all.
 */
export function BookingPage() {
  const { legs, passengers, totalMinor, currency, clear } = useItinerary();
  const { signingKey, session } = useAuth();
  const navigate = useNavigate();

  const [pan, setPan] = useState('');
  const [expiry, setExpiry] = useState('');
  const [cvv, setCvv] = useState('');
  const [holder, setHolder] = useState('');
  const [passengerName, setPassengerName] = useState('');
  const [contactEmail, setContactEmail] = useState(session?.email ?? '');
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [stage, setStage] = useState<string | null>(null);

  async function submit(event: FormEvent) {
    event.preventDefault();
    setError(null);

    if (legs.length === 0) {
      setError('Select at least one flight first.');
      return;
    }
    if (!signingKey) {
      setError('No signing key is available for this session. Sign in again to continue.');
      return;
    }
    if (cleanText(passengerName, 120).length < 3) {
      setError('Enter the lead passenger name as it appears on their passport.');
      return;
    }
    if (!EMAIL_PATTERN.test(contactEmail.trim())) {
      setError('Enter a valid contact e-mail address.');
      return;
    }

    setBusy(true);
    try {
      setStage('Fetching the payment gateway key…');
      const gatewayKey = await api.fetchGatewayKey();

      const orderInfo: OrderInfo = {
        itinerary: legs,
        passengers,
        totalMinor,
        currency,
        passengerName: cleanText(passengerName, 120),
        contactEmail: contactEmail.trim().toLowerCase(),
        placedAt: new Date().toISOString(),
      };

      setStage('Encrypting card details and signing the booking…');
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

      setStage('Confirming with the airline…');
      const booking = await api.createBooking(payload);

      clear();
      navigate('/bookings', { replace: true, state: { justBooked: booking.pnr } });
    } catch (err) {
      if (err instanceof CardValidationError) setError(err.message);
      else if (err instanceof ApiError) setError(err.message);
      else setError('The booking could not be completed.');
    } finally {
      setBusy(false);
      setStage(null);
    }
  }

  return (
    <section className="panel">
      <h2>Confirm booking</h2>

      <table className="itinerary">
        <thead>
          <tr>
            <th scope="col">Flight</th>
            <th scope="col">Route</th>
            <th scope="col">Departs</th>
            <th scope="col">Fare &times; {passengers}</th>
          </tr>
        </thead>
        <tbody>
          {legs.map((leg) => (
            <tr key={leg.flightNo}>
              <td>{leg.flightNo}</td>
              <td>
                {leg.origin} → {leg.destination}
              </td>
              <td>{formatTime(leg.departsAt)}</td>
              <td>{formatMoney(leg.fareMinor * passengers, currency)}</td>
            </tr>
          ))}
        </tbody>
        <tfoot>
          <tr>
            <th scope="row" colSpan={3}>
              Total
            </th>
            <td>{formatMoney(totalMinor, currency)}</td>
          </tr>
        </tfoot>
      </table>

      <form onSubmit={submit} noValidate autoComplete="off">
        <fieldset>
          <legend>Lead passenger</legend>
          <Field
            label="Full name (as on passport)"
            value={passengerName}
            autoComplete="name"
            onChange={(e) => setPassengerName(e.target.value)}
            required
          />
          <Field
            label="Contact e-mail"
            type="email"
            value={contactEmail}
            autoComplete="email"
            onChange={(e) => setContactEmail(e.target.value)}
            required
          />
          <p className="muted">
            Passport details are collected at check-in, not here — they are not part of the payment.
          </p>
        </fieldset>

        <fieldset>
          <legend>Card details</legend>
          <p className="muted">
            These fields are encrypted in your browser to the payment gateway&rsquo;s public key. The
            airline only ever sees the last four digits.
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

        <button type="submit" disabled={busy || legs.length === 0}>
          {busy ? 'Processing…' : `Pay ${formatMoney(totalMinor, currency)}`}
        </button>
      </form>
    </section>
  );
}
