import { useState, type FormEvent } from 'react';
import { useNavigate, useParams } from 'react-router-dom';

import { Field } from '../components/Field';
import * as api from '../api/endpoints';
import { ApiError } from '../api/errors';
import { maskPassport } from '../security/sanitize';
import { passportValid } from '../security/validate';

/** Route params come from the URL bar and are attacker-controlled. */
const PNR_PATTERN = /^[A-Z0-9]{6}$/;

/**
 * Check-in: the point where the system first handles travel-document data.
 *
 * The passport number is treated the same way the card number is at booking —
 * held in component state, sent once, and dropped. The difference is where it
 * goes: the card is sealed to the gateway because the airline must not read it,
 * whereas the airline legitimately needs the document number for the border
 * check. So it goes over TLS to the airline and nowhere else, and what comes
 * back and is retained is only the last three characters.
 *
 * Being explicit about that asymmetry is the point: "encrypt everything
 * sensitive to someone" is not a design. Who is allowed to read a given field
 * is what decides how it travels.
 */
export function CheckInPage() {
  const { pnr = '' } = useParams();
  const navigate = useNavigate();

  const [passportNumber, setPassportNumber] = useState('');
  const [nationality, setNationality] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const reference = pnr.toUpperCase();

  if (!PNR_PATTERN.test(reference)) {
    return <p className="error">That is not a valid booking reference.</p>;
  }

  async function submit(event: FormEvent) {
    event.preventDefault();
    setError(null);

    if (!passportValid(passportNumber)) {
      setError('Enter the passport number exactly as printed — 6 to 9 letters and digits.');
      return;
    }
    if (!/^[A-Z]{3}$/.test(nationality.toUpperCase())) {
      setError('Enter the three-letter nationality code from the passport, for example EGY.');
      return;
    }

    setBusy(true);
    try {
      await api.checkIn(reference, {
        passportNumber: passportNumber.replace(/\s/g, '').toUpperCase(),
        nationality: nationality.toUpperCase(),
      });

      // The document number has served its purpose; clear it before the
      // navigation rather than leaving it in state for the unmount to collect.
      setPassportNumber('');
      navigate(`/boarding-pass/${reference}`, { replace: true });
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Check-in could not be completed.');
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="panel">
      <h2>Check in — {reference}</h2>

      <form onSubmit={submit} noValidate autoComplete="off">
        <Field
          label="Passport number"
          value={passportNumber}
          autoComplete="off"
          maxLength={9}
          onChange={(e) => setPassportNumber(e.target.value.replace(/[^A-Za-z0-9]/g, '').toUpperCase())}
          hint={
            passportNumber.length >= 3
              ? `Will be stored as ${maskPassport(passportNumber)}`
              : undefined
          }
          required
        />
        <Field
          label="Nationality (3-letter code)"
          value={nationality}
          placeholder="EGY"
          maxLength={3}
          onChange={(e) => setNationality(e.target.value.replace(/[^A-Za-z]/g, '').toUpperCase())}
          required
        />

        <p className="muted">
          Your document number is sent once, over TLS, for the border check. Only the last three
          characters are kept against the booking.
        </p>

        {error && (
          <p className="error" role="alert">
            {error}
          </p>
        )}

        <button type="submit" disabled={busy}>
          {busy ? 'Checking in…' : 'Check in and issue boarding pass'}
        </button>
      </form>
    </section>
  );
}
