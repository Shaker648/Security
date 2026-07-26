import { useEffect, useState, type FormEvent } from 'react';

import * as api from '../api/endpoints';
import { ApiError } from '../api/errors';
import { formatTime } from '../app/format';
import { useAuth } from '../app/AuthContext';
import { can } from '../security/rbac';
import { decodeBarcode, verifyBoardingPass, type PassVerdict } from '../security/boardingPass';
import type { AirlineKey } from '../api/schemas';

/**
 * The gate console.
 *
 * This is the verification side of the boarding pass, and the reason the whole
 * mechanism is worth having. Everything pasted into the box below arrives from
 * outside any trust boundary: it is whatever was on the screen a passenger held
 * up. It is decoded, schema-validated, and signature-checked before a single
 * field of it is displayed.
 *
 * The airline's public key is fetched once and held for the session, because a
 * gate that had to reach the network for every scan would stop working the
 * moment the network did — which is exactly when a queue forms and staff start
 * waving people through.
 */
export function GatePage() {
  const { role } = useAuth();
  const [scan, setScan] = useState('');
  const [verdict, setVerdict] = useState<PassVerdict | null>(null);
  const [key, setKey] = useState<AirlineKey | null>(null);
  const [keyError, setKeyError] = useState<string | null>(null);
  const [boardError, setBoardError] = useState<string | null>(null);
  const [boarded, setBoarded] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    api
      .fetchAirlineKey()
      .then(setKey)
      .catch((err: unknown) => {
        setKeyError(
          err instanceof ApiError ? err.message : 'The airline signing key could not be fetched.',
        );
      });
  }, []);

  async function verify(event: FormEvent) {
    event.preventDefault();
    setBoardError(null);
    setBoarded(null);

    if (!key) {
      setVerdict({ valid: false, reason: 'No signing key loaded — cannot verify.' });
      return;
    }

    const pass = decodeBarcode(scan);
    if (!pass) {
      setVerdict({ valid: false, reason: 'This is not a readable boarding pass.' });
      return;
    }

    setVerdict(await verifyBoardingPass(pass, { airlineKeySpki: key.spki, keyId: key.keyId }));
  }

  async function board(pnr: string) {
    setBusy(true);
    setBoardError(null);
    try {
      await api.markBoarded(pnr);
      setBoarded(pnr);
      setScan('');
      setVerdict(null);
    } catch (err) {
      setBoardError(err instanceof ApiError ? err.message : 'The passenger could not be boarded.');
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="panel">
      <h2>Gate console</h2>

      {keyError && (
        <p className="error" role="alert">
          {keyError}
        </p>
      )}
      {key && (
        <p className="muted">
          Verifying against key <code>{key.keyId}</code>, valid until {formatTime(key.expiresAt)}.
        </p>
      )}
      {boarded && (
        <p className="notice" role="status">
          {boarded} boarded.
        </p>
      )}

      <form onSubmit={verify}>
        <label htmlFor="scan">Scanned pass</label>
        <textarea
          id="scan"
          rows={4}
          value={scan}
          spellCheck={false}
          autoComplete="off"
          placeholder="Paste the barcode payload from a boarding pass"
          onChange={(e) => setScan(e.target.value)}
        />
        <button type="submit" disabled={!scan.trim()}>
          Verify
        </button>
      </form>

      {verdict &&
        (verdict.valid ? (
          <div className="verdict verdict-ok" role="status">
            <h3>Valid pass</h3>
            <dl>
              <dt>Passenger</dt>
              <dd>{verdict.pass.passengerName}</dd>
              <dt>Flight</dt>
              <dd>
                {verdict.pass.flightNo} &middot; {verdict.pass.origin} → {verdict.pass.destination}
              </dd>
              <dt>Seat</dt>
              <dd>{verdict.pass.seat}</dd>
              <dt>Gate</dt>
              <dd>{verdict.pass.gate}</dd>
              <dt>Boarding</dt>
              <dd>{formatTime(verdict.pass.boardingTime)}</dd>
            </dl>

            <p className="muted">
              The signature proves the airline issued this pass unaltered. It does not prove who is
              holding it — check the passenger&rsquo;s document.
            </p>

            {/* The endpoint enforces this too; the button is hidden from a
                security officer, who may verify but must not board. */}
            {can(role, 'boarding:board') && (
              <button type="button" disabled={busy} onClick={() => void board(verdict.pass.pnr)}>
                {busy ? 'Boarding…' : 'Board passenger'}
              </button>
            )}
            {boardError && (
              <p className="error" role="alert">
                {boardError}
              </p>
            )}
          </div>
        ) : (
          <div className="verdict verdict-bad" role="alert">
            <h3>Refused</h3>
            <p>{verdict.reason}</p>
          </div>
        ))}
    </section>
  );
}
