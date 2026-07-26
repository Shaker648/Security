import { useEffect, useState } from 'react';
import { useParams } from 'react-router-dom';

import * as api from '../api/endpoints';
import { ApiError } from '../api/errors';
import { formatTime } from '../app/format';
import { encodeBarcode, verifyBoardingPass, type PassVerdict } from '../security/boardingPass';
import type { BoardingPass } from '../api/schemas';

const PNR_PATTERN = /^[A-Z0-9]{6}$/;

/**
 * The passenger's own copy of the pass.
 *
 * The client verifies the airline's signature before rendering, which may look
 * redundant — we just fetched it from the airline over TLS. It is not. TLS
 * proves who we talked to; it says nothing about whether the object we were
 * handed is the one the signing service actually issued. Checking here means a
 * pass mangled by a caching proxy, a rewriting middlebox, or a compromised API
 * host shows as unverified on the passenger's own screen rather than being
 * discovered at the gate.
 */
export function BoardingPassPage() {
  const { pnr = '' } = useParams();
  const reference = pnr.toUpperCase();

  const [pass, setPass] = useState<BoardingPass | null>(null);
  const [verdict, setVerdict] = useState<PassVerdict | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    if (!PNR_PATTERN.test(reference)) {
      setError('That is not a valid booking reference.');
      setLoading(false);
      return;
    }

    let cancelled = false;

    void (async () => {
      try {
        const [issued, key] = await Promise.all([
          api.fetchBoardingPass(reference),
          api.fetchAirlineKey(),
        ]);
        if (cancelled) return;

        const result = await verifyBoardingPass(issued, {
          airlineKeySpki: key.spki,
          keyId: key.keyId,
        });
        if (cancelled) return;

        setPass(issued);
        setVerdict(result);
      } catch (err) {
        if (!cancelled) {
          setError(err instanceof ApiError ? err.message : 'The boarding pass could not be loaded.');
        }
      } finally {
        if (!cancelled) setLoading(false);
      }
    })();

    return () => {
      cancelled = true;
    };
  }, [reference]);

  if (loading) return <p>Loading boarding pass…</p>;
  if (error) return <p className="error">{error}</p>;
  if (!pass || !verdict) return <p className="error">No boarding pass has been issued.</p>;

  return (
    <section className="panel">
      <h2>Boarding pass</h2>

      {verdict.valid ? (
        <p className="notice" role="status">
          Signature verified against the airline&rsquo;s published key.
        </p>
      ) : (
        <p className="error" role="alert">
          This pass did not verify: {verdict.reason} Do not travel on it — contact the airline.
        </p>
      )}

      <div className={`boarding-pass ${verdict.valid ? '' : 'boarding-pass-invalid'}`}>
        <div className="bp-row">
          <div>
            <span className="bp-label">Passenger</span>
            <strong>{pass.passengerName}</strong>
          </div>
          <div>
            <span className="bp-label">Reference</span>
            <strong>
              <code>{pass.pnr}</code>
            </strong>
          </div>
        </div>

        <div className="bp-row bp-route">
          <div>
            <span className="bp-label">From</span>
            <strong className="code">{pass.origin}</strong>
          </div>
          <span aria-hidden="true">✈</span>
          <div>
            <span className="bp-label">To</span>
            <strong className="code">{pass.destination}</strong>
          </div>
        </div>

        <div className="bp-row">
          <div>
            <span className="bp-label">Flight</span>
            <strong>{pass.flightNo}</strong>
          </div>
          <div>
            <span className="bp-label">Gate</span>
            <strong>{pass.gate}</strong>
          </div>
          <div>
            <span className="bp-label">Seat</span>
            <strong>{pass.seat}</strong>
          </div>
          <div>
            <span className="bp-label">Seq</span>
            <strong>{pass.sequence}</strong>
          </div>
        </div>

        <div className="bp-row">
          <div>
            <span className="bp-label">Boarding</span>
            <strong>{formatTime(pass.boardingTime)}</strong>
          </div>
        </div>

        {/*
          Stand-in for the 2D barcode. It is rendered as selectable text so the
          gate console demo can be driven by copy-paste — see security/
          boardingPass.ts on why the encoding provides no confidentiality and is
          not relied on for any.
        */}
        <div className="bp-barcode">
          <span className="bp-label">Scan at the gate</span>
          <code>{encodeBarcode(pass)}</code>
        </div>
      </div>
    </section>
  );
}
