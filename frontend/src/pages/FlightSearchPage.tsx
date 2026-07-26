import { useEffect, useMemo, useState } from 'react';

import * as api from '../api/endpoints';
import { ApiError } from '../api/errors';
import { useItinerary, MAX_PASSENGERS } from '../app/ItineraryContext';
import { formatDuration, formatMoney, formatTime } from '../app/format';
import { cleanText } from '../security/sanitize';
import type { Flight } from '../api/schemas';

export function FlightSearchPage() {
  const [flights, setFlights] = useState<Flight[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [origin, setOrigin] = useState('');
  const [destination, setDestination] = useState('');

  const { legs, passengers, setPassengers, add, remove } = useItinerary();
  const selected = useMemo(() => new Set(legs.map((leg) => leg.flightNo)), [legs]);

  useEffect(() => {
    api
      .searchFlights()
      .then(setFlights)
      .catch((err: unknown) => {
        setError(err instanceof ApiError ? err.message : 'Could not load the schedule.');
      })
      .finally(() => setLoading(false));
  }, []);

  // Filtering happens on the loaded list rather than by refetching per
  // keystroke: it keeps the search responsive and gives the rate limiter on
  // /flights nothing to trip over.
  const visible = flights.filter(
    (flight) =>
      (!origin || flight.origin === origin.toUpperCase()) &&
      (!destination || flight.destination === destination.toUpperCase()),
  );

  if (loading) return <p>Loading the schedule…</p>;
  if (error) return <p className="error">{error}</p>;

  return (
    <section>
      <h2>Departures</h2>

      <form className="search" onSubmit={(e) => e.preventDefault()}>
        <label>
          From
          <input
            value={origin}
            maxLength={3}
            placeholder="CAI"
            onChange={(e) => setOrigin(e.target.value.replace(/[^A-Za-z]/g, '').toUpperCase())}
          />
        </label>
        <label>
          To
          <input
            value={destination}
            maxLength={3}
            placeholder="DXB"
            onChange={(e) => setDestination(e.target.value.replace(/[^A-Za-z]/g, '').toUpperCase())}
          />
        </label>
        <label>
          Passengers
          <input
            type="number"
            min={1}
            max={MAX_PASSENGERS}
            value={passengers}
            onChange={(e) => setPassengers(Number(e.target.value))}
          />
        </label>
      </form>

      {visible.length === 0 ? (
        <p>No flights match that search.</p>
      ) : (
        <ul className="flights">
          {visible.map((flight) => (
            <li key={flight.flightNo} className="flight">
              <div className="flight-route">
                <span className="code">{flight.origin}</span>
                <span aria-hidden="true">→</span>
                <span className="code">{flight.destination}</span>
              </div>

              <div className="flight-detail">
                <h3>
                  {flight.flightNo} <span className="muted">{flight.aircraft}</span>
                </h3>
                <p>
                  {formatTime(flight.departsAt)} &middot;{' '}
                  {formatDuration(flight.departsAt, flight.arrivesAt)}
                </p>
                {flight.operatorNote && (
                  /*
                   * Operator notes are airline-controlled content and the most
                   * plausible stored-XSS vector in this app. Two things protect
                   * the render: the value goes through cleanText so control
                   * characters and runaway length are stripped, and it is
                   * interpolated as a JSX child, which React escapes. There is no
                   * dangerouslySetInnerHTML anywhere in this codebase — see the
                   * grep assertion in tests/xss.test.tsx that keeps it that way.
                   */
                  <p className="operator-note">{cleanText(flight.operatorNote, 200)}</p>
                )}
                <p className="muted">{flight.seatsAvailable} seats left</p>
              </div>

              <div className="flight-action">
                <p className="price">{formatMoney(flight.fareMinor, flight.currency)}</p>
                {selected.has(flight.flightNo) ? (
                  <button type="button" onClick={() => remove(flight.flightNo)}>
                    Remove
                  </button>
                ) : (
                  <button
                    type="button"
                    disabled={flight.seatsAvailable < passengers}
                    onClick={() => add(flight)}
                  >
                    Select
                  </button>
                )}
              </div>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}
