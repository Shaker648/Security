import { useCallback, useEffect, useState } from 'react';
import { Link, useLocation } from 'react-router-dom';

import * as api from '../api/endpoints';
import { ApiError } from '../api/errors';
import { formatMoney, formatTime } from '../app/format';
import { useAuth } from '../app/AuthContext';
import { can, canCheckIn, canOpenBooking } from '../security/rbac';
import type { Booking } from '../api/schemas';

const STATUS_LABELS: Record<Booking['status'], string> = {
  confirmed: 'Confirmed',
  checked_in: 'Checked in',
  boarded: 'Boarded',
  cancelled: 'Cancelled',
};

export function BookingsPage() {
  const { role, session } = useAuth();
  const location = useLocation();
  const justBooked = (location.state as { justBooked?: string } | null)?.justBooked;

  const [bookings, setBookings] = useState<Booking[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [busyPnr, setBusyPnr] = useState<string | null>(null);

  const load = useCallback(() => {
    api
      .fetchBookings()
      .then(setBookings)
      .catch((err: unknown) => {
        setError(err instanceof ApiError ? err.message : 'Could not load your bookings.');
      })
      .finally(() => setLoading(false));
  }, []);

  useEffect(load, [load]);

  async function cancel(pnr: string) {
    setBusyPnr(pnr);
    setError(null);
    try {
      const updated = await api.cancelBooking(pnr);
      setBookings((current) => current.map((b) => (b.pnr === pnr ? updated : b)));
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'The booking could not be cancelled.');
    } finally {
      setBusyPnr(null);
    }
  }

  // The server already filters by ownership. Filtering again on the client is
  // belt and braces: if a backend change ever widened that query by accident,
  // a passenger still would not see another passenger's booking here.
  const visible = bookings.filter((b) => canOpenBooking(role, session?.userId ?? null, b.ownerId));

  if (loading) return <p>Loading bookings…</p>;

  return (
    <section>
      <h2>{can(role, 'booking:view-any') ? 'All bookings' : 'My bookings'}</h2>

      {justBooked && (
        <p className="notice" role="status">
          Booking {justBooked} is confirmed. You can check in from here.
        </p>
      )}
      {error && (
        <p className="error" role="alert">
          {error}
        </p>
      )}

      {visible.length === 0 ? (
        <p>No bookings yet.</p>
      ) : (
        <table className="bookings">
          <thead>
            <tr>
              <th scope="col">Reference</th>
              <th scope="col">Flight</th>
              <th scope="col">Passenger</th>
              <th scope="col">Departs</th>
              <th scope="col">Seat</th>
              <th scope="col">Paid</th>
              <th scope="col">Status</th>
              <th scope="col">
                <span className="sr-only">Actions</span>
              </th>
            </tr>
          </thead>
          <tbody>
            {visible.map((booking) => {
              const owned = session?.userId === booking.ownerId;
              const checkInAllowed =
                booking.status === 'confirmed' &&
                canCheckIn(role, session?.userId ?? null, booking.ownerId);

              return (
                <tr key={booking.pnr}>
                  <td>
                    <code>{booking.pnr}</code>
                  </td>
                  <td>
                    {booking.flightNo}
                    <span className="muted">
                      {' '}
                      {booking.origin} → {booking.destination}
                    </span>
                  </td>
                  <td>
                    {booking.passengerName}
                    {booking.passportLast3 && (
                      <span className="muted"> &middot; doc ***{booking.passportLast3}</span>
                    )}
                  </td>
                  <td>{formatTime(booking.departsAt)}</td>
                  <td>{booking.seat ?? '—'}</td>
                  <td>
                    {formatMoney(booking.totalMinor, booking.currency)}
                    <span className="muted"> &bull;&bull;&bull;&bull; {booking.cardLast4}</span>
                  </td>
                  <td>
                    <span className={`status status-${booking.status}`}>
                      {STATUS_LABELS[booking.status]}
                    </span>
                  </td>
                  <td className="row-actions">
                    {checkInAllowed && <Link to={`/checkin/${booking.pnr}`}>Check in</Link>}
                    {(booking.status === 'checked_in' || booking.status === 'boarded') && owned && (
                      <Link to={`/boarding-pass/${booking.pnr}`}>Boarding pass</Link>
                    )}
                    {can(role, 'booking:cancel') && booking.status !== 'cancelled' && (
                      <button
                        type="button"
                        className="link-button"
                        disabled={busyPnr === booking.pnr}
                        onClick={() => void cancel(booking.pnr)}
                      >
                        {busyPnr === booking.pnr ? 'Cancelling…' : 'Cancel'}
                      </button>
                    )}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      )}
    </section>
  );
}
