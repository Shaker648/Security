import { useEffect, useState } from 'react';

import * as api from '../api/endpoints';
import { ApiError } from '../api/errors';
import type { AuditEvent } from '../api/schemas';

/**
 * Admin-only view of the security event log.
 *
 * The events shown here are produced by the backend, not by the client — a log
 * the client writes is a log an attacker controls. The page is only useful for
 * an admin, and the endpoint returns 403 to anyone else regardless of what the
 * route guard decided to render.
 */
export function AuditPage() {
  const [events, setEvents] = useState<AuditEvent[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    api
      .fetchAuditLog()
      .then(setEvents)
      .catch((err: unknown) => {
        setError(err instanceof ApiError ? err.message : 'Could not load the audit log.');
      })
      .finally(() => setLoading(false));
  }, []);

  if (loading) return <p>Loading audit log…</p>;
  if (error) return <p className="error">{error}</p>;

  return (
    <section>
      <h2>Security audit log</h2>
      <p className="muted">Most recent 200 events, newest first.</p>

      <table className="audit">
        <thead>
          <tr>
            <th scope="col">Time</th>
            <th scope="col">Actor</th>
            <th scope="col">Action</th>
            <th scope="col">Outcome</th>
            <th scope="col">Detail</th>
          </tr>
        </thead>
        <tbody>
          {events.map((event) => (
            <tr key={event.eventId} className={event.outcome === 'denied' ? 'denied' : undefined}>
              <td>{new Date(event.at).toLocaleTimeString()}</td>
              <td>{event.actor}</td>
              <td>{event.action}</td>
              <td>{event.outcome}</td>
              <td>{event.detail}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </section>
  );
}
