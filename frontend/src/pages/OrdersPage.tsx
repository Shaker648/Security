import { useEffect, useState } from 'react';
import { useLocation } from 'react-router-dom';

import * as api from '../api/endpoints';
import { ApiError } from '../api/errors';
import { formatMoney } from '../app/BasketContext';
import { useAuth } from '../app/AuthContext';
import { canOpenOrder } from '../security/rbac';
import type { Order } from '../api/schemas';

export function OrdersPage() {
  const { role, session } = useAuth();
  const location = useLocation();
  const justPlaced = (location.state as { justPlaced?: string } | null)?.justPlaced;

  const [orders, setOrders] = useState<Order[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    api
      .fetchOrders()
      .then(setOrders)
      .catch((err: unknown) => {
        setError(err instanceof ApiError ? err.message : 'Could not load your orders.');
      })
      .finally(() => setLoading(false));
  }, []);

  // The server already filters by ownership. Filtering again on the client is
  // belt and braces: if a backend change ever widened that query by accident,
  // a customer still would not see another customer's order here.
  const visible = orders.filter((order) => canOpenOrder(role, session?.userId ?? null, order.ownerId));

  if (loading) return <p>Loading orders…</p>;
  if (error) return <p className="error">{error}</p>;

  return (
    <section>
      <h2>Orders</h2>

      {justPlaced && (
        <p className="notice" role="status">
          Order {justPlaced} was authorised.
        </p>
      )}

      {visible.length === 0 ? (
        <p>No orders yet.</p>
      ) : (
        <table className="orders">
          <thead>
            <tr>
              <th scope="col">Order</th>
              <th scope="col">Placed</th>
              <th scope="col">Card</th>
              <th scope="col">Total</th>
              <th scope="col">Status</th>
            </tr>
          </thead>
          <tbody>
            {visible.map((order) => (
              <tr key={order.orderId}>
                <td>
                  <code>{order.orderId}</code>
                </td>
                <td>{new Date(order.placedAt).toLocaleString()}</td>
                <td>&bull;&bull;&bull;&bull; {order.cardLast4}</td>
                <td>{formatMoney(order.totalMinor, order.currency)}</td>
                <td>{order.status}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </section>
  );
}
