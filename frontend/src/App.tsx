import { Link, Navigate, Route, Routes, useNavigate } from 'react-router-dom';

import { useAuth } from './app/AuthContext';
import { useBasket } from './app/BasketContext';
import { RequireAuth, RequirePermission } from './app/guards';
import { can } from './security/rbac';
import { CatalogPage } from './pages/CatalogPage';
import { CheckoutPage } from './pages/CheckoutPage';
import { LoginPage } from './pages/LoginPage';
import { OrdersPage } from './pages/OrdersPage';
import { RegisterPage } from './pages/RegisterPage';
import { AuditPage } from './pages/AuditPage';

export default function App() {
  const { session, role, signOut, idleWarningSeconds, staySignedIn } = useAuth();
  const { lines } = useBasket();
  const navigate = useNavigate();

  return (
    <div className="shell">
      <header>
        <Link to="/catalog" className="brand">
          SafeCart
        </Link>

        <nav aria-label="Main">
          <Link to="/catalog">Catalogue</Link>
          {session && <Link to="/checkout">Basket ({lines.length})</Link>}
          {session && <Link to="/orders">Orders</Link>}
          {/* Rendered only for roles that hold the permission. The endpoint
              enforces it again — this just keeps the nav honest. */}
          {can(role, 'audit:view') && <Link to="/admin/audit">Audit log</Link>}
        </nav>

        <div className="account">
          {session ? (
            <>
              <span className="muted">
                {session.email} &middot; {session.role}
              </span>
              <button
                type="button"
                onClick={() => {
                  void signOut().then(() => navigate('/login'));
                }}
              >
                Sign out
              </button>
            </>
          ) : (
            <Link to="/login">Sign in</Link>
          )}
        </div>
      </header>

      {idleWarningSeconds !== null && (
        <div className="idle-warning" role="alertdialog" aria-label="Session about to expire">
          <p>
            You will be signed out in about {idleWarningSeconds} seconds because of inactivity.
          </p>
          <button type="button" onClick={staySignedIn}>
            Stay signed in
          </button>
        </div>
      )}

      <main>
        <Routes>
          <Route path="/" element={<Navigate to="/catalog" replace />} />
          <Route path="/catalog" element={<CatalogPage />} />
          <Route path="/login" element={<LoginPage />} />
          <Route path="/register" element={<RegisterPage />} />
          <Route
            path="/checkout"
            element={
              <RequireAuth>
                <RequirePermission permission="order:create">
                  <CheckoutPage />
                </RequirePermission>
              </RequireAuth>
            }
          />
          <Route
            path="/orders"
            element={
              <RequireAuth>
                <OrdersPage />
              </RequireAuth>
            }
          />
          <Route
            path="/admin/audit"
            element={
              <RequireAuth>
                <RequirePermission permission="audit:view">
                  <AuditPage />
                </RequirePermission>
              </RequireAuth>
            }
          />
          <Route path="*" element={<p>That page does not exist.</p>} />
        </Routes>
      </main>

      <footer>
        <p className="muted">
          CSCI34H group project &middot; Frontend / API security module
        </p>
      </footer>
    </div>
  );
}
