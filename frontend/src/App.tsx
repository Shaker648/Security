import { Link, Navigate, Route, Routes, useNavigate } from 'react-router-dom';

import { useAuth } from './app/AuthContext';
import { useItinerary } from './app/ItineraryContext';
import { RequireAuth, RequirePermission } from './app/guards';
import { can, ROLE_LABELS } from './security/rbac';
import { FlightSearchPage } from './pages/FlightSearchPage';
import { BookingPage } from './pages/BookingPage';
import { BookingsPage } from './pages/BookingsPage';
import { CheckInPage } from './pages/CheckInPage';
import { BoardingPassPage } from './pages/BoardingPassPage';
import { GatePage } from './pages/GatePage';
import { LoginPage } from './pages/LoginPage';
import { RegisterPage } from './pages/RegisterPage';
import { AuditPage } from './pages/AuditPage';

export default function App() {
  const { session, role, signOut, idleWarningSeconds, staySignedIn } = useAuth();
  const { legs } = useItinerary();
  const navigate = useNavigate();

  return (
    <div className="shell">
      <header>
        <Link to="/flights" className="brand">
          SkyGate
        </Link>

        <nav aria-label="Main">
          <Link to="/flights">Flights</Link>
          {/* Rendered only for roles that hold the permission. The endpoint
              enforces it again — this just keeps the nav honest. */}
          {can(role, 'booking:create') && <Link to="/book">Itinerary ({legs.length})</Link>}
          {session && <Link to="/bookings">Bookings</Link>}
          {can(role, 'boardingpass:verify') && <Link to="/gate">Gate</Link>}
          {can(role, 'audit:view') && <Link to="/admin/audit">Audit log</Link>}
        </nav>

        <div className="account">
          {session ? (
            <>
              <span className="muted">
                {session.email} &middot; {ROLE_LABELS[session.role]}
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
          <Route path="/" element={<Navigate to="/flights" replace />} />
          <Route path="/flights" element={<FlightSearchPage />} />
          <Route path="/login" element={<LoginPage />} />
          <Route path="/register" element={<RegisterPage />} />
          <Route
            path="/book"
            element={
              <RequireAuth>
                <RequirePermission permission="booking:create">
                  <BookingPage />
                </RequirePermission>
              </RequireAuth>
            }
          />
          <Route
            path="/bookings"
            element={
              <RequireAuth>
                <BookingsPage />
              </RequireAuth>
            }
          />
          <Route
            path="/checkin/:pnr"
            element={
              <RequireAuth>
                <CheckInPage />
              </RequireAuth>
            }
          />
          <Route
            path="/boarding-pass/:pnr"
            element={
              <RequireAuth>
                <BoardingPassPage />
              </RequireAuth>
            }
          />
          <Route
            path="/gate"
            element={
              <RequireAuth>
                <RequirePermission permission="boardingpass:verify">
                  <GatePage />
                </RequirePermission>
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
