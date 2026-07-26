import { Navigate, useLocation } from 'react-router-dom';
import type { ReactNode } from 'react';

import { can, type Permission } from '../security/rbac';
import { useAuth } from './AuthContext';

/**
 * Route guards.
 *
 * These are a usability control, not an authorisation boundary — see the note
 * at the top of security/rbac.ts. Anyone can bypass them with devtools; what
 * they cannot bypass is the server-side check on the endpoint the page would
 * call, which returns 403 and leaves the page with nothing to display.
 */

export function RequireAuth({ children }: { children: ReactNode }) {
  const { session, ready } = useAuth();
  const location = useLocation();

  // Waiting on the boot-time refresh. Without this a reload of a protected
  // page would bounce to the login screen for a moment before the restored
  // session arrived.
  if (!ready) return <p>Restoring your session…</p>;

  if (!session) {
    // Remember where they were headed, but only the path — carrying a full URL
    // through a redirect parameter is how open-redirect bugs start.
    return <Navigate to="/login" replace state={{ from: location.pathname }} />;
  }
  return <>{children}</>;
}

export function RequirePermission({
  permission,
  children,
}: {
  permission: Permission;
  children: ReactNode;
}) {
  const { session, role, ready } = useAuth();

  if (!ready) return <p>Restoring your session…</p>;
  if (!session) return <Navigate to="/login" replace />;
  if (!can(role, permission)) {
    return (
      <section className="panel">
        <h2>Not available</h2>
        <p>
          Your account does not have the <code>{permission}</code> permission. If you believe this
          is wrong, contact an administrator.
        </p>
      </section>
    );
  }
  return <>{children}</>;
}
