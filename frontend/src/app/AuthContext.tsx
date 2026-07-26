import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from 'react';

import { generateSigningKeyPair } from '../security/crypto';
import { startIdleWatch, type IdleWatcher } from '../security/idle';
import {
  clearSession,
  getSession,
  needsRefresh,
  subscribe,
  type Session,
} from '../security/tokenStore';
import { refreshSession } from '../api/client';
import * as api from '../api/endpoints';
import type { Role } from '../security/rbac';

interface AuthValue {
  session: Session | null;
  role: Role | null;
  /** Non-extractable ECDSA key used for the checkout dual signature. */
  signingKey: CryptoKey | null;
  idleWarningSeconds: number | null;
  beginLogin: (email: string, password: string) => Promise<{ challengeId: string }>;
  completeLogin: (challengeId: string, code: string) => Promise<void>;
  registerAccount: (email: string, password: string) => Promise<void>;
  signOut: (reason?: string) => Promise<void>;
  lastSignOutReason: string | null;
  staySignedIn: () => void;
}

const AuthContext = createContext<AuthValue | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [session, setSessionState] = useState<Session | null>(getSession());
  const [idleWarningSeconds, setIdleWarningSeconds] = useState<number | null>(null);
  const [lastSignOutReason, setLastSignOutReason] = useState<string | null>(null);
  const keyPairRef = useRef<CryptoKeyPair | null>(null);
  const watcherRef = useRef<IdleWatcher | null>(null);

  useEffect(() => subscribe(setSessionState), []);

  const signOut = useCallback(async (reason?: string) => {
    try {
      if (getSession()) await api.logout();
    } finally {
      clearSession();
      keyPairRef.current = null;
      setLastSignOutReason(reason ?? null);
      setIdleWarningSeconds(null);
    }
  }, []);

  // Idle and absolute timeout only run while there is something to protect.
  useEffect(() => {
    if (!session) {
      watcherRef.current?.stop();
      watcherRef.current = null;
      return;
    }

    watcherRef.current = startIdleWatch({
      onWarn: (secondsLeft) => setIdleWarningSeconds(secondsLeft),
      onTimeout: () => {
        void signOut('You were signed out after 15 minutes of inactivity.');
      },
    });

    return () => {
      watcherRef.current?.stop();
      watcherRef.current = null;
    };
  }, [session, signOut]);

  // Renew the access token slightly before it lapses so a click during
  // checkout does not hit a 401 and bounce the user to the login screen.
  useEffect(() => {
    if (!session) return;
    const timer = setInterval(() => {
      if (needsRefresh()) {
        void refreshSession().then((ok) => {
          if (!ok) void signOut('Your session could not be renewed. Please sign in again.');
        });
      }
    }, 30_000);
    return () => clearInterval(timer);
  }, [session, signOut]);

  const registerAccount = useCallback(async (email: string, password: string) => {
    // The signing key pair is created here, at sign-up, and the public half is
    // registered with the account. The private half never leaves the browser
    // and is not extractable even from this code.
    const pair = await generateSigningKeyPair();
    keyPairRef.current = pair;
    const publicKeyJwk = await crypto.subtle.exportKey('jwk', pair.publicKey);
    await api.register({ email, password, publicKeyJwk });
  }, []);

  const beginLogin = useCallback(async (email: string, password: string) => {
    const result = await api.login(email, password);
    if (!result.mfaRequired || !result.challengeId) {
      // The contract says a password alone never yields a session. If the
      // server ever says otherwise, treat it as a downgrade attempt.
      throw new Error('unexpected_login_response');
    }
    return { challengeId: result.challengeId };
  }, []);

  const completeLogin = useCallback(async (challengeId: string, code: string) => {
    await api.verifyMfa(challengeId, code);
    if (!keyPairRef.current) {
      keyPairRef.current = await generateSigningKeyPair();
    }
    setLastSignOutReason(null);
  }, []);

  const staySignedIn = useCallback(() => {
    watcherRef.current?.poke();
    setIdleWarningSeconds(null);
  }, []);

  const value = useMemo<AuthValue>(
    () => ({
      session,
      role: session?.role ?? null,
      signingKey: keyPairRef.current?.privateKey ?? null,
      idleWarningSeconds,
      beginLogin,
      completeLogin,
      registerAccount,
      signOut,
      lastSignOutReason,
      staySignedIn,
    }),
    [session, idleWarningSeconds, beginLogin, completeLogin, registerAccount, signOut, lastSignOutReason, staySignedIn],
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthValue {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error('useAuth used outside AuthProvider');
  return ctx;
}
