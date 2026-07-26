import { useState, type FormEvent } from 'react';
import { useLocation, useNavigate, Link } from 'react-router-dom';

import { Field } from '../components/Field';
import { useAuth } from '../app/AuthContext';
import { ApiError } from '../api/errors';
import { emailField, totpField, ValidationError } from '../security/validate';

type Stage = 'credentials' | 'second-factor';

export function LoginPage() {
  const { beginLogin, completeLogin, lastSignOutReason } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();

  const [stage, setStage] = useState<Stage>('credentials');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [code, setCode] = useState('');
  const [challengeId, setChallengeId] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const destination = (location.state as { from?: string } | null)?.from ?? '/flights';

  async function submitCredentials(event: FormEvent) {
    event.preventDefault();
    setError(null);

    try {
      emailField(email, 'email');
    } catch (err) {
      setError(err instanceof ValidationError ? 'Enter a valid e-mail address.' : 'Invalid input.');
      return;
    }
    if (password.length === 0) {
      setError('Enter your password.');
      return;
    }

    setBusy(true);
    try {
      const { challengeId: id } = await beginLogin(email, password);
      setChallengeId(id);
      setStage('second-factor');
      setPassword('');
    } catch (err) {
      // One message for "no such account" and "wrong password" alike. Telling
      // the two apart lets anyone confirm whether an address is registered.
      if (err instanceof ApiError && err.kind === 'rate-limited') {
        setError(
          err.retryAfter
            ? `Too many attempts. Try again in ${err.retryAfter} seconds.`
            : 'Too many attempts. Please wait before retrying.',
        );
      } else {
        setError('E-mail or password is incorrect.');
      }
    } finally {
      setBusy(false);
    }
  }

  async function submitCode(event: FormEvent) {
    event.preventDefault();
    setError(null);

    try {
      totpField(code, 'code');
    } catch {
      setError('Enter the six-digit code.');
      return;
    }

    setBusy(true);
    try {
      await completeLogin(challengeId, code);
      navigate(destination, { replace: true });
    } catch (err) {
      setError(
        err instanceof ApiError && err.kind === 'rate-limited'
          ? 'Too many attempts. Please wait before retrying.'
          : 'That code is not valid. Codes expire after 30 seconds.',
      );
      setCode('');
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="panel narrow">
      <h2>Sign in</h2>

      {lastSignOutReason && (
        <p className="notice" role="status">
          {lastSignOutReason}
        </p>
      )}

      {stage === 'credentials' ? (
        <form onSubmit={submitCredentials} noValidate>
          <Field
            label="E-mail"
            type="email"
            value={email}
            autoComplete="username"
            onChange={(e) => setEmail(e.target.value)}
            required
          />
          <Field
            label="Password"
            type="password"
            value={password}
            autoComplete="current-password"
            onChange={(e) => setPassword(e.target.value)}
            required
          />
          {error && (
            <p className="error" role="alert">
              {error}
            </p>
          )}
          <button type="submit" disabled={busy}>
            {busy ? 'Checking…' : 'Continue'}
          </button>
          <p className="muted">
            No account? <Link to="/register">Create one</Link>
          </p>
        </form>
      ) : (
        <form onSubmit={submitCode} noValidate>
          <p>Enter the six-digit code from your authenticator app.</p>
          <Field
            label="Authentication code"
            inputMode="numeric"
            autoComplete="one-time-code"
            maxLength={6}
            value={code}
            onChange={(e) => setCode(e.target.value.replace(/\D/g, ''))}
            required
          />
          {error && (
            <p className="error" role="alert">
              {error}
            </p>
          )}
          <button type="submit" disabled={busy}>
            {busy ? 'Verifying…' : 'Verify'}
          </button>
          <DemoCode />
        </form>
      )}
    </section>
  );
}

/**
 * Development helper: the mock backend uses a fixed TOTP secret, so this shows
 * the code that is currently valid and the demo does not need a phone.
 *
 * The mock is reached through a dynamic import inside the DEV guard, so the
 * module is never part of the production graph at all. Importing it at the top
 * of the file would leave the whole fake backend — seed accounts included — to
 * be removed by tree-shaking, which is not something to depend on.
 */
function DemoCode() {
  const [value, setValue] = useState('');

  if (!import.meta.env.DEV) return null;

  async function show(): Promise<void> {
    const { currentDemoCode } = await import('../mock/server');
    setValue(await currentDemoCode());
  }

  return (
    <p className="muted">
      <button type="button" className="link" onClick={() => void show()}>
        Show demo code
      </button>
      {value && <code> {value}</code>}
    </p>
  );
}
