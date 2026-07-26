import { useState, type FormEvent } from 'react';
import { Link, useNavigate } from 'react-router-dom';

import { Field } from '../components/Field';
import { PasswordStrength } from '../components/PasswordStrength';
import { useAuth } from '../app/AuthContext';
import { assessPassword } from '../security/password';
import { emailField, ValidationError } from '../security/validate';
import { ApiError } from '../api/errors';

export function RegisterPage() {
  const { registerAccount } = useAuth();
  const navigate = useNavigate();

  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [confirm, setConfirm] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [done, setDone] = useState(false);

  async function submit(event: FormEvent) {
    event.preventDefault();
    setError(null);

    try {
      emailField(email, 'email');
    } catch (err) {
      setError(err instanceof ValidationError ? 'Enter a valid e-mail address.' : 'Invalid input.');
      return;
    }

    const verdict = assessPassword(password, email);
    if (!verdict.acceptable) {
      setError(verdict.problems[0] ?? 'Choose a stronger password.');
      return;
    }
    if (password !== confirm) {
      setError('The two passwords do not match.');
      return;
    }

    setBusy(true);
    try {
      await registerAccount(email, password);
      setDone(true);
    } catch (err) {
      setError(
        err instanceof ApiError ? err.message : 'Registration could not be completed. Try again.',
      );
    } finally {
      setBusy(false);
    }
  }

  if (done) {
    return (
      <section className="panel narrow">
        <h2>Check your inbox</h2>
        {/* Deliberately the same message whether or not the address was already
            registered — a "that e-mail is taken" response is an account
            enumeration oracle. */}
        <p>
          If <strong>{email}</strong> can be registered, we have sent a confirmation link. Follow it
          to finish setting up your account and enrol your authenticator app.
        </p>
        <button type="button" onClick={() => navigate('/login')}>
          Back to sign in
        </button>
      </section>
    );
  }

  return (
    <section className="panel narrow">
      <h2>Create an account</h2>
      <form onSubmit={submit} noValidate>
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
          autoComplete="new-password"
          hint="At least 12 characters. A passphrase of three or four unrelated words works well."
          onChange={(e) => setPassword(e.target.value)}
          required
        />
        <PasswordStrength password={password} email={email} />
        <Field
          label="Confirm password"
          type="password"
          value={confirm}
          autoComplete="new-password"
          onChange={(e) => setConfirm(e.target.value)}
          required
        />
        {error && (
          <p className="error" role="alert">
            {error}
          </p>
        )}
        <button type="submit" disabled={busy}>
          {busy ? 'Creating…' : 'Create account'}
        </button>
        <p className="muted">
          Already registered? <Link to="/login">Sign in</Link>
        </p>
      </form>
    </section>
  );
}
