import { assessPassword } from '../security/password';

/**
 * Strength meter for the registration form. It shows the estimated entropy and
 * the specific reasons a password is rejected — a bare "password too weak"
 * message pushes people towards the smallest change that clears the bar, which
 * is usually appending "1!".
 */
export function PasswordStrength({ password, email }: { password: string; email?: string }) {
  if (!password) return null;

  const verdict = assessPassword(password, email);

  return (
    <div className="strength" aria-live="polite">
      <div className="strength-bar" role="img" aria-label={`Password strength: ${verdict.label}`}>
        {[0, 1, 2, 3].map((i) => (
          <span key={i} className={i < verdict.score ? `seg seg-${verdict.score}` : 'seg'} />
        ))}
      </div>
      <p className="strength-label">
        {verdict.label} &middot; about {verdict.bits} bits of entropy
      </p>
      {verdict.problems.length > 0 && (
        <ul className="strength-problems">
          {verdict.problems.map((problem) => (
            <li key={problem}>{problem}</li>
          ))}
        </ul>
      )}
    </div>
  );
}
