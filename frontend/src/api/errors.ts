/**
 * A single error type for everything the API layer can go wrong with.
 *
 * The `message` field is what a component is allowed to render. It is chosen
 * from a fixed table below rather than taken from the response body — an error
 * string from the server is attacker-influenced data in the general case, and
 * server messages leak implementation detail ("duplicate key value violates
 * unique constraint users_email_key") that helps enumerate accounts.
 */

export type ApiErrorKind =
  | 'network'
  | 'timeout'
  | 'insecure-transport'
  | 'unauthenticated'
  | 'forbidden'
  | 'not-found'
  | 'validation'
  | 'conflict'
  | 'rate-limited'
  | 'server'
  | 'malformed-response';

const SAFE_MESSAGES: Record<ApiErrorKind, string> = {
  network: 'Could not reach SafeCart. Check your connection and try again.',
  timeout: 'The server took too long to respond. Please try again.',
  'insecure-transport': 'Refusing to send data over an unencrypted connection.',
  unauthenticated: 'Please sign in again to continue.',
  forbidden: 'You do not have permission to do that.',
  'not-found': 'We could not find what you asked for.',
  validation: 'Some of the details you entered are not valid.',
  conflict: 'That action conflicts with the current state. Reload and try again.',
  'rate-limited': 'Too many attempts. Please wait a moment before retrying.',
  server: 'Something went wrong on our side. Please try again shortly.',
  'malformed-response': 'The server sent a response we could not trust, so it was discarded.',
};

export class ApiError extends Error {
  readonly kind: ApiErrorKind;
  readonly status: number | null;
  /**
   * Per-field messages, only populated for `validation` and only when each
   * entry matches the strict shape the contract defines. Anything else is
   * dropped.
   */
  readonly fieldErrors: Record<string, string>;
  /** Seconds to wait, from Retry-After, when the server rate-limited us. */
  readonly retryAfter: number | null;

  constructor(
    kind: ApiErrorKind,
    options: {
      status?: number | null;
      fieldErrors?: Record<string, string>;
      retryAfter?: number | null;
    } = {},
  ) {
    super(SAFE_MESSAGES[kind]);
    this.name = 'ApiError';
    this.kind = kind;
    this.status = options.status ?? null;
    this.fieldErrors = options.fieldErrors ?? {};
    this.retryAfter = options.retryAfter ?? null;
  }
}

export function kindForStatus(status: number): ApiErrorKind {
  if (status === 401) return 'unauthenticated';
  if (status === 403) return 'forbidden';
  if (status === 404) return 'not-found';
  if (status === 409) return 'conflict';
  if (status === 422 || status === 400) return 'validation';
  if (status === 429) return 'rate-limited';
  return 'server';
}

/**
 * Field errors are only accepted as a flat object of short, plain strings.
 * This keeps a hostile response from smuggling markup or a huge payload into
 * the form UI.
 */
export function parseFieldErrors(raw: unknown): Record<string, string> {
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) return {};

  const out: Record<string, string> = {};
  for (const [field, message] of Object.entries(raw as Record<string, unknown>)) {
    if (!/^[a-zA-Z][a-zA-Z0-9_]{0,40}$/.test(field)) continue;
    if (typeof message !== 'string' || message.length > 200) continue;
    if (/[<>]/.test(message)) continue;
    out[field] = message;
  }
  return out;
}
