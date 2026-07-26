/**
 * Canonical JSON serialisation.
 *
 * Any time two parties hash or sign the same object independently, they have to
 * agree byte-for-byte on how it was serialised first. JSON key order is not
 * guaranteed across engines, and a digest over a differently ordered
 * serialisation will not match — the signature then fails for a reason that
 * looks nothing like the actual cause.
 *
 * Both the SET-style checkout (security/payment.ts) and the boarding pass
 * (security/boardingPass.ts) sign structured objects, so the rule lives here
 * rather than in either of them: keys sorted, undefined dropped, no
 * insignificant whitespace.
 */
export function canonicalise(value: unknown): string {
  if (value === null || typeof value !== 'object') return JSON.stringify(value) ?? 'null';
  if (Array.isArray(value)) return `[${value.map(canonicalise).join(',')}]`;

  const entries = Object.entries(value as Record<string, unknown>)
    .filter(([, v]) => v !== undefined)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    .map(([k, v]) => `${JSON.stringify(k)}:${canonicalise(v)}`);
  return `{${entries.join(',')}}`;
}
