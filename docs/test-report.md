# Functional and security test report — Frontend / API security role

Phase 3 deliverable. All figures below come from the run recorded in section 2.

Environment: Node v22.22.2, TypeScript 5.9.3, Vitest 2.1.9, jsdom.
Run from `frontend/` with `npm test`.

---

## 1. What is being tested, and how

Tests run against the real modules, not against reimplementations. Three
techniques are used:

1. **Unit tests** over the security primitives — sanitiser, password policy,
   validators, RBAC, crypto, TOTP.
2. **Behavioural tests** over the API client with `fetch` stubbed, so the client
   can be driven through 401, 429, timeout, malformed-body and hostile-header
   paths that are hard to produce against a live server.
3. **Render tests** with Testing Library, for the XSS cases. These matter
   because escaping is a property of the render path, not of a helper function;
   testing the helper alone would prove nothing about what the page does.

Two tests assert a *design decision* rather than a behaviour — a source scan for
raw HTML sinks and one for web-storage writes. They exist because those are the
decisions a future change would silently undo.

Roughly two thirds of the cases assert a **refusal**. Showing a control works on
the happy path is easy; showing it cannot be bypassed is the useful part.

## 2. Results

```
 ✓ tests/session.test.ts   (13 tests)    28ms
 ✓ tests/payment.test.ts   (16 tests)   123ms
 ✓ tests/validate.test.ts  (23 tests)    11ms
 ✓ tests/sanitize.test.ts  (23 tests)    19ms
 ✓ tests/totp.test.ts      (12 tests)    19ms
 ✓ tests/xss.test.tsx       (4 tests)    77ms
 ✓ tests/client.test.ts    (30 tests)  2121ms
 ✓ tests/rbac.test.ts       (9 tests)     9ms
 ✓ tests/password.test.ts   (8 tests)     8ms
 ✓ tests/csrf.test.ts      (11 tests)     8ms

 Test Files  10 passed (10)
      Tests  149 passed (149)
   Duration  3.88s
```

`npm run typecheck` and `npm run build` also pass; the production bundle is
195.9 kB (64.0 kB gzipped).

`client.test.ts` dominates the runtime because two cases exercise the real 429
backoff path with real timers rather than mocking the delay away.

## 3. Coverage by control

| Control | File | Cases | Representative negative case |
| --- | --- | --- | --- |
| Output encoding / XSS | `sanitize.test.ts`, `xss.test.tsx` | 27 | `java\tscript:alert(1)` rejected; hostile supplier note renders as text and creates no element |
| Source-level XSS sinks | `sanitize.test.ts` | 1 | Scan of all of `src/` for `dangerouslySetInnerHTML` / `innerHTML` assignment |
| Password policy | `password.test.ts` | 8 | `passwordpassword` and `Password123!!` both rejected as padded common roots |
| Input & response validation | `validate.test.ts` | 23 | Order carrying a full PAN in `cardLast4` rejected; unknown keys dropped |
| RBAC | `rbac.test.ts` | 9 | No role holds a permission outside the declared list |
| CSRF | `csrf.test.ts` | 11 | Blank and short cookie values treated as absent |
| Session storage & timeouts | `session.test.ts` | 13 | Token absent from both web storages and from `document.cookie`; scan for `setItem` |
| API client transport & recovery | `client.test.ts` | 30 | Plain HTTP refused; single refresh under concurrent 401s |
| Payment / dual signature | `payment.test.ts` | 16 | Tampered order and spliced payment digest both fail verification |
| TOTP | `totp.test.ts` | 12 | Code two steps old rejected |

## 4. Selected results in detail

### 4.1 XSS

Sixteen dangerous URL forms are rejected by `safeUrl`, including the obfuscated
variants that defeat a naive `startsWith` check: mixed case, leading whitespace,
and an embedded tab or newline inside the scheme (`java\tscript:`).

The render test is the more meaningful one. A real hostile supplier note,
`<img src=x onerror="window.__pwned = true">Best seller`, is served by the mock
catalogue and rendered by the real `CatalogPage`. Assertions: the payload is
present as literal text, `container.querySelector('img')` is null, and
`window.__pwned` is undefined. A hostile *product name* is checked separately,
and a note containing a NUL byte confirms `cleanText` strips it.

### 4.2 Payment separation

The central claim of the checkout design is that no single party sees both the
basket and the card. It is asserted directly:

- Serialising the whole outgoing payload and searching it finds neither
  `4111111111111111`, nor the spaced form, nor the cardholder name.
- The gateway (holding the RSA private key) opens PI and finds the PAN and the
  order digest, but no `basket` and no `deliveryAddress`.
- The merchant verifies the dual signature with only OI, PIMD and the signature.

Four tampering cases all fail verification as intended: editing the order total,
splicing in another transaction's payment digest, presenting a different
customer's public key, and flipping one byte of ciphertext (caught by the GCM
tag rather than by any check of ours).

Two envelopes built from the same card produce different ciphertexts and IVs —
without that, the ciphertext itself would be a stable card identifier.

### 4.3 API client

The signature test does not merely check a header is present; it recomputes the
expected HMAC over the canonical string and compares. Separate cases confirm the
signature differs when the method or the path changes, which is what stops a
captured request being retargeted.

The concurrency case is the one that caught a real design requirement: three
requests are made to fail with 401 simultaneously, and the test asserts exactly
one `/auth/refresh` call. With rotating refresh tokens, a second concurrent
refresh would present a spent token and destroy the session.

Response screening is checked with five hostile bodies: wrong field type,
`text/html` instead of JSON, a 600 KB payload, malformed JSON, and a validation
error whose `fields` object contains a markup value, an over-long value and a
non-identifier key — only the one clean entry survives.

### 4.4 Session handling

The idle watcher is driven with fake timers: it warns at the right offset, fires
at the deadline, restarts on a `keydown` event, and stops firing once torn down.
The absolute limit is checked independently of the idle one — a session past
`hardExpiresAt` is expired even with a fresh access token, and `needsRefresh`
returns false past that point rather than trying to renew a dead session.

## 5. Browser walkthrough

The Vitest suite runs in jsdom, which does not enforce CSP, does not apply
cookie flags, and does not run a real Web Crypto-backed page. A scripted
walkthrough in Chromium (Playwright) covers what jsdom cannot. Fifteen steps,
all passing against `npm run dev`:

1. Catalogue loads and renders four products
2. The hostile supplier note renders as text — no `img` element is created
3. Adding to the basket works while signed out
4. `/checkout` sends an anonymous user to the sign-in screen
5. A wrong password gives the generic "e-mail or password is incorrect"
6. A correct password advances to the second-factor step, never to a session
7. A wrong TOTP code is rejected
8. A valid TOTP code completes the login
9. **Nothing has been written to `localStorage` or `sessionStorage`**, and the
   `sc_csrf` cookie is present
10. The audit-log link is not rendered for a customer
11. Navigating to `/admin/audit` as a customer shows the permission refusal
12. A full checkout with a valid card is authorised end to end
13. The order list shows only the last four digits, never the full PAN
14. A card failing the Luhn check is refused before any request is sent
15. An admin signs in and sees audit entries for `login`, `mfa` and
    `order:create`

A separate check runs the **production** bundle under `npm run preview`, which
serves it with the strict policy — `script-src 'self'`, no `unsafe-inline`. The
app boots and renders with **no CSP violations**, which is the check that
matters: the dev server necessarily runs a relaxed script policy (see defect 5).

## 6. Defects found and fixed during testing

Recorded because they are the honest answer to "what did the tests actually do
for you".

| # | Defect | Found by | Fix |
| --- | --- | --- | --- |
| 1 | `looksLikeCommon` missed repeated common words — `passwordpassword` was accepted | `password.test.ts` | Also reject when removing a common word of 5+ characters leaves fewer than 4 characters |
| 2 | Control characters in a regex character class were written literally instead of as escapes, so `SCHEME_NOISE` and `CONTROL_CHARS` did not match what was intended | Review during `sanitize.test.ts` | Rewrote both classes with explicit `\uXXXX` escapes |
| 3 | The mock backend was reachable from the production module graph via a static import in `LoginPage` | Bundle inspection after `npm run build` | Moved to a dynamic `import()` inside the `import.meta.env.DEV` guard, so the fake backend is never in the production graph rather than relying on tree-shaking |
| 4 | Test helper spread `init` over the default headers and silently dropped `Content-Type` whenever a case set `Retry-After` | `client.test.ts` 429 case failing with the wrong error kind | Merge headers instead of replacing them |

The browser walkthrough then found four more that no amount of jsdom testing
would have surfaced:

| # | Defect | Found by | Fix |
| --- | --- | --- | --- |
| 5 | The strict CSP blocked the inline preamble the React plugin injects for hot reloading, so `npm run dev` rendered a **blank page** in Chromium | Step 1 of the walkthrough | Split the policy: dev allows inline scripts, `preview` and production do not. The fallback meta tag is now injected into the built HTML only, since a meta policy cannot vary by environment |
| 6 | The mock looked up its user map — keyed by e-mail — with a user id, so **every authenticated request returned 401** | Step 12, traced by logging response codes | Added `findUserById`; used consistently |
| 7 | Signing in on a browser that did not perform the registration left no signing key enrolled, so checkout failed with 409 | Step 12 | Added `POST /auth/device-key`: after MFA succeeds the client generates a pair and enrols the public half. Documented in the API contract |
| 8 | A page reload ended the session, because the access token is in memory and nothing tried to restore it | Step 11, when a hard navigation unexpectedly showed the login screen | Boot-time single silent refresh against the HttpOnly cookie, with a `ready` flag so guards do not flash the login screen first |

Defects 1, 3, 7 and 8 were real weaknesses in the module. Defect 2 would have
made two sanitiser rules silently ineffective — the kind of bug that leaves a
control looking present in review while doing nothing. Defect 5 is the one worth
dwelling on: the policy was correct and the application was correct, and the
combination was still broken. It is a good illustration of why a security header
has to be tested in a browser rather than reviewed on paper.

## 7. Not covered

- **Live end-to-end against the backend service.** Everything here runs against
  the mock, which implements the server half of each control. The mock proves
  the client behaves correctly against a *conforming* server; it cannot prove
  the real server conforms. That is Phase 4 integration work.
- **Browser matrix.** The walkthrough in section 5 runs in Chromium only.
  Firefox and Safari are unchecked. CSP enforcement is now covered there;
  cookie `SameSite` behaviour still is not, because the mock sets its cookies
  from `document.cookie` and cannot set `HttpOnly` at all — that flag can only
  be verified against the backend role's real service.
- **Performance and load.** Out of scope for this role.
- **Automated dependency scanning.** `npm audit` in CI is DevOps work scheduled
  for Phase 4.
