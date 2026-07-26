# Functional and security test report — Frontend / API security role

Phase 3 deliverable. All figures below come from the runs recorded in sections 2
and 5.

Environment: Node v22.22.2, TypeScript 5.9.3, Vitest 2.1.9, jsdom, Chromium
(Playwright 1.49). Run from `frontend/`.

```bash
npm test                      # unit and behavioural suite
npm run typecheck
npm run build
npm run dev                   # then, in another shell:
npm run test:browser
npm run preview               # then, in another shell:
npm run test:browser:preview  # the strict-CSP check
```

---

## 1. What is being tested, and how

Tests run against the real modules, not against reimplementations. Four
techniques are used:

1. **Unit tests** over the security primitives — sanitiser, password policy,
   validators, RBAC, crypto, TOTP, boarding-pass verification.
2. **Behavioural tests** over the API client with `fetch` stubbed, so the client
   can be driven through 401, 429, timeout, malformed-body and hostile-header
   paths that are hard to produce against a live server.
3. **Render tests** with Testing Library, for the XSS cases. These matter
   because escaping is a property of the render path, not of a helper function;
   testing the helper alone would prove nothing about what the page does.
4. **A scripted browser walkthrough** in real Chromium, covering what jsdom
   cannot: CSP enforcement, cookie behaviour, real Web Crypto, and the
   multi-role flows end to end.

Two tests assert a *design decision* rather than a behaviour — a source scan for
raw HTML sinks and one for web-storage writes. They exist because those are the
decisions a future change would silently undo.

Roughly two thirds of the cases assert a **refusal**. Showing a control works on
the happy path is easy; showing it cannot be bypassed is the useful part.

## 2. Results

```
 ✓ tests/validate.test.ts     (30 tests)    10ms
 ✓ tests/client.test.ts       (30 tests)  2106ms
 ✓ tests/sanitize.test.ts     (27 tests)    16ms
 ✓ tests/boardingPass.test.ts (23 tests)    20ms
 ✓ tests/payment.test.ts      (16 tests)    98ms
 ✓ tests/rbac.test.ts         (15 tests)     6ms
 ✓ tests/session.test.ts      (13 tests)    20ms
 ✓ tests/totp.test.ts         (12 tests)    16ms
 ✓ tests/csrf.test.ts         (11 tests)     6ms
 ✓ tests/password.test.ts      (8 tests)     5ms
 ✓ tests/xss.test.tsx          (4 tests)    86ms

 Test Files  11 passed (11)
      Tests  189 passed (189)
   Duration  3.59s
```

`npm run typecheck` and `npm run build` also pass; the production bundle is
211.4 kB (67.8 kB gzipped) of JavaScript plus 5.2 kB (1.7 kB gzipped) of CSS.

`client.test.ts` dominates the runtime because two cases exercise the real 429
backoff path with real timers rather than mocking the delay away.

## 3. Coverage by control

| Control | File | Cases | Representative negative case |
| --- | --- | --- | --- |
| Output encoding / XSS | `sanitize.test.ts`, `xss.test.tsx` | 31 | `java\tscript:alert(1)` rejected; hostile operator note renders as text and creates no element |
| Source-level XSS sinks | `sanitize.test.ts` | 1 | Scan of all of `src/` for `dangerouslySetInnerHTML` / `innerHTML` assignment |
| Password policy | `password.test.ts` | 8 | `passwordpassword` and `Password123!!` both rejected as padded common roots |
| Input & response validation | `validate.test.ts` | 30 | Booking carrying a full PAN in `cardLast4` rejected; lower-case record locator rejected; unknown keys dropped |
| RBAC and separation of duties | `rbac.test.ts` | 15 | Gate agent cannot cancel; check-in agent cannot board; security officer holds no write permission |
| CSRF | `csrf.test.ts` | 11 | Blank and short cookie values treated as absent |
| Session storage & timeouts | `session.test.ts` | 13 | Token absent from both web storages and from `document.cookie`; scan for `setItem` |
| API client transport & recovery | `client.test.ts` | 30 | Plain HTTP refused; single refresh under concurrent 401s |
| Payment / dual signature | `payment.test.ts` | 16 | Tampered itinerary and spliced payment digest both fail verification |
| Boarding pass signing | `boardingPass.test.ts` | 23 | Six field-level alterations all break the signature; forged and stale passes refused with distinct reasons |
| TOTP | `totp.test.ts` | 12 | Code two steps old rejected |

## 4. Selected results in detail

### 4.1 XSS

Sixteen dangerous URL forms are rejected by `safeUrl`, including the obfuscated
variants that defeat a naive `startsWith` check: mixed case, leading whitespace,
and an embedded tab or newline inside the scheme (`java\tscript:`).

The render test is the more meaningful one. A real hostile operator note,
`<img src=x onerror="window.__pwned = true">Extra legroom`, is served by the mock
schedule and rendered by the real `FlightSearchPage`. Assertions: the payload is
present as literal text, `container.querySelector('img')` is null, and
`window.__pwned` is undefined. A hostile *aircraft type* is checked separately,
and a note containing a NUL byte confirms `cleanText` strips it.

### 4.2 Payment separation

The central claim of the booking design is that no single party sees both the
itinerary and the card. It is asserted directly:

- Serialising the whole outgoing payload and searching it finds neither
  `4111111111111111`, nor the spaced form, nor the cardholder name.
- The gateway (holding the RSA private key) opens PI and finds the PAN and the
  order digest, but no `itinerary`, no `passengerName` and no `contactEmail`.
- The airline verifies the dual signature with only OI, PIMD and the signature.

The fixture gives the cardholder and the passenger deliberately different names.
The passenger name belongs to OI and is meant to be readable by the airline; the
cardholder name belongs to PI and must not leave the sealed envelope. Using one
name for both would let the leak assertion pass for the wrong reason.

Four tampering cases all fail verification as intended: editing the itinerary
total, splicing in another transaction's payment digest, presenting a different
passenger's public key, and flipping one byte of ciphertext (caught by the GCM
tag rather than by any check of ours).

Two envelopes built from the same card produce different ciphertexts and IVs —
without that, the ciphertext itself would be a stable card identifier.

### 4.3 Boarding pass verification

The property under test is that a pass cannot be edited by the person holding
it. Six alterations — seat, flight number, passenger name, destination, gate and
sequence — each break the signature, and each is asserted separately rather than
as one combined case, so a regression names the field it broke.

Three refusals are distinguished from one another, because they call for
different responses at a gate:

| Input | Reason returned |
| --- | --- |
| Any field altered | "Signature does not match — this pass has been altered." |
| Signed under an unknown `keyId` | "Signed under a key this console does not hold." |
| Boarding time more than 3 hours past | "This pass is for a flight that has already departed." |

A pass that is *both* forged and stale is reported as forged, which is asserted
explicitly — the signature check runs before the expiry check for exactly this
reason.

The barcode path is treated as hostile input. Eight cases cover the round trip
and the refusals: non-base64, empty, base64 that is not JSON, JSON that is not a
boarding pass, a pass with a field of the wrong type, and an oversized payload
rejected on length before any parsing happens.

### 4.4 API client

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

### 4.5 Session handling

The idle watcher is driven with fake timers: it warns at the right offset, fires
at the deadline, restarts on a `keydown` event, and stops firing once torn down.
The absolute limit is checked independently of the idle one — a session past
`hardExpiresAt` is expired even with a fresh access token, and `needsRefresh`
returns false past that point rather than trying to renew a dead session.

## 5. Browser walkthrough

`frontend/tests/browser/walkthrough.mjs`, run in Chromium against the dev
server. **51 checks across 22 steps, all passing.**

| Step | Checks |
| --- | --- |
| 1–2 | Departures board loads; the hostile operator note renders as text with no `img` element created |
| 3 | Selecting a flight works while signed out; the itinerary link is correctly *not* drawn for an anonymous visitor |
| 4 | `/book` sends an anonymous user to sign-in |
| 5–8 | Wrong password gives the generic message; a correct password advances to the second factor and never to a session; a wrong TOTP code is refused; a valid one completes the login |
| 9 | **Nothing in `localStorage` or `sessionStorage`**; `sg_csrf` cookie present; no access token in `document.cookie` |
| 10–11 | Gate and audit links absent for a passenger; both routes show the permission refusal naming the missing permission |
| 12 | A card failing the Luhn check is refused locally, and **no `/bookings` request is sent** |
| 13 | A full booking is authorised end to end; only the last four digits are displayed; the full PAN is absent; a six-character record locator is issued |
| 14 | Check-in issues a boarding pass whose **signature the client verifies before rendering**; a seat is assigned; the barcode payload is present |
| 15 | The full passport number is absent from the bookings view; only the last three characters are shown |
| 16–18 | The gate console accepts a genuine pass, refuses an altered one as *altered*, and refuses unreadable input as unreadable |
| 19 | A gate agent may board — and has **no cancel action**; status moves to Boarded |
| 20 | A security officer sees every booking, may verify a pass, and has **no cancel, no check-in and no board action** |
| 21 | The audit log records `login`, `mfa`, `booking:create`, `checkin`, `boarding:board`, and at least one denial |
| 22 | No CSP violations |

A separate run against the **production** bundle under `npm run preview` — which
serves it with the strict policy, `script-src 'self'` and no `unsafe-inline` —
passes 4 checks: React mounts, the navigation renders, the fallback CSP meta tag
is present in the built HTML, and there are **no CSP violations**. That run
cannot sign in or book, because the mock backend sits behind the
`import.meta.env.DEV` guard and is not in the production module graph at all —
which is itself the point being demonstrated.

The walkthrough performs exactly one full page load and navigates within the SPA
thereafter. That is forced by the mock, which holds sessions, bookings and the
airline signing key in memory: a reload re-seeds the world and invalidates any
pass issued before it. Against the real backend service a reload is fine, and
the boot-time silent refresh restores the session.

## 6. Defects found and fixed during testing

Recorded because they are the honest answer to "what did the tests actually do
for you".

| # | Defect | Found by | Fix |
| --- | --- | --- | --- |
| 1 | `looksLikeCommon` missed repeated common words — `passwordpassword` was accepted | `password.test.ts` | Also reject when removing a common word of 5+ characters leaves fewer than 4 characters |
| 2 | Control characters in a regex character class were written literally instead of as escapes, so `SCHEME_NOISE` and `CONTROL_CHARS` did not match what was intended | Review during `sanitize.test.ts` | Rewrote both classes with explicit `\uXXXX` escapes |
| 3 | The mock backend was reachable from the production module graph via a static import in `LoginPage` | Bundle inspection after `npm run build` | Moved to a dynamic `import()` inside the `import.meta.env.DEV` guard, so the fake backend is never in the production graph rather than relying on tree-shaking |
| 4 | Test helper spread `init` over the default headers and silently dropped `Content-Type` whenever a case set `Retry-After` | `client.test.ts` 429 case failing with the wrong error kind | Merge headers instead of replacing them |
| 5 | The strict CSP blocked the inline preamble the React plugin injects for hot reloading, so `npm run dev` rendered a **blank page** in Chromium | Browser walkthrough step 1 | Split the policy: dev allows inline scripts, `preview` and production do not. The fallback meta tag is injected into the built HTML only, since a meta policy cannot vary by environment |
| 6 | The mock looked up its user map — keyed by e-mail — with a user id, so **every authenticated request returned 401** | Walkthrough booking step, traced by logging response codes | Added `findUserById`; used consistently |
| 7 | Signing in on a browser that did not perform the registration left no signing key enrolled, so booking failed with 409 | Walkthrough booking step | Added `POST /auth/device-key`: after MFA succeeds the client generates a pair and enrols the public half. Documented in the API contract |
| 8 | A page reload ended the session, because the access token is in memory and nothing tried to restore it | Walkthrough, when a hard navigation unexpectedly showed the login screen | Boot-time single silent refresh against the HttpOnly cookie, with a `ready` flag so guards do not flash the login screen first |

### Two defects in the tests themselves

Worth recording separately, because a broken test is worse than a missing one —
it reports a control as working when nothing was checked.

| # | Defect | Consequence had it not been caught |
| --- | --- | --- |
| 9 | The walkthrough "tampered" with a boarding pass by setting the seat to `1A`, but seats are assigned by check-in sequence and the first pass issued **already had seat `1A`**. The payload was byte-identical to the genuine one | The test would have passed a **genuine** pass off as a detected forgery — a false negative that made the single most important property in the boarding-pass design look verified when it was not. Now the script asserts the tampered payload actually differs before checking the verdict |
| 10 | Early walkthrough steps navigated with `page.goto`, a full reload, which wipes the in-memory mock and signs the user out. Three steps failed for that reason and looked like access-control bugs | Wasted debugging, and a real risk of "fixing" the application to satisfy a broken test. Now the script navigates within the SPA and documents why |

Defects 1, 3, 7 and 8 were real weaknesses in the module. Defect 2 would have
made two sanitiser rules silently ineffective — the kind of bug that leaves a
control looking present in review while doing nothing. Defect 5 is the one worth
dwelling on: the policy was correct and the application was correct, and the
combination was still broken. It is a good illustration of why a security header
has to be tested in a browser rather than reviewed on paper. Defect 9 is the
counterpart lesson for tests.

## 7. Not covered

- **Live end-to-end against the backend service.** Everything here runs against
  the mock, which implements the server half of each control. The mock proves
  the client behaves correctly against a *conforming* server; it cannot prove
  the real server conforms. That is Phase 4 integration work.
- **Browser matrix.** The walkthrough runs in Chromium only. Firefox and Safari
  are unchecked. CSP enforcement is covered there; cookie `SameSite` and
  `HttpOnly` behaviour still is not, because the mock sets its cookies from
  `document.cookie` and cannot set `HttpOnly` at all — that flag can only be
  verified against the backend role's real service.
- **Boarding-pass key rotation in practice.** The `keyId` mismatch path is
  tested, but an actual rotation — old passes still in circulation while a new
  key is published — needs the backend to serve two keys at once. Phase 4.
- **Performance and load.** Out of scope for this role.
- **Automated dependency scanning.** `npm audit` in CI is DevOps work scheduled
  for Phase 4.
