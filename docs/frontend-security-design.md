# Frontend / API security module — design and implementation

Phase 3 deliverable for the Frontend/API Security role.

---

## 1. Scope of this role

This module is everything that runs in the passenger's or staff member's browser
plus the layer
that talks to the API. Concretely:

- how a session is established, stored, renewed and ended
- what leaves the browser, in what form, and to whom
- how untrusted data coming *back* is handled before it reaches a component
- what the interface exposes to the other two roles

What is explicitly **not** in scope, and why it matters that it is stated:
authorisation decisions, password storage, and anything that must survive an
attacker with devtools open. Those belong to the backend. The single most
important design assumption in this module is that **the client is not a trust
boundary**. Every control here is either defence in depth behind a server-side
control, or protection of the *user* against a hostile page — never protection
of the *system* against a hostile user.

## 2. Architecture

```
                         browser
  ┌──────────────────────────────────────────────────────────┐
  │  pages/        Login  Register  FlightSearch  Booking     │
  │                Bookings  CheckIn  BoardingPass  Gate      │
  │                Audit                                      │
  │                     │ (no page calls fetch directly)      │
  │  app/          AuthContext · ItineraryContext · guards    │
  │                     │                                     │
  │  api/          client.ts ── errors.ts ── schemas.ts       │
  │                     │                                     │
  │  security/     tokenStore  idle  csrf  crypto  payment    │
  │                boardingPass  canonical  sanitize          │
  │                password  validate  rbac                   │
  └─────────────────────┬────────────────────────────────────┘
                        │ HTTPS, signed requests
        ┌───────────────┴────────────────┐
        │  reverse proxy (DevOps role)   │  TLS, CSP, HSTS, WAF, rate limit
        └───────────────┬────────────────┘
                        │
        ┌───────────────┴────────────────┐      ┌────────────────────┐
        │  API service (Backend role)    │─────▶│  Payment gateway   │
        │  + boarding-pass signing svc   │      └────────────────────┘
        └────────────────────────────────┘
```

The one structural rule is that **no component calls `fetch` directly**. Every
request goes through `api/client.ts`. That is what makes the transport rules
properties of the system rather than things each developer has to remember: a
new page gets TLS enforcement, the CSRF header, request signing, a timeout,
refresh handling and response validation without asking for any of it.

## 3. Session handling

### Where the token lives

The access token is held in a module-scoped variable in
`src/security/tokenStore.ts` and nowhere else. Not `localStorage`, not
`sessionStorage`, not a readable cookie.

The reasoning is about what an XSS is worth. Anything in web storage is readable
by any script on the origin and survives the tab closing, so one injection
yields a token that keeps working afterwards. A token in a closure means an
injected script has to run *while the tab is open*, and what it steals dies with
the page. It does not prevent the theft; it collapses the window.

The refresh token is never visible to this code at all — it is an `HttpOnly`
cookie, so JavaScript cannot read it even in principle. That split (short-lived
readable access token, long-lived unreadable refresh token) is the reason the
design works.

`tests/session.test.ts` asserts the token is absent from both storages and from
`document.cookie`, and a source scan asserts nothing in `src/` ever calls
`setItem`. That second test exists because the natural way to add a "remember
me" feature would quietly undo the whole design.

### Two clocks

| Clock | Limit | Purpose |
| --- | --- | --- |
| Idle | 15 min, with a warning at 13 | Shared machines — a library or campus PC |
| Absolute | 8 hours from login | A stolen session cannot be kept alive indefinitely by scripted activity |

Implemented in `src/security/idle.ts`. The warning matters for usability: a passenger
part-way through a booking form should not be signed out mid-typing without
being offered the chance to stay.

### Surviving a reload

Because the token is in memory, a page reload loses it. Signing the user out on
every refresh would be unacceptable, so `AuthProvider` makes exactly one silent
refresh attempt on boot against the HttpOnly cookie. If there is no cookie, or
it has been revoked, the attempt fails quietly and the user starts signed out.
A `ready` flag holds the route guards until that attempt settles, otherwise a
reload of a protected page flashes the login screen before the restored session
arrives.

With the mock backend this always fails — the mock's issued tokens are in memory
too, and the reload clears them. Against the real service the session is
restored.

### Renewal

Access tokens last ten minutes. `AuthContext` renews about thirty seconds early
so a click during booking does not hit a 401 and bounce the user to the login
screen.

The refresh call is **single-flight**. Refresh tokens rotate on every use, so if
three requests hit 401 simultaneously and each fired its own refresh, the second
would present an already-spent token; the backend correctly treats that as
replay and kills every session for the user. A shared promise
(`refreshSession` in `api/client.ts`) means the user is not logged out for being
too quick. This is a case where a security mechanism on the server (rotation
with reuse detection) forces a specific structure on the client, and getting it
wrong looks like a random-logout bug rather than a security bug —
`tests/client.test.ts` pins it.

## 4. Cross-site request forgery

Double-submit cookie, in `src/security/csrf.ts`. The backend sets a readable
`sg_csrf` cookie; the client echoes it in `X-CSRF-Token` on POST/PUT/PATCH/
DELETE; the server rejects a mismatch. An attacker's page can cause the cookie
to be sent but the same-origin policy stops it reading the value, so it cannot
produce the header.

`SameSite=Strict` on the session cookies already blocks most of this class. The
token is kept as a second layer because SameSite behaviour varies between
browsers and does not help against a hostile same-site subdomain.

Two small decisions worth defending:

- The client **fails closed**: a state-changing request with no CSRF cookie is
  not sent at all. It would only earn a 403, but failing locally makes the bug
  obvious during development rather than at demo time.
- The cookie reader validates the value's shape before returning it. A blank
  value is treated as absent, because an empty header can look like a valid
  match to a careless server-side string comparison.

## 5. Cross-site scripting

React escapes anything interpolated into JSX, so the ordinary render path is
safe by default. The risks are the places React does *not* escape.

- **No raw HTML sinks.** `dangerouslySetInnerHTML` and `innerHTML` assignment
  appear nowhere in `src/`. This is enforced by a source scan in
  `tests/sanitize.test.ts` rather than by convention, so it fails the moment
  someone adds one.
- **URL handling.** `safeUrl` in `src/security/sanitize.ts` allow-lists
  `http:`, `https:` and `mailto:` and resolves relative URLs. It strips the
  characters browsers ignore while parsing a scheme first, because
  `java\tscript:alert(1)` is a working bypass against a naive `startsWith`
  check. Sixteen cases in the test file, including the obfuscated forms.
- **Third-party text.** The departures board carries airline-supplied operator
  notes and aircraft names — the most plausible stored-XSS vector in this app,
  since it is the field an attacker gets to write by compromising an operator
  account or the schedule feed. `tests/xss.test.tsx` renders a real hostile note
  through the real component and asserts the payload appears as text, that no
  `<img>` element was created, and that the handler did not run.
- **Scanned barcodes.** The gate console accepts a pasted boarding-pass payload,
  which is wholly attacker-controlled — it is whatever was on the screen someone
  held up. It is base64-decoded, JSON-parsed, and run through the same response
  schema the API uses *before* any field of it is read or rendered. See section
  6a.
- **CSP as the backstop.** `script-src 'self'` with no `unsafe-inline` means an
  injected inline script does not execute even if all of the above failed.

  The dev server has to relax `script-src` because Vite's React plugin injects
  an inline preamble for hot reloading; with the strict policy the page renders
  blank. `npm run preview` serves the real build under the real policy, and
  that is the configuration the browser check in the test report exercises. The
  fallback meta tag is injected into the built HTML only, since a meta policy
  cannot be varied per environment the way a header can.

## 6. Cryptography in the browser

Everything uses the Web Crypto API; no cipher is hand-rolled. `security/crypto.ts`
exists to fix the algorithm parameters in one place so a page cannot request
something weak — AES-CBC without a MAC, or SHA-1 for a digest.

| Purpose | Algorithm |
| --- | --- |
| Payment envelope content | AES-256-GCM, 96-bit IV, 128-bit tag |
| Content-key wrapping | RSA-OAEP, SHA-256, 2048-bit gateway key |
| Order/payment digests | SHA-256 |
| Request signing | HMAC-SHA-256 |
| Dual signature (client signs) | ECDSA P-256 |
| Boarding pass (airline signs) | ECDSA P-256 |

The last two rows run in opposite directions, and having one of each is the
reason an airport is a better setting for this module than a shop was. At
booking the *client* signs and the server verifies; at the gate the *airline*
signs and the client verifies. The two cases need different things from the key
handling, and getting both right is the substance of section 6a.

The client's signing key pair is generated with `extractable = false`. An
injected script could *ask* for a signature but cannot read the key out — the
damage is bounded by how long the page is open, instead of being permanent.

That property has a consequence worth stating: the private key cannot be moved
between browsers, so a passenger signing in somewhere new has no key there. The
client generates a fresh pair after the second factor succeeds and enrols the
public half via `POST /auth/device-key`. Enrolment is gated on a completed MFA
login, which is exactly what the key ends up attesting to. The backend rejects
any JWK carrying a `d` parameter — that would mean a private key was sent.

### The booking flow (SET-inspired)

The problem: the airline needs to know what was booked but has no business
knowing the card number, and the gateway needs the card number but has no
business knowing the itinerary. Sending both to the airline and trusting it to
forward is what puts a merchant in PCI-DSS scope in the first place.

The privacy side of that split matters more here than it did in a shop. An
itinerary is not a neutral shopping list: who is flying where, and when, is
exactly the kind of record a payment processor should not be accumulating across
millions of transactions. The construction below is the reason it cannot.

Following the dual-signature construction from SET:

```
OI   = order info (itinerary, passenger count, total, lead passenger, contact)
PI   = payment info (PAN, expiry, CVV, holder)

OIMD = SHA-256(OI)
PIMD = SHA-256(PI)
POMD = SHA-256(PIMD ‖ OIMD)
dual signature = ECDSA_sign(client private key, POMD)
```

The airline gets OI, PIMD and the signature. It recomputes OIMD itself,
concatenates, hashes, and verifies — proving the passenger authorised *this*
itinerary, without ever seeing the card data. PI is sealed under the gateway's
RSA key; the gateway performs the mirror-image check with OIMD, which stops a
dishonest airline pairing a passenger's card authorisation with a different
itinerary.

Note what OI does **not** carry: passport number and nationality. Travel
documents are captured at check-in instead, so they never enter the payment flow
and are absent from everything the gateway receives.

`tests/payment.test.ts` demonstrates each property: the PAN and cardholder name
do not appear anywhere in the serialised payload; verification succeeds for an
untouched payload and fails if the airline edits the total, splices in another
payment digest, or presents a different passenger key; the gateway can open PI
and sees the order digest but not the itinerary, passenger name or contact
address; two envelopes for the same card differ; and altering one ciphertext
byte makes the GCM tag check fail.

The fixture deliberately gives the cardholder and the passenger different names.
The passenger name belongs to OI and is meant to be readable by the airline; the
cardholder name belongs to PI and must not appear outside the sealed envelope.
Using one name for both would make the leak assertion pass for the wrong reason.

**Honest deviations from real SET**, because they matter for the evaluation:

1. Real SET binds the signature to an X.509 certificate issued to the cardholder
   by their bank. We have no CA, so the key pair is generated in the browser at
   sign-up. That authenticates the *session*, not the cardholder's bank identity.
2. Real SET uses RSA throughout. We use ECDSA P-256 for the signature because
   Web Crypto supports it natively at a much smaller key size.
3. A production system would put the key in hardware via WebAuthn rather than in
   page memory. Non-extractable is a meaningful improvement over an extractable
   key, but it is not a secure element.

### 6a. The boarding pass

A boarding pass is the only object in this system that leaves the browser and is
presented back at a gate. It is photographable, editable in any image tool, and
checked by a device that may have no working network link at that moment.
Anything that decides "is this pass real" from the *appearance* of the pass is
guessing.

So the pass carries its own proof. The airline signs the canonical form of every
field except the signature itself, with ECDSA P-256; a gate holding only the
public key verifies offline, and any edit to any field breaks the check.

```
payload   = canonical JSON of { pnr, flightNo, passengerName, origin,
                                destination, seat, gate, boardingTime,
                                sequence, issuedAt, keyId }
signature = ECDSA_sign(airline private key, payload)
```

Four implementation decisions worth defending:

- **The signed field list is written out explicitly** in `boardingPassPayload`,
  not derived by deleting `signature` from a copy. A field added to the schema
  later must be added to the signed payload at the same time, and an explicit
  list is something a reviewer can diff against the schema. An unsigned field on
  a signed object is a field an attacker edits freely.
- **The verifier returns a reason, not a bare false.** A gate agent needs to know
  whether they are looking at a forgery, a pass for a flight that has gone, or a
  pass signed under a key this console has not been updated with. Those call for
  three different responses — the last means "update the console", not "call
  security".
- **Signature is checked before expiry.** A forged pass is reported as forged
  even when it also happens to be out of date, because those mean very different
  things operationally.
- **The key is fetched once per session, not per scan.** A gate that had to reach
  the network for every scan stops working the moment the network does — which is
  precisely when a queue forms and staff start waving people through.

The passenger's own copy is verified client-side too, before it is rendered. That
looks redundant, since we just fetched it from the airline over TLS, but TLS
proves who we talked to and says nothing about whether the object we were handed
is the one the signing service issued. Checking here means a pass mangled by a
caching proxy or a compromised API host shows as unverified on the passenger's
screen rather than being discovered at the gate.

**What this does not do.** The signature proves the airline issued the pass
unaltered. It does not prove the person holding it is the person named on it —
that is what the identity check at the gate is for, and no amount of cryptography
replaces it. Nor does it stop a valid pass being screenshotted and shown by two
people; binding a pass to a single presentation needs a one-time challenge from
the scanner, which needs the scanner online. Both limits are stated in section 11.

### Card and document data lifetime

The card fields exist only in the booking component's state, are never put in the
itinerary context, never logged, and the state is cleared the moment the envelope
is built rather than waiting for unmount. The CVV field is `autocomplete="off"`
rather than `cc-csc` — it must never be filled from a saved profile or retained
by the browser.

The passport number is handled on the same principle but travels differently, and
the asymmetry is the point. The card is sealed to the gateway *because the
airline must not read it*. The airline legitimately needs the document number for
the border check, so it goes over TLS to the airline and nowhere else, and only
the last three characters are retained against the booking. "Encrypt everything
sensitive to somebody" is not a design; who is allowed to read a given field is
what decides how it travels.

`maskPassport` mirrors `maskPan` for display, and pads to a minimum of three
stars so the mask does not leak the length of a short document number.

## 7. Authentication UI

- **Two steps, always.** A correct password yields a challenge id, never a
  session. The client rejects a login response that skips the second factor as a
  downgrade attempt.
- **No enumeration.** "E-mail or password is incorrect" covers both cases; the
  registration screen shows the same "check your inbox" message whether or not
  the address was already registered.
- **Password policy follows NIST SP 800-63B** rather than the older "one upper,
  one digit, one symbol" rules — those mostly push users towards predictable
  substitutions. `security/password.ts` enforces a 12-character minimum, screens
  against common passwords *including padded and repeated variants*, blocks
  values derived from the user's own e-mail address, and scores the rest by
  entropy with penalties for repetition and keyboard runs.
  The meter shows the specific reason a password was rejected, because a bare
  "too weak" pushes people towards the smallest change that clears the bar —
  usually appending `1!`.
- **Rate-limit feedback.** A 429 is surfaced with the wait time rather than
  looking like another wrong password.

## 8. Handling responses

Input validation is a usability feature. **Response validation is the security
control**, and it is the part of this module that is least obvious.

Every endpoint has a schema (`api/schemas.ts`) checked on arrival. A 200 whose
body is the wrong shape is discarded as `malformed-response` rather than handed
to a component. This blocks a compromised or spoofed API from feeding the UI a
number where a string was expected, an unexpected role string, or an
unbounded list that locks the render loop. The `object` validator drops unknown
keys rather than passing them through.

Error text is never taken from the server either. The client maps the status
code to one of a fixed set of strings, because a raw database error
(`duplicate key value violates unique constraint users_email_key`) leaks schema
detail and can confirm an account exists. Field-level errors are accepted only
as a flat object of short plain strings; entries containing markup, over-long
values, or non-identifier keys are dropped.

Also enforced: a 512 KB response cap, a `Content-Type: application/json` check,
a 10-second timeout via `AbortController`, and `redirect: 'error'` so a 30x from
an API endpoint never replays the `Authorization` header to another host.

## 9. Access control in the UI

`security/rbac.ts` holds the same permission table as the backend. Roles are
listed in full with no inheritance chain — a hierarchy is tidier to write but
makes it easy to widen a low role by accident, and least privilege is easier to
audit when it is explicit.

The file opens with a comment stating that this decides what the UI *draws*, not
what the user is *allowed to do*. Hiding the gate console stops a passenger
stumbling into a page that will only error; it is not a boundary, because anyone
can edit the bundle. The boundary is the API, and `docs/api-contract.md` section
6 requires every endpoint to enforce its own permission.

An airport is a better setting for this than a shop was, because the staff roles
are genuinely separated in practice rather than nested. Three separations are
deliberate and are pinned by `tests/rbac.test.ts`:

| Separation | Why |
| --- | --- |
| A gate agent boards but cannot cancel; a check-in agent cancels but cannot board | Neither can do the other's job, so a single compromised staff account cannot both remove a passenger from a flight and put one on it |
| A security officer reads everything and writes nothing | An officer who abuses their access leaves a trail they cannot edit |
| `booking:view-any` is not a write permission | Holding it lets a gate agent see a booking; it does not let them check anyone in |

Under an inheritance chain (`admin ⊃ security ⊃ agent ⊃ passenger`) every one of
those would silently become false the first time a role was widened. That is why
each role's grants are listed in full.

Check-in has two routes to the same action, and `canCheckIn` keeps them in one
function: a passenger checking themselves in must own the booking, while a desk
agent may check in anybody. Splitting them across call sites is how a caller ends
up reaching for `checkin:any` when it only meant to allow self-service.

The bookings page filters by ownership a second time even though the server
already did. If a backend change ever widened that query by accident, a passenger
still would not see another passenger's booking.

## 10. Testing approach

189 cases in `frontend/tests/`. Two things were deliberate:

- **Negative tests carry the weight.** Asserting that a control works is easy;
  asserting that it cannot be bypassed is the useful part. Roughly two thirds of
  the cases assert a refusal — a rejected URL scheme, a failed signature
  verification, a dropped field error, a discarded response.
- **Two tests guard design decisions rather than behaviour**: the source scan
  for raw HTML sinks, and the scan for web-storage writes. They fail when
  someone undoes a decision, which is when a design comment is least likely to
  be read.

Full results in `docs/test-report.md`.

## 11. Known limitations

Stated plainly, because being able to say what a system does *not* protect
against is part of understanding it.

1. **CSP still allows `style-src 'unsafe-inline'`.** React injects inline
   styles. Removing it needs a nonce-based build step; until then an injected
   style is a live vector for data exfiltration via CSS selectors.
2. **The signing key is in page memory, not hardware.** Non-extractable bounds
   the damage but does not eliminate it. WebAuthn is the proper answer.
3. **TOTP is phishable.** The code is a bearer value with a 30-second life; a
   convincing proxy page collects it and uses it. Only origin-bound WebAuthn
   actually fixes this. We implemented TOTP because it is what the syllabus
   covers and it is what most real deployments use, not because it is best.
4. **Request signing does not protect against a compromised client.** An XSS
   with the session's signing secret can sign whatever it likes. It protects
   against interception and replay, not against code running on the page.
5. **The mock backend is not a security control.** It implements the server half
   of these mechanisms so the negative tests have something to assert against.
   The real guarantees only exist once the backend role's service enforces them.
6. **No integrity checking of the bundle itself.** A compromised CDN or build
   pipeline defeats everything above. Subresource Integrity and a signed build
   are DevOps work scheduled for Phase 4.
7. **A boarding pass proves issuance, not identity.** The signature says the
   airline issued this pass and nobody altered it. It says nothing about who is
   holding it. The document check at the gate is doing that work, and the gate
   console says so on screen rather than letting a green tick imply more than it
   means.
8. **A valid pass can be shared.** Two people with the same screenshot both pass
   verification. Binding a pass to one presentation needs a one-time challenge
   from the scanner, which needs the scanner online — and being usable offline is
   the main reason the pass is signed in the first place. The real mitigation is
   the same identity check as above.
9. **The barcode is not confidential.** It is base64, not encryption, and the
   passenger name and itinerary are readable by anyone who photographs it. This
   matches the real IATA BCBP standard, which is plain text, and it is why
   passenger data has leaked from photographed passes before. The signature
   protects integrity, not privacy.
