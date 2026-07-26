# Threat model — Frontend / API security role

Covers the browser-resident part of SkyGate and its API consumption layer.
Backend and infrastructure threats are listed only where this role's mitigation
depends on them.

---

## 1. Assets

| Asset | Why it matters | Where it lives |
| --- | --- | --- |
| Cardholder data (PAN, CVV, expiry) | Highest value to an attacker; regulated | Booking component state, for seconds, then sealed |
| Travel document data (passport, nationality) | Regulated personal data; enables identity fraud | Check-in component state, for seconds; only last 3 chars retained |
| Access token | Impersonates the user for its 10-minute life | Module closure, memory only |
| Refresh token | Impersonates the user for 8 hours | `HttpOnly` cookie, unreadable to this code |
| Session signing secret | Lets an attacker forge signed requests | Module closure, memory only |
| Client signing private key | Authorises payments | Non-extractable `CryptoKey` |
| Airline boarding-pass signing key | Forging it lets anyone board any flight | **Server-side only.** The client holds the public half |
| Itinerary and booking history | Personal data; reveals a passenger's movements | Rendered, not stored client-side |
| Issued boarding pass | Grants access to the aircraft | Rendered; signed so alteration is detectable |
| Audit log | Reveals security posture and account names | Security officer and admin view only |

## 2. Trust boundaries

1. **Browser ↔ API.** The main one. Everything crossing it is signed and sent
   over TLS; everything coming back is schema-validated.
2. **Page ↔ third-party content.** Operator notes and aircraft names come from
   the airline schedule feed, which we do not control.
3. **Gate console ↔ scanned pass.** A scanned barcode is wholly attacker-supplied
   — it is whatever was on the screen someone held up. It is schema-validated and
   signature-checked before any field is read.
4. **User ↔ page.** Anything the user can see, the user can change. This is why
   client-side authorisation is not a boundary at all.

## 3. STRIDE analysis

### Spoofing

| Threat | Mitigation | Residual risk |
| --- | --- | --- |
| Password guessing / credential stuffing | 12-char minimum, common-password screening, TOTP second factor, 5/min account-keyed rate limit | Weak-but-unusual passwords still pass the entropy check |
| Phishing the second factor | — | **Not mitigated.** TOTP is a bearer value; a proxy page collects and replays it. WebAuthn is the only real fix |
| Session hijacking via stolen token | 10-min access token, in-memory only, absolute 8-hour cap | A live XSS can use the token while the tab is open |
| Stolen refresh cookie | `HttpOnly`+`Secure`+`SameSite=Strict`, rotation on every use, all sessions revoked on reuse | Attacker gets one refresh before reuse detection fires |
| Account enumeration | Identical responses for unknown account / wrong password / already-registered e-mail | Timing differences in the backend's hash comparison could still leak |

### Tampering

| Threat | Mitigation | Residual risk |
| --- | --- | --- |
| Request modified in transit | TLS, plus HMAC signature binding method, path, timestamp, nonce and body hash | Compromised client can sign anything |
| Fare manipulation (edit `totalMinor`) | Backend recalculates from the published fares; total is display-only on the client | Depends entirely on the backend actually doing it — contract §5 step 4 |
| Airline pairing a card authorisation with a different itinerary | Dual signature: gateway checks the OI digest sealed inside PI | — |
| Payment envelope altered | AES-GCM authentication tag; any edit fails decryption | — |
| Hostile API response driving the UI | Schema validation on every response; unknown keys dropped; list lengths capped | A response that is valid *and* wrong is accepted |
| Passenger editing their own boarding pass (seat, flight, name) | ECDSA signature over every field of the pass; verified at the gate offline | — |
| Forged pass presented at the gate | Signature verified against the airline's published key; a `keyId` mismatch is reported distinctly from a forgery | A gate with a stale key rejects genuine passes until updated |
| Pass replayed after the flight departed | Boarding time checked against a 3-hour grace window | A pass is valid for the whole window, by design |

### Repudiation

| Threat | Mitigation | Residual risk |
| --- | --- | --- |
| Passenger denies making a booking | ECDSA dual signature over the order digest, verifiable by the airline | Key is browser-generated, not bank-issued — weaker non-repudiation than real SET |
| Staff member denies an action | Every allowed and denied action is recorded server-side with the actor; a security officer can read the log but holds no permission that lets them alter a booking | An admin holds both `audit:view` and write permissions |
| No record of who did what | Server-side audit log; admin view in the UI | Client-generated logs would be attacker-controlled, so none are trusted |

### Information disclosure

| Threat | Mitigation | Residual risk |
| --- | --- | --- |
| Card data reaching the airline | PI sealed to the gateway's RSA key; the airline sees a digest and last four digits | Gateway compromise exposes card data — outside this role |
| Card data persisted by the browser | CVV field `autocomplete="off"`; state cleared as soon as the envelope is built | Browser memory forensics |
| Passport number retained after check-in | Sent once over TLS; only the last three characters persisted; field cleared before navigation | The airline still holds it for the border check, as it must |
| Passport shown on a screen in a public hall | `maskPassport` shows the last three characters only, padded so the mask does not leak length | — |
| Itinerary reaching the payment processor | Passenger movements are in OI, which the gateway never receives | — |
| Passenger data read off a photographed barcode | **Not mitigated.** The barcode is base64, not encryption — as in the real IATA BCBP standard | Anyone photographing a pass reads the name and itinerary |
| Token theft from storage | Nothing credential-related is ever written to web storage; enforced by a source scan test | — |
| Server error text leaking schema | Client renders only fixed strings from its own table | — |
| Referrer leaking paths to third parties | `Referrer-Policy: no-referrer`, `referrerPolicy` on every request | — |
| Card details in a browser autofill profile | Explicit `autocomplete` values on every card field | User's own saved profile |

### Denial of service

| Threat | Mitigation | Residual risk |
| --- | --- | --- |
| Huge response locks the render loop | 512 KB response cap; array length caps in schemas | — |
| Hanging request freezes the UI | 10-second `AbortController` timeout | — |
| Hostile `Retry-After` stalls the client | Capped at 60 seconds; at most two retries | — |
| ReDoS via a permissive input regex | Deliberately restrictive e-mail pattern with bounded quantifiers | Rejects some exotic-but-legal addresses |
| Login flooding | Account-keyed rate limiting, not IP-keyed | Distributed attack on many accounts |

### Elevation of privilege

| Threat | Mitigation | Residual risk |
| --- | --- | --- |
| Passenger reaching the audit view or gate console | Route guard hides it; **endpoint returns 403 regardless** | None, provided the backend enforces it |
| Passenger reading another passenger's booking | Server filters by ownership; client re-filters as a second layer | — |
| Passenger checking in against a booking they do not own | `canCheckIn` requires ownership for `checkin:self`; re-checked server-side against the booking record | — |
| Gate agent altering bookings they can see | `booking:view-any` grants no write; boarding and cancelling are separate permissions held by different roles | An admin holds both |
| Self-registration yielding a staff role | Registration always creates a `passenger`; staff roles are assigned out of band | — |
| Role widened by accident in the grant table | Roles listed in full, no inheritance; tests assert no role holds an undeclared permission and pin each separation of duties | — |
| CSRF causing a state change as the victim | Double-submit token + `SameSite=Strict` | Hostile same-site subdomain, if one ever exists |
| Replayed captured request | Nonce + timestamp, 60-second window, server-side nonce cache | — |

## 4. OWASP Top 10 (2021) — coverage for this role

| # | Category | Position |
| --- | --- | --- |
| A01 | Broken access control | RBAC mirrored client-side for UI only; enforced server-side per endpoint. Ownership re-checked on the bookings page and again at check-in. Separation of duties between gate, desk and security roles |
| A02 | Cryptographic failures | Web Crypto throughout; AES-256-GCM, RSA-OAEP-SHA-256, ECDSA P-256, SHA-256. No hand-rolled primitives. TLS enforced by the client. Verification keys imported with `['verify']` only |
| A03 | Injection | No raw HTML sinks anywhere in `src/`, enforced by test. URL scheme allow-list. Scanned barcodes and `:pnr` route params validated before use as lookup keys. CSP without `script-src 'unsafe-inline'` |
| A04 | Insecure design | Client explicitly documented as not a trust boundary; SET-style separation so no single party holds both itinerary and card data; travel documents kept out of the payment flow entirely |
| A05 | Security misconfiguration | Header set in `vite.config.ts` mirrors the production proxy so violations show up in development |
| A06 | Vulnerable components | Three runtime dependencies (react, react-dom, react-router-dom). `npm audit` in CI is DevOps work for Phase 4 |
| A07 | Authentication failures | Mandatory second factor, no enumeration, NIST-style password policy, idle and absolute timeouts, rate-limit feedback |
| A08 | Integrity failures | Response schema validation; GCM tag on the payment envelope; dual signature; ECDSA-signed boarding passes verified on both the passenger's device and at the gate. Subresource Integrity outstanding |
| A09 | Logging and monitoring | Server-side audit log surfaced to security officers and admins, recording denials as well as allowed actions. No client-generated logs are trusted |
| A10 | SSRF | Not applicable to the client; the API base URL is build-time configuration, never user input |

## 5. Attack scenarios walked through

**Stored XSS via a compromised airline operator account.** The attacker sets an
operator note to `<img src=x onerror=…>`. The departures board renders it as a
JSX child, so React escapes it; `cleanText` has already removed control
characters and capped the length; no element is created. Even if a sink existed,
`script-src 'self'` blocks execution. Verified end to end in `tests/xss.test.tsx`
against the real component.

**Session theft attempt.** An attacker who achieves script execution finds
nothing in `localStorage` or `sessionStorage`, and cannot read the refresh
cookie. They can use the in-memory token while the tab is open. Closing the tab
ends it; the 8-hour absolute cap ends it regardless. This is a real reduction in
impact, not prevention — stated as such in the design document.

**Malicious airline.** The airline wants to charge for a more expensive
itinerary than the passenger agreed to. It cannot: the amount and order digest
are sealed inside PI under the gateway's key, and the gateway rejects the
transaction when the digest the airline published does not match the one the
passenger signed. `tests/payment.test.ts` covers the tampered-itinerary and
spliced-digest cases.

**Curious payment processor.** The gateway would like to know who is flying
where — a commercially valuable dataset. It cannot: it receives PI and the OI
*digest*, never OI itself, so the itinerary, passenger name and contact address
are outside everything it can decrypt. Asserted directly in
`tests/payment.test.ts`.

**Passenger upgrades their own seat.** The attacker opens their boarding pass,
reads the barcode payload, edits `seat` from `12C` to `1A`, and re-encodes it.
The gate console decodes it, finds the structure well-formed, and then fails the
signature check — `seat` is inside the signed payload. The console reports it as
altered rather than as expired or unknown, which is the response that matters
operationally. Six variants of this (seat, flight, name, destination, gate,
sequence) are pinned in `tests/boardingPass.test.ts`.

**Forged pass from scratch.** The attacker builds a well-formed pass and signs it
with their own key. Verification fails: the console verifies against the
airline's published key and no other. If instead the attacker copies the `keyId`
of a rotated key, the console reports "signed under a key this console does not
hold" — deliberately distinct, because that one means "update the console", not
"call security".

**Gate agent tries to cancel a booking.** The button is not drawn, because
`booking:cancel` is not in the gate agent's grants — and the endpoint returns 403
regardless of what the UI decided. The same holds in reverse for a check-in agent
attempting to board a passenger. Both separations are asserted in
`tests/rbac.test.ts`.

**Replayed booking request.** The attacker captures a signed `POST /bookings`.
Replaying it fails: the nonce is in the server's seen-set, and outside the
60-second window the timestamp check rejects it before the nonce is even
consulted.

**Phishing proxy.** The attacker stands up a convincing page, relays the
password and the TOTP code, and gets a session. Nothing in this module stops
that, and we do not claim it does. It is limitation 3 in the design document,
and the fix is origin-bound WebAuthn.
