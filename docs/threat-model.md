# Threat model — Frontend / API security role

Covers the browser-resident part of SafeCart and its API consumption layer.
Backend and infrastructure threats are listed only where this role's mitigation
depends on them.

---

## 1. Assets

| Asset | Why it matters | Where it lives |
| --- | --- | --- |
| Cardholder data (PAN, CVV, expiry) | Highest value to an attacker; regulated | Checkout component state, for seconds, then sealed |
| Access token | Impersonates the user for its 10-minute life | Module closure, memory only |
| Refresh token | Impersonates the user for 8 hours | `HttpOnly` cookie, unreadable to this code |
| Session signing secret | Lets an attacker forge signed requests | Module closure, memory only |
| Client signing private key | Authorises payments | Non-extractable `CryptoKey` |
| Order history and delivery address | Personal data | Rendered, not stored client-side |
| Audit log | Reveals security posture and account names | Admin view only |

## 2. Trust boundaries

1. **Browser ↔ API.** The main one. Everything crossing it is signed and sent
   over TLS; everything coming back is schema-validated.
2. **Page ↔ third-party content.** Supplier notes and product text are written
   by parties we do not control.
3. **User ↔ page.** Anything the user can see, the user can change. This is why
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
| Price manipulation (edit `totalMinor`) | Backend recalculates from SKUs; total is display-only on the client | Depends entirely on the backend actually doing it — contract §5 step 4 |
| Merchant pairing a card authorisation with a different basket | Dual signature: gateway checks the OI digest sealed inside PI | — |
| Payment envelope altered | AES-GCM authentication tag; any edit fails decryption | — |
| Hostile API response driving the UI | Schema validation on every response; unknown keys dropped; list lengths capped | A response that is valid *and* wrong is accepted |

### Repudiation

| Threat | Mitigation | Residual risk |
| --- | --- | --- |
| Customer denies placing an order | ECDSA dual signature over the order digest, verifiable by the merchant | Key is browser-generated, not bank-issued — weaker non-repudiation than real SET |
| No record of who did what | Server-side audit log; admin view in the UI | Client-generated logs would be attacker-controlled, so none are trusted |

### Information disclosure

| Threat | Mitigation | Residual risk |
| --- | --- | --- |
| Card data reaching the merchant | PI sealed to the gateway's RSA key; merchant sees a digest and last four digits | Gateway compromise exposes card data — outside this role |
| Card data persisted by the browser | CVV field `autocomplete="off"`; state cleared as soon as the envelope is built | Browser memory forensics |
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
| Customer reaching the admin audit view | Route guard hides it; **endpoint returns 403 regardless** | None, provided the backend enforces it |
| Customer reading another customer's order | Server filters by ownership; client re-filters as a second layer | — |
| Role widened by accident in the grant table | Roles listed in full, no inheritance; test asserts no role holds an undeclared permission | — |
| CSRF causing a state change as the victim | Double-submit token + `SameSite=Strict` | Hostile same-site subdomain, if one ever exists |
| Replayed captured request | Nonce + timestamp, 60-second window, server-side nonce cache | — |

## 4. OWASP Top 10 (2021) — coverage for this role

| # | Category | Position |
| --- | --- | --- |
| A01 | Broken access control | RBAC mirrored client-side for UI only; enforced server-side per endpoint. Ownership re-checked on the orders page |
| A02 | Cryptographic failures | Web Crypto throughout; AES-256-GCM, RSA-OAEP-SHA-256, ECDSA P-256, SHA-256. No hand-rolled primitives. TLS enforced by the client |
| A03 | Injection | No raw HTML sinks anywhere in `src/`, enforced by test. URL scheme allow-list. CSP without `script-src 'unsafe-inline'` |
| A04 | Insecure design | Client explicitly documented as not a trust boundary; SET-style separation so no single party holds both order and card data |
| A05 | Security misconfiguration | Header set in `vite.config.ts` mirrors the production proxy so violations show up in development |
| A06 | Vulnerable components | Three runtime dependencies (react, react-dom, react-router-dom). `npm audit` in CI is DevOps work for Phase 4 |
| A07 | Authentication failures | Mandatory second factor, no enumeration, NIST-style password policy, idle and absolute timeouts, rate-limit feedback |
| A08 | Integrity failures | Response schema validation; GCM tag on the payment envelope; dual signature. Subresource Integrity outstanding |
| A09 | Logging and monitoring | Server-side audit log surfaced to admins. No client-generated logs are trusted |
| A10 | SSRF | Not applicable to the client; the API base URL is build-time configuration, never user input |

## 5. Attack scenarios walked through

**Stored XSS via a compromised supplier account.** The attacker sets a supplier
note to `<img src=x onerror=…>`. The catalogue renders it as a JSX child, so
React escapes it; `cleanText` has already removed control characters and capped
the length; no element is created. Even if a sink existed, `script-src 'self'`
blocks execution. Verified end to end in `tests/xss.test.tsx` against the real
component.

**Session theft attempt.** An attacker who achieves script execution finds
nothing in `localStorage` or `sessionStorage`, and cannot read the refresh
cookie. They can use the in-memory token while the tab is open. Closing the tab
ends it; the 8-hour absolute cap ends it regardless. This is a real reduction in
impact, not prevention — stated as such in the design document.

**Malicious merchant.** The merchant wants to charge for a bigger basket than
the customer agreed to. They cannot: the amount and order digest are sealed
inside PI under the gateway's key, and the gateway rejects the transaction when
the digest the merchant published does not match the one the customer signed.
`tests/payment.test.ts` covers the tampered-order and spliced-digest cases.

**Replayed checkout request.** The attacker captures a signed `POST /orders`.
Replaying it fails: the nonce is in the server's seen-set, and outside the
60-second window the timestamp check rejects it before the nonce is even
consulted.

**Phishing proxy.** The attacker stands up a convincing page, relays the
password and the TOTP code, and gets a session. Nothing in this module stops
that, and we do not claim it does. It is limitation 3 in the design document,
and the fix is origin-bound WebAuthn.
