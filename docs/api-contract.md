# API contract

The interface between the three roles. Everything in this document is a shared
commitment: the frontend implements the client half, the backend implements the
server half, and DevOps enforces sections 7 and 8 at the edge.

Base URL: `https://api.skygate.local`. All paths below are relative to it.

---

## 1. Transport

Plain HTTP is refused by the client for every host except loopback
(`assertSecureTransport` in `frontend/src/api/client.ts`). Loopback is exempt so
the stack can be run locally without certificates; browsers already treat it as
a secure context.

The client sets `credentials: 'include'`, so the backend's CORS policy must name
the frontend origin explicitly. A wildcard `Access-Control-Allow-Origin` is not
valid alongside credentials, and we would not want one.

The client also sets `redirect: 'error'`. A 30x from an API endpoint is treated
as a fault rather than followed, because following it could replay the
`Authorization` header to another host.

## 2. Authentication

### `POST /auth/register`

```jsonc
// request
{ "email": "a@b.co", "password": "…", "publicKeyJwk": { /* ECDSA P-256 public key */ } }
```

Always responds `204`, whether or not the address was already registered.
A "that e-mail is taken" response is an account enumeration oracle, so the
client shows the same "check your inbox" screen either way.

`publicKeyJwk` is the public half of the key pair the browser generates at
sign-up. The backend stores it against the account and uses it to verify the
booking dual signature (section 5).

### `POST /auth/login`

```jsonc
// request
{ "email": "a@b.co", "password": "…" }
// response 200
{ "mfaRequired": true, "challengeId": "…" }
```

A correct password never yields a session on its own. If the server ever
responds without `mfaRequired`, the client treats it as a downgrade attempt and
aborts (`beginLogin` in `frontend/src/app/AuthContext.tsx`).

Failures return `401` with a generic body. `429` with `Retry-After` once the
per-account rate limit is hit — five attempts per minute in the reference
implementation.

### `POST /auth/mfa/verify`

```jsonc
// request
{ "challengeId": "…", "code": "123456" }
// response 200
{ "accessToken": "…", "signingSecret": "…", "session": { /* see below */ } }
```

The challenge id is single-use. `session` is:

```jsonc
{
  "userId": "…", "email": "…", "role": "passenger|checkin_agent|gate_agent|security_officer|admin",
  "expiresAt": 1772000000000,      // ms epoch, access token expiry
  "hardExpiresAt": 1772028800000,  // ms epoch, absolute session end
  "mfaVerified": true
}
```

`signingSecret` is the per-session HMAC key used in section 3. It is returned in
the body, not in a cookie, because the client must be able to read it and the
refresh cookie must not be readable.

### `POST /auth/device-key`

```jsonc
// request
{ "publicKeyJwk": { "kty": "EC", "crv": "P-256", "x": "…", "y": "…" } }
```

Responds `204`. Authenticated and signed like any other endpoint, so enrolment
is only possible after a completed second-factor login — that is exactly what
the key ends up attesting to.

The key pair is created at registration, but a passenger signing in from a second
browser has no key there: the private half is generated non-extractable and
never leaves the machine that made it. The client therefore generates a fresh
pair after MFA succeeds and enrols the public half here.

The backend must reject anything that is not an EC P-256 **public** key — in
particular a JWK carrying a `d` parameter, which would mean a private key was
sent. Storing multiple keys per account (one per browser) is the intended
model; the booking signature is verified against any enrolled key.

### `POST /auth/refresh`

Takes the `sg_refresh` cookie and returns the same body as `/auth/mfa/verify`.

**Refresh tokens rotate on every use.** If a spent token is presented again, the
backend revokes every session for that user rather than just refusing — reuse
means either a replay or a stolen cookie. The client cooperates by making at
most one refresh call at a time (`refreshSession` is single-flight); without
that, two concurrent 401s would spend the token twice and log the user out.

### `POST /auth/logout`

Revokes the session server-side and clears the cookies. Responds `204`. The
client clears its in-memory state whether or not this call succeeds.

## 3. Request signing

Every authenticated request carries three extra headers:

| Header | Value |
| --- | --- |
| `X-SG-Timestamp` | client clock, ms epoch |
| `X-SG-Nonce` | 16 random bytes, hex |
| `X-SG-Signature` | `HMAC-SHA256(signingSecret, canonical)`, hex |

where `canonical` is these five lines joined with `\n`:

```
METHOD
/path
timestamp
nonce
SHA-256(body)      // hex; SHA-256 of the empty string when there is no body
```

Server-side rules:

1. Reject if the timestamp is more than 60 seconds from server time.
2. Reject if the nonce has been seen inside that window. Seen nonces need only
   be retained for twice the skew allowance.
3. Recompute the HMAC with the session's secret and compare in constant time.

This means a captured request cannot be replayed, nor retargeted at a different
endpoint or edited body — the method, path and body hash are all inside the
signed string. It is a defence in depth measure on top of TLS: it is what still
protects the request if TLS is terminated somewhere unexpected, such as a
corporate middlebox or a misconfigured proxy.

Reference implementations: `canonicalRequest` in `frontend/src/api/client.ts`,
`signatureValid` in `frontend/src/mock/server.ts`.

## 4. Validation and errors

Client-side validation exists for usability and is **not** trusted. The backend
validates every field independently — an attacker calls the endpoint directly.

Error bodies:

```jsonc
{ "error": "machine_readable_code", "fields": { "email": "already registered" } }
```

The client never renders the server's message text. It maps the status code to
one of a fixed set of user-facing strings (`frontend/src/api/errors.ts`) because
raw database errors leak schema detail. `fields` is accepted only as a flat
object of short plain strings; entries with markup, over-long values, or
non-identifier keys are dropped.

| Status | Client behaviour |
| --- | --- |
| 400 / 422 | show field errors |
| 401 | one refresh attempt, then sign out |
| 403 | "you do not have permission" |
| 409 | ask the user to reload |
| 429 | wait `Retry-After`, retry at most twice, then surface |
| 5xx | generic message |

Responses are also schema-validated on arrival (`frontend/src/api/schemas.ts`).
A 200 whose body is the wrong shape is discarded as `malformed-response` rather
than handed to a component.

## 5. Booking and payment

### `GET /flights`

Public. Optional `origin` and `destination` query parameters, each a three-letter
IATA code. Returns `{ "flights": [...] }`; see `flightSchema` in
`frontend/src/api/schemas.ts` for the field list.

`operatorNote` is airline-editable free text and is the system's most likely
stored-XSS vector. The backend must bound and strip it on write as well; the
client sanitises on render, but a control the client alone enforces is not one.

### `GET /payments/gateway-key`

```jsonc
{ "keyId": "gw-2026-01", "spki": "<base64 SPKI RSA-2048>", "expiresAt": "2026-04-01T00:00:00.000Z" }
```

### `POST /bookings`

Body is the dual-signed structure built by
`frontend/src/security/payment.ts`:

```jsonc
{
  "orderInfo": { "itinerary": [ { "flightNo": "SG204", "origin": "CAI",
                                  "destination": "DXB", "departsAt": "…",
                                  "fareMinor": 742000 } ],
                 "passengers": 1, "totalMinor": 742000, "currency": "EGP",
                 "passengerName": "…", "contactEmail": "…", "placedAt": "…" },
  "oiDigest": "<sha256 of canonical orderInfo>",
  "piDigest": "<sha256 of canonical paymentInfo>",
  "dualDigest": "<sha256(piDigest + oiDigest)>",
  "dualSignature": "<base64 ECDSA over dualDigest>",
  "sealedPaymentInfo": {
    "alg": "RSA-OAEP-256+A256GCM",
    "encryptedKey": "…", "iv": "…", "ciphertext": "…", "digest": "…"
  }
}
```

Note what `orderInfo` does **not** contain: passport number or nationality.
Travel-document data is captured at check-in and never enters the payment flow,
so it is not present in anything the gateway receives.

Airline (backend) steps:

1. Recompute `SHA-256(canonical(orderInfo))` and compare to `oiDigest`.
2. Recompute `SHA-256(piDigest + oiDigest)` and compare to `dualDigest`.
3. Verify `dualSignature` against the account's registered public key.
4. **Recalculate the total from the published fares.** Never trust `totalMinor`
   from the client — that is how a seat gets bought for one pound.
5. Forward `sealedPaymentInfo` to the gateway. Do not attempt to open it; the
   airline has no key for it and should not have one.

Gateway steps:

1. Unwrap the AES key with its RSA private key, decrypt with AES-GCM. The GCM
   tag failing is a hard reject.
2. Check the `oiDigest` sealed inside matches the one the airline forwarded, and
   that the amount matches. This is the other half of the dual signature: it
   stops a dishonest airline pairing a passenger's card authorisation with a
   different itinerary.

Both sides must hash the **canonical** serialisation — keys sorted, no
insignificant whitespace (`canonicalise` in `frontend/src/security/canonical.ts`).
JSON key order is not guaranteed across engines and a digest over a differently
ordered serialisation will not match.

The response is the booking record, whose `cardLast4` is four digits. The full
PAN is never returned to any client.

## 5a. Check-in and boarding passes

### `GET /airline/signing-key`

Public, and deliberately so — it is a verification key.

```jsonc
{ "keyId": "sg-bp-2026-01", "spki": "<base64 SPKI ECDSA P-256>", "expiresAt": "…" }
```

### `POST /bookings/:pnr/checkin`

```jsonc
// request
{ "passportNumber": "A12345678", "nationality": "EGY" }
```

Returns the issued boarding pass (below). Backend rules:

- `:pnr` must match `^[A-Z0-9]{6}$` before it is used as a lookup key.
- The caller must hold `checkin:any`, or hold `checkin:self` **and** own the
  booking. Ownership is re-checked server-side; the client's own check is only
  there to decide whether to draw the button.
- Only the last three characters of `passportNumber` are persisted against the
  booking. The full number is used for the border check and is not retained.
- The booking must be `confirmed`; anything else is `409`.

### The boarding pass

```jsonc
{
  "pnr": "K7M2QX", "flightNo": "SG204", "passengerName": "…",
  "origin": "CAI", "destination": "DXB", "seat": "12C", "gate": "B7",
  "boardingTime": "…", "sequence": 42, "issuedAt": "…",
  "keyId": "sg-bp-2026-01",
  "signature": "<base64 ECDSA P-256 over the canonical form of every field above>"
}
```

The signature covers every field except itself, in canonical form. **Any field
added to this structure later must be added to the signed payload at the same
time** — an unsigned field on a signed object is a field an attacker can edit
freely. The field list is written out explicitly in `boardingPassPayload`
(`frontend/src/security/boardingPass.ts`) rather than derived by deleting
`signature`, so that a reviewer can diff the two lists.

The private half of the signing key stays in the airline's signing service. Any
gate, scanner, or client can verify with the public half alone, offline.

### `GET /bookings/:pnr/boarding-pass`

Returns the issued pass. `404` if the booking exists but has not been checked in.

### `POST /bookings/:pnr/board`

Requires `boarding:board`. Moves a `checked_in` booking to `boarded`; any other
status is `409`. A gate agent holds this permission and a security officer does
not — see section 6.

### `POST /bookings/:pnr/cancel`

Requires `booking:cancel`. Deletes any issued boarding pass alongside the status
change, so a cancelled booking cannot be boarded on a previously issued pass.

## 6. Resources and authorisation

Roles: `passenger`, `checkin_agent`, `gate_agent`, `security_officer`, `admin`.
Self-registration must only ever produce a `passenger`; staff roles are assigned
out of band. An endpoint that can mint a gate agent from an anonymous request is
the whole privilege-escalation story in one line.

| Endpoint | Permission | Notes |
| --- | --- | --- |
| `GET /flights` | none | public |
| `GET /airline/signing-key` | none | public verification key |
| `POST /bookings` | `booking:create` | passenger only |
| `GET /bookings` | `booking:view-own` / `booking:view-any` | passenger sees only their own; all staff roles see all |
| `POST /bookings/:pnr/checkin` | `checkin:self` + ownership, or `checkin:any` | |
| `GET /bookings/:pnr/boarding-pass` | `booking:view-own` + ownership, or `booking:view-any` | |
| `POST /bookings/:pnr/board` | `boarding:board` | gate agent only |
| `POST /bookings/:pnr/cancel` | `booking:cancel` | check-in agent and admin |
| `GET /admin/audit` | `audit:view` | security officer and admin |

Three separations in that table are deliberate and must survive any later change
to the grant list:

- **Boarding and cancelling are held by different roles.** A gate agent boards
  but cannot cancel; a check-in agent cancels but cannot board.
- **A security officer reads everything and writes nothing.** They hold
  `booking:view-any`, `boardingpass:verify`, `watchlist:view` and `audit:view`,
  and none of `booking:cancel`, `boarding:board`, `checkin:any` or `user:manage`.
  An officer who abuses their access leaves a trail they cannot edit.
- **`booking:view-any` is not a write permission.** Holding it lets a gate agent
  see a booking; it does not let them check anyone in.

The client mirrors this table in `frontend/src/security/rbac.ts` to decide what
to draw. That is a usability control, not a boundary — the client can be edited
in devtools. **Every endpoint must enforce the permission itself**, and return
`403` regardless of what the UI decided.

## 7. Cookies and headers (DevOps)

| Cookie | Flags |
| --- | --- |
| `sg_refresh` | `HttpOnly; Secure; SameSite=Strict; Path=/auth` |
| `sg_csrf` | `Secure; SameSite=Strict; Path=/` — deliberately readable |

`sg_csrf` must be readable by JavaScript: the client echoes it in the
`X-CSRF-Token` header on every state-changing request, and the server rejects a
mismatch. An attacker's page can cause the cookie to be *sent* but cannot *read*
it, so it cannot produce the header.

Response headers set at the proxy, mirrored on the dev server in
`frontend/vite.config.ts` so a policy violation shows up during development:

```
Content-Security-Policy: default-src 'self'; script-src 'self';
  style-src 'self' 'unsafe-inline'; img-src 'self' data:;
  connect-src 'self' https://api.skygate.local; frame-ancestors 'none';
  form-action 'self'; base-uri 'self'; object-src 'none'
Strict-Transport-Security: max-age=31536000; includeSubDomains
X-Content-Type-Options: nosniff
Referrer-Policy: no-referrer
Permissions-Policy: geolocation=(), camera=(), microphone=(), payment=()
Cross-Origin-Opener-Policy: same-origin
Cross-Origin-Resource-Policy: same-origin
```

`style-src` still allows `'unsafe-inline'` because React injects inline styles;
removing it needs a nonce-based build step, which is noted as outstanding work
in the design document.

## 8. Rate limiting (DevOps + backend)

| Endpoint | Limit |
| --- | --- |
| `POST /auth/login` | 5 per account per minute, then `429` + `Retry-After` |
| `POST /auth/mfa/verify` | 5 per challenge, then the challenge is destroyed |
| `POST /bookings` | 10 per session per minute |
| `POST /bookings/:pnr/checkin` | 10 per session per minute |
| everything else | 120 per session per minute |

Limits are keyed on the account rather than only the source IP, so an attacker
spreading a password-guessing run across many addresses still hits the limit.
