# SkyGate — CSCI34H Computer Systems Security group project

A secure airport booking and check-in system, built as the group project for
25CSCI34H (2025/2026). The system is deliberately small in features and deep in
security: a passenger signs in with a second factor, books a flight in a way
that keeps the card number away from the airline, checks in, and receives a
cryptographically signed boarding pass that a gate can verify offline.

## The system we chose

The brief asks each group to select its own system and give a rationale. An
airport was chosen because it is the one realistic system that exercises most of
the module syllabus at once rather than one topic in isolation — and, unlike a
shop, it needs digital signatures in **both** directions:

| Module topic | Where it appears in SkyGate |
| --- | --- |
| Symmetric-key encryption | AES-256-GCM content encryption of the payment envelope |
| Public-key encryption | RSA-OAEP wrapping of the AES content key, to the gateway |
| Digital signatures | ECDSA P-256 dual signature at booking (client signs) **and** boarding-pass signing (airline signs) |
| Secure hash functions | SHA-256 digests binding itinerary to payment; HMAC request signing |
| Key management | Gateway and airline keys published and rotated by `keyId`; client key non-extractable |
| SSL/TLS | Enforced transport, HSTS and cipher policy at the proxy |
| Web security | Authentication, RBAC, CSRF, XSS, session handling, CSP |
| Secure Electronic Transaction | The dual-signature booking flow |

Two things an airport gives the project that a general e-commerce system does
not:

- **Separation of duties that is real, not decorative.** A gate agent boards
  passengers but cannot cancel a booking; a check-in agent does the reverse; a
  security officer reads the audit log and can change nothing. Those are
  genuinely separate jobs, so the permission table has something to model.
- **A signed artefact that leaves the system.** A boarding pass is presented at
  a gate, possibly to a scanner with no network link, by someone who benefits
  from altering it. It carries its own ECDSA signature over every field, so any
  edit is detectable offline. That is a use of digital signatures with nothing
  to do with payment.

## Roles

| Role | Scope |
| --- | --- |
| Backend / Database Security | Identity store, password hashing, authorisation on every endpoint, booking and audit persistence, payment gateway service, boarding-pass signing service |
| **Frontend / API Security** | **This repository's `frontend/` directory — client-side security controls and the API consumption layer** |
| DevOps / Infrastructure Security | TLS termination and certificates, security response headers, WAF and rate limiting, container hardening, CI checks |

The interface between the three roles is written down in
[`docs/api-contract.md`](docs/api-contract.md). Each role implements its own
half of the controls described there; several of them (CSRF, request signing,
authorisation, boarding-pass verification) only work because both halves exist.

## Running the frontend

```bash
cd frontend
npm install
npm run dev      # http://localhost:5173
```

The dev server starts with an in-browser mock backend so the client is
demonstrable on its own. Seeded accounts, all with the password
`correct-horse-battery-staple`:

| Account | Role | Can |
| --- | --- | --- |
| `passenger@skygate.local` | Passenger | Book, check in, view own boarding pass |
| `checkin@skygate.local` | Check-in agent | Check anyone in, cancel a booking |
| `gate@skygate.local` | Gate agent | Verify a pass, board a passenger |
| `security@skygate.local` | Security officer | Verify a pass, read every booking and the audit log — and change nothing |
| `admin@skygate.local` | Administrator | Cancel, manage users, read the audit log |

The second-factor step uses a real TOTP implementation; the **Show demo code**
button on the sign-in screen prints the code that is currently valid.

### Demo route

1. Sign in as the passenger, pick a flight from the departures board, and pay
   with `4111 1111 1111 1111` — any future expiry, any 3-digit code.
2. Check in from the bookings page. The boarding pass appears with its signature
   verified in the browser, and a barcode payload at the bottom.
3. Copy that payload, sign out, sign in as the gate agent, and paste it into the
   gate console. It verifies.
4. Edit one character of the seat inside the payload and paste it again. It is
   refused as altered.
5. Sign in as the security officer: the same pass still verifies, but the
   **Board passenger** button is gone.

Note for the demo: reloading the page signs you out while the mock is in use.
The access token is held in memory by design and is normally restored from the
HttpOnly refresh cookie on boot, but the mock keeps its issued tokens — and its
bookings, and its signing key — in memory too, so a reload resets everything.
Navigate with the links rather than the address bar.

To point the same client at the real backend service instead:

```bash
VITE_USE_MOCK=false VITE_API_BASE=https://api.skygate.local npm run dev
```

## Other commands

```bash
npm test                       # 189 Vitest cases
npm run typecheck              # tsc --noEmit
npm run build                  # production bundle

npm run test:browser           # 51-check Chromium walkthrough, against npm run dev
npm run test:browser:preview   # strict-CSP check, against npm run preview
```

The browser walkthrough needs a running server in another shell — `npm run dev`
for the first, `npm run preview` for the second. It uses the Chromium that
Playwright already has installed; set `CHROMIUM_PATH` if yours lives elsewhere.

## Documentation

- [`docs/frontend-security-design.md`](docs/frontend-security-design.md) — design and implementation of the frontend/API security module
- [`docs/threat-model.md`](docs/threat-model.md) — STRIDE analysis and OWASP Top 10 coverage for this role
- [`docs/api-contract.md`](docs/api-contract.md) — the interface the three roles agreed on
- [`docs/test-report.md`](docs/test-report.md) — functional and security test results
