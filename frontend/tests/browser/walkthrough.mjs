/**
 * Scripted browser walkthrough.
 *
 * The Vitest suite runs in jsdom, which does not enforce CSP, does not apply
 * cookie flags, and does not run a real Web Crypto-backed page. This script
 * covers what jsdom cannot, in real Chromium, against the real dev server.
 *
 *   node tests/browser/walkthrough.mjs           # against npm run dev
 *   node tests/browser/walkthrough.mjs --preview # against the production build
 *
 * The second form is the one that matters for CSP: `npm run preview` serves the
 * built bundle under the strict policy (`script-src 'self'`, no unsafe-inline),
 * whereas the dev server has to relax it for Vite's hot-reload preamble.
 */

import { chromium } from 'playwright';

/**
 * The environment ships a pinned Chromium under PLAYWRIGHT_BROWSERS_PATH that
 * may not match the build the installed Playwright expects. Pointing at the
 * binary directly avoids a re-download and keeps the run reproducible on a
 * machine with no network access to the browser CDN.
 */
const EXECUTABLE = process.env.CHROMIUM_PATH ?? '/opt/pw-browsers/chromium';

const PREVIEW = process.argv.includes('--preview');
const BASE = PREVIEW ? 'http://localhost:4173' : 'http://localhost:5173';
const PASSWORD = 'correct-horse-battery-staple';

let passed = 0;
let failed = 0;
const cspViolations = [];

function check(label, condition, detail = '') {
  if (condition) {
    passed += 1;
    console.log(`  ok   ${label}`);
  } else {
    failed += 1;
    console.log(`  FAIL ${label}${detail ? ` — ${detail}` : ''}`);
  }
}

function step(n, title) {
  console.log(`\n${n}. ${title}`);
}

/**
 * Client-side navigation.
 *
 * The walkthrough performs exactly one full page load, at the very start, and
 * navigates within the SPA from then on. That is forced by the mock backend:
 * it holds everything — sessions, bookings, and the airline signing key — in
 * memory, so a reload re-seeds the world and invalidates any boarding pass
 * issued before it. Against the real backend service a reload is fine, and the
 * boot-time silent refresh restores the session.
 *
 * React Router's BrowserRouter subscribes to popstate, so pushing a URL and
 * dispatching the event is the same navigation the app performs internally.
 */
async function spaGoto(page, path) {
  await page.evaluate((p) => {
    window.history.pushState({}, '', p);
    window.dispatchEvent(new PopStateEvent('popstate'));
  }, path);
}

/** Signs in through both stages, using the dev panel for the TOTP code. */
async function signIn(page, email) {
  await page.waitForSelector('form', { timeout: 10_000 });
  await page.getByLabel('E-mail').fill(email);
  await page.getByLabel('Password').fill(PASSWORD);
  await page.getByRole('button', { name: 'Continue' }).click();

  await page.getByRole('button', { name: 'Show demo code' }).click();
  const code = (await page.locator('form code').first().innerText()).trim();
  await page.getByLabel('Authentication code').fill(code);
  await page.getByRole('button', { name: 'Verify' }).click();
  await page.waitForURL((url) => !url.pathname.startsWith('/login'), { timeout: 10_000 });
}

async function main() {
  const browser = await chromium.launch({ executablePath: EXECUTABLE });
  const context = await browser.newContext();
  const page = await context.newPage();

  page.on('console', (msg) => {
    if (/Content Security Policy|Refused to/i.test(msg.text())) cspViolations.push(msg.text());
  });
  page.on('pageerror', (err) => cspViolations.push(String(err)));

  /* ---------------------------------------------------------------- */

  /*
   * The production build has no mock backend — it is behind the
   * `import.meta.env.DEV` guard and never enters the production module graph.
   * So the preview run cannot sign in or book, and checks only what it is
   * actually there to check: that the real bundle boots and renders under the
   * strict policy the browser will really serve.
   */
  if (PREVIEW) {
    step(1, 'The production bundle boots under the strict CSP');
    await page.goto(BASE);
    await page.waitForSelector('.shell', { timeout: 15_000 });
    check('React mounted', (await page.locator('#root').innerHTML()).length > 200);
    check('navigation rendered', (await page.locator('nav').innerText()).includes('Flights'));

    const meta = await page.locator('meta[http-equiv="Content-Security-Policy"]').count();
    check('fallback CSP meta tag is in the built HTML', meta === 1);

    // Give any deferred violation a moment to surface on the console.
    await page.waitForTimeout(1500);
    step(2, 'Content Security Policy');
    check('no CSP violations', cspViolations.length === 0, cspViolations.slice(0, 3).join(' | '));

    await browser.close();
    console.log(`\n${passed} passed, ${failed} failed  (preview / strict CSP)`);
    process.exit(failed === 0 ? 0 : 1);
  }

  step(1, 'Departures board loads');
  await page.goto(`${BASE}/flights`);
  await page.waitForSelector('.flight', { timeout: 10_000 });
  const flightCount = await page.locator('.flight').count();
  check('renders the published schedule', flightCount === 5, `saw ${flightCount}`);

  step(2, 'Hostile operator note renders as text');
  const body = await page.locator('body').innerText();
  check('payload is present as literal text', body.includes('<img src=x'));
  check('no img element was created', (await page.locator('.flight img').count()) === 0);

  step(3, 'Selecting a flight works while signed out');
  const sg204 = page.locator('.flight', { hasText: 'SG204' });
  await sg204.getByRole('button', { name: 'Select' }).click();
  check('selection is reflected on the card', await sg204.getByRole('button', { name: 'Remove' }).isVisible());
  // The itinerary link itself is gated on `booking:create`, so it is correctly
  // absent for an anonymous visitor — checking for it here would be asserting
  // something the app deliberately does not do.
  check('itinerary link is not drawn for an anonymous visitor', !(await page.locator('nav').innerText()).includes('Itinerary'));

  step(4, 'Booking requires a session');
  await spaGoto(page, '/book');
  await page.waitForURL(/\/login/, { timeout: 10_000 });
  check('anonymous user is sent to sign-in', page.url().includes('/login'));

  step(5, 'A wrong password gives a generic error');
  await page.getByLabel('E-mail').fill('passenger@skygate.local');
  await page.getByLabel('Password').fill('not-the-password');
  await page.getByRole('button', { name: 'Continue' }).click();
  await page.waitForSelector('.error', { timeout: 10_000 });
  const loginError = await page.locator('.error').innerText();
  check('message does not distinguish the two cases', /E-mail or password is incorrect/.test(loginError));

  step(6, 'A correct password never yields a session on its own');
  await page.getByLabel('Password').fill(PASSWORD);
  await page.getByRole('button', { name: 'Continue' }).click();
  await page.waitForSelector('text=six-digit code', { timeout: 10_000 });
  check('advances to the second factor', await page.getByLabel('Authentication code').isVisible());
  check('still on the login route', page.url().includes('/login'));

  step(7, 'A wrong TOTP code is rejected');
  await page.getByLabel('Authentication code').fill('000000');
  await page.getByRole('button', { name: 'Verify' }).click();
  await page.waitForSelector('.error', { timeout: 10_000 });
  check('code is refused', /not valid/.test(await page.locator('.error').innerText()));

  step(8, 'A valid TOTP code completes the login');
  await page.getByRole('button', { name: 'Show demo code' }).click();
  const demoCode = (await page.locator('form code').first().innerText()).trim();
  await page.getByLabel('Authentication code').fill(demoCode);
  await page.getByRole('button', { name: 'Verify' }).click();
  await page.waitForURL((url) => !url.pathname.startsWith('/login'), { timeout: 10_000 });
  check('signed in', (await page.locator('.account').innerText()).includes('passenger@skygate.local'));

  step(9, 'Nothing credential-related is in web storage');
  const storage = await page.evaluate(() => ({
    local: Object.entries(localStorage),
    session: Object.entries(sessionStorage),
    cookie: document.cookie,
  }));
  check('localStorage is empty', storage.local.length === 0, JSON.stringify(storage.local));
  check('sessionStorage is empty', storage.session.length === 0, JSON.stringify(storage.session));
  check('sg_csrf cookie is present', storage.cookie.includes('sg_csrf='));
  check('no access token in document.cookie', !/sg_access|Bearer/.test(storage.cookie));

  step(10, 'Staff navigation is not drawn for a passenger');
  const nav = await page.locator('nav').innerText();
  check('no gate console link', !nav.includes('Gate'));
  check('no audit log link', !nav.includes('Audit'));

  step(11, 'Staff routes refuse a passenger');
  await spaGoto(page, '/admin/audit');
  await page.waitForSelector('h2', { timeout: 10_000 });
  check('audit view refused', (await page.locator('body').innerText()).includes('audit:view'));
  await spaGoto(page, '/gate');
  await page.waitForSelector('h2', { timeout: 10_000 });
  check('gate console refused', (await page.locator('body').innerText()).includes('boardingpass:verify'));

  step(12, 'A card failing the Luhn check is refused before any request');
  const requests = [];
  page.on('request', (r) => requests.push(r.url()));
  await spaGoto(page, '/flights');
  await page.waitForSelector('.flight');
  await spaGoto(page, '/book');
  await page.waitForSelector('legend', { timeout: 10_000 });
  await page.getByLabel('Full name (as on passport)').fill('A Student');
  await page.getByLabel('Contact e-mail').fill('a.student@example.edu');
  await page.getByLabel('Card number').fill('4111111111111112');
  await page.getByLabel('Expiry (MM/YY)').fill('09/28');
  await page.getByLabel('Security code').fill('123');
  await page.getByLabel('Name on card').fill('M Cardholder');
  requests.length = 0;
  await page.getByRole('button', { name: /^Pay/ }).click();
  await page.waitForSelector('.error', { timeout: 10_000 });
  check('rejected locally', /Card number is not valid/.test(await page.locator('.error').innerText()));
  check('no booking request was sent', !requests.some((u) => u.includes('/bookings')));

  step(13, 'A full booking is authorised end to end');
  await page.getByLabel('Card number').fill('4111 1111 1111 1111');
  await page.getByRole('button', { name: /^Pay/ }).click();
  await page.waitForURL(/\/bookings/, { timeout: 20_000 });
  await page.waitForSelector('table.bookings', { timeout: 20_000 });
  const bookingsText = await page.locator('body').innerText();
  check('booking confirmed', /is confirmed/.test(bookingsText));
  check('only the last four digits are shown', /•••• 1111/.test(bookingsText) || /1111/.test(bookingsText));
  check('full PAN is absent', !bookingsText.includes('4111111111111111'));

  const pnr = (await page.locator('table.bookings code').first().innerText()).trim();
  check('a six-character record locator was issued', /^[A-Z0-9]{6}$/.test(pnr), pnr);

  step(14, 'Check-in issues a signed boarding pass');
  await page.getByRole('link', { name: 'Check in' }).first().click();
  await page.waitForSelector('h2', { timeout: 10_000 });
  await page.getByLabel('Passport number').fill('A12345678');
  await page.getByLabel('Nationality (3-letter code)').fill('EGY');
  await page.getByRole('button', { name: /Check in and issue/ }).click();
  await page.waitForSelector('.boarding-pass', { timeout: 15_000 });
  const passText = await page.locator('body').innerText();
  check('client verified the airline signature', /Signature verified/.test(passText));
  check('pass is not marked invalid', (await page.locator('.boarding-pass-invalid').count()) === 0);
  check('a seat was assigned', /\b\d{1,3}[A-F]\b/.test(await page.locator('.boarding-pass').innerText()));

  const barcode = (await page.locator('.bp-barcode code').innerText()).trim();
  check('barcode payload is present', barcode.length > 100);

  step(15, 'Passport number is not retained in full');
  await spaGoto(page, '/bookings');
  await page.waitForSelector('table.bookings', { timeout: 10_000 });
  const afterCheckIn = await page.locator('body').innerText();
  check('full document number is absent', !afterCheckIn.includes('A12345678'));
  check('only the tail is shown', /\*{0,3}678/.test(afterCheckIn));

  /* --- gate agent -------------------------------------------------- */

  step(16, 'The gate console verifies a genuine pass');
  await page.getByRole('button', { name: 'Sign out' }).click();
  await page.waitForURL(/\/login/, { timeout: 10_000 });
  await signIn(page, 'gate@skygate.local');
  await spaGoto(page, '/gate');
  await page.waitForSelector('#scan', { timeout: 10_000 });
  await page.locator('#scan').fill(barcode);
  await page.getByRole('button', { name: 'Verify' }).click();
  await page.waitForSelector('.verdict', { timeout: 10_000 });
  check('genuine pass accepted', (await page.locator('.verdict').getAttribute('class')).includes('verdict-ok'));

  step(17, 'The gate console refuses an altered pass');
  const tampered = await page.evaluate((b64) => {
    const pass = JSON.parse(atob(b64));
    // Must differ from whatever seat was actually assigned. Hard-coding a seat
    // here silently became a no-op the first time this ran, and the test passed
    // a genuine pass off as a forgery.
    pass.seat = pass.seat === '1A' ? '2B' : '1A';
    return btoa(JSON.stringify(pass));
  }, barcode);
  check('the tampered payload really differs', tampered !== barcode);
  await page.locator('#scan').fill(tampered);
  await page.getByRole('button', { name: 'Verify' }).click();
  await page.waitForSelector('.verdict-bad', { timeout: 10_000 });
  const verdictText = await page.locator('.verdict-bad').innerText();
  check('altered pass refused', /altered/i.test(verdictText), verdictText);

  step(18, 'The gate console refuses unreadable input');
  await page.locator('#scan').fill('not-a-boarding-pass!!');
  await page.getByRole('button', { name: 'Verify' }).click();
  await page.waitForSelector('.verdict-bad', { timeout: 10_000 });
  check('garbage refused', /not a readable/i.test(await page.locator('.verdict-bad').innerText()));

  step(19, 'A gate agent may board but not cancel');
  await page.locator('#scan').fill(barcode);
  await page.getByRole('button', { name: 'Verify' }).click();
  await page.waitForSelector('.verdict-ok', { timeout: 10_000 });
  check('board action offered', await page.getByRole('button', { name: 'Board passenger' }).isVisible());
  await page.getByRole('button', { name: 'Board passenger' }).click();
  await page.waitForSelector('.notice', { timeout: 10_000 });
  check('passenger boarded', (await page.locator('.notice').innerText()).includes(pnr));

  await spaGoto(page, '/bookings');
  await page.waitForSelector('table.bookings', { timeout: 10_000 });
  check('no cancel action for a gate agent', (await page.getByRole('button', { name: 'Cancel' }).count()) === 0);
  check('status reads boarded', (await page.locator('table.bookings').innerText()).includes('Boarded'));

  /* --- security officer -------------------------------------------- */

  step(20, 'A security officer reads everything and writes nothing');
  await page.getByRole('button', { name: 'Sign out' }).click();
  await page.waitForURL(/\/login/, { timeout: 10_000 });
  await signIn(page, 'security@skygate.local');

  await spaGoto(page, '/bookings');
  await page.waitForSelector('table.bookings', { timeout: 10_000 });
  check('can see every booking', (await page.locator('table.bookings tbody tr').count()) >= 1);
  check('no cancel action', (await page.getByRole('button', { name: 'Cancel' }).count()) === 0);
  check('no check-in action', (await page.getByRole('link', { name: 'Check in' }).count()) === 0);

  await spaGoto(page, '/gate');
  await page.waitForSelector('#scan', { timeout: 10_000 });
  await page.locator('#scan').fill(barcode);
  await page.getByRole('button', { name: 'Verify' }).click();
  await page.waitForSelector('.verdict', { timeout: 10_000 });
  check('may verify a pass', (await page.locator('.verdict').getAttribute('class')).includes('verdict-ok'));
  check('may not board', (await page.getByRole('button', { name: 'Board passenger' }).count()) === 0);

  step(21, 'The audit log records allowed and denied actions');
  await spaGoto(page, '/admin/audit');
  await page.waitForSelector('table.audit', { timeout: 10_000 });
  const audit = await page.locator('table.audit').innerText();
  for (const action of ['login', 'mfa', 'booking:create', 'checkin', 'boarding:board']) {
    check(`records ${action}`, audit.includes(action));
  }
  check('records at least one denial', audit.includes('denied'));

  step(22, 'Content Security Policy');
  check(
    PREVIEW ? 'no CSP violations under the strict production policy' : 'no CSP violations in dev',
    cspViolations.length === 0,
    cspViolations.slice(0, 3).join(' | '),
  );

  await browser.close();

  console.log(`\n${passed} passed, ${failed} failed  (${PREVIEW ? 'preview/strict CSP' : 'dev'})`);
  process.exit(failed === 0 ? 0 : 1);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
