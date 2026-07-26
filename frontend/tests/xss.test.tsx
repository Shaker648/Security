import { describe, expect, it, vi, afterEach } from 'vitest';
import { render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';

import { FlightSearchPage } from '../src/pages/FlightSearchPage';
import { ItineraryProvider } from '../src/app/ItineraryContext';
import * as endpoints from '../src/api/endpoints';
import { escapeHtml } from '../src/security/sanitize';
import type { Flight } from '../src/api/schemas';

/**
 * Stored-XSS behaviour, checked against a real render rather than a string
 * helper. The departures board carries airline-supplied text, which is the
 * field an attacker would target if they compromised an operator account or
 * the schedule feed.
 */

const HOSTILE = '<img src=x onerror="window.__pwned = true">Extra legroom';

const BASE: Flight = {
  flightNo: 'SG311',
  origin: 'CAI',
  destination: 'LHR',
  departsAt: '2026-03-08T09:00:00.000Z',
  arrivesAt: '2026-03-08T14:00:00.000Z',
  aircraft: 'Boeing 787-9',
  fareMinor: 1435000,
  currency: 'EGP',
  seatsAvailable: 18,
};

afterEach(() => {
  vi.restoreAllMocks();
  delete (window as unknown as Record<string, unknown>).__pwned;
});

function renderSearch() {
  return render(
    <MemoryRouter future={{ v7_startTransition: true, v7_relativeSplatPath: true }}>
      <ItineraryProvider>
        <FlightSearchPage />
      </ItineraryProvider>
    </MemoryRouter>,
  );
}

describe('departures rendering of airline-controlled text', () => {
  it('renders a hostile operator note as text and executes nothing', async () => {
    vi.spyOn(endpoints, 'searchFlights').mockResolvedValue([{ ...BASE, operatorNote: HOSTILE }]);

    const { container } = renderSearch();

    await waitFor(() => expect(screen.getByText(/SG311/)).toBeInTheDocument());

    // The payload is visible as literal text...
    expect(container.textContent).toContain('<img src=x');
    // ...but no element was created from it, and no handler ran.
    expect(container.querySelector('img')).toBeNull();
    expect((window as unknown as Record<string, unknown>).__pwned).toBeUndefined();
  });

  it('does not let a hostile aircraft type inject markup either', async () => {
    vi.spyOn(endpoints, 'searchFlights').mockResolvedValue([
      { ...BASE, aircraft: '<script>window.__pwned = true</script>' },
    ]);

    const { container } = renderSearch();

    await waitFor(() => expect(screen.getByText(/script/)).toBeInTheDocument());

    expect(container.querySelector('script')).toBeNull();
    expect((window as unknown as Record<string, unknown>).__pwned).toBeUndefined();
  });

  it('strips control characters that hide a payload from a naive filter', async () => {
    const sneaky = 'safe' + String.fromCharCode(0) + 'note';
    vi.spyOn(endpoints, 'searchFlights').mockResolvedValue([{ ...BASE, operatorNote: sneaky }]);

    const { container } = renderSearch();
    await waitFor(() => expect(screen.getByText(/SG311/)).toBeInTheDocument());

    expect(container.textContent).toContain('safenote');
    expect(container.textContent).not.toContain(String.fromCharCode(0));
  });
});

describe('escapeHtml round trip', () => {
  it('produces a string that is inert when parsed as HTML', () => {
    const host = document.createElement('div');
    // Using innerHTML here is the point of the test: it proves the escaped
    // form cannot create elements even in the sink we never use in the app.
    host.innerHTML = escapeHtml(HOSTILE);

    expect(host.querySelector('img')).toBeNull();
    expect(host.textContent).toBe(HOSTILE);
  });
});
