import { describe, expect, it, vi, afterEach } from 'vitest';
import { render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';

import { CatalogPage } from '../src/pages/CatalogPage';
import { BasketProvider } from '../src/app/BasketContext';
import * as endpoints from '../src/api/endpoints';
import { escapeHtml } from '../src/security/sanitize';

/**
 * Stored-XSS behaviour, checked against a real render rather than a string
 * helper. The catalogue carries supplier-supplied text, which is the field an
 * attacker would target if they compromised a supplier account.
 */

const HOSTILE = '<img src=x onerror="window.__pwned = true">Best seller';

afterEach(() => {
  vi.restoreAllMocks();
  delete (window as unknown as Record<string, unknown>).__pwned;
});

function renderCatalog() {
  return render(
    <MemoryRouter future={{ v7_startTransition: true, v7_relativeSplatPath: true }}>
      <BasketProvider>
        <CatalogPage />
      </BasketProvider>
    </MemoryRouter>,
  );
}

describe('catalogue rendering of supplier-controlled text', () => {
  it('renders a hostile supplier note as text and executes nothing', async () => {
    vi.spyOn(endpoints, 'fetchCatalog').mockResolvedValue([
      {
        sku: 'SC-1002',
        name: 'Privacy screen filter',
        description: 'Reduces shoulder-surfing.',
        priceMinor: 48500,
        currency: 'EGP',
        supplierNote: HOSTILE,
      },
    ]);

    const { container } = renderCatalog();

    await waitFor(() => expect(screen.getByText(/Privacy screen filter/)).toBeInTheDocument());

    // The payload is visible as literal text...
    expect(container.textContent).toContain('<img src=x');
    // ...but no element was created from it, and no handler ran.
    expect(container.querySelector('img')).toBeNull();
    expect((window as unknown as Record<string, unknown>).__pwned).toBeUndefined();
  });

  it('does not let a hostile product name inject markup either', async () => {
    vi.spyOn(endpoints, 'fetchCatalog').mockResolvedValue([
      {
        sku: 'SC-9',
        name: '<script>window.__pwned = true</script>',
        description: '<b>bold</b>',
        priceMinor: 100,
        currency: 'EGP',
      },
    ]);

    const { container } = renderCatalog();

    await waitFor(() => expect(screen.getByText(/script/)).toBeInTheDocument());

    expect(container.querySelector('script')).toBeNull();
    expect(container.querySelector('b')).toBeNull();
    expect((window as unknown as Record<string, unknown>).__pwned).toBeUndefined();
  });

  it('strips control characters that hide a payload from a naive filter', async () => {
    const sneaky = 'safe' + String.fromCharCode(0) + 'note';
    vi.spyOn(endpoints, 'fetchCatalog').mockResolvedValue([
      {
        sku: 'SC-8',
        name: 'Item',
        description: 'Desc',
        priceMinor: 100,
        currency: 'EGP',
        supplierNote: sneaky,
      },
    ]);

    const { container } = renderCatalog();
    await waitFor(() => expect(screen.getByText('Item')).toBeInTheDocument());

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
