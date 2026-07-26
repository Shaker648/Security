import { createContext, useCallback, useContext, useMemo, useState, type ReactNode } from 'react';

import type { Product } from '../api/schemas';
import type { BasketLine } from '../security/payment';

interface BasketValue {
  lines: BasketLine[];
  totalMinor: number;
  add: (product: Product) => void;
  remove: (sku: string) => void;
  clear: () => void;
}

const BasketContext = createContext<BasketValue | null>(null);

const MAX_QUANTITY_PER_LINE = 10;

export function BasketProvider({ children }: { children: ReactNode }) {
  const [lines, setLines] = useState<BasketLine[]>([]);

  const add = useCallback((product: Product) => {
    setLines((current) => {
      const existing = current.find((line) => line.sku === product.sku);
      if (existing) {
        return current.map((line) =>
          line.sku === product.sku
            ? { ...line, quantity: Math.min(line.quantity + 1, MAX_QUANTITY_PER_LINE) }
            : line,
        );
      }
      return [
        ...current,
        {
          sku: product.sku,
          name: product.name,
          quantity: 1,
          unitPriceMinor: product.priceMinor,
        },
      ];
    });
  }, []);

  const remove = useCallback((sku: string) => {
    setLines((current) => current.filter((line) => line.sku !== sku));
  }, []);

  const clear = useCallback(() => setLines([]), []);

  // The total is recomputed here for display only. The authoritative figure is
  // the one the server recalculates from the SKUs — a client-supplied total is
  // the classic way a checkout gets an item bought for one pound.
  const totalMinor = useMemo(
    () => lines.reduce((sum, line) => sum + line.unitPriceMinor * line.quantity, 0),
    [lines],
  );

  const value = useMemo(
    () => ({ lines, totalMinor, add, remove, clear }),
    [lines, totalMinor, add, remove, clear],
  );

  return <BasketContext.Provider value={value}>{children}</BasketContext.Provider>;
}

export function useBasket(): BasketValue {
  const ctx = useContext(BasketContext);
  if (!ctx) throw new Error('useBasket used outside BasketProvider');
  return ctx;
}

export function formatMoney(minor: number, currency: string): string {
  return `${(minor / 100).toFixed(2)} ${currency}`;
}
