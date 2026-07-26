import { useEffect, useState } from 'react';

import * as api from '../api/endpoints';
import { ApiError } from '../api/errors';
import { formatMoney, useBasket } from '../app/BasketContext';
import { cleanText } from '../security/sanitize';
import type { Product } from '../api/schemas';

export function CatalogPage() {
  const [products, setProducts] = useState<Product[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const { add } = useBasket();

  useEffect(() => {
    const controller = new AbortController();

    api
      .fetchCatalog()
      .then(setProducts)
      .catch((err: unknown) => {
        setError(err instanceof ApiError ? err.message : 'Could not load the catalogue.');
      })
      .finally(() => setLoading(false));

    return () => controller.abort();
  }, []);

  if (loading) return <p>Loading catalogue…</p>;
  if (error) return <p className="error">{error}</p>;

  return (
    <section>
      <h2>Catalogue</h2>
      <ul className="products">
        {products.map((product) => (
          <li key={product.sku} className="product">
            <h3>{product.name}</h3>
            <p>{product.description}</p>
            {product.supplierNote && (
              /*
               * Supplier notes are third-party content and the most plausible
               * stored-XSS vector in this app. Two things protect the render:
               * the value goes through cleanText so control characters and
               * runaway length are stripped, and it is interpolated as a JSX
               * child, which React escapes. There is no dangerouslySetInnerHTML
               * anywhere in this codebase — see the grep assertion in
               * tests/xss.test.ts that keeps it that way.
               */
              <p className="supplier-note">{cleanText(product.supplierNote, 200)}</p>
            )}
            <p className="price">{formatMoney(product.priceMinor, product.currency)}</p>
            <button type="button" onClick={() => add(product)}>
              Add to basket
            </button>
          </li>
        ))}
      </ul>
    </section>
  );
}
