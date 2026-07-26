import '@testing-library/jest-dom/vitest';
import { webcrypto } from 'node:crypto';

// jsdom ships without SubtleCrypto. The security modules are built on Web
// Crypto, so the tests run against Node's implementation of the same API —
// the code under test is unchanged.
if (!globalThis.crypto?.subtle) {
  Object.defineProperty(globalThis, 'crypto', { value: webcrypto, configurable: true });
}
