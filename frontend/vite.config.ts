/// <reference types="vitest/config" />
import { defineConfig, type Plugin } from 'vite';
import react from '@vitejs/plugin-react';
import { fileURLToPath, URL } from 'node:url';

/**
 * Content Security Policy.
 *
 * The authoritative policy in production is the response header set by the
 * reverse proxy (docs/api-contract.md, section 7). It is mirrored here so a
 * violation shows up while we are still developing rather than after
 * deployment.
 *
 * One directive has to differ between dev and production: the React plugin
 * injects an inline preamble script for hot reloading, which `script-src
 * 'self'` refuses — the page then renders blank with a CSP error in the
 * console. Dev therefore allows inline scripts and nothing else does. The
 * `preview` server serves the real build under the real policy, so
 * `npm run build && npm run preview` is the way to check the policy the user
 * will actually get.
 */
function cspDirectives(mode: 'dev' | 'strict'): string {
  return [
    "default-src 'self'",
    mode === 'dev' ? "script-src 'self' 'unsafe-inline'" : "script-src 'self'",
    // React sets element styles directly, so inline styles are still needed.
    // Removing this needs a nonce-based build step — noted as outstanding work
    // in docs/frontend-security-design.md, section 11.
    "style-src 'self' 'unsafe-inline'",
    "img-src 'self' data:",
    "connect-src 'self' https://api.safecart.local" + (mode === 'dev' ? ' ws://localhost:5173' : ''),
    "frame-ancestors 'none'",
    "form-action 'self'",
    "base-uri 'self'",
    "object-src 'none'",
  ].join('; ');
}

function securityHeaders(mode: 'dev' | 'strict'): Record<string, string> {
  return {
    'Content-Security-Policy': cspDirectives(mode),
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer',
    'Permissions-Policy': 'geolocation=(), camera=(), microphone=(), payment=()',
    'Cross-Origin-Opener-Policy': 'same-origin',
    'Cross-Origin-Resource-Policy': 'same-origin',
  };
}

/**
 * Injects a fallback CSP meta tag into the built index.html only.
 *
 * It covers the case where the bundle is opened from a file server that does
 * not add the header — a local marking copy, for instance. It is not added
 * during `vite dev` because a meta policy cannot be relaxed per environment the
 * way a header can. `frame-ancestors` is deliberately omitted: browsers ignore
 * it when it arrives via a meta element, so leaving it in would only produce a
 * misleading console warning.
 */
function cspMetaOnBuild(): Plugin {
  return {
    name: 'safecart-csp-meta',
    apply: 'build',
    transformIndexHtml(html) {
      const policy = cspDirectives('strict')
        .split('; ')
        .filter((directive) => !directive.startsWith('frame-ancestors'))
        .join('; ');

      return html.replace(
        '</head>',
        `  <meta http-equiv="Content-Security-Policy" content="${policy}" />\n  </head>`,
      );
    },
  };
}

export default defineConfig({
  plugins: [react(), cspMetaOnBuild()],
  resolve: {
    alias: {
      '@': fileURLToPath(new URL('./src', import.meta.url)),
    },
  },
  server: {
    port: 5173,
    headers: securityHeaders('dev'),
  },
  preview: {
    port: 4173,
    headers: securityHeaders('strict'),
  },
  test: {
    globals: true,
    environment: 'jsdom',
    setupFiles: ['./tests/setup.ts'],
    include: ['tests/**/*.test.{ts,tsx}'],
  },
});
