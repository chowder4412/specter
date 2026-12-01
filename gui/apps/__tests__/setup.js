/**
 * setup.js — Vitest global setup for Specter GUI tests.
 *
 * Imports @testing-library/jest-dom matchers so every test file gets
 * toBeInTheDocument(), toHaveTextContent(), etc. without importing them
 * individually.
 *
 * Also stubs browser globals that jsdom doesn't provide and modules that
 * make real network calls (api.js, socket.js) so every test is hermetic.
 */
import '@testing-library/jest-dom';
import { vi } from 'vitest';

// ── Stub fetch globally ───────────────────────────────────────────────────────
// Each test that needs specific fetch behaviour can override this.
globalThis.fetch = vi.fn(() =>
  Promise.resolve({
    ok:   true,
    status: 200,
    json: () => Promise.resolve({}),
  })
);

// ── Stub window.confirm ───────────────────────────────────────────────────────
globalThis.confirm = vi.fn(() => true);

// ── Stub socket.js ───────────────────────────────────────────────────────────
// Prevents the real Socket.IO client from being instantiated during tests.
vi.mock('../socket.js', () => ({
  subscribe: vi.fn(() => vi.fn()),   // returns an unsubscribe no-op
  getSocket: vi.fn(() => null),
}));

// ── Stub api.js ───────────────────────────────────────────────────────────────
vi.mock('../api.js', () => ({
  api: {
    getHosts:      vi.fn(() => Promise.resolve([])),
    getLoot:       vi.fn(() => Promise.resolve([])),
    getJobs:       vi.fn(() => Promise.resolve([])),
    activateJob:   vi.fn(() => Promise.resolve({ ok: true })),
    deactivateJob: vi.fn(() => Promise.resolve({ ok: true })),
    deleteJob:     vi.fn(() => Promise.resolve({ ok: true })),
    createJob:     vi.fn(() => Promise.resolve({ ok: true, id: 1 })),
  },
}));
