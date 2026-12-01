import { defineConfig } from 'vitest/config';
import react from '@vitejs/plugin-react';

/**
 * vite.config.js — Vitest configuration for Specter GUI tests.
 *
 * Uses jsdom as the test environment so React components can be mounted
 * without a real browser.  All test files live in apps/__tests__/.
 *
 * Run tests:
 *   npm test          -- single run (CI mode)
 *   npm run test:watch -- watch mode
 */
export default defineConfig({
  plugins: [react()],
  test: {
    environment: 'jsdom',
    globals:     true,
    setupFiles:  ['./apps/__tests__/setup.js'],
    include:     ['apps/__tests__/**/*.test.{js,jsx}'],
    css:         false,
    // Silence noisy console output from socket.io / scapy stubs
    silent:      false,
    // Show each test name in the output
    reporter:    'verbose',
  },
});
