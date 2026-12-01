/**
 * hosttracker.test.jsx — Tests for the HostTracker component.
 */
import React from 'react';
import { render, screen, waitFor, act } from '@testing-library/react';
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { api } from '../api.js';
import HostTracker from '../hosttracker.jsx';

// ── Helpers ───────────────────────────────────────────────────────────────────

const HOST_WINDOWS = {
  ID: 1, Host: '192.168.1.10', OS: 'Windows', LastActive: '10-09-2026 12:00', LootCount: 3,
};
const HOST_LINUX = {
  ID: 2, Host: '192.168.1.20', OS: 'Linux', LastActive: '10-09-2026 12:01', LootCount: 0,
};
const HOST_UNKNOWN = {
  ID: 3, Host: '192.168.1.30', OS: '', LastActive: '', LootCount: null,
};

beforeEach(() => {
  vi.clearAllMocks();
  // Default: empty host list
  api.getHosts.mockResolvedValue([]);
});

// ── Rendering ─────────────────────────────────────────────────────────────────

describe('HostTracker', () => {
  it('shows loading state initially', () => {
    // Keep the promise pending so the loading spinner is visible
    api.getHosts.mockReturnValue(new Promise(() => {}));
    render(<HostTracker />);
    expect(screen.getByRole('status')).toBeInTheDocument();
  });

  it('renders empty state when no hosts are returned', async () => {
    api.getHosts.mockResolvedValue([]);
    render(<HostTracker />);
    await waitFor(() => {
      expect(screen.getByText(/no hosts detected yet/i)).toBeInTheDocument();
    });
  });

  it('renders a row for each host', async () => {
    api.getHosts.mockResolvedValue([HOST_WINDOWS, HOST_LINUX]);
    render(<HostTracker />);
    await waitFor(() => {
      expect(screen.getByText('192.168.1.10')).toBeInTheDocument();
      expect(screen.getByText('192.168.1.20')).toBeInTheDocument();
    });
  });

  it('renders the correct OS badge for Windows', async () => {
    api.getHosts.mockResolvedValue([HOST_WINDOWS]);
    render(<HostTracker />);
    await waitFor(() => {
      const badge = screen.getByText('Windows');
      expect(badge).toHaveClass('badge-os--windows');
    });
  });

  it('renders the correct OS badge for Linux', async () => {
    api.getHosts.mockResolvedValue([HOST_LINUX]);
    render(<HostTracker />);
    await waitFor(() => {
      const badge = screen.getByText('Linux');
      expect(badge).toHaveClass('badge-os--linux');
    });
  });

  it('renders Unknown badge when OS is empty', async () => {
    api.getHosts.mockResolvedValue([HOST_UNKNOWN]);
    render(<HostTracker />);
    await waitFor(() => {
      const badge = screen.getByText('Unknown');
      expect(badge).toHaveClass('badge-os--unknown');
    });
  });

  it('displays loot count for each host', async () => {
    api.getHosts.mockResolvedValue([HOST_WINDOWS]);
    render(<HostTracker />);
    await waitFor(() => {
      expect(screen.getByText('3')).toBeInTheDocument();
    });
  });

  it('displays — when loot count is null/undefined', async () => {
    api.getHosts.mockResolvedValue([HOST_UNKNOWN]);
    render(<HostTracker />);
    await waitFor(() => {
      // loot cell and last-active cell should both show —
      const dashes = screen.getAllByText('—');
      expect(dashes.length).toBeGreaterThanOrEqual(1);
    });
  });

  it('shows error state when fetch fails', async () => {
    api.getHosts.mockRejectedValue(new Error('Network error'));
    render(<HostTracker />);
    await waitFor(() => {
      expect(screen.getByRole('alert')).toBeInTheDocument();
      expect(screen.getByText(/network error/i)).toBeInTheDocument();
    });
  });

  it('shows a Retry button in the error state', async () => {
    api.getHosts.mockRejectedValue(new Error('Oops'));
    render(<HostTracker />);
    await waitFor(() => {
      expect(screen.getByText(/retry/i)).toBeInTheDocument();
    });
  });

  it('has accessible aria-label on the host table', async () => {
    api.getHosts.mockResolvedValue([HOST_WINDOWS]);
    render(<HostTracker />);
    await waitFor(() => {
      expect(screen.getByRole('table', { name: /detected hosts/i })).toBeInTheDocument();
    });
  });
});
