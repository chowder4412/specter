/**
 * loottable.test.jsx — Tests for the LootTable component.
 */
import React from 'react';
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { api } from '../api.js';
import LootTable from '../loottable.jsx';

// ── Fixtures ──────────────────────────────────────────────────────────────────

const CRED_ENTRY = {
  ID: 1, New: 1,
  Details: '#192.168.1.10#http#password#user=admin&pass=secret',
  Datetime: '10-09-2026 12:00',
};

const TOKEN_ENTRY = {
  ID: 2, New: 0,
  Details: '#10.0.0.5#token#Bearer#eyJhbGciOiJSUzI1NiJ9.abc',
  Datetime: '10-09-2026 12:01',
};

beforeEach(() => {
  vi.clearAllMocks();
  api.getLoot.mockResolvedValue([]);
});

// ── parseDetails ──────────────────────────────────────────────────────────────

describe('LootTable — details parsing', () => {
  it('renders source IP from #-delimited details field', async () => {
    api.getLoot.mockResolvedValue([CRED_ENTRY]);
    render(<LootTable />);
    await waitFor(() => {
      expect(screen.getByText('192.168.1.10')).toBeInTheDocument();
    });
  });

  it('renders protocol badge', async () => {
    api.getLoot.mockResolvedValue([CRED_ENTRY]);
    render(<LootTable />);
    await waitFor(() => {
      expect(screen.getByText('http')).toBeInTheDocument();
    });
  });

  it('renders loot details (password field)', async () => {
    api.getLoot.mockResolvedValue([CRED_ENTRY]);
    render(<LootTable />);
    await waitFor(() => {
      expect(screen.getByText(/user=admin/i)).toBeInTheDocument();
    });
  });

  it('renders datetime column', async () => {
    api.getLoot.mockResolvedValue([CRED_ENTRY]);
    render(<LootTable />);
    await waitFor(() => {
      expect(screen.getByText('10-09-2026 12:00')).toBeInTheDocument();
    });
  });
});

// ── Empty / loading / error states ───────────────────────────────────────────

describe('LootTable — states', () => {
  it('shows loading state before data arrives', () => {
    api.getLoot.mockReturnValue(new Promise(() => {}));
    render(<LootTable />);
    expect(screen.getByRole('status')).toBeInTheDocument();
  });

  it('renders empty state when no loot', async () => {
    api.getLoot.mockResolvedValue([]);
    render(<LootTable />);
    await waitFor(() => {
      expect(screen.getByText(/no loot captured yet/i)).toBeInTheDocument();
    });
  });

  it('shows error state on fetch failure', async () => {
    api.getLoot.mockRejectedValue(new Error('DB error'));
    render(<LootTable />);
    await waitFor(() => {
      expect(screen.getByRole('alert')).toBeInTheDocument();
    });
  });
});

// ── New-entry highlighting ────────────────────────────────────────────────────

describe('LootTable — new entry flag', () => {
  it('applies loot-row-new class to entries with New=1', async () => {
    api.getLoot.mockResolvedValue([CRED_ENTRY]);
    render(<LootTable />);
    await waitFor(() => {
      const row = screen.getByRole('row', { name: /192\.168\.1\.10/i });
      expect(row).toHaveClass('loot-row-new');
    });
  });

  it('does NOT apply loot-row-new to entries with New=0', async () => {
    api.getLoot.mockResolvedValue([TOKEN_ENTRY]);
    render(<LootTable />);
    await waitFor(() => {
      const row = screen.getByRole('row', { name: /10\.0\.0\.5/i });
      expect(row).not.toHaveClass('loot-row-new');
    });
  });
});

// ── onNewCount callback ───────────────────────────────────────────────────────

describe('LootTable — onNewCount callback', () => {
  it('calls onNewCount with the count of New=1 entries', async () => {
    const entries = [CRED_ENTRY, { ...TOKEN_ENTRY, New: 1 }];
    api.getLoot.mockResolvedValue(entries);

    const onNewCount = vi.fn();
    render(<LootTable onNewCount={onNewCount} />);

    await waitFor(() => {
      expect(onNewCount).toHaveBeenCalledWith(2);
    });
  });

  it('calls onNewCount with 0 when no new entries', async () => {
    api.getLoot.mockResolvedValue([TOKEN_ENTRY]);  // New=0
    const onNewCount = vi.fn();
    render(<LootTable onNewCount={onNewCount} />);

    await waitFor(() => {
      expect(onNewCount).toHaveBeenCalledWith(0);
    });
  });
});

// ── Accessibility ─────────────────────────────────────────────────────────────

describe('LootTable — accessibility', () => {
  it('has an aria-label on the loot table', async () => {
    api.getLoot.mockResolvedValue([CRED_ENTRY]);
    render(<LootTable />);
    await waitFor(() => {
      expect(screen.getByRole('table', { name: /captured loot/i })).toBeInTheDocument();
    });
  });

  it('has column headers with scope="col"', async () => {
    api.getLoot.mockResolvedValue([CRED_ENTRY]);
    render(<LootTable />);
    await waitFor(() => {
      const headers = screen.getAllByRole('columnheader');
      expect(headers.length).toBeGreaterThan(0);
      headers.forEach((th) => {
        expect(th).toHaveAttribute('scope', 'col');
      });
    });
  });
});
