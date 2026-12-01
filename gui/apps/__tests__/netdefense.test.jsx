/**
 * netdefense.test.jsx — Tests for the NetworkDefensePanel component.
 */
import React from 'react';
import { render, screen, waitFor, fireEvent } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, it, expect, vi, beforeEach } from 'vitest';
import NetworkDefensePanel from '../netdefense.jsx';

// ── Fixtures ──────────────────────────────────────────────────────────────────

const LOW_RISK_DATA = {
  dot1x:         { risk: 'low',    detected: false, label: 'No 802.1X detected' },
  quic:          { risk: 'low',    detected: false, label: 'No QUIC observed' },
  arp_monitor:   { risk: 'low',    detected: false, label: 'No ARP monitoring' },
  managed_switch:{ risk: 'low',    detected: false, label: 'No BPDUs' },
  edr:           { risk: 'low',    detected: false, label: 'No EDR' },
  meta:          { interface: 'eth0', sniff_duration: 12, sniff_time: 11.2, error: '' },
};

const HIGH_RISK_DATA = {
  dot1x:         { risk: 'high',   detected: true,  label: '802.1X detected' },
  quic:          { risk: 'medium', detected: true,  label: 'QUIC present' },
  arp_monitor:   { risk: 'high',   detected: true,  label: 'ARP monitoring suspected' },
  managed_switch:{ risk: 'medium', detected: true,  label: 'Managed switch' },
  edr:           { risk: 'high',   detected: true,  label: 'EDR beacons' },
  meta:          { interface: 'eth0', sniff_duration: 12, sniff_time: 11.2, error: '' },
};

function mockFetch(data, ok = true) {
  globalThis.fetch = vi.fn(() =>
    Promise.resolve({
      ok,
      status: ok ? 200 : 500,
      json:   () => Promise.resolve(data),
    })
  );
}

beforeEach(() => {
  vi.clearAllMocks();
  // Default: return low-risk data
  mockFetch(LOW_RISK_DATA);
});

// ── Initial render ────────────────────────────────────────────────────────────

describe('NetworkDefensePanel — initial render', () => {
  it('shows a loading spinner before data arrives', () => {
    // Keep fetch pending
    globalThis.fetch = vi.fn(() => new Promise(() => {}));
    render(<NetworkDefensePanel />);
    expect(screen.getByRole('status')).toBeInTheDocument();
  });

  it('shows the panel title', async () => {
    render(<NetworkDefensePanel />);
    await waitFor(() => {
      expect(screen.getByText(/network defense intelligence/i)).toBeInTheDocument();
    });
  });

  it('renders all five indicator rows after data loads', async () => {
    render(<NetworkDefensePanel />);
    await waitFor(() => {
      expect(screen.getByText('802.1X / NAC')).toBeInTheDocument();
      expect(screen.getByText('ARP Monitoring')).toBeInTheDocument();
      expect(screen.getByText(/managed switch/i)).toBeInTheDocument();
      expect(screen.getByText(/edr/i)).toBeInTheDocument();
      expect(screen.getByText('QUIC / HTTP3')).toBeInTheDocument();
    });
  });
});

// ── Risk badges ───────────────────────────────────────────────────────────────

describe('NetworkDefensePanel — risk display', () => {
  it('shows LOW RISK overall badge when all indicators are low', async () => {
    render(<NetworkDefensePanel />);
    await waitFor(() => {
      expect(screen.getByText('LOW RISK')).toBeInTheDocument();
    });
  });

  it('shows HIGH RISK badge when multiple high-risk indicators present', async () => {
    mockFetch(HIGH_RISK_DATA);
    render(<NetworkDefensePanel />);
    await waitFor(() => {
      expect(screen.getByText('HIGH RISK')).toBeInTheDocument();
    });
  });

  it('shows individual HIGH badges on high-risk indicator rows', async () => {
    mockFetch(HIGH_RISK_DATA);
    render(<NetworkDefensePanel />);
    await waitFor(() => {
      const highBadges = screen.getAllByText('HIGH');
      expect(highBadges.length).toBeGreaterThanOrEqual(1);
    });
  });

  it('shows LOW badge on low-risk indicator rows', async () => {
    render(<NetworkDefensePanel />);
    await waitFor(() => {
      const lowBadges = screen.getAllByText('LOW');
      expect(lowBadges.length).toBeGreaterThanOrEqual(1);
    });
  });
});

// ── Guidance text ─────────────────────────────────────────────────────────────

describe('NetworkDefensePanel — guidance', () => {
  it('shows low-risk guidance when environment is clean', async () => {
    render(<NetworkDefensePanel />);
    await waitFor(() => {
      expect(screen.getByText(/no significant defenses detected/i)).toBeInTheDocument();
    });
  });

  it('shows high-risk guidance when multiple high indicators', async () => {
    mockFetch(HIGH_RISK_DATA);
    render(<NetworkDefensePanel />);
    await waitFor(() => {
      expect(screen.getByText(/high-risk environment detected/i)).toBeInTheDocument();
    });
  });
});

// ── Scan metadata ─────────────────────────────────────────────────────────────

describe('NetworkDefensePanel — metadata', () => {
  it('shows the last-scan timestamp after a successful scan', async () => {
    render(<NetworkDefensePanel />);
    await waitFor(() => {
      expect(screen.getByText(/last scan/i)).toBeInTheDocument();
    });
  });

  it('shows interface and duration from meta block', async () => {
    render(<NetworkDefensePanel />);
    await waitFor(() => {
      expect(screen.getByText(/eth0/i)).toBeInTheDocument();
    });
  });
});

// ── Rescan button ─────────────────────────────────────────────────────────────

describe('NetworkDefensePanel — rescan', () => {
  it('has a Rescan button', async () => {
    render(<NetworkDefensePanel />);
    await waitFor(() => {
      expect(screen.getByRole('button', { name: /re-scan network/i })).toBeInTheDocument();
    });
  });

  it('calls fetch again when Rescan is clicked', async () => {
    render(<NetworkDefensePanel />);
    await waitFor(() => screen.getByRole('button', { name: /re-scan/i }));

    const fetchBefore = globalThis.fetch.mock.calls.length;
    await userEvent.click(screen.getByRole('button', { name: /re-scan/i }));

    await waitFor(() => {
      expect(globalThis.fetch.mock.calls.length).toBeGreaterThan(fetchBefore);
    });
  });

  it('passes force=1 to the API on manual rescan', async () => {
    render(<NetworkDefensePanel />);
    await waitFor(() => screen.getByRole('button', { name: /re-scan/i }));

    await userEvent.click(screen.getByRole('button', { name: /re-scan/i }));

    await waitFor(() => {
      const calls = globalThis.fetch.mock.calls;
      const forceCall = calls.find(([url]) => url.includes('force=1'));
      expect(forceCall).toBeTruthy();
    });
  });

  it('disables the Rescan button while scanning', async () => {
    // Keep second fetch pending so button stays disabled
    let resolveFetch;
    globalThis.fetch = vi.fn()
      .mockResolvedValueOnce({
        ok: true, status: 200, json: () => Promise.resolve(LOW_RISK_DATA),
      })
      .mockReturnValueOnce(new Promise((r) => { resolveFetch = r; }));

    render(<NetworkDefensePanel />);
    await waitFor(() => screen.getByRole('button', { name: /re-scan/i }));

    await userEvent.click(screen.getByRole('button', { name: /re-scan/i }));

    expect(screen.getByRole('button', { name: /re-scan/i })).toBeDisabled();

    // Clean up — resolve the pending fetch
    resolveFetch({
      ok: true, status: 200, json: () => Promise.resolve(LOW_RISK_DATA),
    });
  });
});

// ── Error handling ────────────────────────────────────────────────────────────

describe('NetworkDefensePanel — errors', () => {
  it('shows an error message when fetch rejects', async () => {
    globalThis.fetch = vi.fn(() => Promise.reject(new Error('Scan failed')));
    render(<NetworkDefensePanel />);
    await waitFor(() => {
      expect(screen.getByText(/scan failed/i)).toBeInTheDocument();
    });
  });

  it('shows error when response is not ok', async () => {
    mockFetch({}, false);
    render(<NetworkDefensePanel />);
    await waitFor(() => {
      expect(screen.getByText(/http 500/i)).toBeInTheDocument();
    });
  });
});

// ── Accessibility ─────────────────────────────────────────────────────────────

describe('NetworkDefensePanel — accessibility', () => {
  it('panel has aria-label', async () => {
    render(<NetworkDefensePanel />);
    await waitFor(() => {
      expect(
        screen.getByRole('region', { name: /network defense intelligence/i })
      ).toBeInTheDocument();
    });
  });

  it('indicator table has aria-label', async () => {
    render(<NetworkDefensePanel />);
    await waitFor(() => {
      expect(
        screen.getByRole('table', { name: /defense indicators/i })
      ).toBeInTheDocument();
    });
  });
});
