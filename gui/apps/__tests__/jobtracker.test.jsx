/**
 * jobtracker.test.jsx — Tests for the JobTracker component.
 */
import React from 'react';
import { render, screen, waitFor, fireEvent } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { api } from '../api.js';
import JobTracker from '../jobtracker.jsx';

// ── Fixtures ──────────────────────────────────────────────────────────────────

const JOB_ACTIVE_RUNNING = {
  ID: 1, Name: 'SSLStrip Proxy', Active: 1, Enabled: 1, CmdKey: 'sslstrip.proxy', PID: 1234,
};
const JOB_ACTIVE_IDLE = {
  ID: 2, Name: 'ARP Poison All', Active: 1, Enabled: 0, CmdKey: 'arpPoison.poisonAll', PID: null,
};
const JOB_INACTIVE = {
  ID: 3, Name: 'Token Harvester', Active: 0, Enabled: 0, CmdKey: 'harvester.tokenHarvester', PID: null,
};

beforeEach(() => {
  vi.clearAllMocks();
  api.getJobs.mockResolvedValue([]);
});

// ── Rendering ─────────────────────────────────────────────────────────────────

describe('JobTracker — rendering', () => {
  it('shows loading state initially', () => {
    api.getJobs.mockReturnValue(new Promise(() => {}));
    render(<JobTracker />);
    expect(screen.getByRole('status')).toBeInTheDocument();
  });

  it('shows empty state when no jobs', async () => {
    api.getJobs.mockResolvedValue([]);
    render(<JobTracker />);
    await waitFor(() => {
      expect(screen.getByText(/no jobs configured/i)).toBeInTheDocument();
    });
  });

  it('renders a row for each job', async () => {
    api.getJobs.mockResolvedValue([JOB_ACTIVE_RUNNING, JOB_ACTIVE_IDLE]);
    render(<JobTracker />);
    await waitFor(() => {
      expect(screen.getByText('SSLStrip Proxy')).toBeInTheDocument();
      expect(screen.getByText('ARP Poison All')).toBeInTheDocument();
    });
  });

  it('shows a running spinner for Enabled=1 jobs', async () => {
    api.getJobs.mockResolvedValue([JOB_ACTIVE_RUNNING]);
    render(<JobTracker />);
    await waitFor(() => {
      expect(screen.getByAltText('Running')).toBeInTheDocument();
    });
  });

  it('shows status-running dot for Enabled=1', async () => {
    api.getJobs.mockResolvedValue([JOB_ACTIVE_RUNNING]);
    render(<JobTracker />);
    await waitFor(() => {
      expect(document.querySelector('.status-running')).toBeInTheDocument();
    });
  });

  it('shows status-idle dot for Enabled=0', async () => {
    api.getJobs.mockResolvedValue([JOB_ACTIVE_IDLE]);
    render(<JobTracker />);
    await waitFor(() => {
      expect(document.querySelector('.status-idle')).toBeInTheDocument();
    });
  });

  it('shows error state on fetch failure', async () => {
    api.getJobs.mockRejectedValue(new Error('DB down'));
    render(<JobTracker />);
    await waitFor(() => {
      expect(screen.getByRole('alert')).toBeInTheDocument();
    });
  });
});

// ── Toggle ────────────────────────────────────────────────────────────────────

describe('JobTracker — toggle', () => {
  it('calls deactivateJob when an active job toggle is clicked', async () => {
    api.getJobs.mockResolvedValue([JOB_ACTIVE_RUNNING]);
    render(<JobTracker />);
    await waitFor(() => screen.getByText('SSLStrip Proxy'));

    const toggleBtn = screen.getByLabelText(/stop sslstrip proxy/i);
    await userEvent.click(toggleBtn);

    await waitFor(() => {
      expect(api.deactivateJob).toHaveBeenCalledWith(1);
    });
  });

  it('calls activateJob when an inactive job toggle is clicked', async () => {
    api.getJobs.mockResolvedValue([JOB_INACTIVE]);
    render(<JobTracker />);
    await waitFor(() => screen.getByText('Token Harvester'));

    const toggleBtn = screen.getByLabelText(/start token harvester/i);
    await userEvent.click(toggleBtn);

    await waitFor(() => {
      expect(api.activateJob).toHaveBeenCalledWith(3);
    });
  });

  it('reloads jobs after toggle', async () => {
    api.getJobs.mockResolvedValue([JOB_ACTIVE_RUNNING]);
    render(<JobTracker />);
    await waitFor(() => screen.getByText('SSLStrip Proxy'));

    const toggleBtn = screen.getByLabelText(/stop sslstrip proxy/i);
    await userEvent.click(toggleBtn);

    await waitFor(() => {
      // getJobs called: once on mount, once after toggle
      expect(api.getJobs.mock.calls.length).toBeGreaterThanOrEqual(2);
    });
  });
});

// ── Delete ────────────────────────────────────────────────────────────────────

describe('JobTracker — delete', () => {
  it('calls deleteJob when delete button is clicked and confirmed', async () => {
    globalThis.confirm = vi.fn(() => true);
    api.getJobs.mockResolvedValue([JOB_INACTIVE]);
    render(<JobTracker />);
    await waitFor(() => screen.getByText('Token Harvester'));

    const deleteBtn = screen.getByLabelText(/remove token harvester/i);
    await userEvent.click(deleteBtn);

    await waitFor(() => {
      expect(api.deleteJob).toHaveBeenCalledWith(3);
    });
  });

  it('does NOT call deleteJob when confirm is cancelled', async () => {
    globalThis.confirm = vi.fn(() => false);
    api.getJobs.mockResolvedValue([JOB_INACTIVE]);
    render(<JobTracker />);
    await waitFor(() => screen.getByText('Token Harvester'));

    const deleteBtn = screen.getByLabelText(/remove token harvester/i);
    await userEvent.click(deleteBtn);

    expect(api.deleteJob).not.toHaveBeenCalled();
  });
});

// ── Accessibility ─────────────────────────────────────────────────────────────

describe('JobTracker — accessibility', () => {
  it('has aria-label on the job list', async () => {
    api.getJobs.mockResolvedValue([JOB_ACTIVE_IDLE]);
    render(<JobTracker />);
    await waitFor(() => {
      expect(screen.getByRole('list', { name: /attack jobs/i })).toBeInTheDocument();
    });
  });

  it('toggle button has descriptive aria-label', async () => {
    api.getJobs.mockResolvedValue([JOB_ACTIVE_RUNNING]);
    render(<JobTracker />);
    await waitFor(() => {
      expect(screen.getByLabelText(/stop sslstrip proxy/i)).toBeInTheDocument();
    });
  });

  it('delete button has descriptive aria-label', async () => {
    api.getJobs.mockResolvedValue([JOB_INACTIVE]);
    render(<JobTracker />);
    await waitFor(() => {
      expect(screen.getByLabelText(/remove token harvester/i)).toBeInTheDocument();
    });
  });
});
