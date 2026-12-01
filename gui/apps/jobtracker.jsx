/**
 * jobtracker.jsx — Sidebar job manager: shows active jobs, lets user
 * activate/deactivate/delete them with live WebSocket status updates.
 */
import React, { useState, useEffect, useCallback } from 'react';
import { api } from './api.js';
import { subscribe } from './socket.js';

// ── Sub-components ────────────────────────────────────────────────────────────

function StatusDot({ enabled }) {
  return (
    <span
      className={`status-dot ${enabled ? 'status-running' : 'status-idle'}`}
      title={enabled ? 'Running' : 'Idle'}
      aria-label={enabled ? 'Running' : 'Idle'}
    />
  );
}

function JobRow({ job, onToggle, onDelete }) {
  const [busy, setBusy] = useState(false);

  const handleToggle = async () => {
    setBusy(true);
    try {
      await onToggle(job);
    } finally {
      setBusy(false);
    }
  };

  const handleDelete = async () => {
    if (!window.confirm(`Remove job "${job.Name}"?`)) return;
    setBusy(true);
    try {
      await onDelete(job.ID);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className={`job-row ${job.Active ? 'job-active' : 'job-inactive'}`} role="listitem">
      <StatusDot enabled={job.Enabled === 1} />
      <span className="job-name">{job.Name}</span>
      <div className="job-actions">
        {job.Enabled === 1 && (
          <img
            className="job-spinner"
            src="gui/images/loader.gif"
            alt="Running"
            aria-hidden="true"
          />
        )}
        <button
          className={`btn-job-toggle ${job.Active ? 'btn-stop' : 'btn-start'}`}
          onClick={handleToggle}
          disabled={busy}
          aria-label={job.Active ? `Stop ${job.Name}` : `Start ${job.Name}`}
          title={job.Active ? 'Deactivate' : 'Activate'}
        >
          <span className={job.Active ? 'icon-pause2' : 'icon-play3'} aria-hidden="true" />
        </button>
        <button
          className="btn-job-delete"
          onClick={handleDelete}
          disabled={busy}
          aria-label={`Remove ${job.Name}`}
          title="Remove job"
        >
          <span className="icon-cancel-circle" aria-hidden="true" />
        </button>
      </div>
    </div>
  );
}

function EmptyState() {
  return (
    <div className="empty-state small" role="status">
      <p>No jobs configured.</p>
    </div>
  );
}

// ── Main component ────────────────────────────────────────────────────────────

export default function JobTracker() {
  const [jobs,    setJobs]    = useState([]);
  const [loading, setLoading] = useState(true);
  const [error,   setError]   = useState(null);

  const loadJobs = useCallback(async () => {
    try {
      const data = await api.getJobs();
      setJobs(data);
      setError(null);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadJobs();
    const unsub  = subscribe('job_update', loadJobs);
    const timer  = setInterval(loadJobs, 2000);
    return () => { unsub(); clearInterval(timer); };
  }, [loadJobs]);

  const handleToggle = async (job) => {
    if (job.Active) {
      await api.deactivateJob(job.ID);
    } else {
      await api.activateJob(job.ID);
    }
    await loadJobs();
  };

  const handleDelete = async (id) => {
    await api.deleteJob(id);
    await loadJobs();
  };

  if (loading) {
    return (
      <div className="loading-state small" role="status" aria-busy="true">
        <img src="gui/images/loader.gif" alt="Loading jobs…" />
      </div>
    );
  }

  if (error) {
    return (
      <div className="error-state small" role="alert">
        <p>Error: {error}</p>
        <button className="btn-retry" onClick={loadJobs}>Retry</button>
      </div>
    );
  }

  return (
    <div className="job-list" role="list" aria-label="Attack jobs">
      {jobs.length === 0
        ? <EmptyState />
        : jobs.map((job) => (
            <JobRow
              key={job.ID}
              job={job}
              onToggle={handleToggle}
              onDelete={handleDelete}
            />
          ))
      }
    </div>
  );
}
