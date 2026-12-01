/**
 * hosttracker.jsx — Live host list with WebSocket push updates.
 * Falls back to a 5-second poll if the socket is unavailable.
 */
import React, { useState, useEffect, useCallback } from 'react';
import { api } from './api.js';
import { subscribe } from './socket.js';

// ── Sub-components ────────────────────────────────────────────────────────────

function OsBadge({ os }) {
  const label = os || 'Unknown';
  const lower = label.toLowerCase();
  const modifier = lower.includes('windows')
    ? 'windows'
    : lower.includes('linux')
    ? 'linux'
    : 'unknown';
  return (
    <span className={`badge badge-os badge-os--${modifier}`}>
      {label}
    </span>
  );
}

function HostRow({ host }) {
  return (
    <div className="host-row" role="row" aria-label={`Host ${host.Host}`}>
      <div className="host-cell host-ip">
        <span className="host-value">{host.Host}</span>
        <span className="host-label">IP Address</span>
      </div>
      <div className="host-cell">
        <OsBadge os={host.OS} />
        <span className="host-label">OS</span>
      </div>
      <div className="host-cell">
        <span className="loot-count">{host.LootCount ?? '—'}</span>
        <span className="host-label">Loot</span>
      </div>
      <div className="host-cell">
        <span className="host-value last-active">{host.LastActive || '—'}</span>
        <span className="host-label">Last Active</span>
      </div>
    </div>
  );
}

function EmptyState() {
  return (
    <div className="empty-state" role="status">
      <span className="icon-info empty-icon" aria-hidden="true" />
      <p>No hosts detected yet.</p>
      <p className="empty-sub">Start an attack to begin intercepting traffic.</p>
    </div>
  );
}

// ── Main component ────────────────────────────────────────────────────────────

export default function HostTracker() {
  const [hosts,   setHosts]   = useState([]);
  const [loading, setLoading] = useState(true);
  const [error,   setError]   = useState(null);

  const loadHosts = useCallback(async () => {
    try {
      const data = await api.getHosts();
      setHosts(data);
      setError(null);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadHosts();

    // WebSocket push — server emits 'host_update' whenever a new host is seen
    const unsub = subscribe('host_update', loadHosts);

    // Fallback poll every 5 s
    const timer = setInterval(loadHosts, 5000);

    return () => {
      unsub();
      clearInterval(timer);
    };
  }, [loadHosts]);

  if (loading) {
    return (
      <div className="loading-state" role="status" aria-busy="true">
        <img src="gui/images/loader.gif" alt="Loading hosts…" />
        <span>Loading hosts…</span>
      </div>
    );
  }

  if (error) {
    return (
      <div className="error-state" role="alert">
        <span className="icon-cancel-circle" aria-hidden="true" />
        <p>Failed to load hosts: {error}</p>
        <button className="btn-retry" onClick={loadHosts}>Retry</button>
      </div>
    );
  }

  return (
    <div className="host-list" role="table" aria-label="Detected hosts">
      <div className="host-list-header" role="row">
        <span>IP Address</span>
        <span>OS</span>
        <span>Loot</span>
        <span>Last Active</span>
      </div>
      {hosts.length === 0
        ? <EmptyState />
        : hosts.map((host) => <HostRow key={host.ID} host={host} />)
      }
    </div>
  );
}
