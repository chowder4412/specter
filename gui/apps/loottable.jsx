/**
 * loottable.jsx — Captured credentials table with live WebSocket push.
 * Parses the Details field format: "#source#protocol#type#loot details"
 */
import React, { useState, useEffect, useCallback } from 'react';
import { api } from './api.js';
import { subscribe } from './socket.js';

// ── Helpers ───────────────────────────────────────────────────────────────────

/**
 * Parse the structured Details field stored by the harvester.
 * Format: "#source#protocol#type#loot details"
 */
function parseDetails(raw) {
  if (!raw) return { source: '—', protocol: '—', type: '—', loot: '—' };
  const parts = raw.split('#').filter(Boolean);
  return {
    source:   parts[0] || '—',
    protocol: parts[1] || '—',
    type:     parts[2] || '—',
    loot:     parts[3] || '—',
  };
}

// ── Sub-components ────────────────────────────────────────────────────────────

function LootRow({ entry, isNew }) {
  const { source, protocol, type, loot } = parseDetails(entry.Details);
  return (
    <tr
      className={`loot-row ${entry.ID % 2 === 0 ? 'loot-row-a' : 'loot-row-b'} ${isNew ? 'loot-row-new' : ''}`}
      role="row"
    >
      <td>{source}</td>
      <td>
        <span className={`protocol-badge protocol-${protocol.toLowerCase()}`}>
          {protocol}
        </span>
      </td>
      <td>{type}</td>
      <td className="loot-details">{loot}</td>
      <td className="loot-date">{entry.Datetime}</td>
    </tr>
  );
}

function EmptyState() {
  return (
    <tr>
      <td colSpan={5} className="empty-state" role="status">
        <span className="icon-info empty-icon" aria-hidden="true" />
        <p>No loot captured yet.</p>
        <p className="empty-sub">Credentials will appear here as they are intercepted.</p>
      </td>
    </tr>
  );
}

// ── Main component ────────────────────────────────────────────────────────────

/**
 * LootTable — renders captured credentials and exposes `newCount` to parent
 * via the `onNewCount` callback so the notification badge can stay in sync.
 */
export default function LootTable({ onNewCount }) {
  const [entries, setEntries] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error,   setError]   = useState(null);

  const loadLoot = useCallback(async () => {
    try {
      const data = await api.getLoot(500);
      setEntries(data);
      setError(null);

      // Count genuinely new entries (New === 1 and not yet acknowledged)
      const newCount = data.filter((e) => e.New === 1).length;
      if (onNewCount) onNewCount(newCount);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }, [onNewCount]);

  useEffect(() => {
    loadLoot();

    // WebSocket push — server emits 'loot_update' on every new loot entry
    const unsub = subscribe('loot_update', loadLoot);

    // Fallback poll every 3 s
    const timer = setInterval(loadLoot, 3000);

    return () => {
      unsub();
      clearInterval(timer);
    };
  }, [loadLoot]);

  if (loading) {
    return (
      <div className="loading-state" role="status" aria-busy="true">
        <img src="gui/images/loader.gif" alt="Loading loot…" />
        <span>Loading loot…</span>
      </div>
    );
  }

  if (error) {
    return (
      <div className="error-state" role="alert">
        <span className="icon-cancel-circle" aria-hidden="true" />
        <p>Failed to load loot: {error}</p>
        <button className="btn-retry" onClick={loadLoot}>Retry</button>
      </div>
    );
  }

  return (
    <div className="loot-table-wrap">
      <table className="loot-table" role="table" aria-label="Captured loot">
        <thead>
          <tr className="loot-header" role="row">
            <th scope="col">Source</th>
            <th scope="col">Protocol</th>
            <th scope="col">Type</th>
            <th scope="col">Loot Details</th>
            <th scope="col">Captured At</th>
          </tr>
        </thead>
        <tbody>
          {entries.length === 0
            ? <EmptyState />
            : entries.map((e) => (
                <LootRow key={e.ID} entry={e} isNew={e.New === 1} />
              ))
          }
        </tbody>
      </table>
    </div>
  );
}
