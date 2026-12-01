/**
 * vectortable.jsx — Lists available attack vectors from vectors.json.
 *
 * ARP Cache Poisoning gets a dedicated two-step UI:
 *   Step 1 — choose mode: "Target Specific Host" or "Entire Subnet"
 *             (plus "Restore Network / Re-ARP" for cleanup)
 *   Step 2 — fill in the fields relevant to that mode and launch.
 *
 * All other vectors use the generic field-driven form.
 */
import React, { useState, useEffect } from 'react';
import { api } from './api.js';

// ── ARP mode metadata ─────────────────────────────────────────────────────────

const ARP_MODES = [
  {
    type:        'poisonHost',
    label:       'Target Specific Host',
    icon:        'icon-target',
    description: 'Poison a single victim IP — quieter, fewer packets.',
    fields: [
      { key: 'target',  label: 'Target IP',  placeholder: 'e.g. 192.168.1.50' },
      { key: 'gateway', label: 'Gateway IP', placeholder: 'e.g. 192.168.1.1'  },
      { key: 'arprate', label: 'ARP Rate (sec between packets)', placeholder: '15 — lower = noisier' },
    ],
  },
  {
    type:        'poisonAll',
    label:       'Entire Subnet',
    icon:        'icon-broadcast',
    description: 'Poison all hosts via broadcast — faster but louder.',
    fields: [
      { key: 'gateway', label: 'Gateway IP', placeholder: 'e.g. 192.168.1.1' },
      { key: 'arprate', label: 'ARP Rate (sec between packets)', placeholder: '15 — lower = noisier' },
    ],
  },
  {
    type:        'rearpNetwork',
    label:       'Restore Network (Re-ARP)',
    icon:        'icon-undo',
    description: 'Send corrective ARP replies to restore victim caches after an attack.',
    fields: [
      { key: 'gateway', label: 'Gateway IP', placeholder: 'e.g. 192.168.1.1' },
    ],
  },
];

// ── ARP mode selector (Step 1) ────────────────────────────────────────────────

function ArpModeSelector({ onSelect, onClose }) {
  return (
    <div className="feed-form-card arp-mode-card" role="dialog" aria-label="ARP Cache Poisoning — choose mode">
      <div className="feed-form-header">
        <span className="feed-form-title">ARP Cache Poisoning</span>
        <button className="btn-icon" onClick={onClose} aria-label="Close">
          <span className="icon-cross" aria-hidden="true" />
        </button>
      </div>

      <p className="arp-mode-hint">Select the poisoning mode for this operation:</p>

      <div className="arp-mode-list">
        {ARP_MODES.map((mode) => (
          <button
            key={mode.type}
            className={`arp-mode-btn ${mode.type === 'rearpNetwork' ? 'arp-mode-restore' : ''}`}
            onClick={() => onSelect(mode)}
          >
            <span className={`arp-mode-icon ${mode.icon}`} aria-hidden="true" />
            <div className="arp-mode-text">
              <strong>{mode.label}</strong>
              <span>{mode.description}</span>
            </div>
            <span className="icon-arrow-right arp-mode-arrow" aria-hidden="true" />
          </button>
        ))}
      </div>
    </div>
  );
}

// ── ARP config form (Step 2) ──────────────────────────────────────────────────

function ArpConfigForm({ mode, onBack, onClose }) {
  const defaults = mode.fields.reduce((acc, f) => {
    acc[f.key] = f.key === 'arprate' ? '15' : '';
    return acc;
  }, {});

  const [values, setValues] = useState(defaults);
  const [busy,   setBusy]   = useState(false);
  const [error,  setError]  = useState(null);
  const [done,   setDone]   = useState(false);

  const handleChange = (key, value) => setValues((prev) => ({ ...prev, [key]: value }));

  const handleSubmit = async (e) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const cmdKey  = `arpPoison.${mode.type}`;
      // Build cmdArgs in the order the handler expects
      const cmdArgs = mode.fields.map((f) => values[f.key]).join(',');
      const job     = await api.createJob({
        name:    `ARP — ${mode.label}`,
        cmdKey,
        cmdArgs,
        type:    'vector',
      });
      await api.activateJob(job.id);
      setDone(true);
      setTimeout(onClose, 1400);
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="feed-form-card" role="dialog" aria-label={`ARP — ${mode.label}`}>
      <div className="feed-form-header">
        <button className="btn-icon" onClick={onBack} aria-label="Back" title="Back to mode selection">
          <span className="icon-arrow-left" aria-hidden="true" />
        </button>
        <span className="feed-form-title">{mode.label}</span>
        <button className="btn-icon" onClick={onClose} aria-label="Close">
          <span className="icon-cross" aria-hidden="true" />
        </button>
      </div>

      <p className="arp-mode-hint">{mode.description}</p>

      {done ? (
        <p className="feed-form-success">
          <span className="icon-checkmark" aria-hidden="true" /> Vector launched!
        </p>
      ) : (
        <form onSubmit={handleSubmit}>
          {mode.fields.map((field) => (
            <div className="form-group" key={field.key}>
              <label htmlFor={`arp-${mode.type}-${field.key}`}>{field.label}</label>
              <input
                id={`arp-${mode.type}-${field.key}`}
                type="text"
                value={values[field.key]}
                onChange={(e) => handleChange(field.key, e.target.value)}
                placeholder={field.placeholder}
                required
              />
            </div>
          ))}

          {error && <p className="form-error" role="alert">{error}</p>}

          <button type="submit" className="btn-primary" disabled={busy}>
            {busy ? 'Launching…' : `Launch — ${mode.label}`}
          </button>
        </form>
      )}
    </div>
  );
}

// ── ARP orchestrator (manages step 1 → step 2 flow) ──────────────────────────

function ArpModal({ onClose }) {
  const [selectedMode, setSelectedMode] = useState(null);

  if (selectedMode) {
    return (
      <ArpConfigForm
        mode={selectedMode}
        onBack={() => setSelectedMode(null)}
        onClose={onClose}
      />
    );
  }
  return <ArpModeSelector onSelect={setSelectedMode} onClose={onClose} />;
}

// ── Generic form for non-ARP vectors ─────────────────────────────────────────

function VectorForm({ vector, onClose }) {
  const optionTemplate = Array.isArray(vector.Options) ? vector.Options[0] : {};
  const fields = Object.keys(optionTemplate).filter((k) => k !== 'type');

  const [values, setValues] = useState(
    fields.reduce((acc, f) => ({ ...acc, [f]: '' }), {})
  );
  const [selectedType, setSelectedType] = useState(
    Array.isArray(vector.Options) ? vector.Options[0].type : ''
  );
  const [busy,  setBusy]  = useState(false);
  const [error, setError] = useState(null);
  const [done,  setDone]  = useState(false);

  const handleChange = (field, value) =>
    setValues((prev) => ({ ...prev, [field]: value }));

  const handleSubmit = async (e) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const cmdKey  = `${vector.Class}.${selectedType}`;
      const cmdArgs = fields.map((f) => values[f]).join(',');
      const job     = await api.createJob({
        name:    `${vector.Name} (${selectedType})`,
        cmdKey,
        cmdArgs,
        type:    'vector',
      });
      await api.activateJob(job.id);
      setDone(true);
      setTimeout(onClose, 1200);
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };

  const optionTypes = Array.isArray(vector.Options)
    ? vector.Options.map((o) => o.type)
    : [];

  return (
    <div className="feed-form-card" role="dialog" aria-label={`Configure ${vector.Name}`}>
      <div className="feed-form-header">
        <span className="feed-form-title">{vector.Name}</span>
        <button className="btn-icon" onClick={onClose} aria-label="Close">
          <span className="icon-cross" aria-hidden="true" />
        </button>
      </div>

      {done ? (
        <p className="feed-form-success">
          <span className="icon-checkmark" aria-hidden="true" /> Vector launched!
        </p>
      ) : (
        <form onSubmit={handleSubmit}>
          {optionTypes.length > 1 && (
            <div className="form-group">
              <label htmlFor={`type-${vector.ID}`}>Mode</label>
              <select
                id={`type-${vector.ID}`}
                value={selectedType}
                onChange={(e) => setSelectedType(e.target.value)}
              >
                {optionTypes.map((t) => (
                  <option key={t} value={t}>{t}</option>
                ))}
              </select>
            </div>
          )}

          {fields.map((field) => (
            <div className="form-group" key={field}>
              <label htmlFor={`${vector.ID}-${field}`}>
                {field.charAt(0).toUpperCase() + field.slice(1)}
              </label>
              <input
                id={`${vector.ID}-${field}`}
                type="text"
                value={values[field]}
                onChange={(e) => handleChange(field, e.target.value)}
                placeholder={field}
                required
              />
            </div>
          ))}

          {error && <p className="form-error" role="alert">{error}</p>}
          <button type="submit" className="btn-primary" disabled={busy}>
            {busy ? 'Launching…' : 'Launch Vector'}
          </button>
        </form>
      )}
    </div>
  );
}

function VectorCard({ vector, onOpen }) {
  return (
    <div className="feed-card" role="listitem">
      <span className="feed-card-title">{vector.Name}</span>
      <button
        className="btn-primary btn-small"
        onClick={() => onOpen(vector)}
        aria-label={`Configure ${vector.Name}`}
        disabled={vector.Options === 'None'}
        title={vector.Options === 'None' ? 'Not yet implemented' : undefined}
      >
        Configure
      </button>
    </div>
  );
}

// ── Main component ────────────────────────────────────────────────────────────

export default function VectorTable() {
  const [vectors, setVectors] = useState([]);
  const [active,  setActive]  = useState(null);
  const [error,   setError]   = useState(null);

  useEffect(() => {
    fetch('/packages/vectors.json', { credentials: 'same-origin' })
      .then((r) => {
        if (!r.ok) throw new Error(`HTTP ${r.status}`);
        return r.json();
      })
      .then(setVectors)
      .catch((err) => setError(err.message));
  }, []);

  if (error) {
    return (
      <div className="error-state small" role="alert">
        <p>Failed to load vectors: {error}</p>
      </div>
    );
  }

  return (
    <div className="feed-list" role="list" aria-label="Available vectors">
      {vectors.length === 0 && (
        <div className="empty-state small"><p>No vectors available.</p></div>
      )}
      {vectors.map((v) => (
        <VectorCard key={v.ID} vector={v} onOpen={setActive} />
      ))}

      {active && (
        <div className="modal-overlay" role="presentation">
          {active.Class === 'arpPoison'
            ? <ArpModal onClose={() => setActive(null)} />
            : <VectorForm vector={active} onClose={() => setActive(null)} />
          }
        </div>
      )}
    </div>
  );
}
