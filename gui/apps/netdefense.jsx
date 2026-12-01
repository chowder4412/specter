/**
 * netdefense.jsx — Network Defense Intelligence Panel.
 *
 * Runs a passive network scan via /api/netintel and displays colour-coded
 * indicators for each detected security control:
 *
 *   802.1X / NAC   — EAPOL frames → ARP poisoning may be blocked
 *   QUIC / HTTP3   — UDP/443 traffic → QUIC blocking is active
 *   ARP monitoring — high reply ratio → arpwatch / DAI present
 *   Managed switch — STP BPDUs → DAI / port security possible
 *   EDR beacons    — CrowdStrike / SentinelOne / Defender telemetry
 *
 * Risk levels:
 *   low    — green  — control not detected
 *   medium — amber  — present but manageable
 *   high   — red    — significant obstacle or active detection risk
 *
 * The panel polls every 90 seconds automatically and exposes a manual
 * Rescan button for on-demand refresh.
 */
import React, { useState, useEffect, useCallback } from 'react';

// ── Risk colour mapping ───────────────────────────────────────────────────────

const RISK_CLASS = {
  low:    'ndi-low',
  medium: 'ndi-medium',
  high:   'ndi-high',
};

const RISK_ICON = {
  low:    'icon-checkmark',
  medium: 'icon-warning',
  high:   'icon-cancel-circle',
};

// ── Indicator row ─────────────────────────────────────────────────────────────

function IndicatorRow({ name, indicator }) {
  const risk  = indicator.risk  || 'low';
  const label = indicator.label || name;
  return (
    <div className={`ndi-row ${RISK_CLASS[risk] || 'ndi-low'}`} role="row">
      <span className={`ndi-icon ${RISK_ICON[risk]}`} aria-hidden="true" />
      <div className="ndi-content">
        <span className="ndi-name">{name}</span>
        <span className="ndi-label">{label}</span>
      </div>
      <span className={`ndi-badge ndi-badge-${risk}`}>{risk.toUpperCase()}</span>
    </div>
  );
}

// ── Main component ────────────────────────────────────────────────────────────

export default function NetworkDefensePanel() {
  const [data,     setData]     = useState(null);
  const [loading,  setLoading]  = useState(false);
  const [error,    setError]    = useState(null);
  const [lastScan, setLastScan] = useState(null);

  const runScan = useCallback(async (force = false) => {
    setLoading(true);
    setError(null);
    try {
      const url = `/api/netintel?duration=12${force ? '&force=1' : ''}`;
      const res = await fetch(url, { credentials: 'same-origin' });
      if (res.status === 401) { window.location.href = '/auth/login'; return; }
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const result = await res.json();
      setData(result);
      setLastScan(new Date().toLocaleTimeString());
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }, []);

  // Initial scan + 90-second auto-refresh
  useEffect(() => {
    runScan();
    const timer = setInterval(() => runScan(), 90_000);
    return () => clearInterval(timer);
  }, [runScan]);

  // ── Overall risk summary ──────────────────────────────────────────────────
  const overallRisk = () => {
    if (!data) return 'unknown';
    const indicators = ['dot1x', 'arp_monitor', 'edr', 'managed_switch', 'quic'];
    const highs   = indicators.filter((k) => data[k]?.risk === 'high').length;
    const mediums = indicators.filter((k) => data[k]?.risk === 'medium').length;
    if (highs >= 2) return 'high';
    if (highs === 1 || mediums >= 2) return 'medium';
    return 'low';
  };

  const risk = overallRisk();

  return (
    <div className="ndi-panel" aria-label="Network Defense Intelligence">
      {/* Header */}
      <div className="ndi-header">
        <div className="ndi-title-row">
          <span className="icon-radar ndi-title-icon" aria-hidden="true" />
          <strong>Network Defense Intelligence</strong>
          {data && (
            <span className={`ndi-overall ndi-badge-${risk}`}>
              {risk.toUpperCase()} RISK
            </span>
          )}
        </div>
        <div className="ndi-meta-row">
          {lastScan && (
            <span className="ndi-lastscan">Last scan: {lastScan}</span>
          )}
          <button
            className="btn-secondary ndi-rescan-btn"
            onClick={() => runScan(true)}
            disabled={loading}
            aria-label="Re-scan network"
          >
            <span className={`${loading ? 'icon-spinner ndi-spin' : 'icon-refresh'}`}
                  aria-hidden="true" />
            {loading ? 'Scanning…' : 'Rescan'}
          </button>
        </div>
      </div>

      {/* Error state */}
      {error && (
        <div className="error-state small" role="alert">
          <p>Scan failed: {error}</p>
          {error.includes('Permission') && (
            <p className="ndi-hint">Run Specter as root or grant CAP_NET_RAW.</p>
          )}
        </div>
      )}

      {/* Loading spinner on first load */}
      {loading && !data && (
        <div className="loading-state small" role="status" aria-busy="true">
          <img src="gui/images/loader.gif" alt="Scanning network…" />
          <span>Passively scanning network ({'\u224812s'})…</span>
        </div>
      )}

      {/* Indicators */}
      {data && (
        <div className="ndi-list" role="table" aria-label="Defense indicators">
          <IndicatorRow name="802.1X / NAC"       indicator={data.dot1x}         />
          <IndicatorRow name="ARP Monitoring"      indicator={data.arp_monitor}   />
          <IndicatorRow name="Managed Switch"      indicator={data.managed_switch}/>
          <IndicatorRow name="EDR / Endpoint Sec." indicator={data.edr}           />
          <IndicatorRow name="QUIC / HTTP3"        indicator={data.quic}          />
        </div>
      )}

      {/* Guidance based on overall risk */}
      {data && (
        <div className={`ndi-guidance ndi-guidance-${risk}`}>
          {risk === 'high' && (
            <>
              <strong>High-risk environment detected.</strong>
              {data.dot1x?.detected && (
                <p>802.1X is active — find an unauthenticated port (printer, VoIP phone,
                   conference room) or use an 802.1X relay before proceeding.</p>
              )}
              {data.edr?.detected && (
                <p>EDR agents are beaconing — target adjacent devices (IoT, printers)
                   rather than EDR-protected endpoints to avoid behavioural alerts.</p>
              )}
            </>
          )}
          {risk === 'medium' && (
            <p>Some controls detected. Use targeted ARP poisoning (single host mode),
               maintain low ARP rate, and prefer internal/legacy targets over
               modern endpoints.</p>
          )}
          {risk === 'low' && (
            <p>No significant defenses detected on this segment. Standard operation.</p>
          )}
        </div>
      )}

      {/* Scan metadata */}
      {data?.meta && !data.meta.error && (
        <p className="ndi-scanmeta">
          Sniffed {data.meta.interface} for {data.meta.sniff_duration}s
          ({data.meta.sniff_time}s elapsed)
        </p>
      )}
      {data?.meta?.error && (
        <p className="ndi-scanmeta ndi-scan-err">{data.meta.error}</p>
      )}
    </div>
  );
}
