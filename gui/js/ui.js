/**
 * ui.js — Vanilla JS UI behaviour: sidebar toggle, tab switching,
 * attack start/stop, and CSV export.
 * No jQuery. No inline event handlers.
 */
'use strict';

// ── Utilities ─────────────────────────────────────────────────────────────────

function $(id) { return document.getElementById(id); }

let _csrfToken = null;

async function _getCsrfToken() {
  if (_csrfToken) return _csrfToken;
  const res = await fetch('/auth/csrf-token', { credentials: 'same-origin' });
  if (res.ok) {
    const data = await res.json();
    _csrfToken = data.token;
  }
  return _csrfToken;
}

async function apiPost(path) {
  const token = await _getCsrfToken();
  const headers = { 'Content-Type': 'application/json' };
  if (token) headers['X-CSRFToken'] = token;
  const res = await fetch(path, {
    method: 'POST',
    headers,
    credentials: 'same-origin',
  });
  if (res.status === 401) { window.location.href = '/auth/login'; return null; }
  return res.json().catch(() => null);
}

async function apiGet(path) {
  const res = await fetch(path, { credentials: 'same-origin' });
  if (res.status === 401) { window.location.href = '/auth/login'; return null; }
  return res.json().catch(() => null);
}

// ── Sidebar ───────────────────────────────────────────────────────────────────

const sidebar   = $('sidebar');
const jobsPanel = $('jobs-panel');

function toggleJobsPanel() {
  const isOpen = !jobsPanel.hidden;
  jobsPanel.hidden = isOpen;
  $('nav-jobs').setAttribute('aria-expanded', String(!isOpen));
  // Shift main content to make room
  document.body.classList.toggle('panel-open', !isOpen);
}

$('nav-jobs').addEventListener('click', toggleJobsPanel);

$('nav-logout').addEventListener('click', async () => {
  await apiPost('/auth/logout');
  window.location.href = '/auth/login';
});

// ── Panel tabs (Active / Feeds / Vectors) ─────────────────────────────────────

const panelTabs  = document.querySelectorAll('.panel-tab');
const panelPanes = document.querySelectorAll('.panel-panes [role="tabpanel"]');

panelTabs.forEach((tab) => {
  tab.addEventListener('click', () => {
    panelTabs.forEach((t) => {
      t.classList.remove('panel-tab-active');
      t.setAttribute('aria-selected', 'false');
    });
    panelPanes.forEach((p) => { p.hidden = true; });

    tab.classList.add('panel-tab-active');
    tab.setAttribute('aria-selected', 'true');
    const pane = document.getElementById(tab.getAttribute('aria-controls'));
    if (pane) pane.hidden = false;
  });
});

// ── Feed tabs (Hosts / Loot) ──────────────────────────────────────────────────

const feedTabs  = document.querySelectorAll('.feed-tab');
const feedPanes = document.querySelectorAll('#feed-panes [role="tabpanel"]');

feedTabs.forEach((tab) => {
  tab.addEventListener('click', () => {
    feedTabs.forEach((t) => {
      t.classList.remove('feed-tab-active');
      t.setAttribute('aria-selected', 'false');
    });
    feedPanes.forEach((p) => { p.hidden = true; });

    tab.classList.add('feed-tab-active');
    tab.setAttribute('aria-selected', 'true');
    const pane = document.getElementById(tab.getAttribute('aria-controls'));
    if (pane) pane.hidden = false;
  });
});

// ── Attack start / stop ───────────────────────────────────────────────────────

const btnStart  = $('btn-start');
const btnStop   = $('btn-stop');
const loader    = $('attack-loader');

btnStart.addEventListener('click', async () => {
  btnStart.disabled = true;
  loader.hidden = false;
  const result = await apiPost('/api/attack/start');
  if (result && result.ok) {
    btnStart.hidden = true;
    btnStop.hidden  = false;
  }
  btnStart.disabled = false;
});

btnStop.addEventListener('click', async () => {
  btnStop.disabled = true;
  const result = await apiPost('/api/attack/stop');
  if (result && result.ok) {
    btnStop.hidden  = true;
    btnStart.hidden = false;
    loader.hidden   = true;
  }
  btnStop.disabled = false;
});

// ── CSV export ────────────────────────────────────────────────────────────────

$('btn-export').addEventListener('click', async () => {
  const loot = await apiGet('/api/loot?limit=1000');
  if (!loot || loot.length === 0) {
    alert('No loot to export yet.');
    return;
  }

  const headers = ['ID', 'Source', 'Protocol', 'Type', 'Details', 'Datetime'];
  const rows = loot.map((e) => {
    const parts = (e.Details || '').split('#').filter(Boolean);
    return [
      e.ID,
      parts[0] || '',
      parts[1] || '',
      parts[2] || '',
      parts[3] || '',
      e.Datetime || '',
    ].map((v) => `"${String(v).replace(/"/g, '""')}"`).join(',');
  });

  const csv  = [headers.join(','), ...rows].join('\n');
  const blob = new Blob([csv], { type: 'text/csv' });
  const url  = URL.createObjectURL(blob);
  const a    = document.createElement('a');
  a.href     = url;
  a.download = `specter-loot-${Date.now()}.csv`;
  a.click();
  URL.revokeObjectURL(url);
});
