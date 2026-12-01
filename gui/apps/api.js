/**
 * api.js — Centralised fetch wrapper for all Specter REST calls.
 * Redirects to /auth/login on 401. All callers get clean JSON or throw.
 *
 * CSRF: on first mutating call the module fetches a CSRF token from
 * /auth/csrf-token and attaches it as X-CSRFToken on every subsequent
 * state-changing request (POST, PUT, DELETE).
 */

const BASE = '';

let _csrfToken = null;

async function _ensureCsrfToken() {
  if (_csrfToken) return _csrfToken;
  const res = await fetch(BASE + '/auth/csrf-token', { credentials: 'same-origin' });
  if (res.ok) {
    const data = await res.json();
    _csrfToken = data.token;
  }
  return _csrfToken;
}

const MUTATING = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

async function request(method, path, body = null) {
  const opts = {
    method,
    headers: { 'Content-Type': 'application/json' },
    credentials: 'same-origin',
  };

  if (MUTATING.has(method)) {
    const token = await _ensureCsrfToken();
    if (token) opts.headers['X-CSRFToken'] = token;
  }

  if (body !== null) opts.body = JSON.stringify(body);

  const res = await fetch(BASE + path, opts);

  if (res.status === 401) {
    window.location.href = '/auth/login';
    return;
  }
  if (!res.ok) {
    const err = await res.json().catch(() => ({ error: res.statusText }));
    throw new Error(err.error || `HTTP ${res.status}`);
  }
  // 204 No Content
  if (res.status === 204) return null;
  return res.json();
}

export const api = {
  // Hosts
  getHosts:  ()           => request('GET',  '/api/hosts'),

  // Loot
  getLoot:   (limit = 500) => request('GET',  `/api/loot?limit=${limit}`),
  markSeen:  (id)          => request('POST', `/api/loot/${id}/seen`),

  // Jobs
  getJobs:      ()    => request('GET',    '/api/jobs'),
  createJob:    (data) => request('POST',   '/api/jobs', data),
  activateJob:  (id)  => request('POST',   `/api/jobs/${id}/activate`),
  deactivateJob:(id)  => request('POST',   `/api/jobs/${id}/deactivate`),
  deleteJob:    (id)  => request('DELETE', `/api/jobs/${id}`),

  // Attack control
  startAttack: () => request('POST', '/api/attack/start'),
  stopAttack:  () => request('POST', '/api/attack/stop'),

  // Settings
  getSetting: (key)        => request('GET', `/api/settings/${key}`),
  setSetting: (key, value) => request('PUT', `/api/settings/${key}`, { value }),

  // Auth
  logout: () => request('POST', '/auth/logout'),
};
