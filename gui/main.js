/**
 * main.js — Webpack entry point.
 * Mounts each React component into its dedicated DOM target.
 * All components are lazy-guarded so a missing DOM node doesn't crash the bundle.
 */
import React from 'react';
import { createRoot } from 'react-dom/client';

import HostTracker      from './apps/hosttracker.jsx';
import LootTable        from './apps/loottable.jsx';
import LootNotification from './apps/lootnotification.jsx';
import JobTracker       from './apps/jobtracker.jsx';
import FeedTable        from './apps/feedtable.jsx';
import VectorTable      from './apps/vectortable.jsx';
import NetworkDefensePanel from './apps/netdefense.jsx';

// ── Loot notification badge state (shared between LootTable + badge) ──────────
import { useState, useCallback } from 'react';

function LootSection() {
  const [newCount, setNewCount] = useState(0);

  const handleNewCount = useCallback((count) => setNewCount(count), []);

  return (
    <>
      {/* Badge injected into the Loot tab label */}
      <span id="loot-badge-inner">
        <LootNotification count={newCount} />
      </span>
      <LootTable onNewCount={handleNewCount} />
    </>
  );
}

// ── Mount helper — silently skips if the target element doesn't exist ─────────
function mount(Component, selector, props = {}) {
  const el = document.getElementById(selector);
  if (!el) return;
  createRoot(el).render(
    <React.StrictMode>
      <Component {...props} />
    </React.StrictMode>
  );
}

// Wait for DOM to be ready
document.addEventListener('DOMContentLoaded', () => {
  mount(HostTracker,         'hostsfeed');
  mount(LootSection,         'lootfeed');
  mount(JobTracker,          'ajobs');
  mount(FeedTable,           'fjobs');
  mount(VectorTable,         'vjobs');
  mount(NetworkDefensePanel, 'netdefense-panel');
});
