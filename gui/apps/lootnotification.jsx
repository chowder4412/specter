/**
 * lootnotification.jsx — Badge that shows how many new loot entries are waiting.
 * Rendered inside the "Loot" feed tab label.
 */
import React from 'react';

export default function LootNotification({ count }) {
  if (!count || count < 1) return null;

  return (
    <span
      className="loot-notification-badge"
      role="status"
      aria-label={`${count} new loot item${count !== 1 ? 's' : ''}`}
    >
      {count > 99 ? '99+' : count}
    </span>
  );
}
