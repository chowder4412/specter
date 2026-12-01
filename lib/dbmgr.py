"""
dbmgr.py — Database access layer for Specter.

All SQLite interactions go through this module.
Every query uses parameterized statements — no string concatenation.
"""
import logging
import sqlite3
from contextlib import contextmanager

import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from config import DB_PATH

logger = logging.getLogger(__name__)


@contextmanager
def _get_conn():
    """Context manager that opens, yields, commits/rollbacks, and closes a connection."""
    conn = sqlite3.connect(DB_PATH, timeout=5, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA journal_mode = WAL")   # safer for concurrent reads
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


class dbmgr:
    """Repository for all database operations."""

    # ── Hosts ─────────────────────────────────────────────────────────────────

    def get_hosts(self):
        """Return all known hosts as a list of dicts."""
        with _get_conn() as conn:
            rows = conn.execute("SELECT * FROM Hosts ORDER BY ID").fetchall()
        return [dict(r) for r in rows]

    def upsert_host(self, host: str, os_name: str = "", last_active: str = ""):
        """Insert a new host or update its last-seen timestamp if it already exists."""
        with _get_conn() as conn:
            existing = conn.execute(
                "SELECT ID FROM Hosts WHERE Host = ?", (host,)
            ).fetchone()
            if existing:
                conn.execute(
                    "UPDATE Hosts SET OS = ?, LastActive = ? WHERE Host = ?",
                    (os_name, last_active, host),
                )
            else:
                conn.execute(
                    "INSERT INTO Hosts (Host, OS, LastActive) VALUES (?, ?, ?)",
                    (host, os_name, last_active),
                )

    # ── Loot ──────────────────────────────────────────────────────────────────

    def get_loot(self, limit: int = 500):
        """Return the most recent loot entries."""
        with _get_conn() as conn:
            rows = conn.execute(
                "SELECT * FROM Loot ORDER BY ID DESC LIMIT ?", (limit,)
            ).fetchall()
        return [dict(r) for r in rows]

    def log_loot(self, details: str, datetime_str: str, hid: int = None):
        """Insert a new loot entry."""
        with _get_conn() as conn:
            conn.execute(
                "INSERT INTO Loot (HID, Details, Datetime, New) VALUES (?, ?, ?, 1)",
                (hid, details, datetime_str),
            )
        logger.info("Loot captured: %s", details[:80])

    def mark_loot_seen(self, loot_id: int):
        """Clear the 'New' flag on a loot entry."""
        with _get_conn() as conn:
            conn.execute("UPDATE Loot SET New = 0 WHERE ID = ?", (loot_id,))

    # ── Jobs ──────────────────────────────────────────────────────────────────

    def get_jobs(self):
        """Return all jobs."""
        with _get_conn() as conn:
            rows = conn.execute("SELECT * FROM Jobs ORDER BY ID").fetchall()
        return [dict(r) for r in rows]

    def get_job(self, job_id: int):
        """Return a single job by ID, or None."""
        with _get_conn() as conn:
            row = conn.execute(
                "SELECT * FROM Jobs WHERE ID = ?", (job_id,)
            ).fetchone()
        return dict(row) if row else None

    def create_job(self, name: str, cmd_key: str, cmd_args: str, job_type: str = ""):
        """Insert a new job and return its ID."""
        with _get_conn() as conn:
            cur = conn.execute(
                """INSERT INTO Jobs (Name, Active, Enabled, CmdKey, CmdArgs, Type, PID)
                   VALUES (?, 1, 0, ?, ?, ?, NULL)""",
                (name, cmd_key, cmd_args, job_type),
            )
        return cur.lastrowid

    def set_job_active(self, job_id: int, active: bool):
        """Enable or disable a job's active flag."""
        with _get_conn() as conn:
            conn.execute(
                "UPDATE Jobs SET Active = ? WHERE ID = ?",
                (1 if active else 0, job_id),
            )

    def set_job_enabled(self, job_id: int, enabled: bool, pid: int = None):
        """Mark a job as running/stopped and record its PID."""
        with _get_conn() as conn:
            conn.execute(
                "UPDATE Jobs SET Enabled = ?, PID = ? WHERE ID = ?",
                (1 if enabled else 0, pid, job_id),
            )

    def update_job_pid(self, job_id: int, pid: int):
        """Store the OS PID for a running job."""
        with _get_conn() as conn:
            conn.execute("UPDATE Jobs SET PID = ? WHERE ID = ?", (pid, job_id))

    def delete_job(self, job_id: int):
        """Remove a job from the database."""
        with _get_conn() as conn:
            conn.execute("DELETE FROM Jobs WHERE ID = ?", (job_id,))

    # ── Interactions ──────────────────────────────────────────────────────────

    def get_pending_interactions(self, channel_id: int):
        """Return unexecuted commands for a given channel."""
        with _get_conn() as conn:
            rows = conn.execute(
                "SELECT ID, Command FROM Interactions WHERE ChannelID = ? AND Status = 0",
                (channel_id,),
            ).fetchall()
        return [dict(r) for r in rows]

    def log_interaction(self, host_id: int, channel_id: int,
                        command: str, response: str = "", status: int = 0):
        """Record a command/response pair."""
        with _get_conn() as conn:
            conn.execute(
                """INSERT INTO Interactions (HostID, ChannelID, Command, Response, Status)
                   VALUES (?, ?, ?, ?, ?)""",
                (host_id, channel_id, command, response, status),
            )

    def complete_interaction(self, interaction_id: int, response: str):
        """Mark an interaction complete and store the response."""
        with _get_conn() as conn:
            conn.execute(
                "UPDATE Interactions SET Response = ?, Status = 1 WHERE ID = ?",
                (response, interaction_id),
            )

    # ── Settings ──────────────────────────────────────────────────────────────

    def get_setting(self, key: str):
        """Return a setting value by key, or None."""
        with _get_conn() as conn:
            row = conn.execute(
                "SELECT Value FROM Settings WHERE Key = ?", (key,)
            ).fetchone()
        return row["Value"] if row else None

    def set_setting(self, key: str, value: str):
        """Upsert a setting."""
        with _get_conn() as conn:
            conn.execute(
                "INSERT INTO Settings (Key, Value) VALUES (?, ?) "
                "ON CONFLICT(Key) DO UPDATE SET Value = excluded.Value",
                (key, value),
            )
