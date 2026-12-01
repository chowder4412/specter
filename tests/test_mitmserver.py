"""
test_mitmserver.py — Unit tests for the mitmserver.py job-engine loop.

Strategy
--------
The main loop calls _start_job / _stop_job which invoke OS-level subprocesses
and interact with the database.  We test the logic in isolation by:

- Patching JOB_DISPATCH so handlers return a fixed PID instead of spawning
  real processes.
- Patching os.kill so we never send signals to real PIDs.
- Using the db_path fixture from conftest so every test gets a clean DB.

The module-level state (_running_pids) is reset between tests via the
`reset_pids` fixture.
"""
import os
import signal
import pytest
import importlib

import mitmserver
from lib.dbmgr import dbmgr


# ── Fixtures ──────────────────────────────────────────────────────────────────

@pytest.fixture(autouse=True)
def reset_pids():
    """Clear the in-memory PID registry before and after every test."""
    mitmserver._running_pids.clear()
    yield
    mitmserver._running_pids.clear()


@pytest.fixture()
def fake_dispatch(monkeypatch):
    """
    Replace every JOB_DISPATCH handler with one that records calls and
    returns a predictable fake PID (99999) without touching the OS.
    """
    calls = []

    def _make_handler(key):
        def handler(args):
            calls.append((key, args))
            return 99999
        return handler

    fake = {k: _make_handler(k) for k in mitmserver.JOB_DISPATCH}
    monkeypatch.setattr(mitmserver, "JOB_DISPATCH", fake)
    return calls


@pytest.fixture()
def mock_kill(monkeypatch):
    """Capture os.kill calls without sending real signals."""
    killed = []

    def _fake_kill(pid, sig):
        killed.append((pid, sig))

    monkeypatch.setattr(os, "kill", _fake_kill)
    return killed


# ── _start_job ────────────────────────────────────────────────────────────────

class TestStartJob:
    def test_known_cmdkey_starts_job_and_records_pid(self, db_path, fake_dispatch):
        """A job with a recognised CmdKey should be started and its PID stored."""
        db = dbmgr()
        job_id = db.create_job("Test SSLStrip", "sslstrip.proxy", "10000")
        job    = db.get_job(job_id)

        mitmserver._start_job(job)

        assert mitmserver._running_pids[job_id] == 99999
        updated = db.get_job(job_id)
        assert updated["Enabled"] == 1
        assert updated["PID"]     == 99999

    def test_start_job_passes_cmd_args_to_handler(self, db_path, fake_dispatch):
        """CmdArgs must be forwarded verbatim to the handler."""
        db     = dbmgr()
        job_id = db.create_job("ARP All", "arpPoison.poisonAll", "10.0.0.1,8")
        job    = db.get_job(job_id)

        mitmserver._start_job(job)

        assert any(args == "10.0.0.1,8" for _, args in fake_dispatch)

    def test_unknown_cmdkey_deactivates_job(self, db_path):
        """A job with an unrecognised CmdKey must be deactivated so it isn't retried."""
        db     = dbmgr()
        job_id = db.create_job("Bad Job", "nonexistent.handler", "")
        job    = db.get_job(job_id)

        mitmserver._start_job(job)

        assert db.get_job(job_id)["Active"] == 0
        assert job_id not in mitmserver._running_pids

    def test_handler_exception_deactivates_job(self, db_path, monkeypatch):
        """If a handler raises, the job must be deactivated and no PID stored."""
        def _boom(args):
            raise RuntimeError("subprocess failed")

        monkeypatch.setitem(mitmserver.JOB_DISPATCH, "sslstrip.proxy", _boom)

        db     = dbmgr()
        job_id = db.create_job("Boom", "sslstrip.proxy", "10000")
        job    = db.get_job(job_id)

        mitmserver._start_job(job)

        assert db.get_job(job_id)["Active"] == 0
        assert job_id not in mitmserver._running_pids

    def test_start_job_none_pid_handler_still_marks_enabled(self, db_path, monkeypatch):
        """
        Handlers that return 0 / None (e.g. rawPacket.portProxy which returns
        None then falls back to 0 via `or 0`) must still mark the job Enabled.
        """
        monkeypatch.setitem(mitmserver.JOB_DISPATCH, "rawPacket.portProxy",
                            lambda args: 0)

        db     = dbmgr()
        job_id = db.create_job("Port Proxy", "rawPacket.portProxy", "80,10000")
        job    = db.get_job(job_id)

        mitmserver._start_job(job)

        assert db.get_job(job_id)["Enabled"] == 1


# ── _stop_job ─────────────────────────────────────────────────────────────────

class TestStopJob:
    def test_stop_job_sends_sigterm_to_tracked_pid(self, db_path, fake_dispatch, mock_kill):
        """Stopping a running job must send SIGTERM to the tracked PID."""
        db     = dbmgr()
        job_id = db.create_job("Running", "sslstrip.proxy", "10000")
        job    = db.get_job(job_id)
        mitmserver._start_job(job)  # records PID 99999

        job = db.get_job(job_id)
        mitmserver._stop_job(job)

        assert (99999, signal.SIGTERM) in mock_kill

    def test_stop_job_marks_enabled_false(self, db_path, fake_dispatch, mock_kill):
        """After stopping, the job's Enabled flag must be 0."""
        db     = dbmgr()
        job_id = db.create_job("Running2", "sslstrip.proxy", "10000")
        job    = db.get_job(job_id)
        mitmserver._start_job(job)

        job = db.get_job(job_id)
        mitmserver._stop_job(job)

        assert db.get_job(job_id)["Enabled"] == 0

    def test_stop_job_removes_pid_from_registry(self, db_path, fake_dispatch, mock_kill):
        """The in-memory PID registry must be cleared after stop."""
        db     = dbmgr()
        job_id = db.create_job("Running3", "sslstrip.proxy", "10000")
        job    = db.get_job(job_id)
        mitmserver._start_job(job)

        job = db.get_job(job_id)
        mitmserver._stop_job(job)

        assert job_id not in mitmserver._running_pids

    def test_stop_job_with_no_pid_does_not_raise(self, db_path):
        """Stopping a job that was never started must not raise."""
        db     = dbmgr()
        job_id = db.create_job("Ghost", "sslstrip.proxy", "10000")
        job    = db.get_job(job_id)

        # Ensure no PID is tracked
        mitmserver._running_pids.pop(job_id, None)

        mitmserver._stop_job(job)   # should complete without exception

        assert db.get_job(job_id)["Enabled"] == 0

    def test_stop_job_handles_process_already_gone(self, db_path, fake_dispatch, monkeypatch):
        """ProcessLookupError from os.kill must be swallowed gracefully."""
        def _raise_lookup(pid, sig):
            raise ProcessLookupError(f"No process {pid}")

        monkeypatch.setattr(os, "kill", _raise_lookup)

        db     = dbmgr()
        job_id = db.create_job("Vanished", "sslstrip.proxy", "10000")
        job    = db.get_job(job_id)
        mitmserver._start_job(job)

        job = db.get_job(job_id)
        mitmserver._stop_job(job)   # must not raise

        assert db.get_job(job_id)["Enabled"] == 0


# ── Main loop logic ───────────────────────────────────────────────────────────

class TestMainLoopTransitions:
    """
    Test the two state transitions the main loop acts on:
      active=1, enabled=0  →  should call _start_job
      active=0, enabled=1  →  should call _stop_job
    """

    def test_active_not_enabled_triggers_start(self, db_path, fake_dispatch):
        """
        A job with Active=1 and Enabled=0 simulates a job that should be
        started. After _start_job runs, Enabled should become 1.
        """
        db     = dbmgr()
        job_id = db.create_job("StartMe", "sslstrip.proxy", "10000")
        # create_job sets Active=1, Enabled=0 by default
        job = db.get_job(job_id)
        assert job["Active"]  == 1
        assert job["Enabled"] == 0

        # Simulate one loop iteration
        for j in db.get_jobs():
            if j["Active"] == 1 and j["Enabled"] == 0:
                mitmserver._start_job(j)

        assert db.get_job(job_id)["Enabled"] == 1

    def test_inactive_but_enabled_triggers_stop(self, db_path, fake_dispatch, mock_kill):
        """
        A job with Active=0 and Enabled=1 simulates a running job that the
        user has deactivated. After _stop_job, Enabled should become 0.
        """
        db     = dbmgr()
        job_id = db.create_job("StopMe", "sslstrip.proxy", "10000")
        # Start it first
        mitmserver._start_job(db.get_job(job_id))
        # Now deactivate via API logic
        db.set_job_active(job_id, False)

        job = db.get_job(job_id)
        assert job["Active"]  == 0
        assert job["Enabled"] == 1

        # Simulate one loop iteration
        for j in db.get_jobs():
            if j["Active"] == 0 and j["Enabled"] == 1:
                mitmserver._stop_job(j)

        assert db.get_job(job_id)["Enabled"] == 0

    def test_already_correct_state_not_touched(self, db_path, fake_dispatch, mock_kill):
        """
        Jobs that are active+enabled or inactive+disabled should not trigger
        any start/stop call.
        """
        db = dbmgr()
        # Active=1, Enabled=1 — already running, leave alone
        job_id = db.create_job("Leave Me", "sslstrip.proxy", "10000")
        db.set_job_enabled(job_id, True, pid=12345)

        before_pids  = dict(mitmserver._running_pids)
        before_kills = list(mock_kill)

        for j in db.get_jobs():
            if j["Active"] == 1 and j["Enabled"] == 0:
                mitmserver._start_job(j)
            elif j["Active"] == 0 and j["Enabled"] == 1:
                mitmserver._stop_job(j)

        # The "Leave Me" job (active=1, enabled=1) should not have been touched
        assert mock_kill == before_kills
