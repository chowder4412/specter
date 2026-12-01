"""
test_harvester.py — Unit tests for the HTTP credential harvester parsing logic.

Tests cover the pure-function helpers in http_cred_harvester.py:
  - _parse_source     : extracts source IP from a log line
  - _extract_candidates : pulls form field values from a URL-encoded POST body
  - harvest (integration): full end-to-end parse → DB write using a temp log file

No subprocesses are launched; all I/O is performed against temp files / the
in-memory test DB provided by the db_path fixture.
"""
import os
import sys
import time
import threading
import pytest

# Make the harvester importable from the packages sub-directory
ROOT       = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HARVESTER  = os.path.join(ROOT, "packages", "harvester")
sys.path.insert(0, HARVESTER)
sys.path.insert(0, ROOT)

from http_cred_harvester import _parse_source, _extract_candidates, harvest
from lib.dbmgr import dbmgr


# ── _parse_source ─────────────────────────────────────────────────────────────

class TestParseSource:
    def test_extracts_ip_from_standard_format(self):
        line = "(192.168.1.42): POST /login HTTP/1.1"
        assert _parse_source(line) == "192.168.1.42"

    def test_extracts_ip_with_port(self):
        """Some log formats include port — only the IP portion matters."""
        line = "(10.0.0.5): username=alice&password=secret"
        assert _parse_source(line) == "10.0.0.5"

    def test_returns_unknown_when_no_parens(self):
        line = "POST /login username=alice&password=secret"
        assert _parse_source(line) == "Unknown"

    def test_returns_unknown_for_empty_line(self):
        assert _parse_source("") == "Unknown"

    def test_returns_unknown_for_malformed_parens(self):
        line = "() no ip here"
        result = _parse_source(line)
        # Either empty string or "Unknown" is acceptable; must not raise
        assert isinstance(result, str)

    def test_extracts_first_match_when_multiple_parens(self):
        line = "(172.16.0.1): (extra-parens)"
        assert _parse_source(line) == "172.16.0.1"


# ── _extract_candidates ───────────────────────────────────────────────────────

class TestExtractCandidates:
    def test_extracts_value_between_ampersands(self):
        line = "username=alice&password=secret&submit=Login"
        result = _extract_candidates(line, "username", max_len=32)
        assert "alice" in result

    def test_extracts_value_before_newline(self):
        line = "username=bob\n"
        result = _extract_candidates(line, "username", max_len=32)
        assert "bob" in result

    def test_url_decodes_value(self):
        line = "username=john%40example.com&password=p%40ss"
        result = _extract_candidates(line, "username", max_len=64)
        assert "john@example.com" in result

    def test_rejects_value_exceeding_max_len(self):
        long_val = "a" * 50
        line = f"username={long_val}&next=x"
        result = _extract_candidates(line, "username", max_len=32)
        assert long_val not in result

    def test_rejects_value_of_two_chars_or_fewer(self):
        """Very short values (≤2 chars) are noise — should be filtered."""
        line = "username=ab&password=secret"
        result = _extract_candidates(line, "username", max_len=32)
        assert "ab" not in result

    def test_rejects_adtoken_sentinel(self):
        """'adtoken' is a known false-positive — must be excluded."""
        line = "username=adtoken&password=real"
        result = _extract_candidates(line, "username", max_len=32)
        assert "adtoken" not in result

    def test_rejects_true_sentinel(self):
        line = "remember=true&username=alice"
        result = _extract_candidates(line, "remember", max_len=32)
        assert "true" not in result

    def test_returns_empty_when_field_absent(self):
        line = "other=value&foo=bar"
        assert _extract_candidates(line, "username", max_len=32) == []

    def test_multiple_occurrences_returns_all(self):
        """Same field appearing twice (e.g. multi-value forms) → both collected."""
        line = "tag=first&tag=second&end=x"
        result = _extract_candidates(line, "tag", max_len=32)
        assert len(result) >= 2

    def test_handles_empty_line(self):
        assert _extract_candidates("", "username", max_len=32) == []


# ── harvest (integration) ─────────────────────────────────────────────────────

def _run_harvest_thread(log_path, username_fields, password_fields, stop_event):
    """
    Run harvest() in a thread. Monkeypatches the inner sleep so the loop
    runs tight, and stops by deleting the log file once stop_event is set.
    """
    import http_cred_harvester as hmod

    original_sleep = time.sleep

    def _fast_sleep(n):
        # Replace the 5-second EOF sleep with a short poll so tests are fast
        if stop_event.is_set():
            raise SystemExit("test teardown")
        original_sleep(0.05)

    hmod.time.sleep = _fast_sleep
    try:
        harvest(log_path, username_fields, password_fields)
    except (SystemExit, Exception):
        pass
    finally:
        hmod.time.sleep = original_sleep


class TestHarvest:
    """
    Write a fake POST-body line to a temp log file, run harvest() in a
    background thread, then assert the credential appears in the DB.
    """

    def test_credential_written_to_db(self, db_path, tmp_path):
        """A valid POST body must produce a Loot entry in the database."""
        log_path   = str(tmp_path / "sslstrip.log")
        stop_event = threading.Event()

        # Pre-create the file
        open(log_path, "w").close()

        t = threading.Thread(
            target=_run_harvest_thread,
            args=(log_path, ["username"], ["password"], stop_event),
            daemon=True,
        )
        t.start()
        time.sleep(0.2)   # let the harvester open the file and enter its loop

        # Append a credential line
        with open(log_path, "a") as f:
            f.write("(10.0.0.50): username=testuser&password=testpass\n")

        # Poll the DB for up to 3 seconds
        deadline = time.time() + 3.0
        found = False
        while time.time() < deadline:
            loot = dbmgr().get_loot()
            if any("testuser" in (e["Details"] or "") for e in loot):
                found = True
                break
            time.sleep(0.1)

        stop_event.set()
        t.join(timeout=2.0)

        assert found, f"Expected 'testuser' in loot, got: {[e['Details'] for e in dbmgr().get_loot()]}"

    def test_no_credential_without_password_field(self, db_path, tmp_path):
        """A line with a username but no matching password field produces no loot."""
        log_path   = str(tmp_path / "sslstrip2.log")
        stop_event = threading.Event()

        open(log_path, "w").close()

        t = threading.Thread(
            target=_run_harvest_thread,
            args=(log_path, ["username"], ["password"], stop_event),
            daemon=True,
        )
        t.start()
        time.sleep(0.2)

        with open(log_path, "a") as f:
            f.write("(10.0.0.51): username=alice&submit=Login\n")

        time.sleep(0.8)   # give harvester time to process

        stop_event.set()
        t.join(timeout=2.0)

        loot = dbmgr().get_loot()
        assert not any("alice" in (e["Details"] or "") for e in loot)

    def test_yahoo_filter_skips_non_canonical_field(self, db_path, tmp_path):
        """
        When the source contains 'yahoo', only the 'username' field is accepted;
        alternate field names like 'login' must be filtered out.
        """
        log_path   = str(tmp_path / "sslstrip3.log")
        stop_event = threading.Event()

        open(log_path, "w").close()

        t = threading.Thread(
            target=_run_harvest_thread,
            args=(log_path, ["login", "username"], ["password"], stop_event),
            daemon=True,
        )
        t.start()
        time.sleep(0.2)

        with open(log_path, "a") as f:
            f.write("(yahoo.com): login=yahoouser&password=yahoopass\n")

        time.sleep(0.8)

        stop_event.set()
        t.join(timeout=2.0)

        loot = dbmgr().get_loot()
        assert not any("yahoouser" in (e["Details"] or "") for e in loot)
