"""
test_dbmgr.py — Unit tests for the database access layer.

Tests cover every public method on dbmgr, verifying correct reads, writes,
upserts, parameterized safety, and connection handling.
"""
import pytest
from lib.dbmgr import dbmgr


# ── Hosts ─────────────────────────────────────────────────────────────────────

class TestHosts:
    def test_get_hosts_returns_seed_data(self, db_path):
        hosts = dbmgr().get_hosts()
        ips = [h["Host"] for h in hosts]
        assert "172.16.15.36" in ips
        assert "172.16.15.245" in ips

    def test_upsert_host_insert(self, db_path):
        dbmgr().upsert_host("10.0.0.99", "Windows", "1s")
        hosts = dbmgr().get_hosts()
        assert any(h["Host"] == "10.0.0.99" for h in hosts)

    def test_upsert_host_update(self, db_path):
        dbmgr().upsert_host("10.0.0.99", "Windows", "1s")
        dbmgr().upsert_host("10.0.0.99", "Linux", "5s")   # same IP, different OS
        hosts = [h for h in dbmgr().get_hosts() if h["Host"] == "10.0.0.99"]
        assert len(hosts) == 1                             # still only one row
        assert hosts[0]["OS"] == "Linux"
        assert hosts[0]["LastActive"] == "5s"

    def test_upsert_host_no_sql_injection(self, db_path):
        """A hostname containing SQL metacharacters must not crash or corrupt the DB."""
        evil = "'; DROP TABLE Hosts; --"
        dbmgr().upsert_host(evil, "Unknown", "0s")
        hosts = dbmgr().get_hosts()
        # Table still intact, seed data still there
        assert any(h["Host"] == "172.16.15.36" for h in hosts)


# ── Loot ──────────────────────────────────────────────────────────────────────

class TestLoot:
    def test_log_and_get_loot(self, db_path):
        dbmgr().log_loot("#example.com#http#credentials#user: foo; password: bar", "01-01-2026 12:00")
        loot = dbmgr().get_loot()
        assert len(loot) >= 1
        assert loot[0]["New"] == 1

    def test_mark_loot_seen(self, db_path):
        dbmgr().log_loot("#test#http#creds#x:y", "01-01-2026 12:01")
        entry = dbmgr().get_loot()[0]
        assert entry["New"] == 1
        dbmgr().mark_loot_seen(entry["ID"])
        updated = dbmgr().get_loot()
        seen = next(e for e in updated if e["ID"] == entry["ID"])
        assert seen["New"] == 0

    def test_get_loot_respects_limit(self, db_path):
        for i in range(10):
            dbmgr().log_loot(f"#host{i}#http#creds#u:p", "01-01-2026 12:00")
        loot = dbmgr().get_loot(limit=3)
        assert len(loot) == 3

    def test_log_loot_no_sql_injection(self, db_path):
        evil = "'); DROP TABLE Loot; --"
        dbmgr().log_loot(evil, "01-01-2026 13:00")
        loot = dbmgr().get_loot()
        assert len(loot) >= 1   # table still exists and row was inserted


# ── Jobs ──────────────────────────────────────────────────────────────────────

class TestJobs:
    def test_get_jobs_returns_seed_data(self, db_path):
        jobs = dbmgr().get_jobs()
        names = [j["Name"] for j in jobs]
        assert "SSLStrip" in names
        assert "HTTP Credential Harvester" in names

    def test_create_and_get_job(self, db_path):
        job_id = dbmgr().create_job("Test Job", "rawPacket.portProxy", "80,10000", "feed")
        job    = dbmgr().get_job(job_id)
        assert job is not None
        assert job["Name"]    == "Test Job"
        assert job["CmdKey"]  == "rawPacket.portProxy"
        assert job["CmdArgs"] == "80,10000"
        assert job["Active"]  == 1
        assert job["Enabled"] == 0

    def test_set_job_active(self, db_path):
        job_id = dbmgr().create_job("Toggle Job", "sslstrip.proxy", "10000")
        dbmgr().set_job_active(job_id, False)
        assert dbmgr().get_job(job_id)["Active"] == 0
        dbmgr().set_job_active(job_id, True)
        assert dbmgr().get_job(job_id)["Active"] == 1

    def test_set_job_enabled_with_pid(self, db_path):
        job_id = dbmgr().create_job("PID Job", "arpPoison.poisonAll", "10.0.0.1,8")
        dbmgr().set_job_enabled(job_id, enabled=True, pid=12345)
        job = dbmgr().get_job(job_id)
        assert job["Enabled"] == 1
        assert job["PID"]     == 12345

    def test_update_job_pid(self, db_path):
        job_id = dbmgr().create_job("PID Test", "sslstrip.proxy", "10000")
        dbmgr().update_job_pid(job_id, 99999)
        assert dbmgr().get_job(job_id)["PID"] == 99999

    def test_delete_job(self, db_path):
        job_id = dbmgr().create_job("Doomed Job", "sslstrip.proxy", "10000")
        dbmgr().delete_job(job_id)
        assert dbmgr().get_job(job_id) is None

    def test_get_job_nonexistent_returns_none(self, db_path):
        assert dbmgr().get_job(99999) is None


# ── Interactions ──────────────────────────────────────────────────────────────

class TestInteractions:
    def test_log_and_get_interactions(self, db_path):
        # Use a known host ID from seed data (ID 1)
        dbmgr().log_interaction(host_id=1, channel_id=1, command="whoami")
        pending = dbmgr().get_pending_interactions(channel_id=1)
        assert any(i["Command"] == "whoami" for i in pending)

    def test_complete_interaction(self, db_path):
        dbmgr().log_interaction(host_id=1, channel_id=2, command="id")
        pending = dbmgr().get_pending_interactions(channel_id=2)
        iid = pending[0]["ID"]
        dbmgr().complete_interaction(iid, "uid=0(root)")
        # Completed interactions should not appear in pending list
        still_pending = dbmgr().get_pending_interactions(channel_id=2)
        assert not any(i["ID"] == iid for i in still_pending)


# ── Settings ──────────────────────────────────────────────────────────────────

class TestSettings:
    def test_set_and_get_setting(self, db_path):
        dbmgr().set_setting("gateway", "192.168.1.1")
        assert dbmgr().get_setting("gateway") == "192.168.1.1"

    def test_get_nonexistent_setting_returns_none(self, db_path):
        assert dbmgr().get_setting("nonexistent_key") is None

    def test_upsert_setting(self, db_path):
        dbmgr().set_setting("gateway", "10.0.0.1")
        dbmgr().set_setting("gateway", "10.0.0.254")   # overwrite
        assert dbmgr().get_setting("gateway") == "10.0.0.254"
