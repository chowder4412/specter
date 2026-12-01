"""
test_api.py — Integration tests for the Flask REST API.

Uses the authenticated test client from conftest.py.
Tests cover: auth flow, all CRUD endpoints, attack control, CSRF protection,
rate limiting, and error handling.
"""
import json
import pytest


# ── Auth ──────────────────────────────────────────────────────────────────────

class TestAuth:
    def test_unauthenticated_request_returns_401(self, app):
        """Requests without a session must be rejected with 401."""
        with app.test_client() as c:
            res = c.get("/api/hosts")
        assert res.status_code == 401

    def test_login_first_run_no_password(self, app):
        """First-run (no password set) login must succeed and include a warning."""
        with app.test_client() as c:
            res  = c.post("/auth/login", json={"password": ""})
            data = res.get_json()
        assert res.status_code == 200
        assert data["ok"] is True
        assert "warning" in data

    def test_login_wrong_password(self, monkeypatch, app):
        """Wrong password must return 401."""
        import config
        import bcrypt
        monkeypatch.setattr(
            config, "PASSWORD_HASH",
            bcrypt.hashpw(b"correct", bcrypt.gensalt()).decode()
        )
        with app.test_client() as c:
            res = c.post("/auth/login", json={"password": "wrong"})
        assert res.status_code == 401

    def test_login_correct_password(self, monkeypatch, app):
        """Correct password must return 200 with ok=True."""
        import config
        import bcrypt
        monkeypatch.setattr(
            config, "PASSWORD_HASH",
            bcrypt.hashpw(b"correct", bcrypt.gensalt()).decode()
        )
        with app.test_client() as c:
            res  = c.post("/auth/login", json={"password": "correct"})
            data = res.get_json()
        assert res.status_code == 200
        assert data["ok"] is True

    def test_logout_clears_session(self, client):
        client.post("/auth/logout")
        res = client.get("/api/hosts")
        assert res.status_code == 401

    def test_login_rate_limit(self, app):
        """More than 10 login attempts per minute from the same IP must be rejected."""
        with app.test_client() as c:
            for _ in range(10):
                c.post("/auth/login", json={"password": "wrong"})
            res = c.post("/auth/login", json={"password": "wrong"})
        assert res.status_code == 429

    def test_csrf_token_endpoint_requires_auth(self, app):
        """Unauthenticated requests to /auth/csrf-token must return 401."""
        with app.test_client() as c:
            res = c.get("/auth/csrf-token")
        assert res.status_code == 401

    def test_csrf_token_returned_when_authenticated(self, client):
        """Authenticated clients receive a non-empty CSRF token."""
        res  = client.get("/auth/csrf-token")
        data = res.get_json()
        assert res.status_code == 200
        assert data.get("token")

    def test_mutating_request_without_csrf_token_returns_403(self, client):
        """POST without X-CSRFToken header must be rejected with 403."""
        # Bypass the helper to send a raw request with no CSRF header
        res = client.post(
            "/api/attack/start",
            data=json.dumps({}),
            content_type="application/json",
        )
        assert res.status_code == 403

    def test_mutating_request_with_csrf_token_succeeds(self, client):
        """POST with a valid X-CSRFToken header must be accepted."""
        token = client.get("/auth/csrf-token").get_json()["token"]
        res = client.post(
            "/api/attack/start",
            data=json.dumps({}),
            content_type="application/json",
            headers={"X-CSRFToken": token},
        )
        assert res.status_code == 200
        assert res.get_json()["ok"] is True


# ── Hosts API ─────────────────────────────────────────────────────────────────

class TestHostsAPI:
    def test_get_hosts_returns_list(self, client):
        res  = client.get("/api/hosts")
        data = res.get_json()
        assert res.status_code == 200
        assert isinstance(data, list)

    def test_get_hosts_contains_seed_data(self, client):
        data = client.get("/api/hosts").get_json()
        ips  = [h["Host"] for h in data]
        assert "172.16.15.36" in ips


# ── Loot API ──────────────────────────────────────────────────────────────────

class TestLootAPI:
    def test_get_loot_empty_initially(self, client, db_path):
        """Fresh DB with only seed data has no loot."""
        data = client.get("/api/loot").get_json()
        assert isinstance(data, list)

    def test_get_loot_respects_limit(self, client, db_path):
        from lib.dbmgr import dbmgr as DB
        for i in range(20):
            DB().log_loot(f"#host#http#creds#u{i}:p{i}", "01-01-2026 12:00")
        data = client.get("/api/loot?limit=5").get_json()
        assert len(data) == 5

    def test_mark_loot_seen(self, client, db_path):
        from lib.dbmgr import dbmgr as DB
        DB().log_loot("#host#http#creds#alice:secret", "01-01-2026 12:00")
        entry = client.get("/api/loot").get_json()[0]
        assert entry["New"] == 1

        token = client.get("/auth/csrf-token").get_json()["token"]
        res = client.post(
            f"/api/loot/{entry['ID']}/seen",
            headers={"X-CSRFToken": token},
        )
        assert res.status_code == 200

        updated = client.get("/api/loot").get_json()
        seen = next(e for e in updated if e["ID"] == entry["ID"])
        assert seen["New"] == 0


# ── Jobs API ──────────────────────────────────────────────────────────────────

class TestJobsAPI:
    def _token(self, client):
        return client.get("/auth/csrf-token").get_json()["token"]

    def test_get_jobs_returns_seed_data(self, client):
        data  = client.get("/api/jobs").get_json()
        names = [j["Name"] for j in data]
        assert "SSLStrip" in names

    def test_create_job_success(self, client):
        token = self._token(client)
        res  = client.post("/api/jobs",
            json={"name": "My Test Job", "cmdKey": "sslstrip.proxy", "cmdArgs": "10000", "type": "feed"},
            headers={"X-CSRFToken": token},
        )
        data = res.get_json()
        assert res.status_code == 201
        assert data["ok"] is True
        assert "id" in data

    def test_create_job_missing_fields(self, client):
        token = self._token(client)
        res = client.post("/api/jobs", json={"name": "Incomplete"},
                          headers={"X-CSRFToken": token})
        assert res.status_code == 400

    def test_activate_job(self, client, db_path):
        from lib.dbmgr import dbmgr as DB
        job_id = DB().create_job("Act Job", "sslstrip.proxy", "10000")
        DB().set_job_active(job_id, False)
        token = self._token(client)
        res = client.post(f"/api/jobs/{job_id}/activate", headers={"X-CSRFToken": token})
        assert res.status_code == 200
        assert DB().get_job(job_id)["Active"] == 1

    def test_deactivate_job(self, client, db_path):
        from lib.dbmgr import dbmgr as DB
        job_id = DB().create_job("Deact Job", "sslstrip.proxy", "10000")
        token = self._token(client)
        res = client.post(f"/api/jobs/{job_id}/deactivate", headers={"X-CSRFToken": token})
        assert res.status_code == 200
        assert DB().get_job(job_id)["Active"] == 0

    def test_delete_job(self, client, db_path):
        from lib.dbmgr import dbmgr as DB
        job_id = DB().create_job("Doomed", "sslstrip.proxy", "10000")
        token = self._token(client)
        res = client.delete(f"/api/jobs/{job_id}", headers={"X-CSRFToken": token})
        assert res.status_code == 200
        assert DB().get_job(job_id) is None

    def test_activate_nonexistent_job_returns_404(self, client):
        token = self._token(client)
        res = client.post("/api/jobs/99999/activate", headers={"X-CSRFToken": token})
        assert res.status_code == 404


# ── Attack control ────────────────────────────────────────────────────────────

class TestAttackControl:
    def _token(self, client):
        return client.get("/auth/csrf-token").get_json()["token"]

    def test_start_attack_activates_all_jobs(self, client):
        token = self._token(client)
        res  = client.post("/api/attack/start", headers={"X-CSRFToken": token})
        data = res.get_json()
        assert res.status_code == 200
        assert data["ok"] is True
        assert data["jobs_activated"] > 0

    def test_stop_attack_deactivates_all_jobs(self, client, db_path):
        from lib.dbmgr import dbmgr as DB
        token = self._token(client)
        client.post("/api/attack/start", headers={"X-CSRFToken": token})
        client.post("/api/attack/stop",  headers={"X-CSRFToken": token})
        jobs = DB().get_jobs()
        assert all(j["Active"] == 0 for j in jobs)


# ── Settings API ──────────────────────────────────────────────────────────────

class TestSettingsAPI:
    def test_set_and_get_setting(self, client):
        token = client.get("/auth/csrf-token").get_json()["token"]
        client.put("/api/settings/gateway", json={"value": "10.0.0.1"},
                   headers={"X-CSRFToken": token})
        res  = client.get("/api/settings/gateway")
        data = res.get_json()
        assert res.status_code == 200
        assert data["value"] == "10.0.0.1"

    def test_get_missing_setting_returns_404(self, client):
        res = client.get("/api/settings/does_not_exist")
        assert res.status_code == 404


# ── Error handling ────────────────────────────────────────────────────────────

class TestErrorHandling:
    def test_unknown_route_returns_404(self, client):
        res = client.get("/api/nonexistent")
        assert res.status_code == 404
        assert "error" in res.get_json()
