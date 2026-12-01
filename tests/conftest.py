"""
conftest.py — Shared pytest fixtures for the Specter test suite.

Key design choices:
- Every test gets an isolated in-memory SQLite database (no leftover state).
- The Flask test client is session-authenticated automatically.
- config.DB_PATH is monkey-patched before any import that would read it.
"""
import os
import sys
import sqlite3
import tempfile

import pytest

# ── Ensure project root is importable ────────────────────────────────────────
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)


# ── DB fixture ────────────────────────────────────────────────────────────────

@pytest.fixture()
def db_path(tmp_path, monkeypatch):
    """
    Creates a temporary SQLite file, applies the schema, and patches
    config.DB_PATH so dbmgr uses it for the duration of the test.
    """
    import config

    path = str(tmp_path / "test.db")
    monkeypatch.setattr(config, "DB_PATH", path)

    schema_file = os.path.join(ROOT, "lib", "db_definition.sql")
    with open(schema_file) as f:
        schema_sql = f.read()

    conn = sqlite3.connect(path)
    conn.executescript(schema_sql)
    conn.commit()
    conn.close()

    # Also patch inside dbmgr module if it was already imported
    import lib.dbmgr as dbmgr_mod
    monkeypatch.setattr(dbmgr_mod, "DB_PATH", path)

    return path


# ── Flask test-client fixture ─────────────────────────────────────────────────

@pytest.fixture()
def app(db_path, monkeypatch):
    """Returns a configured Flask app with an in-memory test DB and no password."""
    import config
    monkeypatch.setattr(config, "PASSWORD_HASH", "")   # no-password first-run mode
    monkeypatch.setattr(config, "SECRET_KEY",    "test-secret")

    from lib.GUIServer import create_app
    flask_app, _ = create_app()
    flask_app.config["TESTING"] = True
    return flask_app


@pytest.fixture()
def client(app):
    """Authenticated test client — logs in before yielding."""
    with app.test_client() as c:
        # First-run login (no password set)
        c.post("/auth/login", json={"password": ""})
        yield c
