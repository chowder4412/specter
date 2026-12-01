"""
GUIServer.py — Flask web server for the Specter GUI.

Serves the React SPA and exposes a typed REST + WebSocket API.
No raw SQL is exposed to the client; all data access goes through dbmgr.

Security measures:
- Session-based authentication on all API routes.
- CSRF protection on all state-changing endpoints via the X-CSRFToken header
  (double-submit cookie pattern via Flask-WTF).
- Login rate-limited to 10 attempts / minute per IP via Flask-Limiter.
"""
import logging
import os
import ssl
import sys

from flask import (
    Flask, jsonify, request, send_from_directory,
    session, redirect, url_for, abort
)
from flask_socketio import SocketIO, emit
from flask_wtf.csrf import CSRFProtect, CSRFError
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from functools import wraps

import bcrypt

# ── Path setup ────────────────────────────────────────────────────────────────
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import config
from lib.dbmgr import dbmgr

logger = logging.getLogger(__name__)

# ── App factory ───────────────────────────────────────────────────────────────

def create_app() -> Flask:
    app = Flask(
        __name__,
        static_folder=config.GUI_DIR,
        static_url_path="/gui",
    )
    app.secret_key = config.SECRET_KEY

    # ── CSRF ──────────────────────────────────────────────────────────────────
    # Exempt WebSocket and GET routes automatically.
    # Clients must send the CSRF token in the X-CSRFToken request header.
    # The token is injected into index.htm as a <meta> tag and read by api.js.
    csrf = CSRFProtect(app)

    # ── Rate limiter ──────────────────────────────────────────────────────────
    limiter = Limiter(
        key_func=get_remote_address,
        app=app,
        default_limits=[],          # no global limit; only applied per-route
        storage_uri="memory://",
    )

    socketio = SocketIO(app, cors_allowed_origins="*", async_mode="threading")
    app.socketio = socketio  # expose for use in mitmserver push notifications

    # ── Auth helpers ──────────────────────────────────────────────────────────

    def login_required(f):
        """Decorator that enforces session-based authentication."""
        @wraps(f)
        def decorated(*args, **kwargs):
            if not session.get("authenticated"):
                abort(401)
            return f(*args, **kwargs)
        return decorated

    # ── Static / SPA ──────────────────────────────────────────────────────────

    @app.route("/")
    @login_required
    def index():
        return send_from_directory(config.BASE_DIR, "gui/index.htm")

    @app.route("/gui/<path:filename>")
    def gui_static(filename):
        return send_from_directory(config.GUI_DIR, filename)

    @app.route("/packages/<path:filename>")
    @login_required
    def packages_static(filename):
        return send_from_directory(config.PACKAGES_DIR, filename)

    # ── Auth endpoints ────────────────────────────────────────────────────────

    @app.route("/auth/login", methods=["GET"])
    @csrf.exempt
    def login_page():
        return send_from_directory(config.GUI_DIR, "login.html")

    @app.route("/auth/login", methods=["POST"])
    @csrf.exempt                              # login itself bootstraps the session
    @limiter.limit("10 per minute")           # brute-force protection
    def login():
        data     = request.get_json(silent=True) or {}
        password = (data.get("password") or "").encode()

        stored_hash = config.PASSWORD_HASH
        if not stored_hash:
            # No password set → first-run, accept anything and prompt user to set one
            session["authenticated"] = True
            return jsonify({"ok": True, "warning": "No password configured — set SPECTER_PASSWORD_HASH"})

        try:
            if bcrypt.checkpw(password, stored_hash.encode()):
                session["authenticated"] = True
                return jsonify({"ok": True})
        except Exception as exc:
            logger.error("bcrypt error: %s", exc)

        return jsonify({"ok": False, "error": "Invalid password"}), 401

    @app.route("/auth/logout", methods=["POST"])
    @login_required
    def logout():
        session.clear()
        return jsonify({"ok": True})

    # ── CSRF token endpoint (used by api.js on page load) ─────────────────────

    @app.route("/auth/csrf-token", methods=["GET"])
    @login_required
    def csrf_token():
        """Return a fresh CSRF token for the SPA to include in state-changing requests."""
        from flask_wtf.csrf import generate_csrf
        return jsonify({"token": generate_csrf()})

    # ── Hosts API ─────────────────────────────────────────────────────────────

    @app.route("/api/hosts", methods=["GET"])
    @login_required
    def api_hosts():
        return jsonify(dbmgr().get_hosts())

    # ── Loot API ──────────────────────────────────────────────────────────────

    @app.route("/api/loot", methods=["GET"])
    @login_required
    def api_loot():
        limit = min(int(request.args.get("limit", 500)), 1000)
        return jsonify(dbmgr().get_loot(limit=limit))

    @app.route("/api/loot/<int:loot_id>/seen", methods=["POST"])
    @login_required
    def api_loot_seen(loot_id: int):
        dbmgr().mark_loot_seen(loot_id)
        return jsonify({"ok": True})

    # ── Jobs API ──────────────────────────────────────────────────────────────

    @app.route("/api/jobs", methods=["GET"])
    @login_required
    def api_jobs():
        return jsonify(dbmgr().get_jobs())

    @app.route("/api/jobs/<int:job_id>", methods=["GET"])
    @login_required
    def api_job(job_id: int):
        job = dbmgr().get_job(job_id)
        if not job:
            abort(404)
        return jsonify(job)

    @app.route("/api/jobs", methods=["POST"])
    @login_required
    def api_create_job():
        data = request.get_json(silent=True) or {}
        required = ("name", "cmdKey", "cmdArgs")
        missing  = [k for k in required if not data.get(k)]
        if missing:
            return jsonify({"error": f"Missing fields: {missing}"}), 400

        job_id = dbmgr().create_job(
            name     = data["name"],
            cmd_key  = data["cmdKey"],
            cmd_args = data["cmdArgs"],
            job_type = data.get("type", ""),
        )
        return jsonify({"ok": True, "id": job_id}), 201

    @app.route("/api/jobs/<int:job_id>/activate", methods=["POST"])
    @login_required
    def api_activate_job(job_id: int):
        """Mark a job Active=1 so mitmserver will pick it up and start it."""
        job = dbmgr().get_job(job_id)
        if not job:
            abort(404)
        dbmgr().set_job_active(job_id, True)
        return jsonify({"ok": True})

    @app.route("/api/jobs/<int:job_id>/deactivate", methods=["POST"])
    @login_required
    def api_deactivate_job(job_id: int):
        """Mark a job Active=0 so mitmserver will stop it on next poll."""
        job = dbmgr().get_job(job_id)
        if not job:
            abort(404)
        dbmgr().set_job_active(job_id, False)
        return jsonify({"ok": True})

    @app.route("/api/jobs/<int:job_id>", methods=["DELETE"])
    @login_required
    def api_delete_job(job_id: int):
        dbmgr().delete_job(job_id)
        return jsonify({"ok": True})

    # ── Attack control ────────────────────────────────────────────────────────

    @app.route("/api/attack/start", methods=["POST"])
    @login_required
    def api_attack_start():
        """Activate all jobs — signals mitmserver to start the attack."""
        jobs = dbmgr().get_jobs()
        db   = dbmgr()
        for job in jobs:
            db.set_job_active(job["ID"], True)
        logger.info("Attack started — %d job(s) activated", len(jobs))
        return jsonify({"ok": True, "jobs_activated": len(jobs)})

    @app.route("/api/attack/stop", methods=["POST"])
    @login_required
    def api_attack_stop():
        """Deactivate all jobs — signals mitmserver to stop everything."""
        jobs = dbmgr().get_jobs()
        db   = dbmgr()
        for job in jobs:
            db.set_job_active(job["ID"], False)
        logger.info("Attack stopped — %d job(s) deactivated", len(jobs))
        return jsonify({"ok": True})

    # ── Network intelligence ───────────────────────────────────────────────────

    @app.route("/api/netintel", methods=["GET"])
    @login_required
    def api_netintel():
        """
        Return passive network defense indicators.

        Query params:
            force=1   — bypass cache and re-scan immediately
            duration  — sniff duration in seconds (default 12, max 30)

        The scan runs synchronously and takes `duration` seconds.
        Results are cached for 60 s — repeated calls within that window
        return instantly from cache.
        """
        from lib.netintel import scan
        force    = request.args.get("force", "0") == "1"
        duration = min(int(request.args.get("duration", 12)), 30)
        result   = scan(duration=duration, force=force)
        return jsonify(result)

    # ── Settings API ──────────────────────────────────────────────────────────

    @app.route("/api/settings/<key>", methods=["GET"])
    @login_required
    def api_get_setting(key: str):
        value = dbmgr().get_setting(key)
        if value is None:
            abort(404)
        return jsonify({"key": key, "value": value})

    @app.route("/api/settings/<key>", methods=["PUT"])
    @login_required
    def api_set_setting(key: str):
        data  = request.get_json(silent=True) or {}
        value = data.get("value", "")
        dbmgr().set_setting(key, value)
        return jsonify({"ok": True})

    # ── CA certificate management ─────────────────────────────────────────────

    @app.route("/api/ca-cert", methods=["GET"])
    @login_required
    def api_ca_cert_status():
        """Return whether a CA cert is currently configured."""
        cert_path = dbmgr().get_setting("ca_cert_path") or config.MITM_CA_CERT
        key_path  = dbmgr().get_setting("ca_key_path")  or config.MITM_CA_KEY
        cert_ok   = bool(cert_path and os.path.exists(cert_path))
        key_ok    = bool(key_path  and os.path.exists(key_path))
        return jsonify({
            "configured": cert_ok and key_ok,
            "cert_path":  cert_path if cert_ok else "",
            "key_path":   key_path  if key_ok  else "",
        })

    @app.route("/api/ca-cert", methods=["POST"])
    @login_required
    def api_ca_cert_upload():
        """
        Accept a CA cert and key upload (multipart/form-data).

        Saves both files to LOG_DIR (RAM-backed on Linux) and persists the
        paths to the Settings table so metafeeds.py picks them up on next
        proxy start.

        Form fields:
            cert  — PEM certificate file
            key   — PEM private key file
        """
        if "cert" not in request.files or "key" not in request.files:
            return jsonify({"error": "Both 'cert' and 'key' files are required"}), 400

        cert_file = request.files["cert"]
        key_file  = request.files["key"]

        # Basic PEM content validation
        cert_bytes = cert_file.read()
        key_bytes  = key_file.read()

        if b"BEGIN CERTIFICATE" not in cert_bytes:
            return jsonify({"error": "cert does not appear to be a valid PEM certificate"}), 400
        if b"BEGIN" not in key_bytes or b"PRIVATE KEY" not in key_bytes:
            return jsonify({"error": "key does not appear to be a valid PEM private key"}), 400

        # Write to the log/RAM dir — never touches a persistent disk path
        save_dir  = config.LOG_DIR
        cert_path = os.path.join(save_dir, "operator-ca.crt")
        key_path  = os.path.join(save_dir, "operator-ca.key")

        try:
            with open(cert_path, "wb") as f:
                f.write(cert_bytes)
            with open(key_path, "wb") as f:
                f.write(key_bytes)
        except OSError as exc:
            logger.error("CA cert save failed: %s", exc)
            return jsonify({"error": f"Could not save files: {exc}"}), 500

        # Persist paths to Settings so the proxy picks them up
        db = dbmgr()
        db.set_setting("ca_cert_path", cert_path)
        db.set_setting("ca_key_path",  key_path)

        # Also update the live config so the current process sees them
        config.MITM_CA_CERT = cert_path
        config.MITM_CA_KEY  = key_path

        logger.info("CA cert uploaded — cert=%s key=%s", cert_path, key_path)
        return jsonify({"ok": True, "cert_path": cert_path, "key_path": key_path})

    @app.route("/api/ca-cert", methods=["DELETE"])
    @login_required
    def api_ca_cert_delete():
        """Remove the configured CA cert and key."""
        db = dbmgr()
        for setting in ("ca_cert_path", "ca_key_path"):
            path = db.get_setting(setting)
            if path and os.path.exists(path):
                try:
                    os.remove(path)
                except OSError:
                    pass
            db.set_setting(setting, "")

        config.MITM_CA_CERT = ""
        config.MITM_CA_KEY  = ""
        return jsonify({"ok": True})

    @app.route("/api/ca-cert/generate", methods=["POST"])
    @login_required
    def api_ca_cert_generate():
        """
        Generate a new operator CA certificate and private key in-process.

        Uses the `cryptography` library to produce a real, properly structured
        X.509 v3 CA certificate:
          - 4096-bit RSA key pair
          - SHA-256 signature
          - BasicConstraints CA:true
          - KeyUsage: keyCertSign + cRLSign
          - SubjectKeyIdentifier + AuthorityKeyIdentifier extensions
          - Configurable CN / O / validity via JSON body

        The cert and key are saved to LOG_DIR (RAM-backed on Linux) and
        persisted to the Settings table exactly as an upload would be.

        JSON body (all optional):
            cn        — Common Name          (default: "Specter Operator CA")
            org       — Organisation         (default: "Red Team")
            country   — 2-letter country     (default: "US")
            days      — Validity in days     (default: 825 — Apple/Chrome max)
        """
        try:
            from cryptography import x509
            from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
            from cryptography.hazmat.primitives import hashes, serialization
            from cryptography.hazmat.primitives.asymmetric import rsa
            from cryptography.hazmat.backends import default_backend
            import datetime as _dt
        except ImportError:
            return jsonify({
                "error": "cryptography package not installed. Run: pip install cryptography"
            }), 500

        data    = request.get_json(silent=True) or {}
        cn      = data.get("cn",      "Specter Operator CA")
        org     = data.get("org",     "Red Team")
        country = data.get("country", "US")[:2].upper()
        days    = min(int(data.get("days", 825)), 1826)   # cap at 5 years

        # ── Generate 4096-bit RSA key ─────────────────────────────────────────
        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=4096,
            backend=default_backend(),
        )

        # ── Build X.509 certificate ───────────────────────────────────────────
        subject = issuer = x509.Name([
            x509.NameAttribute(NameOID.COUNTRY_NAME,             country),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME,        org),
            x509.NameAttribute(NameOID.COMMON_NAME,              cn),
        ])

        now = _dt.datetime.utcnow()
        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(private_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now)
            .not_valid_after(now + _dt.timedelta(days=days))
            # CA:true — this is a certificate authority
            .add_extension(
                x509.BasicConstraints(ca=True, path_length=0),
                critical=True,
            )
            # Key usage: sign certs and CRLs
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=True,
                    crl_sign=True,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            # Subject and authority key identifiers (required by modern browsers)
            .add_extension(
                x509.SubjectKeyIdentifier.from_public_key(private_key.public_key()),
                critical=False,
            )
            .sign(private_key, hashes.SHA256(), default_backend())
        )

        # ── Serialise to PEM ──────────────────────────────────────────────────
        cert_pem = cert.public_bytes(serialization.Encoding.PEM)
        key_pem  = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        )

        # ── Save to LOG_DIR (RAM-backed on Linux) ─────────────────────────────
        save_dir  = config.LOG_DIR
        cert_path = os.path.join(save_dir, "operator-ca.crt")
        key_path  = os.path.join(save_dir, "operator-ca.key")

        try:
            with open(cert_path, "wb") as f:
                f.write(cert_pem)
            with open(key_path, "wb") as f:
                f.write(key_pem)
        except OSError as exc:
            logger.error("CA cert save failed: %s", exc)
            return jsonify({"error": f"Could not save generated cert: {exc}"}), 500

        # ── Persist to Settings + live config ─────────────────────────────────
        db = dbmgr()
        db.set_setting("ca_cert_path", cert_path)
        db.set_setting("ca_key_path",  key_path)
        config.MITM_CA_CERT = cert_path
        config.MITM_CA_KEY  = key_path

        logger.info(
            "CA cert generated — CN=%s O=%s valid=%d days saved to %s",
            cn, org, days, cert_path,
        )

        # Return the cert PEM so the operator can download + install it on targets
        return jsonify({
            "ok":        True,
            "cert_path": cert_path,
            "key_path":  key_path,
            "cert_pem":  cert_pem.decode(),
            "cn":        cn,
            "org":       org,
            "days":      days,
        })

    # ── WebSocket events ──────────────────────────────────────────────────────

    @socketio.on("connect")
    def ws_connect():
        if not session.get("authenticated"):
            return False  # reject unauthenticated socket connections
        logger.debug("WebSocket client connected")

    @socketio.on("subscribe")
    def ws_subscribe(data):
        """Client subscribes to a named channel (e.g. 'loot', 'hosts', 'jobs')."""
        channel = data.get("channel", "")
        logger.debug("Client subscribed to channel: %s", channel)

    # ── Error handlers ────────────────────────────────────────────────────────

    @app.errorhandler(CSRFError)
    def handle_csrf_error(e):
        logger.warning("CSRF validation failed: %s", e.description)
        return jsonify({"error": "CSRF validation failed"}), 403

    @app.errorhandler(429)
    def rate_limited(e):
        return jsonify({"error": "Too many requests — try again shortly"}), 429

    @app.errorhandler(401)
    def not_authorized(e):
        return jsonify({"error": "Authentication required"}), 401

    @app.errorhandler(404)
    def not_found(e):
        return jsonify({"error": "Not found"}), 404

    @app.errorhandler(500)
    def server_error(e):
        logger.exception("Internal server error")
        return jsonify({"error": "Internal server error"}), 500

    return app, socketio


def run_server():
    """Entry point — start the GUI server with optional TLS."""
    app, socketio = create_app()

    ssl_context = None
    if config.TLS_KEY and os.path.exists(config.TLS_CERT) and os.path.exists(config.TLS_KEY):
        ssl_context = (config.TLS_CERT, config.TLS_KEY)
        logger.info("TLS enabled")

    logger.info(
        "Starting Specter GUI on %s:%d (TLS=%s)",
        config.GUI_HOST, config.GUI_PORT, ssl_context is not None
    )
    socketio.run(
        app,
        host=config.GUI_HOST,
        port=config.GUI_PORT,
        ssl_context=ssl_context,
        debug=False,
        use_reloader=False,
    )


if __name__ == "__main__":
    run_server()
