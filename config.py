"""
config.py — Central configuration for Specter.
All paths, ports, and tunable settings live here.
Override via environment variables for deployment flexibility.

Stealth note on logging
-----------------------
On Linux, LOG_DIR defaults to /dev/shm (RAM-backed tmpfs).  Log files written
there never touch disk and are wiped on reboot, leaving a minimal forensic
footprint on the operator machine.  On non-Linux systems (macOS, Windows) the
code falls back to the system temp directory, then to a local `logs/` folder.
"""
import os
import sys
import tempfile

# ── Base paths ────────────────────────────────────────────────────────────────
BASE_DIR     = os.path.dirname(os.path.abspath(__file__))
DB_PATH      = os.environ.get("SPECTER_DB",      os.path.join(BASE_DIR, "attack.db"))
PACKAGES_DIR = os.environ.get("SPECTER_PACKAGES", os.path.join(BASE_DIR, "packages"))
GUI_DIR      = os.environ.get("SPECTER_GUI",      os.path.join(BASE_DIR, "gui"))

# ── Log directory — prefer RAM-backed tmpfs for minimal forensic footprint ────
def _resolve_log_dir() -> str:
    """
    Return the best available log directory in priority order:
      1. SPECTER_LOGS env var (explicit override)
      2. /dev/shm/specter  — RAM-backed tmpfs on Linux (no disk writes)
      3. System temp dir   — OS-managed temp, cleaned on reboot
      4. <BASE_DIR>/logs   — fallback for restricted environments
    """
    if "SPECTER_LOGS" in os.environ:
        return os.environ["SPECTER_LOGS"]

    if sys.platform.startswith("linux") and os.path.isdir("/dev/shm"):
        ram_dir = "/dev/shm/specter"
        try:
            os.makedirs(ram_dir, exist_ok=True)
            # Quick write-test
            test = os.path.join(ram_dir, ".writetest")
            with open(test, "w") as f:
                f.write("ok")
            os.remove(test)
            return ram_dir
        except OSError:
            pass   # /dev/shm exists but isn't writable — fall through

    # System temp (e.g. /tmp on macOS/Linux, %TEMP% on Windows)
    tmp_dir = os.path.join(tempfile.gettempdir(), "specter")
    try:
        os.makedirs(tmp_dir, exist_ok=True)
        return tmp_dir
    except OSError:
        pass

    # Hard fallback
    return os.path.join(BASE_DIR, "logs")


LOG_DIR = _resolve_log_dir()

# ── Server ────────────────────────────────────────────────────────────────────
GUI_HOST     = os.environ.get("SPECTER_HOST",   "127.0.0.1")
GUI_PORT     = int(os.environ.get("SPECTER_PORT", 8080))
SECRET_KEY   = os.environ.get("SPECTER_SECRET", "change-me-before-production")

# ── TLS (optional) ────────────────────────────────────────────────────────────
TLS_CERT     = os.environ.get("SPECTER_TLS_CERT", os.path.join(BASE_DIR, "cert.pem"))
TLS_KEY      = os.environ.get("SPECTER_TLS_KEY",  "")   # set to enable HTTPS

# ── Auth ──────────────────────────────────────────────────────────────────────
# Stored as a bcrypt hash; generate with:
# python3 -c "import bcrypt; print(bcrypt.hashpw(b'yourpassword', bcrypt.gensalt()).decode())"
PASSWORD_HASH = os.environ.get("SPECTER_PASSWORD_HASH", "")

# ── Job engine ────────────────────────────────────────────────────────────────
JOB_POLL_INTERVAL = float(os.environ.get("SPECTER_POLL", 1.0))   # seconds

# ── Logging ───────────────────────────────────────────────────────────────────
LOG_LEVEL    = os.environ.get("SPECTER_LOG_LEVEL", "INFO")
LOG_FILE     = os.path.join(LOG_DIR, "specter.log")

# ── CA certificate for mitmproxy upstream verification (stealth proxy) ────────
# Path to the operator's custom CA cert.  When set, mitmproxy presents certs
# signed by this CA to victims — requires the CA to be pre-installed on the
# target device.  Leave empty to use mitmproxy's built-in self-signed CA.
MITM_CA_CERT = os.environ.get("SPECTER_CA_CERT", "")
MITM_CA_KEY  = os.environ.get("SPECTER_CA_KEY",  "")

# ── Ensure required directories exist ────────────────────────────────────────
os.makedirs(LOG_DIR, exist_ok=True)
