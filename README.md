# Specter

A modern, push-button Man-in-the-Middle framework with a live React dashboard.

Walk onto a network, open your browser, click **Start** — credentials roll in.

> ⚠️ **Authorised use only.** This tool is for security professionals validating
> their own networks. Unauthorised use against networks you do not own or have
> explicit permission to test is illegal.

---

## What it does

Specter orchestrates a full MITM attack pipeline from a single web UI:

| Stage | Module | What happens |
|---|---|---|
| **Vector** | `arpmitm.py` | ARP-poisons the subnet or a single host — all traffic flows through you |
| **Feed** | `iptables` / `mitmproxy` | Port-proxies HTTP traffic; strips HTTPS → HTTP |
| **Consumer** | `http_cred_harvester.py` | Parses intercepted POST bodies for credentials |
| **Dashboard** | React SPA | Live host list, loot table, job manager, CSV export |

---

## Platform support

The GUI (Flask server + React dashboard) runs on Windows, macOS, and Linux.

The **attack engine** requires a Linux kernel — it uses `iptables`, raw ARP
packet injection via scapy, and `sysctl` IP forwarding. These do not exist on
Windows or macOS natively.

**Running on Windows or macOS?** See the full setup guide:
👉 [SETUP_WINDOWS_MAC.md](SETUP_WINDOWS_MAC.md)

---

## Requirements

| Dependency | Version |
|---|---|
| Python | 3.10+ |
| Node.js | 18+ |
| Linux | (iptables, scapy, ARP tools required for attack engine) |

---

## Installation

```bash
# 1. Clone
git clone https://github.com/your-org/specter.git
cd specter

# 2. Install Python dependencies
pip install -r requirements.txt

# 3. Install Node dependencies and build the React bundle
make install-js
make build

# 4. Initialise the database
make db
```

---

## Configuration

All settings are read from `config.py` and can be overridden with environment variables:

| Variable | Default | Description |
|---|---|---|
| `SPECTER_HOST` | `127.0.0.1` | Address the GUI server binds to |
| `SPECTER_PORT` | `8080` | Port the GUI server listens on |
| `SPECTER_SECRET` | `change-me-before-production` | Flask session secret key |
| `SPECTER_PASSWORD_HASH` | *(empty — first-run mode)* | bcrypt hash of the UI password |
| `SPECTER_DB` | `attack.db` | Path to the SQLite database file |
| `SPECTER_LOGS` | *(auto — see below)* | Directory for log files |
| `SPECTER_TLS_CERT` | `cert.pem` | TLS certificate path (optional) |
| `SPECTER_TLS_KEY` | *(empty)* | TLS key path — set both to enable HTTPS |
| `SPECTER_CA_CERT` | *(empty)* | Operator CA cert for mitmproxy (stealth proxy) |
| `SPECTER_CA_KEY` | *(empty)* | Operator CA key for mitmproxy (stealth proxy) |

### Log directory — RAM-backed by default

On Linux, Specter writes logs to `/dev/shm/specter` (a RAM-backed tmpfs).
Files there never touch disk and are wiped on reboot, leaving minimal
forensic traces on the operator machine.

Priority order:
1. `SPECTER_LOGS` env var (explicit override)
2. `/dev/shm/specter` — RAM tmpfs on Linux
3. System temp directory (`/tmp/specter`, `%TEMP%\specter`)
4. `logs/` inside the project directory (hard fallback)

### Using a custom CA certificate (no browser warnings)

When you have pre-installed your operator CA on the target device (via
initial access, GPO, MDM, or any other means), mitmproxy can sign
intercepted connections with that CA — victims see no certificate warning.

**Step 1 — Generate your operator CA** (one-time, keep this offline):
```bash
# Generate CA key and self-signed cert
openssl genrsa -out operator-ca.key 4096
openssl req -new -x509 -days 1826 -key operator-ca.key \
    -out operator-ca.crt \
    -subj "/CN=Specter Operator CA/O=RedTeam/C=US"
```

**Step 2 — Install the CA on the target** (during initial access):
```bash
# Linux targets
sudo cp operator-ca.crt /usr/local/share/ca-certificates/
sudo update-ca-certificates

# Windows targets (run as admin)
certutil -addstore -f "ROOT" operator-ca.crt

# macOS targets
sudo security add-trusted-cert -d -r trustRoot \
    -k /Library/Keychains/System.keychain operator-ca.crt
```

**Step 3 — Point Specter at your CA**:
```bash
export SPECTER_CA_CERT=/path/to/operator-ca.crt
export SPECTER_CA_KEY=/path/to/operator-ca.key
python3 specter.py
```

mitmproxy will now sign intercepted TLS sessions with your CA.
Victims with the CA installed see a valid cert — no warning, no alert.

### Setting a password

```bash
python3 -c "import bcrypt; print(bcrypt.hashpw(b'yourpassword', bcrypt.gensalt()).decode())"
# Copy the output and export it:
export SPECTER_PASSWORD_HASH='$2b$12$...'
```

On first run with no password hash set, the UI accepts any password and displays
a warning banner — useful for quick local testing.

---

## Running

### GUI server (always required)

```bash
python3 specter.py
# or
make run
```

Open `http://127.0.0.1:8080` in your browser.

Options:

```
python3 specter.py --help

  -p, --port      Port to listen on        (default: 8080)
  -H, --host      Address to bind to       (default: 127.0.0.1)
  --global        Bind on all interfaces   (sets host to 0.0.0.0)
  --tls           Enable HTTPS
  --log-level     DEBUG | INFO | WARNING | ERROR
```

### MITM job engine (start separately to run jobs)

```bash
python3 mitmserver.py
# or
make mitm
```

The engine polls the database once per second and starts/stops attack jobs
based on the `Active`/`Enabled` flags set by the GUI.

### Development (webpack watch)

```bash
make dev   # rebuilds bundle.js on every file save
```

---

## Architecture

```
specter.py             ← CLI entry point, starts GUI server
├── lib/GUIServer.py   ← Flask app: REST API + WebSocket (Flask-SocketIO)
│   ├── /api/hosts     ← GET  — detected network hosts
│   ├── /api/loot      ← GET  — captured credentials
│   ├── /api/jobs      ← CRUD — attack job management
│   ├── /api/attack/*  ← POST — start / stop all jobs
│   └── /auth/*        ← POST — login / logout
├── lib/dbmgr.py       ← SQLite access layer (all queries parameterised)
└── lib/db_definition.sql  ← Schema: Hosts, Loot, Jobs, Interactions, Settings

mitmserver.py          ← Job engine (runs independently)
├── JOB_DISPATCH       ← Typed dispatch table — no exec()
├── lib/feeds.py       ← rawPacket: iptables port-proxy
├── lib/metafeeds.py   ← sslstrip: HTTPS stripping proxy
├── lib/consumers.py   ← harvester: credential log parser
└── lib/vectors.py     ← arpPoison: ARP cache poisoning

gui/
├── main.js            ← Webpack entry — mounts all React components
├── apps/
│   ├── api.js         ← Typed fetch wrapper (auto-redirects 401 → login)
│   ├── socket.js      ← Socket.IO singleton with subscribe()
│   ├── hosttracker.jsx   ← Live host list (WS push + 5s poll fallback)
│   ├── loottable.jsx     ← Captured credentials table (WS push + 3s poll)
│   ├── lootnotification.jsx  ← New-loot badge
│   ├── jobtracker.jsx    ← Job manager (activate / stop / delete)
│   ├── feedtable.jsx     ← Feed configurator (react-jsonschema-form)
│   └── vectortable.jsx   ← Vector launcher
└── js/ui.js           ← Vanilla JS: tabs, attack start/stop, CSV export
```

---

## Job dispatch

Jobs are rows in the `Jobs` table with a `CmdKey` and `CmdArgs`.  `mitmserver.py`
maps `CmdKey` to a concrete callable — no `exec()` anywhere:

| CmdKey | Handler | Example CmdArgs |
|---|---|---|
| `rawPacket.portProxy` | `rawPacket().portProxy` | `80,10000` |
| `sslstrip.proxy` | `sslstrip().proxy` (runs mitmdump) | `10000` |
| `harvester.httpHarvester` | `harvester().httpHarvester` | `packages/sslstrip.log` |
| `arpPoison.poisonAll` | `arpPoison().poisonAll` | `10.0.0.1,8` |
| `arpPoison.poisonHost` | `arpPoison().poisonHost` | `192.168.1.5,10.0.0.1,8` |
| `arpPoison.rearpNetwork` | `arpPoison().rearpNetwork` | `10.0.0.1` |

To add a new module: add a row to `JOB_DISPATCH` in `mitmserver.py` and
add the corresponding entry to `packages/feeds.json` or `packages/vectors.json`.

---

## Testing

```bash
make test         # run full suite
make test-cov     # run with HTML coverage report → htmlcov/index.html
```

The suite uses an in-memory SQLite database for every test — no shared state,
no cleanup required.  Coverage spans `lib/`, `mitmserver.py`, and `config.py`.

---

## Security notes

- All database queries use parameterised statements — no SQL injection surface.
- The `/dbquery` and `/dbupdate` raw-SQL endpoints from the original codebase
  have been removed and replaced with typed API routes.
- The GUI server binds to `127.0.0.1` by default. Pass `--global` or set
  `SPECTER_HOST=0.0.0.0` only on an isolated test network.
- All API routes require an active session. Unauthenticated requests return 401.
- `exec()` has been removed from `mitmserver.py`; jobs are dispatched via a
  closed, typed dict.
- Set `SPECTER_SECRET` to a long random string in any non-local deployment:
  ```bash
  python3 -c "import secrets; print(secrets.token_hex(32))"
  ```

---

## Make targets

```
make install      Install all Python and JS dependencies
make install-py   Python only
make install-js   Node/npm only
make db           Initialise (or reset) the SQLite database
make build        Build React bundle (production)
make dev          Build React bundle in watch mode
make run          Start the GUI server
make mitm         Start the MITM job engine
make test         Run pytest suite
make test-cov     Run pytest with coverage report
make lint         Lint Python with flake8
make clean        Remove build artefacts and cache files
```

---

## Credits

Original concept: r00t0v3rr1d3 & 0sm0s1z — [Subterfuge Framework](https://github.com/Subterfuge-Framework/Subterfuge)

Reborn as **Specter** — modernised to Python 3, Flask, React 18, and production security standards.
