"""
specter.py — Main entry point for Specter MITM Framework.

Starts the GUI web server. The MITM engine (mitmserver.py) is managed
separately and launched via the GUI's attack start/stop controls.

Usage:
    python3 specter.py [OPTIONS]

Options:
    -p, --port     Port to listen on        (default: 8080, env: SPECTER_PORT)
    -H, --host     Host/IP to bind to       (default: 127.0.0.1, env: SPECTER_HOST)
    --global       Bind on all interfaces   (sets host to 0.0.0.0)
    --tls          Enable HTTPS             (requires cert.pem + key set in config)
    --version      Print version and exit
"""
import argparse
import logging
import sys

# ── Process title masking ─────────────────────────────────────────────────────
try:
    import setproctitle
    setproctitle.setproctitle("systemd-resolved")
except ImportError:
    pass

import config
from lib.GUIServer import run_server

__version__  = "1.0.0"
__authors__  = ["r00t0v3rr1d3", "0sm0s1z"]
__program__  = "Specter"
__welcome__  = f"{__program__} v{__version__} — courtesy of {' & '.join(__authors__)}"


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=__welcome__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version", version=f"{__program__} {__version__}")
    parser.add_argument(
        "-p", "--port",
        type=int,
        default=config.GUI_PORT,
        help=f"Port to listen on (default: {config.GUI_PORT})",
    )
    parser.add_argument(
        "-H", "--host",
        default=config.GUI_HOST,
        help=f"Address to bind to (default: {config.GUI_HOST})",
    )
    parser.add_argument(
        "--global",
        dest="bind_global",
        action="store_true",
        default=False,
        help="Bind on all interfaces (0.0.0.0) — use with caution",
    )
    parser.add_argument(
        "--tls",
        action="store_true",
        default=False,
        help="Enable HTTPS (requires TLS_CERT and TLS_KEY in config)",
    )
    parser.add_argument(
        "--log-level",
        default=config.LOG_LEVEL,
        choices=["DEBUG", "INFO", "WARNING", "ERROR"],
        help="Logging verbosity",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()

    # Apply CLI overrides to config before GUIServer reads them
    if args.bind_global:
        config.GUI_HOST = "0.0.0.0"
        print("⚠  Binding on all interfaces — ensure you are on a trusted network.")
    else:
        config.GUI_HOST = args.host

    config.GUI_PORT  = args.port
    config.LOG_LEVEL = args.log_level

    # Configure root logger
    logging.basicConfig(
        level=getattr(logging, config.LOG_LEVEL, logging.INFO),
        format="%(asctime)s  %(levelname)-8s  %(name)s  %(message)s",
        handlers=[
            logging.FileHandler(config.LOG_FILE),
            logging.StreamHandler(sys.stdout),
        ],
    )
    logger = logging.getLogger(__name__)
    logger.info(__welcome__)
    logger.info("GUI server → http%s://%s:%d/",
                "s" if args.tls else "", config.GUI_HOST, config.GUI_PORT)

    if not config.PASSWORD_HASH:
        logger.warning(
            "No password configured. Set SPECTER_PASSWORD_HASH to a bcrypt hash. "
            "Generate one with: python3 -c \"import bcrypt; "
            "print(bcrypt.hashpw(b'yourpassword', bcrypt.gensalt()).decode())\""
        )

    _DEFAULT_SECRET = "change-me-before-production"
    if config.SECRET_KEY == _DEFAULT_SECRET:
        logger.critical(
            "SPECTER_SECRET is still set to the default value. "
            "This is a security risk — set it to a long random string before running. "
            "Generate one with: python3 -c \"import secrets; print(secrets.token_hex(32))\""
        )
        sys.exit(1)

    run_server()


if __name__ == "__main__":
    main()
