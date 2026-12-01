# Makefile — Developer convenience targets for Specter
# Usage: make <target>
#
# Requires: Python 3.10+, pip, Node.js 18+, npm

.PHONY: help install install-py install-js build dev db test lint clean

PYTHON  := python3
PIP     := pip3
NPM     := npm
GUI_DIR := gui

# ── Default target ─────────────────────────────────────────────────────────────

help:
	@echo ""
	@echo "  Specter — available make targets"
	@echo ""
	@echo "  install      Install all Python and JS dependencies"
	@echo "  install-py   Install Python dependencies only"
	@echo "  install-js   Install Node/npm dependencies only"
	@echo "  db           Initialise (or reset) the SQLite database"
	@echo "  build        Build the React bundle (production)"
	@echo "  dev          Build the React bundle in watch mode (development)"
	@echo "  run          Start the Specter GUI server"
	@echo "  mitm         Start the MITM job engine (run separately from GUI)"
	@echo "  test         Run the full pytest test suite"
	@echo "  test-cov     Run tests with coverage report"
	@echo "  lint         Lint Python files with flake8"
	@echo "  clean        Remove build artefacts and cache files"
	@echo ""

# ── Install ────────────────────────────────────────────────────────────────────

install: install-py install-js

install-py:
	$(PIP) install -r requirements.txt

install-js:
	cd $(GUI_DIR) && $(NPM) install

# ── Database ───────────────────────────────────────────────────────────────────

db:
	@echo "Initialising database..."
	$(PYTHON) -c "\
import sqlite3, os; \
schema = open('lib/db_definition.sql').read(); \
db = 'attack.db'; \
os.remove(db) if os.path.exists(db) else None; \
conn = sqlite3.connect(db); \
conn.executescript(schema); \
conn.commit(); conn.close(); \
print('Database ready:', db)"

# ── Build ──────────────────────────────────────────────────────────────────────

build:
	cd $(GUI_DIR) && $(NPM) run build

dev:
	@echo "Starting webpack in watch mode — press Ctrl+C to stop"
	cd $(GUI_DIR) && $(NPM) run dev

# ── Run ────────────────────────────────────────────────────────────────────────

run:
	$(PYTHON) specter.py

mitm:
	$(PYTHON) mitmserver.py

# ── Test ───────────────────────────────────────────────────────────────────────

test:
	$(PYTHON) -m pytest tests/ -v --tb=short

test-cov:
	$(PYTHON) -m pytest tests/ -v --tb=short \
		--cov=lib --cov=mitmserver --cov=config \
		--cov-report=term-missing \
		--cov-report=html:htmlcov

# ── Lint ───────────────────────────────────────────────────────────────────────

lint:
	$(PYTHON) -m flake8 lib/ mitmserver.py specter.py config.py \
		--max-line-length=100 \
		--extend-ignore=E203,W503

# ── Clean ──────────────────────────────────────────────────────────────────────

clean:
	@echo "Cleaning build artefacts..."
	-rm -f  gui/bundle.js gui/bundle.js.map
	-rm -rf gui/node_modules/.cache
	-find . -type d -name __pycache__ -exec rm -rf {} + 2>/dev/null; true
	-find . -name "*.pyc" -delete
	-rm -rf htmlcov .coverage
	@echo "Done."
