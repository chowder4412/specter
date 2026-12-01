"""
lib — Core library package for Specter.

Modules:
    config    — (project root) Central configuration and path management.
    dbmgr     — SQLite database access layer (all queries parameterised).
    GUIServer — Flask web server: REST API + WebSocket push.
    feeds     — Network traffic feed setup (iptables port-proxy rules).
    metafeeds — High-level feed wrappers (mitmproxy launcher).
    consumers — Post-capture processors (HTTP credential harvester).
    vectors   — Attack vector launchers (ARP poisoning).
"""
