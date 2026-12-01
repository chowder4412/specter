-- Specter database schema
-- All tables use INTEGER PRIMARY KEY AUTOINCREMENT for consistency

-- Settings: key-value store for runtime configuration
CREATE TABLE IF NOT EXISTS Settings (
    ID      INTEGER PRIMARY KEY AUTOINCREMENT,
    Key     VARCHAR(100) NOT NULL UNIQUE,
    Value   TEXT
);

-- Hosts: devices seen on the network
CREATE TABLE IF NOT EXISTS Hosts (
    ID          INTEGER PRIMARY KEY AUTOINCREMENT,
    Host        VARCHAR(100) NOT NULL UNIQUE,
    OS          VARCHAR(100),
    LastActive  VARCHAR(100)
);

-- Loot: captured credentials and other interesting data
CREATE TABLE IF NOT EXISTS Loot (
    ID          INTEGER PRIMARY KEY AUTOINCREMENT,
    HID         INTEGER,
    Details     TEXT,
    Datetime    VARCHAR(100),
    New         INTEGER NOT NULL DEFAULT 1,
    FOREIGN KEY (HID) REFERENCES Hosts(ID) ON DELETE SET NULL
);

-- Jobs: attack jobs managed by mitmserver.py
-- CmdKey  = key into the JOB_DISPATCH table (replaces the old exec'd CmdString)
-- CmdArgs = comma-delimited argument string passed to the handler
CREATE TABLE IF NOT EXISTS Jobs (
    ID      INTEGER PRIMARY KEY AUTOINCREMENT,
    Name    VARCHAR(100) NOT NULL,
    Active  INTEGER NOT NULL DEFAULT 0,
    Enabled INTEGER NOT NULL DEFAULT 0,
    CmdKey  VARCHAR(100),
    CmdArgs VARCHAR(255),
    Type    VARCHAR(100),
    PID     INTEGER
);

-- Interactions: command/response pairs between the server and hosts
CREATE TABLE IF NOT EXISTS Interactions (
    ID          INTEGER PRIMARY KEY AUTOINCREMENT,
    HostID      INTEGER NOT NULL,
    ChannelID   INTEGER NOT NULL DEFAULT 0,
    Command     TEXT,
    Response    TEXT,
    Status      INTEGER NOT NULL DEFAULT 0,
    FOREIGN KEY (HostID) REFERENCES Hosts(ID) ON DELETE CASCADE
);

-- ── Seed data ────────────────────────────────────────────────────────────────

INSERT OR IGNORE INTO Hosts (Host, OS, LastActive) VALUES
    ('172.16.15.36',  'Windows', '15s'),
    ('172.16.15.245', 'Linux',   '52s'),
    ('172.16.15.23',  'Windows', '2m 15s');

INSERT OR IGNORE INTO Jobs (Name, Active, Enabled, CmdKey, CmdArgs, Type) VALUES
    ('HTTP Proxy',                   1, 0, 'rawPacket.portProxy',     '80,10000',                   'feed'),
    ('SSLStrip',                     1, 0, 'sslstrip.proxy',          '10000',                      'feed'),
    ('HTTP Credential Harvester',    1, 0, 'harvester.httpHarvester', 'packages/sslstrip.log',      'consumer'),
    ('Session Token Harvester',      1, 0, 'harvester.tokenHarvester','10001',                      'consumer'),
    ('Network-wide ARP Cache Poison',1, 0, 'arpPoison.poisonAll',     '10.0.0.1,8',                 'vector');
