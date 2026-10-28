"""Shared SQLite storage — the spine every other component reads and writes."""
import os
import sqlite3
import time

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "nsm.db")

# Which sensor this process is. Set SOC_SENSOR=live on the VM; defaults to local.
SENSOR = os.environ.get("SOC_SENSOR", "local")

SCHEMA = """
CREATE TABLE IF NOT EXISTS auth_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    src TEXT,
    username TEXT,
    password TEXT,
    result TEXT,
    sensor TEXT DEFAULT 'local'      -- local / live / eval
);

CREATE TABLE IF NOT EXISTS net_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    src TEXT, dst TEXT,
    dport INTEGER,
    proto TEXT,
    flags TEXT,
    sensor TEXT DEFAULT 'local'
);

CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    rule TEXT,
    severity TEXT,                   -- low / medium / high / critical
    src TEXT,
    description TEXT,
    sensor TEXT DEFAULT 'local',
    engine TEXT,                     -- signature / behavioral / snort
    dst TEXT,
    dport INTEGER,
    sid INTEGER,                     -- Snort rule ID (snort alerts only)
    status TEXT DEFAULT 'new',       -- new / investigating / closed
    raw TEXT                         -- original Snort JSON line
);

CREATE INDEX IF NOT EXISTS idx_auth_ts    ON auth_events(ts);
CREATE INDEX IF NOT EXISTS idx_auth_src   ON auth_events(src);
CREATE INDEX IF NOT EXISTS idx_net_ts     ON net_events(ts);
CREATE INDEX IF NOT EXISTS idx_net_src    ON net_events(src);
CREATE INDEX IF NOT EXISTS idx_alerts_ts  ON alerts(ts);
CREATE INDEX IF NOT EXISTS idx_alerts_src ON alerts(src);
"""

# Columns added after the first version. Older databases get these via ALTER TABLE.
NEW_COLUMNS = {
    "auth_events": {"sensor": "TEXT DEFAULT 'local'"},
    "net_events":  {"sensor": "TEXT DEFAULT 'local'"},
    "alerts": {
        "sensor": "TEXT DEFAULT 'local'",
        "engine": "TEXT",
        "dst": "TEXT",
        "dport": "INTEGER",
        "sid": "INTEGER",
        "status": "TEXT DEFAULT 'new'",
        "raw": "TEXT",
    },
}


def migrate(conn):
    """Add any missing columns to an existing database without touching its data."""
    for table, cols in NEW_COLUMNS.items():
        existing = {row[1] for row in conn.execute(f"PRAGMA table_info({table})")}
        for col, decl in cols.items():
            if col not in existing:
                conn.execute(f"ALTER TABLE {table} ADD COLUMN {col} {decl}")
    conn.commit()


def connect(path=DB_PATH):
    """Open the database, create/upgrade tables, and return the connection."""
    if path != ":memory:":
        os.makedirs(os.path.dirname(path), exist_ok=True)
    conn = sqlite3.connect(path, check_same_thread=False, timeout=10)
    conn.execute("PRAGMA journal_mode=WAL")     # readers don't block writers
    conn.execute("PRAGMA busy_timeout=10000")   # wait up to 10s instead of 'database is locked'
    migrate_first = conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name='alerts'").fetchone()
    if migrate_first:
        migrate(conn)                           # old DB: add columns before indexes
    conn.executescript(SCHEMA)
    return conn


def now():
    return time.time()


if __name__ == "__main__":
    c = connect()
    print("Database ready at:", DB_PATH)
    for (t,) in c.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"):
        cols = [r[1] for r in c.execute(f"PRAGMA table_info({t})")]
        count = c.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]
        print(f"  {t:12} {count:5} rows  {cols}")