"""Shared SQLite storage — the spine every other component reads and writes."""
import os
import sqlite3
import time

# The database lives in a 'data' folder next to this file.
DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "nsm.db")

# SQL that creates our three tables IF they don't already exist.
SCHEMA = """
CREATE TABLE IF NOT EXISTS auth_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,          -- when it happened (Unix timestamp)
    src TEXT,                  -- attacker's IP address
    username TEXT,             -- username they tried
    password TEXT,             -- password they tried
    result TEXT                -- 'failed' (the honeypot always fails them)
);

CREATE TABLE IF NOT EXISTS net_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    src TEXT, dst TEXT,        -- source and destination IPs
    dport INTEGER,             -- destination port (what they're probing)
    proto TEXT,                -- protocol, e.g. TCP
    flags TEXT                 -- TCP flags, e.g. 'S' for a SYN
);

CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    rule TEXT,                 -- which detection fired
    severity TEXT,             -- low / medium / high / critical
    src TEXT,                  -- the suspicious IP
    description TEXT           -- human-readable explanation
);
"""


def connect():
    """Open the database (creating the file + tables on first run) and return it."""
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)  # make the 'data' folder
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.executescript(SCHEMA)  # ensure tables exist
    return conn


def now():
    """Current time as a number, so every component timestamps events the same way."""
    return time.time()


# Running this file directly initializes the database and confirms it worked.
if __name__ == "__main__":
    c = connect()
    tables = c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
    print("Database ready at:", DB_PATH)
    print("Tables created:", [t[0] for t in tables])