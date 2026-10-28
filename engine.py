"""Detection engine: reads recent events, applies rules, writes alerts.

Two detection styles:
  - Signature-based: exact matches against known-bad IPs, credentials, ports.
  - Behavioral/anomaly: patterns over a time window (brute force, spray, scan).

Run continuously:   py engine.py
Run one pass:       py engine.py --once
"""
import sys
import time

import db

# ---- Behavioral thresholds ----
WINDOW = 60             # how many seconds back to look
BRUTE_MIN_FAILS = 5     # failed logins from one IP that counts as brute force
SPRAY_MIN_USERS = 4     # distinct usernames from one IP that counts as spraying
SCAN_MIN_PORTS = 15     # distinct ports from one IP that counts as a scan
COOLDOWN = 120          # seconds to suppress a repeat of the same alert

# ---- Signatures (known-bad indicators) ----
# In production these come from threat-intel feeds; here they're a demo set.
BAD_IPS = {"185.220.101.1", "45.148.10.100", "10.0.0.66"}   # last one = our demo scanner
BAD_CREDENTIALS = {("root", "toor"), ("root", "123456"), ("admin", "admin")}  # known weak/botnet creds
BACKDOOR_PORTS = {4444, 31337, 1337, 12345, 5555}           # Metasploit, Back Orifice, NetBus, etc.

def recently_fired(conn, rule, src):
    """True if this same rule already fired for this IP within COOLDOWN seconds.

    The cooldown lives in the alerts table itself, so it survives engine restarts.
    """
    row = conn.execute(
        "SELECT MAX(ts) FROM alerts WHERE rule = ? AND src = ?", (rule, src)).fetchone()
    last = row[0] or 0
    return db.now() - last < COOLDOWN


def fire(conn, rule, severity, src, description):
    """Write an alert — unless we just fired this same one (cooldown)."""
    if recently_fired(conn, rule, src):
        return
    engine_type = "signature" if rule.startswith("Signature") else "behavioral"
    conn.execute(
        "INSERT INTO alerts (ts, rule, severity, src, description, sensor, engine) "
        "VALUES (?, ?, ?, ?, ?, ?, ?)",
        (db.now(), rule, severity, src, description, db.SENSOR, engine_type),
    )
    conn.commit()
    print(f"[ALERT] {severity.upper():8} {rule}  src={src}  {description}")


# ---------- SIGNATURE-BASED detection ----------
def check_signatures(conn):
    """Exact matches against known-bad IPs, credentials, and ports."""
    since = db.now() - WINDOW

    # Known-bad source IPs (seen in either auth or network activity)
    ips = conn.execute(
        "SELECT DISTINCT src FROM auth_events WHERE ts > ? "
        "UNION SELECT DISTINCT src FROM net_events WHERE ts > ?", (since, since)).fetchall()
    for (src,) in ips:
        if src in BAD_IPS:
            fire(conn, "Signature: Known-Bad IP", "high", src,
                 f"{src} appears on the threat-intel blocklist")

    # Known-bad credentials
    creds = conn.execute(
        "SELECT src, username, password FROM auth_events WHERE ts > ?", (since,)).fetchall()
    for src, user, pw in creds:
        if (user, pw) in BAD_CREDENTIALS:
            fire(conn, "Signature: Known Malware Credential", "high", src,
                 f"used known-bad credential {user}/{pw}")

    # Connections to known backdoor ports
    ports = conn.execute(
        "SELECT DISTINCT src, dport FROM net_events WHERE ts > ?", (since,)).fetchall()
    for src, dport in ports:
        if dport in BACKDOOR_PORTS:
            fire(conn, "Signature: Backdoor Port", "critical", src,
                 f"connection to known backdoor port {dport}")


# ---------- BEHAVIORAL detection ----------
def check_logins(conn):
    """Brute force and password spraying, from the honeypot's auth_events."""
    since = db.now() - WINDOW
    rows = conn.execute(
        "SELECT src, COUNT(*), COUNT(DISTINCT username) "
        "FROM auth_events WHERE result='failed' AND ts > ? GROUP BY src", (since,)).fetchall()
    for src, fails, distinct_users in rows:
        if distinct_users >= SPRAY_MIN_USERS:
            fire(conn, "Password Spraying", "high", src,
                 f"{fails} failed logins across {distinct_users} usernames in {WINDOW}s")
        elif fails >= BRUTE_MIN_FAILS:
            fire(conn, "SSH Brute Force", "high", src,
                 f"{fails} failed logins in {WINDOW}s")


def check_port_scan(conn):
    """Port scanning, from the packet sensor's net_events."""
    since = db.now() - WINDOW
    rows = conn.execute(
        "SELECT src, dst, COUNT(DISTINCT dport) FROM net_events "
        "WHERE proto='TCP' AND ts > ? GROUP BY src, dst", (since,)).fetchall()
    for src, dst, nports in rows:
        if nports >= SCAN_MIN_PORTS:
            fire(conn, "Port Scan", "medium", src,
                 f"probed {nports} distinct ports on {dst} in {WINDOW}s")


def run_once(conn):
    check_signatures(conn)   # known-bad first
    check_logins(conn)
    check_port_scan(conn)


def main():
    conn = db.connect()
    if "--once" in sys.argv:
        run_once(conn)
        print("[engine] one detection pass complete")
        return
    print("[engine] watching, one pass every 5s  (Ctrl+C to stop)")
    while True:
        run_once(conn)
        time.sleep(5)


if __name__ == "__main__":
    main()