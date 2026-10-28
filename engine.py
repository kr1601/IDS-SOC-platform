"""Detection engine: reads recent events, applies rules, writes alerts.

Three layers:
  - Signature-based: matches against known-bad IPs/subnets, credentials, ports.
  - Behavioral/anomaly: patterns over a time window (brute force, spray, scan).
  - Correlation: escalations built on top of other alerts
      * Correlated Attack:    same IP flagged by Snort AND by this engine within 5 min
      * Coordinated Campaign: 3+ attacking IPs from the same /24 within 1 hour

Severity model (2026-10-28):
  LOW       brute force at threshold, port scan             (background internet noise)
  MEDIUM    high-volume brute force, spraying, known-bad credential
  HIGH      known-bad IP/subnet, correlated attack, coordinated campaign
  CRITICAL  connection to a known backdoor port              (possible active compromise)

Run continuously:   py engine.py
Run one pass:       py engine.py --once
"""
import ipaddress
import os
import sys
import time

import db

# ---- Behavioral thresholds ----
WINDOW = 60              # how many seconds back to look
BRUTE_MIN_FAILS = 5      # failed logins from one IP that count as brute force (LOW)
BRUTE_HIGH_VOLUME = 20   # failed logins in WINDOW that raise brute force to MEDIUM
SPRAY_MIN_USERS = 4      # distinct usernames from one IP that count as spraying
SCAN_MIN_PORTS = 15      # distinct ports from one IP that count as a scan
COOLDOWN = 120           # seconds to suppress a repeat of the same alert

# ---- Correlation thresholds ----
CORR_WINDOW = 300            # Snort and engine alerts for one IP must be within 5 min
CAMPAIGN_WINDOW = 3600       # look back 1 hour for campaign members
CAMPAIGN_MIN_IPS = 3         # attacking IPs in one /24 that count as a campaign
ESCALATION_COOLDOWN = 3600   # raise the same escalation at most once an hour

# ---- Signatures (known-bad indicators) ----
# In production these come from threat-intel feeds; here they're a demo set.
# Entries may be single IPs or CIDR subnets.
BAD_NETS = [ipaddress.ip_network(n, strict=False) for n in (
    "185.220.101.1/32",
    "45.148.10.100/32",
    "10.0.0.66/32",      # our demo scanner
)]
BAD_CREDENTIALS = {("root", "toor"), ("root", "123456"), ("admin", "admin")}  # known weak/botnet creds
BACKDOOR_PORTS = {4444, 31337, 1337, 12345, 5555}  # Metasploit, Back Orifice, NetBus, etc.

# ---- Allowlists ----
# Platform: our own sensor and Azure infrastructure. Never alerted on.
#   172.16.0.4      the VM's private address (its own outbound traffic)
#   168.63.129.16   Azure WireServer (VM agent heartbeats)
#   169.254.169.254 Azure Instance Metadata Service
PLATFORM_IPS = {"172.16.0.4", "168.63.129.16", "169.254.169.254"}

# Test: our own attack simulations. Still alerted on, so tests prove detection works,
# but excluded from correlation/campaign escalations so tests can't fabricate a campaign.
# Override with SOC_TEST_IPS="ip1,ip2" if the home IP changes.
TEST_IPS = {ip.strip() for ip in os.environ.get("SOC_TEST_IPS", "47.37.125.42").split(",") if ip.strip()}


# ---------- helpers ----------
def parse_ip(value):
    try:
        return ipaddress.ip_address(value)
    except (TypeError, ValueError):
        return None


def on_blocklist(src):
    ip = parse_ip(src)
    return ip is not None and any(ip in net for net in BAD_NETS)


def subnet24(src):
    """'45.148.10.157' -> '45.148.10.0/24'. None for IPv6 or anything unparseable."""
    ip = parse_ip(src)
    if ip is None or ip.version != 4:
        return None
    return str(ipaddress.ip_network(f"{ip}/24", strict=False))


def recently_fired(conn, rule, src, cooldown=COOLDOWN):
    """True if this same rule already fired for this source within the cooldown.

    The cooldown lives in the alerts table itself, so it survives engine restarts.
    """
    row = conn.execute(
        "SELECT MAX(ts) FROM alerts WHERE rule = ? AND src = ?", (rule, src)).fetchone()
    last = row[0] or 0
    return db.now() - last < cooldown


def fire(conn, rule, severity, src, description, engine_type=None, cooldown=COOLDOWN):
    """Write an alert, unless the source is our own platform or we just fired this one."""
    if src in PLATFORM_IPS or recently_fired(conn, rule, src, cooldown):
        return
    if engine_type is None:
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
    """Matches against known-bad IPs/subnets, credentials, and ports."""
    since = db.now() - WINDOW

    # Known-bad source IPs or subnets (seen in either auth or network activity)
    ips = conn.execute(
        "SELECT DISTINCT src FROM auth_events WHERE ts > ? "
        "UNION SELECT DISTINCT src FROM net_events WHERE ts > ?", (since, since)).fetchall()
    for (src,) in ips:
        if on_blocklist(src):
            fire(conn, "Signature: Known-Bad IP", "high", src,
                 f"{src} matches the threat-intel blocklist")

    # Known-bad credentials
    creds = conn.execute(
        "SELECT src, username, password FROM auth_events WHERE ts > ?", (since,)).fetchall()
    for src, user, pw in creds:
        if (user, pw) in BAD_CREDENTIALS:
            fire(conn, "Signature: Known Malware Credential", "medium", src,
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
            fire(conn, "Password Spraying", "medium", src,
                 f"{fails} failed logins across {distinct_users} usernames in {WINDOW}s")
        elif fails >= BRUTE_MIN_FAILS:
            severity = "medium" if fails >= BRUTE_HIGH_VOLUME else "low"
            fire(conn, "SSH Brute Force", severity, src,
                 f"{fails} failed logins in {WINDOW}s")


def check_port_scan(conn):
    """Port scanning, from net_events.

    Known limitation on the live sensor: net_events are built from Snort ALERTS,
    not raw packets, so only scans that trip a Snort rule are visible here.
    """
    since = db.now() - WINDOW
    rows = conn.execute(
        "SELECT src, dst, COUNT(DISTINCT dport) FROM net_events "
        "WHERE proto='TCP' AND ts > ? GROUP BY src, dst", (since,)).fetchall()
    for src, dst, nports in rows:
        if nports >= SCAN_MIN_PORTS:
            fire(conn, "Port Scan", "low", src,
                 f"probed {nports} distinct ports on {dst} in {WINDOW}s")


# ---------- CORRELATION (escalations) ----------
def check_correlation(conn):
    """Same IP flagged by Snort (network) AND by this engine (host/behavior) within CORR_WINDOW.

    Two independent detection methods agreeing is much stronger evidence than either alone.
    """
    since = db.now() - 2 * CORR_WINDOW
    rows = conn.execute(
        "SELECT s.src, COUNT(DISTINCT s.id), GROUP_CONCAT(DISTINCT b.rule) "
        "FROM alerts s JOIN alerts b ON b.src = s.src "
        "WHERE s.engine = 'snort' AND b.engine IN ('signature', 'behavioral') "
        "AND s.ts > ? AND b.ts > ? AND ABS(s.ts - b.ts) <= ? "
        "GROUP BY s.src", (since, since, CORR_WINDOW)).fetchall()
    for src, n_snort, engine_rules in rows:
        if src in TEST_IPS:
            continue
        fire(conn, "Correlated Attack", "high", src,
             f"flagged by Snort ({n_snort} alerts) and by the engine ({engine_rules}) "
             f"within {CORR_WINDOW // 60} min",
             engine_type="correlation", cooldown=ESCALATION_COOLDOWN)


def check_campaigns(conn):
    """3+ attacking IPs from the same /24 within CAMPAIGN_WINDOW = a coordinated campaign.

    Attackers rotate through neighbouring addresses so no single IP looks too loud;
    grouping by subnet exposes the operation behind them.
    """
    since = db.now() - CAMPAIGN_WINDOW
    rows = conn.execute(
        "SELECT src, COUNT(*) FROM alerts WHERE ts > ? "
        "AND engine IN ('snort', 'signature', 'behavioral') GROUP BY src", (since,)).fetchall()

    groups = {}
    for src, count in rows:
        if src in TEST_IPS or src in PLATFORM_IPS:
            continue
        net = subnet24(src)
        if net:
            groups.setdefault(net, []).append((src, count))

    for net, members in groups.items():
        if len(members) < CAMPAIGN_MIN_IPS:
            continue
        members.sort(key=lambda m: -m[1])
        listing = ", ".join(f"{ip} ({n})" for ip, n in members[:8])
        more = f" +{len(members) - 8} more" if len(members) > 8 else ""
        fire(conn, "Coordinated Campaign", "high", net,
             f"{len(members)} IPs from {net} attacking within {CAMPAIGN_WINDOW // 60} min: {listing}{more}",
             engine_type="correlation", cooldown=ESCALATION_COOLDOWN)


def run_once(conn):
    check_signatures(conn)    # known-bad first
    check_logins(conn)
    check_port_scan(conn)
    check_correlation(conn)   # escalations run last, on top of the alerts above
    check_campaigns(conn)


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