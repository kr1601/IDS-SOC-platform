"""Snort ingest: reads Snort 3's JSON alert log and writes each alert into the database.

Snort (on the live VM) writes one JSON object per line to alert_json.txt. This script
follows that file like `tail -f`, turns each line into:
  - a row in `alerts`      (engine='snort', with the Snort rule ID and the raw JSON)
  - a row in `net_events`  (so the Topology and Investigate views see live traffic)

It remembers how far it has read (a small offset file), so a restart never
re-imports old alerts or skips new ones.

Run continuously (VM):   python snort_ingest.py
One pass then exit:      python snort_ingest.py --once
Local test file:         py snort_ingest.py --file sample_snort_alerts.json --once
"""
import json
import os
import sys
import time

import db

ALERT_FILE = os.environ.get("SNORT_ALERT_FILE", "/var/log/snort/alert_json.txt")
COOLDOWN = 60  # seconds: same Snort rule from the same IP is stored as an alert at most once a minute

# Snort priority -> our severity scale. Priority 1 is Snort's most serious.
SEVERITY = {1: "high", 2: "medium", 3: "low", 4: "low"}


def offset_path(alert_file):
    """Where we remember our read position for this alert file."""
    name = os.path.basename(alert_file) + ".offset"
    return os.path.join(os.path.dirname(db.DB_PATH), name)


def load_offset(alert_file):
    try:
        with open(offset_path(alert_file)) as f:
            return int(f.read().strip() or 0)
    except (FileNotFoundError, ValueError):
        return 0


def save_offset(alert_file, offset):
    with open(offset_path(alert_file), "w") as f:
        f.write(str(offset))


def recently_stored(conn, rule, src, ts):
    """Same idea as the engine's cooldown: skip duplicate alerts within COOLDOWN seconds.
    Compares against the alert's own Snort timestamp, so replaying an old log dedups correctly."""
    row = conn.execute(
        "SELECT MAX(ts) FROM alerts WHERE rule = ? AND src = ?", (rule, src)).fetchone()
    return ts - (row[0] or 0) < COOLDOWN


def ingest_line(conn, line):
    """Turn one Snort JSON line into a net_event and (unless duplicate) an alert.
    Returns True if an alert row was written."""
    try:
        a = json.loads(line)
    except json.JSONDecodeError:
        return False  # skip a corrupted line rather than crash

    ts = float(a.get("seconds") or db.now())
    src, dst = a.get("src_addr"), a.get("dst_addr")
    dport = a.get("dst_port")
    proto = (a.get("proto") or "").upper()
    msg = a.get("msg", "unknown Snort alert")
    sid = a.get("sid")
    severity = SEVERITY.get(a.get("priority"), "low")
    rule = f"Snort: {msg}"

    # Every Snort alert is also network activity: record it for Topology / Investigate.
    conn.execute(
        "INSERT INTO net_events (ts, src, dst, dport, proto, flags, sensor) "
        "VALUES (?, ?, ?, ?, ?, ?, ?)",
        (ts, src, dst, dport, proto, None, db.SENSOR),
    )

    if recently_stored(conn, rule, src, ts):
        return False

    where = f"{src}:{a.get('src_port', '?')} -> {dst}:{dport}"
    description = f"{a.get('class', 'unclassified')} ({proto}) {where}"
    conn.execute(
        "INSERT INTO alerts (ts, rule, severity, src, description, sensor, engine, "
        "dst, dport, sid, raw) VALUES (?, ?, ?, ?, ?, ?, 'snort', ?, ?, ?, ?)",
        (ts, rule, severity, src, description, db.SENSOR, dst, dport, sid, line.strip()),
    )
    print(f"[ALERT] {severity.upper():8} {rule}  src={src}  sid={sid}")
    return True


def read_new_lines(conn, alert_file):
    """Read everything appended since last time. Returns (lines_read, alerts_written)."""
    if not os.path.exists(alert_file):
        print(f"[snort-ingest] WARNING: {alert_file} not found (wrong path, or Snort hasn't written yet)")
        return 0, 0

    offset = load_offset(alert_file)
    size = os.path.getsize(alert_file)
    if size < offset:
        offset = 0  # file was rotated or truncated by Snort: start from the top of the new file

    lines = written = 0
    with open(alert_file, "r", encoding="utf-8", errors="replace") as f:
        f.seek(offset)
        while True:
            line = f.readline()
            if not line or not line.endswith("\n"):
                break  # nothing more, or a half-written line: wait for Snort to finish it
            lines += 1
            if line.strip() and ingest_line(conn, line):
                written += 1
            offset = f.tell()

    conn.commit()
    save_offset(alert_file, offset)
    return lines, written


def main():
    alert_file = ALERT_FILE
    if "--file" in sys.argv:
        alert_file = sys.argv[sys.argv.index("--file") + 1]

    conn = db.connect()
    if "--once" in sys.argv:
        lines, written = read_new_lines(conn, alert_file)
        print(f"[snort-ingest] read {lines} lines, wrote {written} alerts from {alert_file}")
        return

    print(f"[snort-ingest] following {alert_file}, checking every 2s  (Ctrl+C to stop)")
    warned = False
    while True:
        if os.path.exists(alert_file) or not warned:
            warned = not os.path.exists(alert_file)  # warn once, not every 2 seconds
            read_new_lines(conn, alert_file)
        time.sleep(2)


if __name__ == "__main__":
    main()