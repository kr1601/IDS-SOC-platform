"""CICIDS2017 evaluation: score Snort's offline alerts against the dataset's published ground truth.

How it works
  1. Snort runs our exact live config over one CICIDS2017 day capture (offline, -r file.pcap).
  2. This script reads the resulting alerts and labels each one:
       TRUE POSITIVE   between an attack's attacker(s) and victim(s), inside one of its official windows
       FALSE POSITIVE  anything else (the dataset's benign background traffic)
  3. It reports, per attack: detected yes/no, time to first alert, and minute coverage
     (share of the attack's minutes with at least one alert). Then alert precision and the
     false-positive breakdown by Snort rule.

Why minute coverage instead of "alerts per attack":
  The tuned config rate-limits some rules (event_filter), so raw alert counts measure the rate
  limit, not detection. Coverage measures whether the analyst was told about the attack
  throughout its duration.

Ground truth source: https://www.unb.ca/cic/datasets/ids-2017.html
  Attack times are published in New Brunswick local time (ADT, UTC-3).
  The lab firewall NATs external attackers: inside the capture, inbound attacks appear from
  172.16.0.1 (the firewall's inside address). We include both the NAT address and the real
  public addresses so either form matches.

Run (after the offline Snort run):
  python3 cicids_eval.py /path/to/alert_json.txt --day tuesday
  python3 cicids_eval.py /path/to/output_folder  --day friday      (reads every alert_json* file,
                                                                    covers Snort's 100 MB rollover)
  add --summary for a short demo-friendly version
"""
import argparse
import glob
import ipaddress
import json
import os
import sys
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone

ADT = timezone(timedelta(hours=-3), "ADT")
SLACK = timedelta(minutes=5)   # tolerance around published windows (clock drift, slow tool start/stop)

# ---------------- network map (from the dataset page) ----------------
NAT = {"172.16.0.1", "205.174.165.80"}                 # firewall: inside and outside addresses
KALI = {"205.174.165.73"} | NAT                        # external attacker, as seen before/after NAT
WIN_DDOS = {"205.174.165.69", "205.174.165.70", "205.174.165.71"} | NAT
WEB_SERVER = {"192.168.10.50", "205.174.165.68"}       # Ubuntu 16 web server, private + public
UBUNTU12 = {"192.168.10.51", "205.174.165.66"}         # Heartbleed victim
VISTA = {"192.168.10.8"}
MAC = {"192.168.10.25"}
BOT_VICTIMS = {"192.168.10.15", "192.168.10.9", "192.168.10.14", "192.168.10.5", "192.168.10.8"}
INTERNAL_NET = "192.168.10.0/24"                       # "all other clients" for the Vista portscan


def w(*spans):
    """Windows as ('HH:MM', 'HH:MM') pairs on the attack's day."""
    return list(spans)


# Each attack: name, list of (start, end) windows, attacker set, victim set (a set or a CIDR string)
GROUND_TRUTH = {
    "monday": ("2017-07-03", []),                      # benign only
    "tuesday": ("2017-07-04", [
        ("FTP-Patator (FTP brute force)", w(("09:20", "10:20")), KALI, WEB_SERVER),
        ("SSH-Patator (SSH brute force)", w(("14:00", "15:00")), KALI, WEB_SERVER),
    ]),
    "wednesday": ("2017-07-05", [
        ("DoS slowloris",    w(("09:47", "10:10")), KALI, WEB_SERVER),
        ("DoS Slowhttptest", w(("10:14", "10:35")), KALI, WEB_SERVER),
        ("DoS Hulk",         w(("10:43", "11:00")), KALI, WEB_SERVER),
        ("DoS GoldenEye",    w(("11:10", "11:23")), KALI, WEB_SERVER),
        # the page lists the NAT hop as 172.16.0.11 for this attack; both forms are accepted
        ("Heartbleed (port 444)", w(("15:12", "15:32")), KALI | {"172.16.0.11"}, UBUNTU12),
    ]),
    "thursday": ("2017-07-06", [
        ("Web Attack - Brute Force", w(("09:20", "10:00")), KALI, WEB_SERVER),
        ("Web Attack - XSS",         w(("10:15", "10:35")), KALI, WEB_SERVER),
        ("Web Attack - SQL Injection", w(("10:40", "10:42")), KALI, WEB_SERVER),
        ("Infiltration - Metasploit on Win Vista", w(("14:19", "14:21"), ("14:33", "14:35")), KALI, VISTA),
        ("Infiltration - Cool disk on MAC", w(("14:53", "15:00")), KALI, MAC),
        ("Infiltration - Dropbox download (Vista)", w(("15:04", "15:45")), KALI, VISTA),
        ("Infiltration - Vista portscan of internal clients", w(("15:04", "15:45")), VISTA, INTERNAL_NET),
    ]),
    "friday": ("2017-07-07", [
        ("Botnet ARES", w(("10:02", "11:02")), KALI, BOT_VICTIMS),
        ("PortScan (firewall rules on)", w(
            ("13:55", "13:57"), ("13:58", "14:00"), ("14:01", "14:04"), ("14:05", "14:07"),
            ("14:08", "14:10"), ("14:11", "14:13"), ("14:14", "14:16"), ("14:17", "14:19"),
            ("14:20", "14:21"), ("14:22", "14:24"), ("14:33", "14:33"), ("14:35", "14:35")),
         KALI, WEB_SERVER),
        ("PortScan (firewall rules off, 15 nmap scan types)", w(
            ("14:51", "14:53"), ("14:54", "14:56"), ("14:57", "14:59"), ("15:00", "15:02"),
            ("15:03", "15:05"), ("15:06", "15:07"), ("15:08", "15:10"), ("15:11", "15:12"),
            ("15:13", "15:15"), ("15:16", "15:18"), ("15:19", "15:21"), ("15:22", "15:24"),
            ("15:25", "15:25"), ("15:26", "15:27"), ("15:28", "15:29")),
         KALI, WEB_SERVER),
        ("DDoS LOIT", w(("15:56", "16:16")), WIN_DDOS, WEB_SERVER),
    ]),
}


# ---------------- helpers ----------------
def in_group(ip, group):
    """group is a set of IP strings, or a CIDR string like '192.168.10.0/24'."""
    if isinstance(group, str):
        try:
            return ipaddress.ip_address(ip) in ipaddress.ip_network(group)
        except (TypeError, ValueError):
            return False
    return ip in group


def between(a, attackers, victims):
    """True if the alert is between the attackers and victims, in either direction.
    An address is never its own victim (matters for the internal portscan)."""
    s, d = a.get("src_addr"), a.get("dst_addr")
    if s == d:
        return False
    return ((in_group(s, attackers) and in_group(d, victims)) or
            (in_group(s, victims) and in_group(d, attackers)))


def build_windows(date, spans):
    """('09:20','10:20') -> aware datetimes. A one-minute listing like 14:33-14:33 covers that minute."""
    out = []
    for start, end in spans:
        s = datetime.strptime(f"{date} {start}", "%Y-%m-%d %H:%M").replace(tzinfo=ADT)
        e = datetime.strptime(f"{date} {end}", "%Y-%m-%d %H:%M").replace(tzinfo=ADT)
        if e <= s:
            e = s + timedelta(minutes=1)
        out.append((s, e))
    return out


def window_minutes(windows):
    """Every minute (as a datetime at :00) that falls inside the attack's windows."""
    mins = set()
    for s, e in windows:
        t = s
        while t < e:
            mins.add(t)
            t += timedelta(minutes=1)
    return mins


def alert_files(path):
    if os.path.isdir(path):
        files = sorted(glob.glob(os.path.join(path, "alert_json*")))
        if not files:
            sys.exit(f"No alert_json* files in folder {path}")
        return files
    return [path]


def load_alerts(path):
    alerts, bad = [], 0
    files = alert_files(path)
    for fp in files:
        with open(fp, encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    a = json.loads(line)
                    a["dt"] = datetime.fromtimestamp(float(a["seconds"]), tz=timezone.utc)
                    alerts.append(a)
                except (json.JSONDecodeError, KeyError, ValueError, TypeError):
                    bad += 1
    return alerts, bad, files


def local(dt):
    return dt.astimezone(ADT).strftime("%H:%M:%S")


# ---------------- main ----------------
def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("alerts", help="alert_json.txt file, or the Snort output folder")
    ap.add_argument("--day", choices=list(GROUND_TRUTH), required=True)
    ap.add_argument("--top", type=int, default=15, help="how many false-positive rules to list")
    ap.add_argument("--summary", action="store_true", help="short output: one line per attack + totals")
    args = ap.parse_args()

    alerts, bad, files = load_alerts(args.alerts)
    if not alerts:
        sys.exit(f"No alerts read from {args.alerts}")

    date, spec = GROUND_TRUTH[args.day]
    attacks = [(name, build_windows(date, spans), att, vic) for name, spans, att, vic in spec]

    # ---- label every alert (first matching attack wins) ----
    tp_by_attack = defaultdict(list)
    fp = []
    for a in alerts:
        label = None
        for name, windows, att, vic in attacks:
            if between(a, att, vic) and any(s - SLACK <= a["dt"] <= e + SLACK for s, e in windows):
                label = name
                break
        if label:
            tp_by_attack[label].append(a)
        else:
            fp.append(a)

    first, last = min(a["dt"] for a in alerts), max(a["dt"] for a in alerts)
    hours = (last - first).total_seconds() / 3600

    def per_hour(n):
        return f"{n / hours:.0f} per hour" if hours >= 0.25 else "rate n/a: alerts span under 15 min"
    tp_total = sum(len(v) for v in tp_by_attack.values())

    # ---- per-attack results ----
    results = []
    for name, windows, att, vic in attacks:
        hits = sorted(tp_by_attack.get(name, []), key=lambda a: a["dt"])
        mins = window_minutes(windows)
        covered = {a["dt"].astimezone(ADT).replace(second=0, microsecond=0) for a in hits} & mins
        latency = (hits[0]["dt"] - windows[0][0]).total_seconds() if hits else None
        results.append((name, windows, hits, len(covered), len(mins), latency))
    detected = sum(1 for r in results if r[2])

    # ---- summary output ----
    if args.summary:
        print(f"CICIDS2017 {args.day.title()}: {len(alerts)} alerts")
        for name, windows, hits, cov, total, latency in results:
            if hits:
                print(f"  DETECTED  {name:52} first +{latency:.0f}s, coverage {cov}/{total} min "
                      f"({100 * cov / total:.0f}%)")
            else:
                print(f"  MISSED    {name}")
        if attacks:
            print(f"  Attacks detected: {detected}/{len(attacks)}   "
                  f"precision {100 * tp_total / len(alerts):.1f}%")
        print(f"  False positives: {len(fp)} ({per_hour(len(fp))})")
        return

    # ---- full output ----
    print("=" * 74)
    print(f"CICIDS2017 EVALUATION  ({args.day.title()}, {date})")
    print("=" * 74)
    print(f"Alert files: {len(files)}   alerts read: {len(alerts)}   (unparseable lines skipped: {bad})")
    print(f"Capture span covered by alerts: {local(first)} to {local(last)} ADT  ({hours:.1f} h)")

    if attacks:
        print("\nDETECTION, per attack (ground truth: official CIC attack windows)")
    for name, windows, hits, cov, total, latency in results:
        span = ", ".join(f"{s:%H:%M}-{e:%H:%M}" for s, e in windows)
        if len(windows) > 3:
            span = f"{windows[0][0]:%H:%M}-{windows[-1][1]:%H:%M} ({len(windows)} windows)"
        print(f"\n  {name}   {span} ADT")
        if not hits:
            print("    DETECTED: NO")
            continue
        sids = Counter(f"{a['sid']} {a.get('msg', '')}" for a in hits)
        print(f"    DETECTED: YES")
        print(f"    First alert:     {local(hits[0]['dt'])} ADT  "
              f"({'+' if latency >= 0 else ''}{latency:.0f}s from published start)")
        print(f"    Last alert:      {local(hits[-1]['dt'])} ADT")
        print(f"    Minute coverage: {cov}/{total} minutes ({100 * cov / total:.0f}%) had at least one alert")
        print(f"    Alerts:          {len(hits)}, by rule:")
        for rule, n in sids.most_common(5):
            print(f"      {n:7}  sid {rule}")

    if attacks:
        print(f"\n  Attacks detected: {detected}/{len(attacks)}  ({100 * detected / len(attacks):.0f}%)")

    print("\nFALSE POSITIVES (alerts on benign background traffic)")
    print(f"  False-positive alerts: {len(fp)}   ({per_hour(len(fp))})")
    if attacks:
        print(f"  Alert precision:       {100 * tp_total / len(alerts):.1f}%  "
              f"({tp_total} of {len(alerts)} alerts relate to a real attack)")
    else:
        print("  (benign-only day: every alert is a false positive, precision does not apply)")
    if fp:
        by_rule = Counter((a["sid"], a.get("msg", "")) for a in fp)
        print(f"\n  Top {args.top} false-positive rules (tuning candidates):")
        print(f"  {'alerts':>7}  {'share':>6}  rule")
        for (sid, msg), n in by_rule.most_common(args.top):
            print(f"  {n:7}  {100 * n / len(fp):5.1f}%  sid {sid}  {msg}")
    print()


if __name__ == "__main__":
    main()
