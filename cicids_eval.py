"""CICIDS2017 evaluation: score Snort's offline alerts against the dataset's published ground truth.

How it works
  1. Snort runs our exact live config over a CICIDS2017 day capture (offline, -r file.pcap).
  2. This script reads the resulting alert_json.txt and labels each alert:
       TRUE POSITIVE   the alert is between the attacker and the victim, inside an official attack window
       FALSE POSITIVE  anything else (the dataset's benign background traffic)
  3. It reports, per attack: detected yes/no, time to first alert, and minute coverage
     (share of the attack's minutes with at least one alert). Then alert precision and the
     false-positive breakdown by Snort rule.

Why minute coverage instead of "alerts per attack":
  The tuned config rate-limits sid 1000002 to one alert per source per minute (event_filter),
  so raw alert counts measure the rate limit, not detection. Coverage measures whether the
  analyst was told about the attack throughout its duration.

Ground truth source: https://www.unb.ca/cic/datasets/ids-2017.html
  Attack times are published in New Brunswick local time (ADT, UTC-3).
  The lab firewall NATs the external attacker (205.174.165.73), so inside the capture the attack
  traffic appears from 172.16.0.1 -> 192.168.10.50 (confirmed from our own Snort output).

Run (on the VM, after the offline Snort run):
  python3 cicids_eval.py /srv/cicids/out/alert_json.txt --day tuesday
"""
import argparse
import json
import sys
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone

ADT = timezone(timedelta(hours=-3), "ADT")
SLACK = timedelta(minutes=5)   # tolerance around published windows (clock drift, slow tool start/stop)

ATTACKER = {"172.16.0.1", "205.174.165.73"}            # NAT'd inside the capture, public address
VICTIM = {"192.168.10.50", "205.174.165.68"}           # Ubuntu web server, private and public

GROUND_TRUTH = {
    "monday": [],                                      # benign only
    "tuesday": [
        ("FTP-Patator (FTP brute force)", "2017-07-04 09:20", "2017-07-04 10:20"),
        ("SSH-Patator (SSH brute force)", "2017-07-04 14:00", "2017-07-04 15:00"),
    ],
}


def parse_window(start, end):
    fmt = "%Y-%m-%d %H:%M"
    return (datetime.strptime(start, fmt).replace(tzinfo=ADT),
            datetime.strptime(end, fmt).replace(tzinfo=ADT))


def load_alerts(path):
    alerts, bad = [], 0
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                a = json.loads(line)
                a["dt"] = datetime.fromtimestamp(float(a["seconds"]), tz=timezone.utc)
                alerts.append(a)
            except (json.JSONDecodeError, KeyError, ValueError):
                bad += 1
    return alerts, bad


def attack_pair(a):
    """True if the alert is between the attacker and the victim, in either direction."""
    s, d = a.get("src_addr"), a.get("dst_addr")
    return (s in ATTACKER and d in VICTIM) or (s in VICTIM and d in ATTACKER)


def local(dt):
    return dt.astimezone(ADT).strftime("%H:%M:%S")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("alert_file")
    ap.add_argument("--day", choices=sorted(GROUND_TRUTH), required=True)
    ap.add_argument("--top", type=int, default=15, help="how many false-positive rules to list")
    args = ap.parse_args()

    alerts, bad = load_alerts(args.alert_file)
    if not alerts:
        sys.exit(f"No alerts read from {args.alert_file}")
    attacks = [(name, *parse_window(s, e)) for name, s, e in GROUND_TRUTH[args.day]]

    # ---- label every alert ----
    tp_by_attack = defaultdict(list)
    fp = []
    for a in alerts:
        label = None
        if attack_pair(a):
            for name, start, end in attacks:
                if start - SLACK <= a["dt"] <= end + SLACK:
                    label = name
                    break
        if label:
            tp_by_attack[label].append(a)
        else:
            fp.append(a)

    first, last = min(a["dt"] for a in alerts), max(a["dt"] for a in alerts)
    hours = max((last - first).total_seconds() / 3600, 1e-9)
    tp_total = sum(len(v) for v in tp_by_attack.values())

    print("=" * 70)
    print(f"CICIDS2017 EVALUATION  ({args.day.title()})   alerts file: {args.alert_file}")
    print("=" * 70)
    print(f"Alerts read: {len(alerts)}   (unparseable lines skipped: {bad})")
    print(f"Capture span covered by alerts: {local(first)} to {local(last)} ADT  ({hours:.1f} h)")

    # ---- per-attack detection ----
    print("\nDETECTION, per attack (ground truth: official CIC attack windows)")
    detected = 0
    for name, start, end in attacks:
        hits = sorted(tp_by_attack.get(name, []), key=lambda a: a["dt"])
        total_min = int((end - start).total_seconds() // 60)
        print(f"\n  {name}   window {start:%H:%M}-{end:%H:%M} ADT")
        if not hits:
            print("    DETECTED: NO   (no alert between attacker and victim in the window)")
            near = [a for a in alerts if attack_pair(a)]
            if near:
                print(f"    note: {len(near)} attacker<->victim alerts exist outside this window, "
                      f"first at {local(min(a['dt'] for a in near))} ADT, check the time offset")
            continue
        detected += 1
        latency = (hits[0]["dt"] - start).total_seconds()
        minutes = {int((a["dt"] - start).total_seconds() // 60) for a in hits}
        minutes = {m for m in minutes if 0 <= m < total_min}
        sids = Counter(f"{a['sid']} {a.get('msg', '')}" for a in hits)
        print(f"    DETECTED: YES")
        print(f"    First alert:     {local(hits[0]['dt'])} ADT  "
              f"({'+' if latency >= 0 else ''}{latency:.0f}s from published start)")
        print(f"    Last alert:      {local(hits[-1]['dt'])} ADT")
        print(f"    Minute coverage: {len(minutes)}/{total_min} minutes "
              f"({100 * len(minutes) / total_min:.0f}%) had at least one alert")
        print(f"    Alerts:          {len(hits)}, by rule:")
        for rule, n in sids.most_common(5):
            print(f"      {n:7}  sid {rule}")

    if attacks:
        print(f"\n  Attacks detected: {detected}/{len(attacks)}  "
              f"({100 * detected / len(attacks):.0f}%)")

    # ---- false positives ----
    print("\nFALSE POSITIVES (alerts on benign background traffic)")
    print(f"  False-positive alerts: {len(fp)}   ({len(fp) / hours:.0f} per hour)")
    if alerts:
        print(f"  Alert precision:       {100 * tp_total / len(alerts):.1f}%  "
              f"({tp_total} of {len(alerts)} alerts relate to a real attack)")
    pair_outside = [a for a in fp if attack_pair(a)]
    if pair_outside:
        print(f"  (includes {len(pair_outside)} attacker<->victim alerts outside the attack windows)")
    by_rule = Counter((a["sid"], a.get("msg", "")) for a in fp)
    print(f"\n  Top {args.top} false-positive rules (tuning candidates):")
    print(f"  {'alerts':>7}  {'share':>6}  rule")
    for (sid, msg), n in by_rule.most_common(args.top):
        print(f"  {n:7}  {100 * n / len(fp):5.1f}%  sid {sid}  {msg}")
    print()


if __name__ == "__main__":
    main()
