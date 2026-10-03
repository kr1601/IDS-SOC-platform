"""Evaluation harness - measures detection quality (the graded deliverable).

Generates labeled attack + benign traffic with KNOWN ground truth, runs the real
detection engine over it, and reports detection rate and false-positive rate.

  TUNING set (seed 1): use to adjust thresholds in engine.py
  FINAL set  (seed 2): NOT tuned on - report these numbers (addresses Section 10)

Run:  py eval.py
"""
import random
import sqlite3

import db
import engine


def build_scenario(seed):
    """Return (events, truth). truth maps attacker IP -> label; any IP not in
    truth is benign and must NOT be alerted on."""
    rnd = random.Random(seed)
    now = db.now()
    events, truth = [], {}

    def ip(group, i):
        return f"10.{group}.{rnd.randint(0, 255)}.{i}"

    # MALICIOUS - 10 brute-force sources (many guesses, one account)
    for i in range(10):
        src = ip(1, i)
        truth[src] = "SSH Brute Force"
        for _ in range(8):
            events.append(("auth", (now, src, "root", rnd.choice(["a", "b", "c"]), "failed")))

    # MALICIOUS - 10 spray sources (one password, many accounts)
    for i in range(10):
        src = ip(2, i)
        truth[src] = "Password Spraying"
        for user in ["admin", "root", "ubuntu", "oracle", "test", "git"]:
            events.append(("auth", (now, src, user, "Pw!", "failed")))

    # MALICIOUS - 5 port-scan sources (many ports)
    for i in range(5):
        src = ip(3, i)
        truth[src] = "Port Scan"
        for p in rnd.sample(range(1, 1024), 25):
            events.append(("net", (now, src, "10.0.0.1", p, "TCP", "S")))

    # BENIGN - 30 normal users (a mistyped password or two)
    for i in range(30):
        src = ip(100, i)  # not in truth -> benign
        for _ in range(rnd.randint(1, 2)):
            events.append(("auth", (now, src, "realuser", "oops", "failed")))

    # BENIGN - 20 normal clients (a few ordinary connections)
    for i in range(20):
        src = ip(200, i)
        for _ in range(rnd.randint(1, 5)):
            events.append(("net", (now, src, "10.0.0.1", rnd.choice([80, 443, 53]), "TCP", "S")))

    return events, truth


def evaluate(name, seed):
    # fresh in-memory database so each run is fully isolated (no demo data mixed in)
    conn = sqlite3.connect(":memory:")
    conn.executescript(db.SCHEMA)
    engine._last_fired = {}  # reset the engine's cooldown memory between runs

    events, truth = build_scenario(seed)
    for kind, row in events:
        if kind == "auth":
            conn.execute("INSERT INTO auth_events (ts,src,username,password,result) VALUES (?,?,?,?,?)", row)
        else:
            conn.execute("INSERT INTO net_events (ts,src,dst,dport,proto,flags) VALUES (?,?,?,?,?,?)", row)
    conn.commit()

    engine.run_once(conn)  # run the REAL detection logic

    flagged = {r[0] for r in conn.execute("SELECT DISTINCT src FROM alerts")}
    malicious = set(truth)
    benign = {e[1][1] for e in events} - malicious  # e[1][1] = the src in each row

    detected = malicious & flagged
    false_pos = benign & flagged
    det_rate = len(detected) / len(malicious)
    fp_rate = len(false_pos) / len(benign)

    print(f"\n[{name} SET]  (seed {seed})")
    print(f"  Malicious sources: {len(malicious):3}   Detected:        {len(detected)}")
    print(f"  Benign sources:    {len(benign):3}   False positives: {len(false_pos)}")
    print(f"  Detection rate      : {det_rate * 100:5.1f}%   (target >= 85%)   "
          f"{'PASS' if det_rate >= 0.85 else 'FAIL'}")
    print(f"  False-positive rate : {fp_rate * 100:5.1f}%   (target <= 10%)   "
          f"{'PASS' if fp_rate <= 0.10 else 'FAIL'}")


def main():
    print("=" * 55)
    print("DETECTION EVALUATION")
    print("=" * 55)
    evaluate("TUNING", seed=1)
    evaluate("FINAL", seed=2)
    print()


if __name__ == "__main__":
    main()