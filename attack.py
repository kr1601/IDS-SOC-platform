"""Attack simulator for the demo. Only ever targets your OWN machine (loopback).

Usage:
  py attack.py bruteforce   # many password guesses against one account
  py attack.py spray        # one password tried across many accounts
  py attack.py scan         # a port scan (writes the network events a sensor would see)
  py attack.py normal       # benign background traffic (context for the topology view)
  py attack.py all          # run everything
"""
import random
import sys
import time

import paramiko

import db

TARGET, PORT = "127.0.0.1", 2222


def try_login(username, password):
    """One SSH login attempt against our honeypot (always fails - that's fine)."""
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        client.connect(TARGET, port=PORT, username=username, password=password,
                       timeout=5, allow_agent=False, look_for_keys=False)
    except Exception:
        pass
    finally:
        client.close()


def bruteforce():
    """Brute force: hammer ONE account with many passwords."""
    print("[attack] brute force - guessing root's password...")
    passwords = ["123456", "password", "admin", "root", "toor",
                 "qwerty", "letmein", "welcome", "1234", "changeme"]
    for pw in passwords:
        try_login("root", pw)
        print(f"  tried  root / {pw}")
        time.sleep(0.2)


def spray():
    """Password spraying: ONE password tried across MANY accounts."""
    print("[attack] password spraying - one password, many users...")
    users = ["admin", "root", "ubuntu", "oracle", "postgres", "test", "git", "deploy"]
    for user in users:
        try_login(user, "Summer2026!")
        print(f"  tried  {user} / Summer2026!")
        time.sleep(0.2)


def scan(attacker_ip="10.0.0.66", target_ip="127.0.0.1"):
    """Port scan: write the network events a packet sensor would have captured."""
    print(f"[attack] port scan - {attacker_ip} probing many ports on {target_ip}...")
    conn = db.connect()
    ports = random.sample(range(1, 1024), 30)  # 30 different ports = clearly a scan
    for p in ports:
        conn.execute(
            "INSERT INTO net_events (ts, src, dst, dport, proto, flags) VALUES (?, ?, ?, ?, ?, ?)",
            (db.now(), attacker_ip, target_ip, p, "TCP", "S"),
        )
    conn.commit()
    print(f"  wrote {len(ports)} probe events across {len(ports)} ports")


def normal():
    """Write benign background traffic so the topology view has context."""
    print("[attack] generating normal background traffic...")
    conn = db.connect()
    clients = [f"192.168.1.{i}" for i in range(10, 20)]
    for c in clients:
        for _ in range(random.randint(2, 5)):
            port = random.choice([80, 443, 53])  # web + DNS - normal stuff
            conn.execute(
                "INSERT INTO net_events (ts, src, dst, dport, proto, flags) VALUES (?, ?, ?, ?, ?, ?)",
                (db.now(), c, "127.0.0.1", port, "TCP", "S"),
            )
    conn.commit()
    print(f"  wrote background traffic from {len(clients)} normal clients")


def main():
    choice = sys.argv[1] if len(sys.argv) > 1 else "all"
    if choice in ("bruteforce", "all"):
        bruteforce()
    if choice in ("spray", "all"):
        spray()
    if choice in ("normal", "all"):
        normal()
    if choice in ("scan", "all"):
        scan()
    print("[attack] done")


if __name__ == "__main__":
    main()