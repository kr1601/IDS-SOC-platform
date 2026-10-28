"""A fake SSH server that logs every login attempt and rejects all of them.

This is our source of failed-authentication events. Attackers (or our own
simulator) try to log in; we record who/what they tried, then deny access.
"""
import socket
import threading

import paramiko

import db  # our own db.py from Component 1

# An SSH server must present a host key. We generate one in memory at startup.
HOST_KEY = paramiko.RSAKey.generate(2048)

# One connection shared by all attacker threads; the lock stops two threads writing at once.
DB = db.connect()
DB_LOCK = threading.Lock()


class HoneypotServer(paramiko.ServerInterface):
    """paramiko calls these methods as an SSH client connects and tries to log in."""

    def __init__(self, client_ip):
        self.client_ip = client_ip

    def get_allowed_auths(self, username):
        return "password"  # tell the client we accept password login (the bait)

    def check_auth_password(self, username, password):
        # This fires on every login attempt. Record it, then ALWAYS reject.
        with DB_LOCK:
            DB.execute(
                "INSERT INTO auth_events (ts, src, username, password, result, sensor) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (db.now(), self.client_ip, username, password, "failed", db.SENSOR),
            )
            DB.commit()
        print(f"[honeypot] attempt from {self.client_ip}:  {username} / {password}")
        return paramiko.AUTH_FAILED  # deny — no one ever gets in

    def check_channel_request(self, kind, chanid):
        # Refuse to open a shell/session even if they somehow got past auth.
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED


def handle_client(client_sock, addr):
    """Run the SSH handshake for one incoming connection, in its own thread."""
    transport = paramiko.Transport(client_sock)
    transport.local_version = "SSH-2.0-OpenSSH_8.9"  # look like a normal Linux box
    transport.add_server_key(HOST_KEY)
    try:
        transport.start_server(server=HoneypotServer(addr[0]))
        chan = transport.accept(20)  # wait for the client; it never truly connects
        if chan:
            chan.close()
    except Exception:
        pass  # scanners often disconnect mid-handshake; ignore
    finally:
        transport.close()


def main():
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("0.0.0.0", 2222))   # port 2222 so we don't need admin rights
    sock.listen(100)
    print("[honeypot] listening on port 2222  (Ctrl+C to stop)")
    while True:
        client_sock, addr = sock.accept()
        # Handle each attacker in a separate thread so one can't block others.
        threading.Thread(target=handle_client, args=(client_sock, addr), daemon=True).start()


if __name__ == "__main__":
    main()