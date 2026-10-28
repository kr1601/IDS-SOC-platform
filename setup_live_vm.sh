#!/usr/bin/env bash
# =============================================================================
# IDS-SOC-platform — live sensor setup (Ubuntu 22.04 / 24.04 cloud VM)
#
# Safe to re-run on a VM that already has an older version installed: it skips
# the Snort build if Snort exists, pulls the latest code instead of re-cloning,
# and rewrites the service files.
#
# What this does:
#   1. Installs build dependencies
#   2. Builds libdaq + Snort 3 from source (apt only ships Snort 2.9)    [skipped if present]
#   3. Installs Snort 3 community rules + custom honeypot rules
#   4. Configures JSON alert output to /var/log/snort/alert_json.txt
#   5. Clones or updates the repo, installs Python packages, upgrades the database
#   6. Runs five systemd services:
#        snort-live     - Snort 3 network IDS on the public interface
#        honeypot       - fake SSH server (public port 22 is redirected to it)
#        snort-ingest   - copies Snort's JSON alerts into the database
#        soc-engine     - signature + behavioral detection over the database
#        soc-dashboard  - Streamlit dashboard on 127.0.0.1:8501 ONLY (reach it via SSH tunnel)
#   7. Firewall + port 22 -> honeypot redirect (real SSH must be moved FIRST)
#   8. Relabels any rows the old honeypot wrote without a sensor tag as 'live'
#
# Usage (as root, after hardening SSH):
#   sudo bash setup_live_vm.sh
#   sudo SKIP_PULL=1 bash setup_live_vm.sh    # if you copied the code over with scp instead of git
# =============================================================================
set -euo pipefail

# ---------------- EDIT THESE ----------------
REPO_URL="https://github.com/kr1601/IDS-SOC-platform.git"   # private: use a PAT or deploy key
HONEYPOT_PORT=2222        # port honeypot.py listens on (check honeypot.py)
REAL_SSH_PORT=50022       # port your real sshd was moved to
DASHBOARD_PORT=8501       # dashboard listens on localhost only; never opened in the firewall
DISPLAY_TZ="America/Chicago"   # time zone the dashboard shows times in (the VM itself runs on UTC)
REDIRECT_22_TO_HONEYPOT=true
# --------------------------------------------

APP_DIR=/opt/ids-soc-platform
LOG_DIR=/var/log/snort
RULES_DIR=/usr/local/etc/rules
BUILD_DIR=/tmp/snort-build
IFACE=$(ip route | awk '/default/ {print $5; exit}')
PY=$APP_DIR/.venv/bin/python

[[ $EUID -eq 0 ]] || { echo "Run as root: sudo bash $0"; exit 1; }

# Safety check: refuse to continue if sshd still listens on 22 and we plan to redirect it
if $REDIRECT_22_TO_HONEYPOT && ss -tlnp | grep -E ':22\s' | grep -q sshd; then
  echo "ERROR: real sshd is still on port 22. Move it to $REAL_SSH_PORT first, or you will lock yourself out."
  exit 1
fi

echo "[1/8] Installing dependencies..."
apt-get update -y
DEBIAN_FRONTEND=noninteractive apt-get install -y \
  build-essential cmake pkg-config git autoconf automake libtool flex bison \
  libpcap-dev libpcre2-dev libdumbnet-dev zlib1g-dev libluajit-5.1-dev \
  libssl-dev libhwloc-dev liblzma-dev uuid-dev libunwind-dev \
  python3 python3-venv python3-pip ufw jq curl sqlite3

if [[ -x /usr/local/bin/snort ]]; then
  echo "[2-3/8] Snort already built, skipping build"
else
echo "[2/8] Building libdaq..."
rm -rf "$BUILD_DIR" && mkdir -p "$BUILD_DIR" && cd "$BUILD_DIR"
git clone --depth 1 https://github.com/snort3/libdaq.git
cd libdaq && ./bootstrap && ./configure && make -j"$(nproc)" && make install && ldconfig
cd "$BUILD_DIR"

echo "[3/8] Building Snort 3 (10-30 min on a small VM)..."
git clone --depth 1 https://github.com/snort3/snort3.git
cd snort3 && ./configure_cmake.sh --prefix=/usr/local
cd build && make -j"$(nproc)" && make install && ldconfig
/usr/local/bin/snort -V
fi

echo "[4/8] Installing rules..."
mkdir -p "$RULES_DIR" "$LOG_DIR" "$BUILD_DIR"
cd "$BUILD_DIR"
curl -fsSL -o community.tar.gz https://www.snort.org/downloads/community/snort3-community-rules.tar.gz
tar -xzf community.tar.gz
cp snort3-community-rules/snort3-community.rules "$RULES_DIR/"

cat > "$RULES_DIR/local.rules" <<EOF
# ---- IDS-SOC-platform custom rules (sid 1000001+) ----
# Brute force: >5 new connections to honeypot in 60s from one source
alert tcp any any -> \$HOME_NET $HONEYPOT_PORT (msg:"SOCLAB Honeypot brute force - rapid connections"; flow:to_server; flags:S; detection_filter:track by_src, count 5, seconds 60; classtype:attempted-admin; sid:1000001; rev:1;)
alert tcp any any -> \$HOME_NET 22 (msg:"SOCLAB SSH brute force - rapid connections"; flow:to_server; flags:S; detection_filter:track by_src, count 5, seconds 60; classtype:attempted-admin; sid:1000002; rev:1;)
# Telnet / IoT botnet probing
alert tcp any any -> \$HOME_NET 23 (msg:"SOCLAB Telnet probe"; flow:to_server; flags:S; classtype:attempted-recon; sid:1000003; rev:1;)
# Common web exploitation attempts
alert http any any -> \$HOME_NET any (msg:"SOCLAB Path traversal attempt"; http_uri; content:"../"; classtype:web-application-attack; sid:1000004; rev:1;)
alert http any any -> \$HOME_NET any (msg:"SOCLAB .env file probe"; http_uri; content:"/.env",nocase; classtype:attempted-recon; sid:1000005; rev:1;)
alert http any any -> \$HOME_NET any (msg:"SOCLAB SQL injection UNION SELECT"; http_uri; content:"union",nocase; content:"select",nocase,distance 0; classtype:web-application-attack; sid:1000006; rev:1;)
alert http any any -> \$HOME_NET any (msg:"SOCLAB Shellshock attempt"; http_header; content:"() {"; classtype:attempted-admin; sid:1000007; rev:1;)
# Scanner user agents
alert http any any -> \$HOME_NET any (msg:"SOCLAB Scanner UA (zgrab/masscan/nmap)"; http_header; pcre:"/User-Agent:[^\r\n]*(zgrab|masscan|nmap)/i"; classtype:attempted-recon; sid:1000008; rev:1;)
EOF

# Lua override: rules, port scan detection, JSON alerts to file
cat > /usr/local/etc/snort/soc_live.lua <<EOF
dofile('/usr/local/etc/snort/snort.lua')

HOME_NET = 'any'
ips = {
  variables = default_variables,
  include = '$RULES_DIR/local.rules',
  rules = [[ include $RULES_DIR/snort3-community.rules ]],
}
port_scan = default_low_port_scan
-- Tuning: sid 1325 "ssh CRC32 overflow filler" fires on normal SSH traffic (our own
-- management SSH and dashboard tunnel). Confirmed false positive, so it is suppressed.
suppress = {
  { gid = 1, sid = 1325 },
}
alert_json = {
  file = true,
  limit = 100,   -- MB before rollover
  fields = 'timestamp seconds proto src_addr src_port dst_addr dst_port service rule gid sid rev priority class action msg',
}
EOF

/usr/local/bin/snort -c /usr/local/etc/snort/soc_live.lua -T

echo "[5/8] Deploying app to $APP_DIR..."
id -u socsvc &>/dev/null || useradd -r -s /usr/sbin/nologin socsvc
git config --global --add safe.directory "$APP_DIR"   # repo is owned by socsvc; let root run git in it
if [[ "${SKIP_PULL:-0}" == "1" ]]; then
  echo "  SKIP_PULL=1 - using the files already in $APP_DIR (copied over manually)"
elif [[ -d "$APP_DIR/.git" ]]; then
  echo "  Existing install found - pulling latest code"
  git -C "$APP_DIR" pull --ff-only || {
    echo "ERROR: git pull failed. Check that you pushed from your laptop, and that the VM's"
    echo "       GitHub credential (PAT or deploy key) still works. Or copy the files over with scp"
    echo "       and re-run with:  sudo SKIP_PULL=1 bash setup_live_vm.sh"
    exit 1
  }
else
  git clone "$REPO_URL" "$APP_DIR"
fi
cd "$APP_DIR"
[[ -x $PY ]] || python3 -m venv .venv
.venv/bin/pip install --upgrade pip
[[ -f requirements.txt ]] && .venv/bin/pip install -r requirements.txt
mkdir -p data
chown -R socsvc:socsvc "$APP_DIR"
chown -R socsvc:socsvc "$LOG_DIR"

# Upgrade the database schema (adds sensor/engine/status columns, indexes, WAL mode)
sudo -u socsvc SOC_SENSOR=live "$PY" db.py

echo "[6/8] Creating services..."
cat > /etc/systemd/system/snort-live.service <<EOF
[Unit]
Description=Snort 3 live sensor ($IFACE)
After=network-online.target

[Service]
ExecStart=/usr/local/bin/snort -c /usr/local/etc/snort/soc_live.lua -i $IFACE -l $LOG_DIR -k none -A alert_json -s 65535
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF

# One template for the four Python services: same user, folder, venv and SOC_SENSOR=live
make_py_service() {   # name, description, command, extra [Unit] After=
  cat > "/etc/systemd/system/$1.service" <<EOF
[Unit]
Description=$2
After=network-online.target $4

[Service]
User=socsvc
WorkingDirectory=$APP_DIR
Environment=SOC_SENSOR=live
Environment=SNORT_ALERT_FILE=$LOG_DIR/alert_json.txt
Environment=PYTHONUNBUFFERED=1
Environment=TZ=$DISPLAY_TZ
ExecStart=$3
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF
}

make_py_service honeypot      "IDS-SOC-platform honeypot (fake SSH)" \
  "$PY honeypot.py" ""
make_py_service snort-ingest  "IDS-SOC-platform Snort JSON -> database" \
  "$PY snort_ingest.py" "snort-live.service"
make_py_service soc-engine    "IDS-SOC-platform detection engine" \
  "$PY engine.py" "honeypot.service"
make_py_service soc-dashboard "IDS-SOC-platform dashboard (localhost only)" \
  "$APP_DIR/.venv/bin/streamlit run dashboard.py --server.address 127.0.0.1 --server.port $DASHBOARD_PORT --server.headless true --browser.gatherUsageStats false" ""

systemctl daemon-reload
systemctl enable snort-live honeypot snort-ingest soc-engine soc-dashboard
# restart (not just start) so services already running pick up the new code
systemctl restart snort-live honeypot snort-ingest soc-engine soc-dashboard

echo "[7/8] Firewall..."
ufw default deny incoming
ufw default allow outgoing
ufw allow "$REAL_SSH_PORT"/tcp comment 'real ssh - restrict to your IP in cloud firewall'
ufw allow 22/tcp comment 'honeypot via redirect'
ufw allow "$HONEYPOT_PORT"/tcp comment 'honeypot'
# The dashboard port is deliberately NOT opened: it is reached only through an SSH tunnel.

# Port 22 -> honeypot redirect, persisted through ufw (ufw conflicts with iptables-persistent)
if $REDIRECT_22_TO_HONEYPOT && ! grep -q 'SOCLAB-REDIRECT' /etc/ufw/before.rules; then
  cp /etc/ufw/before.rules /etc/ufw/before.rules.bak
  {
    echo "# SOCLAB-REDIRECT: public port 22 -> honeypot"
    echo "*nat"
    echo ":PREROUTING ACCEPT [0:0]"
    echo "-A PREROUTING -i $IFACE -p tcp --dport 22 -j REDIRECT --to-port $HONEYPOT_PORT"
    echo "COMMIT"
    echo
    cat /etc/ufw/before.rules.bak
  } > /etc/ufw/before.rules
fi

ufw --force enable
ufw reload
iptables -t nat -L PREROUTING -n | grep -q "redir ports $HONEYPOT_PORT" \
  && echo "  Redirect 22 -> $HONEYPOT_PORT active" \
  || echo "  WARNING: redirect rule not found"

echo "[8/8] Labelling existing data as live..."
# The old honeypot wrote rows before the sensor column existed; the migration tagged them
# 'local' by default. Everything in THIS database came from the VM, so it is all live.
sqlite3 "$APP_DIR/data/nsm.db" "PRAGMA busy_timeout=10000;
  UPDATE auth_events SET sensor='live' WHERE sensor IS NULL OR sensor='local';
  UPDATE net_events  SET sensor='live' WHERE sensor IS NULL OR sensor='local';
  UPDATE alerts      SET sensor='live' WHERE sensor IS NULL OR sensor='local';"
sqlite3 "$APP_DIR/data/nsm.db" "SELECT 'auth_events', sensor, COUNT(*) FROM auth_events GROUP BY sensor
  UNION ALL SELECT 'net_events', sensor, COUNT(*) FROM net_events GROUP BY sensor
  UNION ALL SELECT 'alerts', sensor, COUNT(*) FROM alerts GROUP BY sensor;"

sleep 3
echo
echo "Service status:"
for s in snort-live honeypot snort-ingest soc-engine soc-dashboard; do
  printf "  %-14s %s\n" "$s" "$(systemctl is-active $s)"
done
echo
echo "Done."
echo "  Logs          : journalctl -u <service> -f      (e.g. journalctl -u soc-engine -f)"
echo "  Live alerts   : tail -f $LOG_DIR/alert_json.txt | jq ."
echo "  Dashboard     : from your laptop run"
echo "                    ssh -i <key> -p $REAL_SSH_PORT -N -L 8601:localhost:$DASHBOARD_PORT azureuser@<VM_IP>"
echo "                  then open http://localhost:8601"
echo "  Self-test     : from your laptop, run 'ssh root@<VM_IP>' a few times and watch the dashboard"