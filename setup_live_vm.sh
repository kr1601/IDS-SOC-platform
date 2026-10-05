#!/usr/bin/env bash
# =============================================================================
# IDS-SOC-platform — live sensor setup (Ubuntu 22.04 / 24.04 cloud VM)
#
# What this does:
#   1. Installs build dependencies
#   2. Builds libdaq + Snort 3 from source (apt only ships Snort 2.9)
#   3. Installs Snort 3 community rules + custom honeypot rules
#   4. Configures JSON alert output to /var/log/snort/alert_json.txt
#   5. Clones the repo and runs honeypot.py + Snort as systemd services
#   6. Redirects public port 22 -> honeypot port (real SSH must be moved FIRST)
#
# Usage (as root, after hardening SSH — see README_LIVE section in chat):
#   sudo bash setup_live_vm.sh
# =============================================================================
set -euo pipefail

# ---------------- EDIT THESE ----------------
REPO_URL="https://github.com/kr1601/IDS-SOC-platform.git"   # private: use a PAT or deploy key
HONEYPOT_PORT=2222        # port honeypot.py listens on (check honeypot.py)
REAL_SSH_PORT=50022       # port your real sshd was moved to
REDIRECT_22_TO_HONEYPOT=true
# --------------------------------------------

APP_DIR=/opt/ids-soc-platform
LOG_DIR=/var/log/snort
RULES_DIR=/usr/local/etc/rules
BUILD_DIR=/tmp/snort-build
IFACE=$(ip route | awk '/default/ {print $5; exit}')

[[ $EUID -eq 0 ]] || { echo "Run as root: sudo bash $0"; exit 1; }

# Safety check: refuse to continue if sshd still listens on 22 and we plan to redirect it
if $REDIRECT_22_TO_HONEYPOT && ss -tlnp | grep -E ':22\s' | grep -q sshd; then
  echo "ERROR: real sshd is still on port 22. Move it to $REAL_SSH_PORT first, or you will lock yourself out."
  exit 1
fi

echo "[1/7] Installing dependencies..."
apt-get update -y
DEBIAN_FRONTEND=noninteractive apt-get install -y \
  build-essential cmake pkg-config git autoconf automake libtool flex bison \
  libpcap-dev libpcre2-dev libdumbnet-dev zlib1g-dev libluajit-5.1-dev \
  libssl-dev libhwloc-dev liblzma-dev uuid-dev libunwind-dev \
  python3 python3-venv python3-pip ufw jq curl

if [[ -x /usr/local/bin/snort ]]; then
  echo "[2-3/7] Snort already built, skipping build"
else
echo "[2/7] Building libdaq..."
rm -rf "$BUILD_DIR" && mkdir -p "$BUILD_DIR" && cd "$BUILD_DIR"
git clone --depth 1 https://github.com/snort3/libdaq.git
cd libdaq && ./bootstrap && ./configure && make -j"$(nproc)" && make install && ldconfig
cd "$BUILD_DIR"

echo "[3/7] Building Snort 3 (10-30 min on a small VM)..."
git clone --depth 1 https://github.com/snort3/snort3.git
cd snort3 && ./configure_cmake.sh --prefix=/usr/local
cd build && make -j"$(nproc)" && make install && ldconfig
/usr/local/bin/snort -V
fi

echo "[4/7] Installing rules..."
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
alert_json = {
  file = true,
  limit = 100,   -- MB before rollover
  fields = 'timestamp seconds proto src_addr src_port dst_addr dst_port service rule gid sid rev priority class action msg',
}
EOF

/usr/local/bin/snort -c /usr/local/etc/snort/soc_live.lua -T

echo "[5/7] Deploying app to $APP_DIR..."
id -u socsvc &>/dev/null || useradd -r -s /usr/sbin/nologin socsvc
if [[ ! -d "$APP_DIR/.git" ]]; then git clone "$REPO_URL" "$APP_DIR"; fi
cd "$APP_DIR"
python3 -m venv .venv
.venv/bin/pip install --upgrade pip
[[ -f requirements.txt ]] && .venv/bin/pip install -r requirements.txt
mkdir -p data
chown -R socsvc:socsvc "$APP_DIR"
chown -R socsvc:socsvc "$LOG_DIR"

echo "[6/7] Creating services..."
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

cat > /etc/systemd/system/honeypot.service <<EOF
[Unit]
Description=IDS-SOC-platform honeypot
After=network-online.target

[Service]
User=socsvc
WorkingDirectory=$APP_DIR
ExecStart=$APP_DIR/.venv/bin/python honeypot.py
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now snort-live honeypot

echo "[7/7] Firewall..."
ufw default deny incoming
ufw default allow outgoing
ufw allow "$REAL_SSH_PORT"/tcp comment 'real ssh - restrict to your IP in cloud firewall'
ufw allow 22/tcp comment 'honeypot via redirect'
ufw allow "$HONEYPOT_PORT"/tcp comment 'honeypot'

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

echo
echo "Done."
echo "  Snort status : systemctl status snort-live"
echo "  Honeypot     : systemctl status honeypot"
echo "  Live alerts  : tail -f $LOG_DIR/alert_json.txt | jq ."
echo "  Self-test    : from your laptop, run 'ssh root@<VM_IP>' a few times and watch both logs"
