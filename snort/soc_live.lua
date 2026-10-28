dofile('/usr/local/etc/snort/snort.lua')

HOME_NET = 'any'
ips = {
  variables = default_variables,
  include = '/usr/local/etc/rules/local.rules',
  rules = [[ include /usr/local/etc/rules/snort3-community.rules ]],
}
port_scan = default_low_port_scan

-- ===================== TUNING =====================
-- v1 (2026-10-28 16:35:07 UTC): from 3.5 weeks of live sensor alerts.
-- v2 (2026-10-28, CICIDS2017 Tuesday): from offline replay of the CICIDS2017 Tuesday capture.
--    Tuning set = CICIDS2017 Tuesday. Held-out false-positive test = CICIDS2017 Monday (never tuned on).
--    Live alerts before v1 = live tuning set, after = live evaluation set.

-- Suppress: drop confirmed false positives entirely.
suppress = {
  -- ---- v1: live sensor ----
  -- sid 1325 "ssh CRC32 overflow filler": fires on normal SSH key exchange,
  -- including our own management SSH. Confirmed false positive, suppressed globally.
  { gid = 1, sid = 1325 },

  -- sid 1010 "SERVER-IIS encoding access": 418 alerts, all from the VM to
  -- 168.63.129.16:32526 (Azure WireServer / VM guest agent). Suppressed only
  -- for that destination so 1010 still alerts on any other traffic.
  { gid = 1, sid = 1010, track = 'by_dst', ip = '168.63.129.16' },

  -- sid 648 "x86 NOOP": single alert on 2026-10-04 06:38:40 from 52.252.163.49:80,
  -- which resolves to azure.archive.ubuntu.com. Correlated with unattended-upgrades
  -- downloading packages at 06:38:30-06:38:42. Binary .deb content, not shellcode.
  -- Suppressed only for the Ubuntu Azure mirror.
  { gid = 1, sid = 648, track = 'by_src', ip = '52.252.163.49' },

  -- ---- v2: CICIDS2017 Tuesday replay (20,014 false-positive alerts on benign traffic) ----
  -- sid 254 "DNS SPOOF query response with TTL of 1 min. and no authority": 18,793 alerts,
  -- 93.9% of all false positives. Short DNS TTLs are normal for CDNs and cloud services.
  { gid = 1, sid = 254 },

  -- sid 1917 "UPnP service discover attempt": 382 alerts, workstations sending SSDP
  -- discovery to 239.255.255.250:1900 (multicast). Normal Windows/LAN behaviour.
  { gid = 1, sid = 1917 },

  -- sid 402 / 399 "ICMP destination unreachable (port / host)": 333 + 36 alerts.
  -- Routine network error replies, not attacks.
  { gid = 1, sid = 402 },
  { gid = 1, sid = 399 },
}

-- Event filter: keep noisy true positives but cap how often they log.
event_filter = {
  -- sid 1000002 "SOCLAB SSH brute force": true positive but 98% of all live alerts
  -- (44,741 of 45,516). Limit to 1 alert per source IP per 60 seconds so every
  -- attacker is still detected without flooding the analyst.
  { gid = 1, sid = 1000002, type = 'limit', track = 'by_src', count = 1, seconds = 60 },
}
-- ================================================

alert_json = {
  file = true,
  limit = 100,   -- MB before rollover
  fields = 'timestamp seconds proto src_addr src_port dst_addr dst_port service rule gid sid rev priority class action msg',
}
