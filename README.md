# Hybrid IDS SOC Platform

**Network Security Monitoring & Threat Detection Platform**
CSCE 5585 Advanced Network Security, University of North Texas, Fall 2026
Instructor: Dr. Ali Zarafshani · Team: Keerthan Racha, Amarnath Pulluru and Naveen Reddy

A working security operations pipeline that watches **two layers** of an internet-facing server, the network (Snort 3) and the host (an SSH honeypot plus a Python behavioral engine), correlates them, and shows the result in a triage dashboard. The same pipeline is evaluated offline against the labeled **CICIDS2017** dataset, so detection and false-alarm rates are measured, not guessed.

---

## Table of contents

1. [Problem](#problem)
2. [Solution](#solution)
3. [Architecture](#architecture)
4. [Repository structure](#repository-structure)
5. [Components](#components)
6. [Data model](#data-model)
7. [Detection design](#detection-design)
8. [Evaluation design](#evaluation-design)
9. [Results](#results)
10. [Deployment](#deployment)
11. [Running locally](#running-locally)
12. [Design decisions](#design-decisions)
13. [Limitations and future work](#limitations-and-future-work)
14. [Project status](#project-status)
15. [References](#references)

---

## Problem

| Problem | What it looked like on our sensor (Oct 3 to Oct 28, before tuning) |
|---|---|
| **Constant attack** | 94,424 SSH login attempts on the honeypot in about 3.5 weeks |
| **Alert fatigue** | 98% of Snort alerts (44,741 of 45,516) came from a single rule |
| **Meaningless severity** | 217 of 222 alerts in one day were rated HIGH |
| **No answer key** | On live traffic there is no way to measure what the IDS missed |

## Solution

A **hybrid IDS**:

- **Network layer:** Snort 3 with the Talos community ruleset plus 8 custom rules
- **Host layer:** a fake SSH server that records every credential attempt, and a Python engine that detects brute force, password spraying and port scans
- **Correlation layer:** escalates when two independent engines flag the same IP, or when 3+ IPs from one /24 attack within an hour (a coordinated campaign)
- **Measured:** replayed CICIDS2017 through the exact live configuration, tuned on one day, and tested on four days never used for tuning

---

## Architecture

```mermaid
flowchart LR
    subgraph Sources["1 · Collect"]
        NET["Live internet traffic<br/>(Azure VM)"]
        PCAP["CICIDS2017 pcaps<br/>(SHA256-verified)"]
    end

    subgraph Detect["2 · Detect"]
        SNORT["Snort 3.12.2.0<br/>community + 8 custom rules"]
        HP["honeypot.py<br/>fake SSH on :2222"]
    end

    subgraph Ingest["3 · Ingest"]
        ING["snort_ingest.py<br/>offset tracking, rotation, dedup"]
    end

    subgraph Store["4 · Store"]
        DB[("SQLite nsm.db<br/>auth_events · net_events · alerts<br/>tagged live / local / eval")]
    end

    subgraph Analyze["5 · Analyze"]
        ENG["engine.py (every 5 s)<br/>signature · behavioral · correlation"]
        EVAL["cicids_eval.py<br/>scores vs ground truth"]
    end

    subgraph View["6 · Visualize"]
        DASH["dashboard.py (Streamlit)<br/>Overview · Alerts · Investigate · Topology"]
    end

    NET -->|"every packet (eth0)"| SNORT
    NET -->|"port 22, NAT to 2222"| HP
    PCAP -->|"offline replay (-r)"| SNORT
    SNORT -->|alert_json.txt| ING
    ING --> DB
    HP -->|login attempts| DB
    DB <--> ENG
    SNORT -.->|offline alerts| EVAL
    DB --> DASH
```

### Life of one attack (live path)

1. A bot connects to port 22. The Azure firewall allows it: port 22 is deliberately open as bait.
2. **Snort** sees the packets first (it reads the network card before the NAT redirect). After 5 new connections in 60 s, rule `sid:1000002` writes a JSON alert.
3. A **NAT rule** redirects port 22 to the honeypot on 2222. Real administration SSH runs on a separate port, key-only, restricted to our IPs.
4. The **honeypot** records every username/password into `auth_events` and rejects the login. No shell is ever granted.
5. **`snort_ingest.py`** picks up the alert within 2 s and writes it to `alerts` and `net_events`.
6. **`engine.py`** (every 5 s) raises behavioral alerts, and escalates to *Correlated Attack* or *Coordinated Campaign* when the evidence supports it.
7. The **dashboard** shows it on the next refresh. End to end: seconds.

### Deployment view

```mermaid
flowchart TB
    INET(("Internet"))
    subgraph Azure["Azure (NSG firewall)"]
        subgraph VM["VM: Ubuntu 24.04"]
            UFW["ufw + NAT redirect 22 → 2222"]
            S1["snort-live.service"]
            S2["honeypot.service"]
            S3["snort-ingest.service"]
            S4["soc-engine.service"]
            S5["soc-dashboard.service<br/>127.0.0.1:8501 only"]
        end
    end
    ADMIN["Analyst laptop"]
    INET -->|":22 open (bait)"| UFW
    ADMIN -->|"admin SSH port, key-only,<br/>allow-listed IPs"| VM
    ADMIN -.->|"SSH tunnel → localhost:8601"| S5
```

---

## Repository structure

```
IDS-SOC-platform/
├── README.md                 Project design and structure (this file)
├── requirements.txt          Python dependencies (Python 3.13)
├── setup_live_vm.sh          One-shot, re-runnable VM provisioning: builds Snort 3,
│                             installs rules, creates the 5 services, configures the firewall
│
├── db.py                     SQLite schema, WAL mode, non-destructive migrations
├── honeypot.py               Fake SSH server (paramiko): records credentials, never grants a shell
├── snort_ingest.py           Follows Snort's JSON log into the database (offset, rotation, dedup)
├── engine.py                 Detection engine: signature, behavioral, correlation + severity model
├── dashboard.py              Streamlit SOC dashboard: Overview, Alerts, Investigate, Topology
│
├── snort/
│   ├── soc_live.lua          Snort 3 configuration, including documented tuning (v1 live, v2 CICIDS)
│   └── local.rules           8 custom rules (sid 1000001 to 1000008) with explicit priorities
│
├── cicids_eval.py            Scores offline Snort alerts against CICIDS2017 ground truth (all 5 days)
├── eval.py                   Unit-level test of engine.py on synthetic labeled traffic
├── attack.py                 Local attack simulator for demos and development
├── show.py                   Quick look at recent honeypot data
├── sample_snort_alerts.txt   Sample Snort JSON for testing the ingest offline
│
├── results/                  Evaluation evidence
│   ├── report_tuesday_v1_untuned.txt     Baseline, before tuning (Azure VM)
│   ├── report_tuesday_v2_tuned.txt       Tuning day, after tuning (Azure VM)
│   ├── report_*_v2_heldout.txt           Held-out days: Monday, Wednesday, Thursday, Friday (Azure VM)
│   └── local/                            The same runs reproduced on a laptop (WSL)
│
├── .gitattributes            Forces LF line endings for .sh, .py, .lua and .rules
└── .gitignore                Excludes data/ (database, attacker credentials) and .venv/
```

`data/` (the SQLite database and ingest offsets) is deliberately **not** in the repository: it contains real attacker IPs and captured credentials.

---

## Components

| Component | File | Responsibility | Key design points |
|---|---|---|---|
| Network IDS | `snort/soc_live.lua`, `snort/local.rules` | Inspect every packet, emit JSON alerts | Snort 3 built from source (distro ships 2.9); `-k none` for cloud NIC offload; suppressions scoped by IP where possible |
| Honeypot | `honeypot.py` | Record SSH credential attempts | Real SSH protocol (paramiko), always rejects; runs as unprivileged `socsvc` |
| Ingest | `snort_ingest.py` | Snort JSON → database | Saves byte offset (no duplicates or gaps after restart); detects log rotation; skips half-written lines; one alert per rule per IP per minute |
| Storage | `db.py` | Single shared store | SQLite in WAL mode (readers never block writers); additive migrations; every row tagged by sensor |
| Detection engine | `engine.py` | Behavioral and correlation detection | Runs every 5 s; cooldowns stored in the database (survive restarts); platform and test-IP allowlists |
| Dashboard | `dashboard.py` | Analyst interface | Localhost-only; triage status workflow; campaign investigation by /24; timezone-labelled |
| Evaluation | `cicids_eval.py` | Measure detection and false alarms | Ground truth from the official schedule; NAT-aware; minute coverage; reads rotated files |

---

## Data model

```mermaid
erDiagram
    auth_events {
        int id PK
        real ts
        text src
        text username
        text password
        text result
        text sensor "live / local / eval"
    }
    net_events {
        int id PK
        real ts
        text src
        text dst
        int dport
        text proto
        text flags
        text sensor
    }
    alerts {
        int id PK
        real ts
        text rule
        text severity "low / medium / high / critical"
        text src "IP, or /24 for campaigns"
        text description
        text sensor
        text engine "snort / signature / behavioral / correlation"
        text dst
        int dport
        int sid "Snort rule ID"
        text status "new / investigating / closed"
        text raw "original Snort JSON"
    }
```

---

## Detection design

### Engines

| Engine | Detects | Example |
|---|---|---|
| **Snort** | Network signatures and rate rules | 5+ new SSH connections from one IP in 60 s (`sid:1000002`) |
| **Signature** (`engine.py`) | Known-bad IPs and subnets, botnet credentials, backdoor ports | `root / 123456` |
| **Behavioral** (`engine.py`) | Brute force (5+ failures/min), password spraying (4+ usernames/min), port scans (15+ ports/min) | 6 failed logins across 6 usernames in 60 s |
| **Correlation** (`engine.py`) | Same IP flagged by Snort and the engine within 5 min; 3+ attacking IPs from one /24 within 1 h | *Coordinated Campaign 45.148.10.0/24* |

### Severity model

| Severity | Meaning | Examples |
|---|---|---|
| LOW | Background noise every public server sees | Brute force at threshold, scans, recon probes |
| MEDIUM | Deliberate, but no sign of success | Exploit attempts (SQLi, Shellshock, traversal), spraying, high-volume brute force, known-bad credentials |
| HIGH | Corroborated or coordinated | Threat-intel match, correlated attack, coordinated campaign |
| CRITICAL | Possible active compromise | Connection to a known backdoor port |

Snort rules set their own priority with the `priority:` keyword (overriding the classtype default); the ingest maps priority 1/2/3 to high/medium/low.

### Tuning (documented in `snort/soc_live.lua`)

| Version | Change | Evidence |
|---|---|---|
| v1 (live) | Suppress sid 1325 globally | Fires on normal SSH key exchange |
| v1 (live) | Suppress sid 1010 for Azure WireServer only | 418 alerts, all VM → platform agent traffic |
| v1 (live) | Suppress sid 648 for the Ubuntu mirror only | Matched an unattended-upgrades package download to the second |
| v1 (live) | Rate-limit sid 1000002 to 1 alert per IP per minute | True positive, but 98% of all alerts |
| v2 (CICIDS Tuesday) | Suppress sids 254, 1917, 402, 399 | DNS short TTLs, UPnP discovery, ICMP unreachables on normal office traffic |

---

## Evaluation design

```mermaid
flowchart LR
    A["CICIDS2017<br/>5 days, 18 attacks"] --> B["Verify SHA256"]
    B --> C["Replay with the live<br/>Snort config (-r)"]
    C --> D["Label alerts vs official<br/>attack windows (NAT-aware)"]
    D --> E{"Day"}
    E -->|Tuesday| F["Tune"]
    E -->|"Mon, Wed, Thu, Fri"| G["Held-out test"]
```

- **Ground truth:** official attack schedule (ADT, UTC−3). Inside the capture the external attacker appears as `172.16.0.1` (the lab firewall's NAT), confirmed from the data before scoring.
- **True positive:** an alert between an attack's attacker(s) and victim(s) inside one of its windows (±5 min slack). Everything else is a false positive.
- **Minute coverage** instead of alert counts, because the tuned configuration rate-limits alerts on purpose.
- **Held-out days:** tuning used Tuesday only; Monday and Wednesday to Friday were never inspected while tuning (addresses the proposal's Section 10 feedback).
- **Reproducibility:** the full week was run independently on the Azure VM and on a laptop (WSL, Snort built from source). Every number matched.

---

## Results

### Tuning (Tuesday, the tuning day)

| | Before (v1) | After (v2) |
|---|---|---|
| Attacks detected | 2 / 2 | 2 / 2 |
| FTP / SSH brute-force minute coverage | 100% / 83% | 100% / 83% |
| False alarms per hour | 2,474 | **60** (−97.7%) |
| Alert precision | 37.4% | **96.2%** |

### Full week (tuned configuration)

| Day | Role | Attacks detected | False alarms / hour | Notes |
|---|---|---|---|---|
| Monday | Held out | (benign only) | 37 | |
| Tuesday | Tuning | 2 / 2 | 60 | FTP and SSH brute force |
| Wednesday | Held out | 4 / 5 | 40 | DoS Hulk 100%; GoldenEye missed |
| Thursday | Held out | 4 / 7 | 87 | SQL injection caught; web brute force, XSS missed |
| Friday | Held out | 2 / 4 | 37 | Port scans caught; botnet, DDoS LOIT missed |
| **Week** | | **12 / 18** | **37 to 87 on held-out days** | Slowloris alerted only after the attack ended: strictly 11 / 18 |

Misses were verified: for DDoS LOIT and GoldenEye, no rule fired on the victim at all during the attack windows.

### Live sensor: 81 days on the open internet

The sensor ran on an Azure VM (Ubuntu 24.04, Standard_B2als_v2) from **October 3 to December 24, 2026**, exposed to real internet traffic. All figures below are from the `live` sensor only, taken from the final database snapshot. Demo and CICIDS2017 data are excluded.

| Metric | Value |
|---|---|
| Days live | 81 |
| Login attempts captured by the honeypot | **507,837** (about 6,300 per day) |
| Unique IPs attempting logins | 3,186 |
| Alerts raised | **51,696** (about 640 per day) |
| Unique IPs that triggered alerts | 786 |
| Network events recorded | 68,949 |

**Alerts by engine and severity**

| Engine | Alerts | Share |
|---|---|---|
| Snort 3 | 27,424 | 53% |
| Behavioral | 21,487 | 42% |
| Signature | 1,798 | 3% |
| Correlation | 987 | 2% |

| Severity | Alerts |
|---|---|
| High | 11,273 |
| Medium | 5,545 |
| Low | 34,878 |

Under the redesigned severity model, two thirds of alerts are LOW (routine background noise), and the 987 correlated alerts, where two independent engines agreed, form the highest-confidence triage queue.

**What attackers tried**

| Username | Attempts | | Password | Attempts |
|---|---|---|---|---|
| root | 380,154 (75%) | | 123456 | 9,448 |
| admin | 17,686 | | 123 | 4,486 |
| ubuntu | 10,170 | | 1234 | 4,420 |
| user | 7,479 | | password | 3,026 |
| debian | 3,984 | | 12345678 | 2,821 |
| azureuser | 2,797 | | 12345 | 2,717 |

`azureuser` is the default admin account on Azure Linux VMs: attackers were targeting the cloud platform specifically, not only generic Linux names.

**Most active sources**

| Source IP | Login attempts | Alerts |
|---|---|---|
| 64.226.108.179 | 87,745 | 8,376 |
| 178.128.185.168 | 52,792 | 10,977 |
| 43.247.19.29 | 43,214 | 1,941 |

### Live sensor findings

- **Coordinated campaign 45.148.10.0/24:** the threat-intel list contained only `.100`; the attackers used six neighbouring addresses. Subnet correlation caught the operation that exact-IP matching missed. By the end of the run the campaign had produced over 4,300 alerts, and its two most active members alone made 10,044 login attempts. It generated almost no network events: the attackers tried several passwords per connection, staying under Snort's connection-rate rule, so mainly the host layer saw them.
- **Severity redesign:** routine brute force moved from HIGH to LOW; HIGH now means corroborated evidence.
- **SSH brute force dominates:** three quarters of all login attempts targeted `root`. Disabling root login and password authentication defeats nearly all of this traffic.
- **The host layer matters:** the behavioral engine raised 42% of all alerts, covering activity that network signatures alone did not describe.

---

## Deployment

- **Provisioning:** `sudo bash setup_live_vm.sh` on Ubuntu 22.04/24.04 (re-runnable; skips the Snort build if present).
- **Services:** `snort-live`, `honeypot`, `snort-ingest`, `soc-engine`, `soc-dashboard` (systemd, auto-restart, unprivileged `socsvc` user except Snort).
- **Release flow:** develop on a branch → pull request → merge to `main` → on the VM `sudo -u socsvc git pull` with a read-only deploy key → restart the changed service.
- **Dashboard access:** SSH tunnel only (`-L 8601:localhost:8501`); the dashboard port is never opened in any firewall.

## Running locally

```bash
python3.13 -m venv .venv
source .venv/bin/activate          # Windows: .\.venv\Scripts\Activate.ps1
pip install -r requirements.txt

python eval.py                     # engine unit test on synthetic data
python attack.py all               # generate local demo traffic
python engine.py --once            # run one detection pass
python -m streamlit run dashboard.py
```

Offline CICIDS2017 evaluation (Linux or WSL with Snort 3):

```bash
snort -c snort/soc_live.lua -r Tuesday-WorkingHours.pcap -l out_tuesday -A alert_json -k none -q
python cicids_eval.py out_tuesday --day tuesday --summary
```

Use Python 3.13. Pre-release builds (for example 3.14 alpha) break the compiled numpy/pyarrow packages the dashboard needs.

---

## Design decisions

| Decision | Reason |
|---|---|
| Real SSH on a separate, allow-listed port | Port 22 can be bait without exposing the real login |
| Honeypot never accepts a login | Intelligence collection with no risk of compromise |
| Snort sniffs before the NAT redirect | Sees attacks exactly as they arrive from the internet |
| Unprivileged service user | A compromised service cannot control the VM |
| Dashboard on localhost + SSH tunnel | A security tool should not add attack surface |
| SQLite (WAL) | Single sensor, no database server to secure; a SIEM would replace it at scale |
| Every row tagged by sensor | Live, demo and evaluation data share one schema without mixing |
| Escalations as new alerts | Original evidence stays untouched; the escalation points to it |
| Scoped suppressions (by IP) | Removes a known false positive without creating a blind spot |
| Everything in Git, deployed by pull | Reproducible; the VM can be rebuilt from the repository |

## Limitations and future work

- **Floods (DoS GoldenEye, DDoS LOIT) are invisible to signatures:** add rate-based or anomaly detection.
- **Botnet, XSS and web brute force were missed:** extend application-layer rules.
- **Live network events come from Snort alerts, not raw flows:** port-scan detection only sees scans that trip a rule; flow logging (e.g. Zeek) would close this gap.
- **ICMP noise found on held-out Monday:** tune it, then validate on a new held-out capture.
- **Alert lifecycle:** the dashboard supports new / investigating / closed, but all 51,696 live alerts remained `new`. A real triage workflow with time-to-close (MTTR) tracking is the next step toward production SOC use.
- **Dashboard metric cap:** some Overview metrics are computed from a capped row fetch and display at most 50,000; switch them to `COUNT(*)` queries.
- **Campaign drill-down:** the Investigate view looks up login attempts and network events by the campaign's /24 label, so it shows 0 for those metrics; aggregate across member IPs instead.

## Project status

The live sensor ran from October 3 to December 24, 2026. The full database (`data/nsm.db`), Snort configuration, logs and service files were backed up ahead of the Azure for Students subscription expiring. Because the VM is fully provisioned by `setup_live_vm.sh` and deployed from Git, the sensor can be rebuilt on any Ubuntu 22.04/24.04 host.

## References

- I. Sharafaldin, A. Habibi Lashkari and A. A. Ghorbani, "Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization," *ICISSP*, 2018. Dataset: https://www.unb.ca/cic/datasets/ids-2017.html
- Snort 3: https://www.snort.org · Talos community ruleset
- Streamlit: https://streamlit.io · paramiko: https://www.paramiko.org
