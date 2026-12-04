# Wazuh SOAR Alert Triage & Automated Nginx Containment
 
![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)
![Wazuh](https://img.shields.io/badge/SIEM-Wazuh-00A9E0)
![Nginx](https://img.shields.io/badge/Containment-Nginx-009639?logo=nginx&logoColor=white)
![SQLite](https://img.shields.io/badge/State_Store-SQLite-003B57?logo=sqlite&logoColor=white)
![Status](https://img.shields.io/badge/status-lab%20project-blue)
 
A lightweight **SOAR (Security Orchestration, Automation and Response)** engine in Python that sits between **Wazuh** and **Nginx**. It takes Wazuh alerts, enriches the attacker IP with threat intelligence, calculates a risk score from 0 to 100, and then either **blocks the IP automatically**, **queues the alert for an analyst**, or **holds low-risk noise for analyst sign-off**.
 
> **Why this exists:** SOC analysts lose a lot of time on repetitive triage. This project automates the obvious cases (clear attacks get blocked, obvious noise gets queued), so a human only spends time where judgment is needed, and every decision is logged for audit.
 
---
 
## Table of Contents
 
- [Features](#features)
- [How It Works](#how-it-works)
- [Risk Scoring and Response Matrix](#risk-scoring-and-response-matrix)
- [Scoring Example](#scoring-example)
- [Repository Structure](#repository-structure)
- [Prerequisites](#prerequisites)
- [Installation](#installation)
- [Configuration Reference](#configuration-reference)
- [Usage and Testing](#usage-and-testing)
- [Design Decisions](#design-decisions)
- [Security Considerations](#security-considerations)
- [Limitations and Roadmap](#limitations-and-roadmap)
- [Disclaimer](#disclaimer)
- [Author](#author)
 
---
 
## Features
 
- **Real-time ingestion** of Wazuh alerts through the native `wazuh-integratord` integration (level 7 and above).
- **IOC extraction**: source IP, rule ID, level, description and requested HTTP path, with private (RFC1918) and public IPs told apart.
- **Threat intelligence** from AbuseIPDB v2, skipped for private IPs and protected by a request timeout.
- **SQLite caching** with TTL, so repeated lookups do not burn your API quota and alert bursts are de-duplicated.
- **Transparent risk score** (0 to 100) built from rule severity, IP reputation and endpoint sensitivity.
- **Automated containment**: adds `deny <IP>;` to an Nginx blocklist, validates with `nginx -t`, reloads, and sets a block expiry.
- **Human-in-the-loop** review for medium-risk alerts and for low-risk noise (a CLI to approve and close cases).
- **Audit trail**: every decision is written to `data/triage_events.log`.
- **Dry-run mode** to test the full pipeline without touching Nginx.
- **Tests** for offline alert replay and for the analyst approval flow.
 
---
 
## How It Works
 
 
```text
+---------------+      +--------------------+
|  Nginx proxy  |      |   Wazuh manager    |
|  writes logs  | ---> |   alert level 7+   |
+---------------+      +--------------------+
                                 |
                                 v
+-----------------------------------------------------------------+
|         SOAR ENGINE : decides what to do with each alert        |
|                                                                 |
|  +---------+     +---------+     +---------+     +---------+    |
|  |1.EXTRACT|     | 2.CACHE |     | 3.LOOKUP|     | 4.SCORE |    |
|  |IP, rule,| --> |seen this| --> |AbuseIPDB| --> | 0 to 100|    |
|  | and page|     |IP before|     |(new IPs)|     |   risk  |    |
|  +---------+     +---------+     +---------+     +---------+    |
|                                                                 |
+-------------------------------------------------------+---------+
                                                        |
          +----------------------+----------------------+          
          |                      |                      |
          v                      v                      v
+-------------------+  +-------------------+  +-------------------+
|    BLOCK THE IP   |  |  ANALYST REVIEWS  |  |  CONFIRM AS NOISE |
|   score 75 - 100  |  |   score 40 - 74   |  |   score under 40  |
|  adds deny IP to  |  |  a human decides  |  |  analyst types ok |
|  Nginx blocklist  |  |     what to do    |  | to close the case |
+-------------------+  +-------------------+  +-------------------+
```

### Pipeline steps
 
| # | Stage | Module | What it does |
|---|-------|--------|--------------|
| 1 | Ingest | `integrator/custom-soar-triage` | Wazuh forwards JSON alerts at level 7+ and runs the script as the `wazuh` user. |
| 2 | Extract | `engine/ioc_extractor.py` | Pulls out `srcip`, rule metadata and HTTP path; classifies private vs public IPs. |
| 3 | Cache | `engine/cache_store.py` | SQLite (`data/soar_state.db`) de-duplicates bursts and serves cached intel within the TTL. |
| 4 | Enrich | `engine/intel_clients.py` | Queries AbuseIPDB v2 for uncached public IPs with a timeout guard. |
| 5 | Score | `engine/risk_scorer.py` | Combines severity, reputation and endpoint sensitivity into a 0-100 score. |
| 6 | Respond | `engine/responder.py`, `engine/analyst_review.py` | Blocks, queues or holds the case, and writes the audit log. |
 
---
 
## Risk Scoring and Response Matrix
 
**Formula**
 
| Component | Calculation | Max points |
|-----------|-------------|-----------:|
| Wazuh rule severity | `level * 3` | 40 |
| AbuseIPDB confidence | `abuse_score * 0.5` | 50 |
| Sensitive endpoint hit | `+10` for `/users/v1/login`, `/users/v1/register`, `/users/v1/_debug` | 10 |
 
**Response matrix**
 
| Risk Score | Verdict | Case Status | Automated Action |
| :--- | :--- | :--- | :--- |
| **75 - 100** | `auto_block` | `contained` | Adds `deny <IP>;` to the Nginx blocklist, validates with `nginx -t`, reloads Nginx, sets a block TTL. |
| **40 - 74** | `analyst_review` | `open_review` | Marks the case for manual review and sends an optional webhook alert. |
| **0 - 39** | `benign_noise` | `pending_analyst_ok` | Notifies the analyst and holds the case until they enter `ok` in `analyst_review.py` (then `closed_by_analyst`). |
 
### Scoring example
 
A brute-force alert (rule level 10) against `/users/v1/login` from a public IP with an AbuseIPDB confidence of 80:
 
```text
severity   = min(10 * 3, 40)  = 30
reputation = min(80 * 0.5, 50) = 40
endpoint   = +10
-------------------------------------
score      = 80  ->  auto_block
```
 
The same alert from an IP with confidence 0 scores `30 + 0 + 10 = 40`, which goes to `analyst_review`.
 
---
 
## Repository Structure
 
```text
wazuh-soar-triage/
├── .gitignore                       # Excludes config.yaml, SQLite DBs, logs, __pycache__
├── config.example.yaml              # Template config (API key, thresholds, response mode)
├── install.sh                       # Deployment and permission setup script
├── README.md
├── integrator/
│   └── custom-soar-triage           # Wazuh integration entrypoint (/var/ossec/integrations/)
├── engine/
│   ├── __init__.py
│   ├── ioc_extractor.py             # Alert parser and private/public IP classifier
│   ├── cache_store.py               # SQLite persistence (IOC cache, blocks, audit queue)
│   ├── intel_clients.py             # AbuseIPDB v2 client with timeout and fallback
│   ├── risk_scorer.py               # 0-100 scoring and verdict engine
│   ├── responder.py                 # Nginx blocklist sync, webhook alerts, JSONL audit log
│   └── analyst_review.py            # Interactive CLI for reviewing and closing noise alerts
└── tests/
    ├── replay_alerts.py             # Offline multi-tier alert replay
    └── test_noise_approval_flow.py  # Verifies the human-in-the-loop noise closure
```
 
---
 
## Prerequisites
 
- Linux host running **Wazuh Manager** (4.x) with `wazuh-integratord` enabled
- **Nginx** acting as the reverse proxy in front of the monitored app
- **Python 3.10+**
- A free **AbuseIPDB API key** ([get one here](https://www.abuseipdb.com/api))
- `sudo` access (needed to edit Nginx config and register the integration)
 
---
 
## Installation
 
### 1. Clone and deploy
 
```bash
git clone https://github.com/tanvipatel2106/wazuh-soar-triage.git
cd wazuh-soar-triage
sudo ./install.sh
```
 
### 2. Configure
 
```bash
sudo nano /opt/wazuh-soar-triage/config.yaml
```
 
```yaml
threat_intel:
  abuseipdb_api_key: "YOUR_ABUSEIPDB_API_KEY"
  skip_private_ips: true
 
scoring:
  low_threshold: 40
  high_threshold: 75
 
response:
  mode: "nginx"              # use "dry-run" first to test safely
  block_duration_minutes: 60
```
 
> **Tip:** start with `mode: "dry-run"`. Verdicts are logged but nothing is blocked, so you can check the scoring before enabling real containment.
 
### 3. Include the blocklist in Nginx
 
Add this inside your `server` block:
 
```nginx
include /etc/nginx/conf.d/soar_blocklist.conf;
```
 
```bash
sudo nginx -t && sudo systemctl reload nginx
```
 
### 4. Register the integration in Wazuh
 
Add the following inside `<ossec_config>` in `/var/ossec/etc/ossec.conf`:
 
```xml
<integration>
  <name>custom-soar-triage</name>
  <level>7</level>
  <alert_format>json</alert_format>
</integration>
```
 
```bash
sudo systemctl restart wazuh-manager
```
 
---
 
## Configuration Reference
 
| Key | Default | Description |
|-----|---------|-------------|
| `threat_intel.abuseipdb_api_key` | none | AbuseIPDB v2 API key. Keep it out of Git. |
| `threat_intel.skip_private_ips` | `true` | Do not query intel for RFC1918 addresses. |
| `scoring.low_threshold` | `40` | Scores below this are `benign_noise`. |
| `scoring.high_threshold` | `75` | Scores at or above this are `auto_block`. |
| `response.mode` | `"nginx"` | `"nginx"` enforces blocks, `"dry-run"` only logs. |
| `response.block_duration_minutes` | `60` | How long a blocked IP stays in the blocklist. |
 
---
 
## Usage and Testing
 
**Review and close benign-noise cases (analyst CLI)**
 
```bash
sudo -g wazuh python3 /opt/wazuh-soar-triage/engine/analyst_review.py
```
 
**Replay alerts across all three score tiers (offline)**
 
```bash
python3 /opt/wazuh-soar-triage/tests/replay_alerts.py
```
 
**Test the human-in-the-loop approval flow**
 
```bash
python3 /opt/wazuh-soar-triage/tests/test_noise_approval_flow.py
```
 
**Watch decisions live**
 
```bash
tail -f /opt/wazuh-soar-triage/data/triage_events.log
```
 
---
 
## Design Decisions
 
- **Local SQLite instead of a server database:** zero setup, one file, enough for a single-manager deployment.
- **Cache with TTL:** keeps within AbuseIPDB's free-tier limits and speeds up repeated offenders.
- **Fail-safe intel client:** timeouts and fallbacks mean an API outage never crashes the Wazuh integration.
- **`nginx -t` before every reload:** a bad blocklist entry cannot take the proxy down.
- **Noise is not silently dropped:** low-risk alerts stay open until a human approves closing them, which keeps an audit trail and prevents missed true positives.
- **Explainable score:** a simple weighted formula an analyst can verify by hand, rather than a black box.
 
---
 
## Security Considerations
 
- Never commit `config.yaml` (it holds your API key). It is already in `.gitignore`.
- The integration runs as the `wazuh` user. Grant it only the permissions it needs for the blocklist file and the Nginx reload.
- Blocking by IP can hit legitimate users behind shared NAT or proxies. Use block expiry and review the blocklist regularly.
- Consider an allowlist (office IPs, monitoring, health checks) so trusted sources are never auto-blocked.
 
---
 
## Limitations and Roadmap
 
**Current limitations**
 
- Blocks IPv4/IPv6 addresses only at the Nginx layer, not at the host firewall.
- A single threat-intel source (AbuseIPDB).
- Sensitive endpoints are currently defined in code.
 
**Planned improvements**
 
- [ ] IP allowlist in `config.yaml`
- [ ] Additional intel sources (VirusTotal, AlienVault OTX)
- [ ] Configurable sensitive-endpoint list
- [ ] Automatic expiry job for old blocklist entries
- [ ] Slack or Telegram notifications
- [ ] MITRE ATT&CK tagging in the audit log
- [ ] Docker-based demo lab
 
---
 
## Disclaimer
 
This is an educational lab project. Test it only on systems you own or are authorized to use, and validate thoroughly in `dry-run` mode before enabling automated blocking anywhere important.
 
---
 
## Author
 
**Tanvi Patel**
 
GitHub: [@tanvipatel2106](https://github.com/tanvipatel2106)
 
 
