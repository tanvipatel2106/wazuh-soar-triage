# Wazuh SOAR Alert Triage & Automated Nginx Containment

![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)
![Wazuh](https://img.shields.io/badge/SIEM-Wazuh-00A9E0)
![Nginx](https://img.shields.io/badge/Containment-Nginx-009639?logo=nginx&logoColor=white)
![SQLite](https://img.shields.io/badge/State_Store-SQLite-003B57?logo=sqlite&logoColor=white)

A modular **Security Orchestration, Automation, and Response (SOAR)** engine built in Python for **Wazuh** and **Nginx**. Designed to reduce SOC alert fatigue and containment latency, the engine ingests real-time Wazuh alerts via `wazuh-integratord`, enriches Indicators of Compromise (IOCs) through a local SQLite reputation cache and AbuseIPDB v2, computes a composite `0–100` risk score, enforces automated reverse-proxy IP containment for active attacks, and routes low-risk noise through a human-in-the-loop analyst approval queue.

---

## Architecture & Triage Pipeline

```text
[ External Traffic / Attacker ]
        │  1. Brute-force / API Flood / 404 Scanning
        ▼
[ Nginx Reverse Proxy ] ──► /var/log/nginx/access.log
        │  5. Reloads /etc/nginx/conf.d/soar_blocklist.conf (deny <IP>;)
        ▼
[ Wazuh Manager & wazuh-integratord (Rule Level >= 7) ]
        │  2. Passes alert JSON to custom-soar-triage
        ▼
[ Python SOAR Triage Engine (/opt/wazuh-soar-triage) ]
   ├── 1. ioc_extractor.py  ──► Parses srcip, rule metadata, and HTTP path
   ├── 2. cache_store.py    ──► Deduplicates alert bursts & queries SQLite IOC cache
   ├── 3. intel_clients.py  ──► Enriches public IPs via AbuseIPDB v2 API
   ├── 4. risk_scorer.py    ──► Calculates 0–100 composite risk score
   └── 5. responder.py      ──► Executes tiered action & writes audit trail
          ├── Score >= 75   ──► Auto-block IP in Nginx + validate (nginx -t) + reload
          ├── Score 40–74   ──► Flag for analyst review + webhook notification
          └── Score < 40    ──► Hold in pending_analyst_ok until analyst confirms 'ok'
                                      │
                                      ▼
                            [ analyst_review.py ] ──► Analyst reviews & enters 'ok'
                                                      ──► Updates status to closed_by_analyst
```

---

## Core Capabilities

* **Real-Time SIEM Integration (`integrator/custom-soar-triage`):** Hooks directly into `wazuh-integratord` to process JSON alerts at severity level `>= 7` under unprivileged `root:wazuh` permissions.
* **IOC Extraction & Network Classification (`engine/ioc_extractor.py`):** Extracts source IPs, rule IDs/levels, and targeted HTTP endpoints from raw logs, distinguishing RFC1918/private addresses from external internet IPs.
* **Stateful SQLite Caching & Deduplication (`engine/cache_store.py`):** Manages `data/soar_state.db` to cache threat intelligence lookups by TTL, suppress duplicate alert storms, track active IP bans with expiration timestamps, and persist full case history.
* **AbuseIPDB v2 Threat Intelligence (`engine/intel_clients.py`):** Enriches external IPs with abuse confidence scores while honoring local cache entries to conserve API rate limits and minimize latency.
* **Composite Risk Scoring (`engine/risk_scorer.py`):** Evaluates every alert on a `0–100` scale combining SIEM rule severity, external threat reputation, and target endpoint sensitivity.
* **Safe Reverse-Proxy Containment (`engine/responder.py`):** Writes `deny <IP>;` directives to `/etc/nginx/conf.d/soar_blocklist.conf`, validates syntax via `nginx -t` prior to reloading Nginx, and supports `dry-run` mode for staging.
* **Human-in-the-Loop Noise Triage (`engine/analyst_review.py`):** Prevents silent alert drops by holding low-scoring alerts (`< 40`) in `pending_analyst_ok` until an analyst inspects the raw log and explicitly confirms `ok`.

---

## Risk Scoring & Response Matrix

### Composite Score Formula
* **Wazuh Rule Severity:** `min(40, rule_level * 3)`
* **Threat Intel Confidence:** `min(50, round(abuseipdb_score * 0.5))`
* **Sensitive Endpoint Bonus:** `+10` if the request targets sensitive routes (`/users/v1/login`, `/users/v1/register`, `/users/v1/_debug`)

### Automated Response Tiers

| Risk Score | Verdict | Case Status | Automated Action |
| :--- | :--- | :--- | :--- |
| **75 – 100** | `auto_block` | `contained` | Appends `deny <IP>;` to Nginx blocklist, validates (`nginx -t`), reloads Nginx, sets block TTL. |
| **40 – 74** | `analyst_review` | `open_review` | Flags case for manual SOC investigation and sends optional JSON webhook notification. |
| **0 – 39** | `benign_noise` | `pending_analyst_ok` | Notifies analyst and holds case open until reviewed and closed via `analyst_review.py` (`closed_by_analyst`). |

---

## Repository Structure

```text
wazuh-soar-triage/
├── .gitignore                       # Excludes config.yaml, SQLite DBs, logs, and __pycache__
├── config.example.yaml              # Template configuration (API keys, thresholds, response mode)
├── install.sh                       # Automated deployment and permission setup script
├── README.md                        # Project documentation
├── integrator/
│   └── custom-soar-triage           # Wazuh integration entrypoint (/var/ossec/integrations/)
├── engine/
│   ├── __init__.py
│   ├── ioc_extractor.py             # Alert parser & private/public IP classifier
│   ├── cache_store.py               # SQLite persistence (IOC cache, blocks, audit queue)
│   ├── intel_clients.py             # AbuseIPDB v2 API client with timeout & fallback
│   ├── risk_scorer.py               # 0–100 risk scoring & verdict engine
│   ├── responder.py                 # Nginx blocklist sync, webhook alerts & JSONL audit logger
│   └── analyst_review.py            # Interactive CLI for reviewing & closing benign-noise alerts
└── tests/
    ├── replay_alerts.py             # Offline multi-tier alert replay benchmark
    └── test_noise_approval_flow.py  # Automated verification for human-in-the-loop noise closure
```

---

## Installation & Setup

### 1. Clone & Deploy
```bash
git clone [https://github.com/tanvipatel2106/wazuh-soar-triage.git](https://github.com/tanvipatel2106/wazuh-soar-triage.git)
cd wazuh-soar-triage
sudo ./install.sh
```
The installer deploys the project to `/opt/wazuh-soar-triage` (`root:wazuh`), installs the Wazuh integration wrapper, prepares `/etc/nginx/conf.d/soar_blocklist.conf`, and configures least-privilege `sudoers` rules (`nginx -t` and `systemctl reload nginx`).

### 2. Configure `/opt/wazuh-soar-triage/config.yaml`
Edit the generated configuration file to add your AbuseIPDB key and select your response mode (`"dry-run"` or `"nginx"`):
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
  mode: "nginx"
  block_duration_minutes: 60
```

### 3. Include Blocklist in Nginx
Add the following line inside your Nginx `server` block and reload:
```nginx
include /etc/nginx/conf.d/soar_blocklist.conf;
```
```bash
sudo nginx -t && sudo systemctl reload nginx
```

### 4. Register Integration in Wazuh (`/var/ossec/etc/ossec.conf`)
Add inside `<ossec_config>` and restart `wazuh-manager`:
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

## Verification & Operations

### Analyst Noise Review CLI
Review pending `benign_noise` alerts and confirm `ok` to close them:
```bash
sudo -g wazuh python3 /opt/wazuh-soar-triage/engine/analyst_review.py
```

### Automated Verification Suites
* **Multi-Tier Alert Replay:**
  ```bash
  python3 /opt/wazuh-soar-triage/tests/replay_alerts.py
  ```
* **Human-in-the-Loop Noise Approval Test:**
  ```bash
  python3 /opt/wazuh-soar-triage/tests/test_noise_approval_flow.py
  ```

### Sample Containment Output
When an attacker IP triggers a high-severity rate-limit rule (`100105`, Level 8) against `/users/v1/login` with a cached AbuseIPDB score of `90`, the engine scores the alert at **79/100** and enforces an immediate Nginx perimeter block:

```json
{"src_ip": "172.16.35.133", "rule_id": "100105", "risk_score": 79, "verdict": "auto_block", "action_taken": "nginx_blocked_and_reloaded", "abuse_score": 90, "from_cache": true}
```
