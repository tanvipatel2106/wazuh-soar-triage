# Wazuh SOAR Alert Triage & Automated Nginx Containment

![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)
![Wazuh](https://img.shields.io/badge/SIEM-Wazuh-00A9E0)
![Nginx](https://img.shields.io/badge/Containment-Nginx-009639?logo=nginx&logoColor=white)
![SQLite](https://img.shields.io/badge/State_Store-SQLite-003B57?logo=sqlite&logoColor=white)

A modular **Security Orchestration, Automation, and Response (SOAR)** engine built in Python for **Wazuh** and **Nginx**. It ingests real-time Wazuh alerts via `wazuh-integratord`, enriches Indicators of Compromise (IOCs) using local SQLite caching and AbuseIPDB v2, computes a composite `0–100` risk score, enforces automated reverse-proxy IP containment for active attacks, and routes low-risk noise through a human-in-the-loop analyst approval queue.

---

## How It Works

```mermaid
flowchart TD
    A[/"🌐 External Traffic / Attacker<br/>(HTTP Requests & API Floods)"/] --> B["🛡️ Nginx Reverse Proxy<br/>Logs traffic & enforces soar_blocklist.conf"]
    B --> C["📡 Wazuh Manager (wazuh-integratord)<br/>Triggers on Rule Level ≥ 7"]
    C --> D["⚙️ custom-soar-triage<br/>Python SOAR Engine Entrypoint"]

    subgraph Pipeline["SOAR Triage & Enrichment Pipeline (/opt/wazuh-soar-triage)"]
        direction TB
        E["1️⃣ ioc_extractor.py<br/>Parses src_ip, rule metadata & HTTP path"] --> F{"2️⃣ cache_store.py<br/>Duplicate burst or<br/>cached IOC in SQLite?"}
        F -- "Cache Miss (Public IP)" --> G["3️⃣ intel_clients.py<br/>Query AbuseIPDB v2 API"]
        F -- "Cache Hit / Private IP" --> H["4️⃣ risk_scorer.py<br/>Compute 0–100 Composite Risk Score"]
        G --> H
    end

    D --> E

    H -- "Score ≥ 75<br/>(auto_block)" --> I["🚫 Automated Containment<br/>Append deny &lt;IP&gt;; → nginx -t → reload"]
    H -- "Score 40–74<br/>(analyst_review)" --> J["🔍 SOC Investigation<br/>Flag open_review + send webhook"]
    H -- "Score &lt; 40<br/>(benign_noise)" --> K["⏳ Human-in-the-Loop Queue<br/>Hold as pending_analyst_ok"]

    I -. "Updates blocklist" .-> B
    K --> L["👤 analyst_review.py<br/>Analyst inspects log & enters 'ok'<br/>→ closed_by_analyst"]

    style A fill:#1e293b,stroke:#64748b,color:#f8fafc
    style B fill:#065f46,stroke:#10b981,color:#ecfdf5
    style C fill:#075985,stroke:#0ea5e9,color:#f0f9ff
    style D fill:#312e81,stroke:#6366f1,color:#eef2ff
    style I fill:#7f1d1d,stroke:#ef4444,color:#fef2f2
    style J fill:#78350f,stroke:#f59e0b,color:#fffbeb
    style K fill:#1e3a8a,stroke:#3b82f6,color:#eff6ff
    style L fill:#14532d,stroke:#22c55e,color:#f0fdf4
```

1. **Alert Ingestion (`integrator/custom-soar-triage`):** Wazuh Manager forwards JSON alerts at severity level `>= 7` through `wazuh-integratord` to `custom-soar-triage` under the `wazuh` user context.
2. **IOC Extraction (`engine/ioc_extractor.py`):** Extracts source IP (`srcip`), rule metadata (`id`, `level`, `description`), and HTTP path, and distinguishes private/RFC1918 addresses from public IPs.
3. **Cache & Deduplication (`engine/cache_store.py`):** Uses SQLite (`data/soar_state.db`) to deduplicate alert bursts and serve cached threat intelligence within the configured TTL.
4. **Threat Intelligence (`engine/intel_clients.py`):** Queries AbuseIPDB v2 for uncached public IPs using a timeout-guarded request client.
5. **Risk Scoring (`engine/risk_scorer.py`):** Computes a `0–100` score from Wazuh rule severity (`level * 3`, max `40`), AbuseIPDB confidence (`score * 0.5`, max `50`), and sensitive endpoint targeting (`+10` for routes such as `/users/v1/login`, `/users/v1/register`, and `/users/v1/_debug`).
6. **Containment & Human Approval (`engine/responder.py` & `engine/analyst_review.py`):**
   * **Score `>= 75` (`auto_block`):** Appends `deny <IP>;` to `/etc/nginx/conf.d/soar_blocklist.conf`, runs `nginx -t`, reloads Nginx, sets block expiration, and logs the action to `data/triage_events.log`.
   * **Score `40–74` (`analyst_review`):** Flags the case as `open_review` and dispatches an optional webhook alert.
   * **Score `< 40` (`benign_noise`):** Places the case in `pending_analyst_ok`, notifies the analyst, and keeps it open until an analyst reviews it via `analyst_review.py` and confirms `ok` (`closed_by_analyst`).

---

## Risk Scoring & Response Matrix

| Risk Score | Verdict | Case Status | Automated Action |
| :--- | :--- | :--- | :--- |
| **75 – 100** | `auto_block` | `contained` | Adds `deny <IP>;` to Nginx blocklist, validates (`nginx -t`), reloads Nginx, sets block TTL. |
| **40 – 74** | `analyst_review` | `open_review` | Marks case for manual analyst review and triggers optional webhook alert. |
| **0 – 39** | `benign_noise` | `pending_analyst_ok` | Notifies analyst and holds case in queue until analyst enters `ok` in `analyst_review.py`. |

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

### 2. Configure `/opt/wazuh-soar-triage/config.yaml`
Edit `/opt/wazuh-soar-triage/config.yaml` to set your AbuseIPDB key and response mode (`"dry-run"` or `"nginx"`):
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
Add this inside your Nginx `server` block and reload:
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

* **Analyst Noise Review CLI:**
  ```bash
  sudo -g wazuh python3 /opt/wazuh-soar-triage/engine/analyst_review.py
  ```
* **Multi-Tier Alert Replay Test:**
  ```bash
  python3 /opt/wazuh-soar-triage/tests/replay_alerts.py
  ```
* **Human-in-the-Loop Noise Approval Test:**
  ```bash
  python3 /opt/wazuh-soar-triage/tests/test_noise_approval_flow.py
  ```
