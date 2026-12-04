import json
import sys
import tempfile
from pathlib import Path

PROJECT_ROOT = Path("/home/tanvi/wazuh-soar-triage")
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from engine.cache_store import CacheStore
from engine.intel_clients import ThreatIntelClient
from engine.ioc_extractor import extract_ioc_context
from engine.responder import ActionResponder
from engine.risk_scorer import score_alert


SAMPLE_ALERTS = [
    {
        "rule": {"id": "100103", "level": 7, "description": "VAmPI API: HTTP 404 not found in Nginx access log."},
        "data": {"srcip": "172.16.35.138"},
        "full_log": '172.16.35.138 - - [04/Dec/2026:12:45:22 +0530] "GET /vampi-probe-check HTTP/1.1" 404 205 "-" "curl/8.22.0"',
        "simulated_abuse_score": 0,
    },
    {
        "rule": {"id": "100102", "level": 10, "description": "VAmPI API: Rapid repeated requests to /users/v1/login"},
        "data": {"srcip": "203.0.113.77"},
        "full_log": '203.0.113.77 - - [04/Dec/2026:12:46:01 +0530] "POST /users/v1/login HTTP/1.1" 200 120 "-" "python-requests/2.31"',
        "simulated_abuse_score": 25,
    },
    {
        "rule": {"id": "100102", "level": 10, "description": "VAmPI API: Rapid repeated requests to /users/v1/login"},
        "data": {"srcip": "198.51.100.99"},
        "full_log": '198.51.100.99 - - [04/Dec/2026:12:46:15 +0530] "POST /users/v1/login HTTP/1.1" 200 120 "-" "mass-scanner/1.0"',
        "simulated_abuse_score": 90,
    },
]


def main() -> None:
    with tempfile.TemporaryDirectory() as tmpdir:
        db_path = str(Path(tmpdir) / "test_soar.db")
        log_path = str(Path(tmpdir) / "test_triage.log")
        store = CacheStore(db_path)
        intel_client = ThreatIntelClient(store, api_key="", skip_private_ips=False)
        responder = ActionResponder(store, mode="dry-run", triage_log_path=log_path)

        for idx, alert in enumerate(SAMPLE_ALERTS, start=1):
            ctx = extract_ioc_context(alert)
            if ctx["src_ip"] and not store.get_cached_ioc(ctx["src_ip"], 3600):
                store.set_cached_ioc(
                    ctx["src_ip"],
                    "simulated_feed",
                    int(alert.get("simulated_abuse_score", 0)),
                    {"simulated": True},
                )
            intel = intel_client.lookup_ip(ctx["src_ip"])
            scoring = score_alert(ctx, intel, ["/users/v1/login", "/users/v1/_debug"])
            action = responder.execute(ctx, intel, scoring)
            print(f"[{idx}] IP={ctx['src_ip']} | Score={scoring['risk_score']} | Verdict={scoring['verdict']} | Action={action}")

        print("\nTriage log entries:")
        print(Path(log_path).read_text(encoding="utf-8").strip())


if __name__ == "__main__":
    main()
