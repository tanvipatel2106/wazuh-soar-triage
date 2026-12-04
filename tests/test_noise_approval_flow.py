import sys
import tempfile
from pathlib import Path

PROJECT_ROOT = Path("/opt/wazuh-soar-triage")
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from engine.cache_store import CacheStore
from engine.intel_clients import ThreatIntelClient
from engine.ioc_extractor import extract_ioc_context
from engine.responder import ActionResponder
from engine.risk_scorer import score_alert


def main() -> None:
    with tempfile.TemporaryDirectory() as tmpdir:
        db_path = str(Path(tmpdir) / "noise_workflow.db")
        log_path = str(Path(tmpdir) / "noise_events.log")

        store = CacheStore(db_path)
        intel = ThreatIntelClient(store, api_key="", skip_private_ips=True)
        responder = ActionResponder(store, mode="dry-run", triage_log_path=log_path)

        benign_alert = {
            "rule": {
                "id": "100103",
                "level": 7,
                "description": "VAmPI API: HTTP 404 not found in Nginx access log.",
            },
            "data": {"srcip": "172.16.35.138"},
            "full_log": '172.16.35.138 - - [04/Dec/2026:15:45:00 +0530] "GET /robots.txt HTTP/1.1" 404 146 "-" "Mozilla/5.0"',
        }

        ctx = extract_ioc_context(benign_alert)
        intel_res = intel.lookup_ip(ctx["src_ip"])
        scoring = score_alert(ctx, intel_res, sensitive_paths=["/users/v1/login", "/users/v1/_debug"])
        action = responder.execute(ctx, intel_res, scoring)

        pending_before = store.get_pending_noise_alerts()
        assert len(pending_before) == 1, f"Expected 1 pending noise alert, got {len(pending_before)}"
        case_id = pending_before[0]["id"]
        assert pending_before[0]["status"] == "pending_analyst_ok"
        print(f"[PASS] Alert scored {scoring['risk_score']} ({scoring['verdict']}) -> action='{action}', status='pending_analyst_ok' (Case #{case_id})")

        # Simulate analyst confirming 'ok'
        approved = store.approve_and_close_alert(case_id, analyst="tanvi")
        assert approved is True, "Expected approval to succeed"

        pending_after = store.get_pending_noise_alerts()
        assert len(pending_after) == 0, "Expected 0 pending alerts after analyst 'ok'"
        print(f"[PASS] Analyst 'ok' closed Case #{case_id}; pending noise queue is now empty.")


if __name__ == "__main__":
    main()
