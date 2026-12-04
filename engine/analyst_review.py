#!/usr/bin/env python3
import getpass
import json
import sys
from datetime import datetime
from pathlib import Path

PROJECT_ROOT = Path("/opt/wazuh-soar-triage")
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from engine.cache_store import CacheStore

DB_PATH = "/opt/wazuh-soar-triage/data/soar_state.db"
LOG_PATH = Path("/opt/wazuh-soar-triage/data/triage_events.log")


def main() -> int:
    store = CacheStore(DB_PATH)
    analyst = getpass.getuser()
    pending = store.get_pending_noise_alerts()

    if not pending:
        print("No benign_noise alerts awaiting analyst approval.")
        return 0

    print(f"=== {len(pending)} Benign-Noise Alert(s) Awaiting Analyst Confirmation ===\n")

    for item in pending:
        details = json.loads(item["details_json"])
        ioc = details.get("ioc", {})
        ts = datetime.fromtimestamp(item["created_at"]).strftime("%Y-%m-%d %H:%M:%S")

        print(f"Case ID   : #{item['id']}")
        print(f"Timestamp : {ts}")
        print(f"Rule      : {item['rule_id']} - {ioc.get('rule_description', 'N/A')}")
        print(f"Source IP : {item['src_ip'] or 'None (Host/Local event)'}")
        print(f"Risk Score: {item['risk_score']}/100 ({item['verdict']})")
        print(f"Raw Log   : {ioc.get('full_log', '')[:140]}")

        answer = input("Type 'ok' to close this alert (or Enter to skip): ").strip().lower()
        if answer == "ok":
            if store.approve_and_close_alert(item["id"], analyst=analyst):
                LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
                with LOG_PATH.open("a", encoding="utf-8") as fh:
                    fh.write(
                        json.dumps(
                            {
                                "case_id": item["id"],
                                "src_ip": item["src_ip"],
                                "rule_id": item["rule_id"],
                                "status": "closed_by_analyst",
                                "action_taken": "closed_after_analyst_ok",
                                "reviewed_by": analyst,
                            }
                        )
                        + "\n"
                    )
                print(f"-> Case #{item['id']} confirmed OK and CLOSED by {analyst}.\n")
        else:
            print(f"-> Skipped Case #{item['id']} (still pending analyst OK).\n")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
