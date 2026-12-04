import json
import subprocess
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional

from engine.cache_store import CacheStore


class ActionResponder:
    def __init__(
        self,
        cache_store: CacheStore,
        mode: str = "dry-run",
        block_duration_minutes: int = 60,
        nginx_blocklist_path: str = "/etc/nginx/conf.d/soar_blocklist.conf",
        nginx_reload_cmd: str = "sudo /usr/sbin/nginx -t && sudo /bin/systemctl reload nginx",
        webhook_url: str = "",
        triage_log_path: str = "/opt/wazuh-soar-triage/data/triage_events.log",
    ) -> None:
        self.cache_store = cache_store
        self.mode = mode
        self.block_duration_minutes = block_duration_minutes
        self.nginx_blocklist_path = Path(nginx_blocklist_path)
        self.nginx_reload_cmd = nginx_reload_cmd
        self.webhook_url = (webhook_url or "").strip()
        self.triage_log_path = Path(triage_log_path)
        self.triage_log_path.parent.mkdir(parents=True, exist_ok=True)

    def _write_log(self, record: Dict[str, Any]) -> None:
        with self.triage_log_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record) + "\n")

    def _sync_nginx_blocklist(self, active_ips: List[str]) -> bool:
        lines = [
            "# Managed automatically by wazuh-soar-triage",
            *[f"deny {ip};" for ip in active_ips],
            "",
        ]
        self.nginx_blocklist_path.parent.mkdir(parents=True, exist_ok=True)
        self.nginx_blocklist_path.write_text("\n".join(lines), encoding="utf-8")
        proc = subprocess.run(self.nginx_reload_cmd, shell=True, capture_output=True, text=True)
        return proc.returncode == 0

    def _send_webhook(self, payload: Dict[str, Any]) -> None:
        if not self.webhook_url:
            return
        try:
            data = json.dumps(payload).encode("utf-8")
            req = urllib.request.Request(
                self.webhook_url,
                data=data,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            urllib.request.urlopen(req, timeout=4)
        except Exception:
            pass

    def execute(
        self,
        ioc_ctx: Dict[str, Any],
        intel: Dict[str, Any],
        scoring: Dict[str, Any],
    ) -> str:
        src_ip: Optional[str] = ioc_ctx.get("src_ip")
        verdict = scoring["verdict"]
        score = scoring["risk_score"]

        expired = self.cache_store.expire_old_blocks()
        if expired and self.mode == "nginx":
            self._sync_nginx_blocklist(self.cache_store.get_active_blocks())

        action_taken = "logged_only"
        status = "closed"

        if verdict == "auto_block" and src_ip:
            reason = f"Rule {ioc_ctx.get('rule_id')} ({ioc_ctx.get('rule_description')})"
            self.cache_store.record_block(src_ip, reason, score, self.block_duration_minutes)
            if self.mode == "nginx":
                ok = self._sync_nginx_blocklist(self.cache_store.get_active_blocks())
                action_taken = "nginx_blocked_and_reloaded" if ok else "nginx_block_failed_check_config"
            elif self.mode == "dry-run":
                action_taken = f"dry_run_would_block_{src_ip}"
            else:
                action_taken = f"recorded_block_{self.mode}"
            status = "contained"
        elif verdict == "analyst_review":
            action_taken = "flagged_for_analyst_review"
            status = "open_review"
        else:
            # Benign noise: notify analyst first and hold in pending_analyst_ok until analyst confirms OK
            action_taken = "notified_analyst_awaiting_ok"
            status = "pending_analyst_ok"

        case_id = self.cache_store.log_audit(
            src_ip=src_ip,
            rule_id=ioc_ctx.get("rule_id"),
            risk_score=score,
            verdict=verdict,
            action_taken=action_taken,
            details={"ioc": ioc_ctx, "intel": intel, "scoring": scoring},
            status=status,
        )

        notification = {
            "case_id": case_id,
            "status": status,
            "verdict": verdict,
            "score": score,
            "ip": src_ip,
            "rule_id": ioc_ctx.get("rule_id"),
            "rule_description": ioc_ctx.get("rule_description"),
            "action": action_taken,
        }
        self._send_webhook(notification)

        record = {
            "case_id": case_id,
            "src_ip": src_ip,
            "rule_id": ioc_ctx.get("rule_id"),
            "risk_score": score,
            "verdict": verdict,
            "status": status,
            "action_taken": action_taken,
            "intel_source": intel.get("source"),
            "abuse_score": intel.get("abuse_score"),
            "from_cache": intel.get("from_cache"),
        }
        self._write_log(record)
        return action_taken
