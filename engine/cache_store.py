import json
import sqlite3
import time
from pathlib import Path
from typing import Any, Dict, List, Optional


class CacheStore:
    def __init__(self, db_path: str) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS ioc_cache (
                    indicator TEXT PRIMARY KEY,
                    source TEXT NOT NULL,
                    abuse_score INTEGER NOT NULL,
                    payload_json TEXT NOT NULL,
                    cached_at INTEGER NOT NULL
                );

                CREATE TABLE IF NOT EXISTS seen_alerts (
                    dedup_key TEXT PRIMARY KEY,
                    last_seen INTEGER NOT NULL,
                    hit_count INTEGER NOT NULL DEFAULT 1
                );

                CREATE TABLE IF NOT EXISTS blocked_ips (
                    ip_address TEXT PRIMARY KEY,
                    reason TEXT NOT NULL,
                    risk_score INTEGER NOT NULL,
                    blocked_at INTEGER NOT NULL,
                    expires_at INTEGER NOT NULL,
                    active INTEGER NOT NULL DEFAULT 1
                );

                CREATE TABLE IF NOT EXISTS triage_audit (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at INTEGER NOT NULL,
                    src_ip TEXT,
                    rule_id TEXT,
                    risk_score INTEGER NOT NULL,
                    verdict TEXT NOT NULL,
                    action_taken TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'closed',
                    reviewed_by TEXT,
                    reviewed_at INTEGER,
                    details_json TEXT NOT NULL
                );
                """
            )
            # Migrate existing triage_audit table if upgrading from earlier version
            cols = {r["name"] for r in conn.execute("PRAGMA table_info(triage_audit)").fetchall()}
            if "status" not in cols:
                conn.execute("ALTER TABLE triage_audit ADD COLUMN status TEXT NOT NULL DEFAULT 'closed'")
            if "reviewed_by" not in cols:
                conn.execute("ALTER TABLE triage_audit ADD COLUMN reviewed_by TEXT")
            if "reviewed_at" not in cols:
                conn.execute("ALTER TABLE triage_audit ADD COLUMN reviewed_at INTEGER")

    def get_cached_ioc(self, indicator: str, ttl_seconds: int) -> Optional[Dict[str, Any]]:
        now = int(time.time())
        with self._connect() as conn:
            row = conn.execute(
                "SELECT abuse_score, payload_json, cached_at FROM ioc_cache WHERE indicator = ?",
                (indicator,),
            ).fetchone()
            if not row:
                return None
            if (now - int(row["cached_at"])) > ttl_seconds:
                return None
            data = json.loads(row["payload_json"])
            data["abuse_score"] = int(row["abuse_score"])
            data["from_cache"] = True
            return data

    def set_cached_ioc(self, indicator: str, source: str, abuse_score: int, payload: Dict[str, Any]) -> None:
        now = int(time.time())
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO ioc_cache (indicator, source, abuse_score, payload_json, cached_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(indicator) DO UPDATE SET
                    source = excluded.source,
                    abuse_score = excluded.abuse_score,
                    payload_json = excluded.payload_json,
                    cached_at = excluded.cached_at
                """,
                (indicator, source, abuse_score, json.dumps(payload), now),
            )

    def is_duplicate_alert(self, dedup_key: str, window_seconds: int = 120) -> bool:
        now = int(time.time())
        with self._connect() as conn:
            row = conn.execute(
                "SELECT last_seen, hit_count FROM seen_alerts WHERE dedup_key = ?",
                (dedup_key,),
            ).fetchone()
            if row and (now - int(row["last_seen"])) <= window_seconds:
                conn.execute(
                    "UPDATE seen_alerts SET last_seen = ?, hit_count = ? WHERE dedup_key = ?",
                    (now, int(row["hit_count"]) + 1, dedup_key),
                )
                return True
            conn.execute(
                """
                INSERT INTO seen_alerts (dedup_key, last_seen, hit_count)
                VALUES (?, ?, 1)
                ON CONFLICT(dedup_key) DO UPDATE SET
                    last_seen = excluded.last_seen,
                    hit_count = 1
                """,
                (dedup_key, now),
            )
            return False

    def record_block(self, ip_address: str, reason: str, risk_score: int, duration_minutes: int) -> None:
        now = int(time.time())
        expires_at = now + (duration_minutes * 60)
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO blocked_ips (ip_address, reason, risk_score, blocked_at, expires_at, active)
                VALUES (?, ?, ?, ?, ?, 1)
                ON CONFLICT(ip_address) DO UPDATE SET
                    reason = excluded.reason,
                    risk_score = excluded.risk_score,
                    blocked_at = excluded.blocked_at,
                    expires_at = excluded.expires_at,
                    active = 1
                """,
                (ip_address, reason, risk_score, now, expires_at),
            )

    def expire_old_blocks(self) -> List[str]:
        now = int(time.time())
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT ip_address FROM blocked_ips WHERE active = 1 AND expires_at <= ?",
                (now,),
            ).fetchall()
            expired_ips = [r["ip_address"] for r in rows]
            if expired_ips:
                conn.execute(
                    "UPDATE blocked_ips SET active = 0 WHERE active = 1 AND expires_at <= ?",
                    (now,),
                )
            return expired_ips

    def get_active_blocks(self) -> List[str]:
        now = int(time.time())
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT ip_address FROM blocked_ips WHERE active = 1 AND expires_at > ? ORDER BY ip_address",
                (now,),
            ).fetchall()
            return [r["ip_address"] for r in rows]

    def log_audit(
        self,
        src_ip: Optional[str],
        rule_id: Optional[str],
        risk_score: int,
        verdict: str,
        action_taken: str,
        details: Dict[str, Any],
        status: str = "closed",
    ) -> int:
        now = int(time.time())
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO triage_audit
                    (created_at, src_ip, rule_id, risk_score, verdict, action_taken, status, details_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (now, src_ip, rule_id, risk_score, verdict, action_taken, status, json.dumps(details)),
            )
            return int(cur.lastrowid)

    def get_pending_noise_alerts(self) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, created_at, src_ip, rule_id, risk_score, verdict, action_taken, status, details_json
                FROM triage_audit
                WHERE status = 'pending_analyst_ok'
                ORDER BY id ASC
                """
            ).fetchall()
            return [dict(r) for r in rows]

    def approve_and_close_alert(self, alert_id: int, analyst: str = "analyst") -> bool:
        now = int(time.time())
        with self._connect() as conn:
            cur = conn.execute(
                """
                UPDATE triage_audit
                SET status = 'closed_by_analyst',
                    action_taken = 'closed_after_analyst_ok',
                    reviewed_by = ?,
                    reviewed_at = ?
                WHERE id = ? AND status = 'pending_analyst_ok'
                """,
                (analyst, now, alert_id),
            )
            return cur.rowcount > 0
