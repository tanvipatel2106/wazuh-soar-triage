import json
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, Optional

from engine.cache_store import CacheStore
from engine.ioc_extractor import is_private_or_reserved_ip


class ThreatIntelClient:
    def __init__(
        self,
        cache_store: CacheStore,
        api_key: str = "",
        max_age_days: int = 90,
        cache_ttl_hours: int = 24,
        timeout_seconds: int = 5,
        skip_private_ips: bool = True,
    ) -> None:
        self.cache_store = cache_store
        self.api_key = (api_key or "").strip()
        self.max_age_days = max_age_days
        self.cache_ttl_seconds = max(1, int(cache_ttl_hours)) * 3600
        self.timeout_seconds = timeout_seconds
        self.skip_private_ips = skip_private_ips

    def lookup_ip(self, ip_address: Optional[str]) -> Dict[str, Any]:
        if not ip_address:
            return {
                "indicator": None,
                "source": "none",
                "abuse_score": 0,
                "from_cache": False,
                "status": "missing_ip",
            }

        if self.skip_private_ips and is_private_or_reserved_ip(ip_address):
            return {
                "indicator": ip_address,
                "source": "local_policy",
                "abuse_score": 0,
                "from_cache": False,
                "status": "skipped_private_ip",
            }

        cached = self.cache_store.get_cached_ioc(ip_address, self.cache_ttl_seconds)
        if cached is not None:
            return cached

        if not self.api_key:
            return {
                "indicator": ip_address,
                "source": "unconfigured",
                "abuse_score": 0,
                "from_cache": False,
                "status": "no_api_key",
            }

        query = urllib.parse.urlencode(
            {
                "ipAddress": ip_address,
                "maxAgeInDays": str(self.max_age_days),
            }
        )
        url = f"https://api.abuseipdb.com/api/v2/check?{query}"
        req = urllib.request.Request(
            url,
            headers={
                "Key": self.api_key,
                "Accept": "application/json",
                "User-Agent": "wazuh-soar-triage/1.0",
            },
        )

        try:
            with urllib.request.urlopen(req, timeout=self.timeout_seconds) as resp:
                body = json.loads(resp.read().decode("utf-8"))
                data = body.get("data", {}) if isinstance(body, dict) else {}
                score = int(data.get("abuseConfidenceScore", 0) or 0)
                payload = {
                    "indicator": ip_address,
                    "source": "abuseipdb",
                    "abuse_score": score,
                    "country_code": data.get("countryCode"),
                    "isp": data.get("isp"),
                    "total_reports": data.get("totalReports", 0),
                    "from_cache": False,
                    "status": "ok",
                }
                self.cache_store.set_cached_ioc(ip_address, "abuseipdb", score, payload)
                return payload
        except (urllib.error.URLError, TimeoutError, ValueError) as exc:
            return {
                "indicator": ip_address,
                "source": "abuseipdb",
                "abuse_score": 0,
                "from_cache": False,
                "status": f"error:{exc}",
            }
