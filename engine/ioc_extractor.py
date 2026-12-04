import ipaddress
import re
from typing import Any, Dict, Optional


HTTP_PATH_RE = re.compile(r'"(?:GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s+([^\s"]+)')


def is_private_or_reserved_ip(ip_str: Optional[str]) -> bool:
    if not ip_str:
        return True
    try:
        ip_obj = ipaddress.ip_address(ip_str.strip())
        return bool(
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_reserved
            or ip_obj.is_multicast
        )
    except ValueError:
        return True


def extract_ioc_context(alert: Dict[str, Any]) -> Dict[str, Any]:
    rule = alert.get("rule", {}) if isinstance(alert.get("rule"), dict) else {}
    data = alert.get("data", {}) if isinstance(alert.get("data"), dict) else {}
    full_log = str(alert.get("full_log", ""))

    src_ip = data.get("srcip") or alert.get("srcip")
    if isinstance(src_ip, str):
        src_ip = src_ip.strip() or None

    path_match = HTTP_PATH_RE.search(full_log)
    request_path = path_match.group(1) if path_match else None

    rule_id = str(rule.get("id", "unknown"))
    rule_level = int(rule.get("level", 0) or 0)
    rule_description = str(rule.get("description", ""))

    return {
        "src_ip": src_ip,
        "is_private_ip": is_private_or_reserved_ip(src_ip),
        "request_path": request_path,
        "rule_id": rule_id,
        "rule_level": rule_level,
        "rule_description": rule_description,
        "full_log": full_log,
    }
