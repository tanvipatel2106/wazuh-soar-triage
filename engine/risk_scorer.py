from typing import Any, Dict, List


def score_alert(
    ioc_ctx: Dict[str, Any],
    intel: Dict[str, Any],
    sensitive_paths: List[str],
    low_threshold: int = 40,
    high_threshold: int = 75,
) -> Dict[str, Any]:
    rule_level = int(ioc_ctx.get("rule_level", 0) or 0)
    abuse_score = int(intel.get("abuse_score", 0) or 0)
    request_path = ioc_ctx.get("request_path") or ""

    # Weight Wazuh rule severity (up to ~40 pts) + threat intel score (up to ~50 pts) + sensitive endpoint (+10 pts)
    rule_component = min(40, max(0, rule_level * 3))
    intel_component = int(round(max(0, min(100, abuse_score)) * 0.5))
    path_bonus = 10 if any(sp in request_path for sp in sensitive_paths) else 0

    total_score = min(100, rule_component + intel_component + path_bonus)

    if total_score >= high_threshold:
        verdict = "auto_block"
    elif total_score >= low_threshold:
        verdict = "analyst_review"
    else:
        verdict = "benign_noise"

    return {
        "risk_score": total_score,
        "verdict": verdict,
        "breakdown": {
            "rule_component": rule_component,
            "intel_component": intel_component,
            "path_bonus": path_bonus,
        },
    }
