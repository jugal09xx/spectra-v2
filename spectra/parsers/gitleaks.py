from __future__ import annotations

from typing import Any


def _int(value: Any) -> int:
    try:
        return max(0, int(value))
    except (TypeError, ValueError):
        return 0


def parse_gitleaks(d: Any) -> list[dict[str, Any]]:
    if not isinstance(d, list):
        return []
    findings: list[dict[str, Any]] = []
    for item in d:
        if not isinstance(item, dict):
            continue
        path = str(item.get("File") or item.get("file") or "")
        line = item.get("StartLine") or item.get("startLine") or item.get("Line")
        where = f"{path}:{line}" if path and line else path
        findings.append(
            {
                "source": "Gitleaks",
                "category": "secrets",
                "id": str(item.get("RuleID") or item.get("RuleId") or item.get("rule") or ""),
                "severity": "high",
                "where": where,
                "detail": str(item.get("Description") or item.get("description") or ""),
                "ecosystem": "secret",
                "layer": "code",
                "fixed_in": "",
                "cve": "",
                "url": "",
                "cwe": "",
                "dep_chain": "",
                "epss": "",
                "risk_score": 0.0,
                "file": path,
                "line": _int(line),
            }
        )
    return findings

