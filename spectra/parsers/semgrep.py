from __future__ import annotations

from typing import Any

from spectra.parsers.snyk_code import _parse_sarif
from spectra.utils import norm_sev


def _listish(value: Any) -> str:
    if isinstance(value, list):
        return ", ".join(str(v) for v in value)
    return str(value or "")


def _first_reference(metadata: dict[str, Any]) -> str:
    refs = metadata.get("references")
    if isinstance(refs, list) and refs:
        return str(refs[0])
    if isinstance(refs, str):
        return refs
    return ""


def parse_semgrep(d: dict[str, Any] | None) -> list[dict[str, Any]]:
    if not isinstance(d, dict) or not isinstance(d.get("results"), list):
        return []

    findings: list[dict[str, Any]] = []
    for result in d["results"]:
        if not isinstance(result, dict):
            continue
        extra = result.get("extra") if isinstance(result.get("extra"), dict) else {}
        metadata = extra.get("metadata") if isinstance(extra.get("metadata"), dict) else {}
        check_id = str(result.get("check_id") or "")
        path = str(result.get("path") or "")
        start = result.get("start") if isinstance(result.get("start"), dict) else {}
        line = start.get("line")
        where = f"{path}:{line}" if path and line else path
        owasp = _listish(metadata.get("owasp"))
        confidence = _listish(metadata.get("confidence"))
        dep_parts = []
        if owasp:
            dep_parts.append(f"OWASP {owasp}")
        if confidence:
            dep_parts.append(f"confidence {confidence}")

        findings.append(
            {
                "source": "Semgrep",
                "category": "sast",
                "id": check_id.split(".")[-1] if check_id else "",
                "severity": norm_sev(extra.get("severity")),
                "where": where,
                "detail": str(extra.get("message") or ""),
                "ecosystem": "code",
                "layer": "code",
                "fixed_in": "",
                "cve": "",
                "url": _first_reference(metadata),
                "cwe": _listish(metadata.get("cwe")),
                "dep_chain": " - ".join(dep_parts),
                "epss": "",
                "risk_score": 0.0,
                "file": path,
                "line": line if isinstance(line, int) else 0,
            }
        )
    return findings


def parse_semgrep_sarif(d: dict[str, Any] | None) -> list[dict[str, Any]]:
    findings = _parse_sarif(d, "Semgrep")
    for finding in findings:
        finding["category"] = "sast"
    return findings

