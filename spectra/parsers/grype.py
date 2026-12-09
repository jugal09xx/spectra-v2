from __future__ import annotations

from typing import Any

from spectra.utils import cve_link, eco_from_purl, eco_norm, layer_of, norm_sev


def _first_url(refs: Any) -> str:
    if not isinstance(refs, list):
        return ""
    for ref in refs:
        if isinstance(ref, dict) and ref.get("url"):
            return str(ref["url"])
        if isinstance(ref, str):
            return ref
    return ""


def _first_cve(vuln_id: str, related: Any) -> str:
    if vuln_id.upper().startswith("CVE-"):
        return vuln_id
    if not isinstance(related, list):
        return ""
    for item in related:
        if isinstance(item, dict):
            candidate = str(item.get("id") or item.get("vulnerabilityID") or "")
        else:
            candidate = str(item or "")
        if candidate.upper().startswith("CVE-"):
            return candidate
    return ""


def _epss(vuln: dict[str, Any]) -> str:
    epss = vuln.get("epss")
    item = epss[0] if isinstance(epss, list) and epss else epss if isinstance(epss, dict) else None
    if not isinstance(item, dict):
        return ""
    score = item.get("score")
    percentile = item.get("percentile")
    if score is None:
        return ""
    try:
        pct = float(percentile)
        if pct <= 1:
            pct *= 100
        return f"{float(score):.4f} ({pct:.1f}th pct)"
    except (TypeError, ValueError):
        return str(score)


def _fixed_in(vuln: dict[str, Any]) -> str:
    fix = vuln.get("fix") if isinstance(vuln.get("fix"), dict) else {}
    versions = fix.get("versions") if isinstance(fix, dict) else None
    if isinstance(versions, list) and versions:
        return ", ".join(str(v) for v in versions)
    state = fix.get("state") if isinstance(fix, dict) else ""
    return str(state or "")


def _risk_score(vuln: dict[str, Any], match: dict[str, Any]) -> float:
    for obj in (vuln, match):
        for key in ("riskScore", "risk_score"):
            if isinstance(obj, dict) and obj.get(key) is not None:
                try:
                    return float(obj[key])
                except (TypeError, ValueError):
                    return 0.0
    return 0.0


def _location(artifact: dict[str, Any]) -> str:
    locations = artifact.get("locations")
    if not isinstance(locations, list):
        return ""
    for loc in locations:
        if isinstance(loc, dict):
            path = loc.get("path") or loc.get("realPath") or loc.get("accessPath")
        else:
            path = loc
        if path:
            return str(path)
    return ""


def parse_grype(d: dict[str, Any] | None) -> list[dict[str, Any]]:
    if not isinstance(d, dict) or not isinstance(d.get("matches"), list):
        return []

    findings: list[dict[str, Any]] = []
    for match in d["matches"]:
        if not isinstance(match, dict):
            continue
        vuln = match.get("vulnerability") if isinstance(match.get("vulnerability"), dict) else {}
        artifact = match.get("artifact") if isinstance(match.get("artifact"), dict) else {}

        vuln_id = str(vuln.get("id") or vuln.get("vulnerabilityID") or "")
        name = str(artifact.get("name") or "")
        version = str(artifact.get("version") or "")
        where = f"{name}@{version}" if name and version else name or version
        eco = eco_norm(artifact.get("type")) or eco_from_purl(artifact.get("purl"))
        cve = _first_cve(vuln_id, vuln.get("relatedVulnerabilities"))
        url = _first_url(vuln.get("references")) or cve_link(vuln_id) or cve_link(cve)

        findings.append(
            {
                "source": "Grype",
                "category": "vulns",
                "id": vuln_id,
                "severity": norm_sev(vuln.get("severity")),
                "where": where,
                "detail": str(vuln.get("description") or vuln.get("dataSource") or ""),
                "ecosystem": eco,
                "layer": layer_of(eco),
                "fixed_in": _fixed_in(vuln),
                "cve": cve,
                "url": url,
                "cwe": "",
                "dep_chain": "",
                "epss": _epss(vuln),
                "risk_score": _risk_score(vuln, match),
                "file": _location(artifact),
                "line": 0,
            }
        )
    return findings

