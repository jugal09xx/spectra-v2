from __future__ import annotations

from typing import Any

from spectra.utils import cve_link, eco_norm, layer_of, norm_sev


def _target_file(entry: dict[str, Any]) -> str:
    return str(entry.get("displayTargetFile") or entry.get("targetFile") or "")


def _iter_vulnerabilities(d: Any) -> list[tuple[dict[str, Any], str, str]]:
    items: list[tuple[dict[str, Any], str, str]] = []
    if isinstance(d, list):
        for entry in d:
            if isinstance(entry, dict) and isinstance(entry.get("vulnerabilities"), list):
                manager = str(entry.get("packageManager") or "")
                target = _target_file(entry)
                items.extend((v, manager, target) for v in entry["vulnerabilities"] if isinstance(v, dict))
            elif isinstance(entry, dict):
                items.append((entry, str(entry.get("packageManager") or ""), _target_file(entry)))
    elif isinstance(d, dict):
        manager = str(d.get("packageManager") or "")
        target = _target_file(d)
        vulns = d.get("vulnerabilities")
        if isinstance(vulns, list):
            items.extend((v, manager, target) for v in vulns if isinstance(v, dict))
        else:
            items.append((d, manager, target))
    return items


def _dep_chain(vuln: dict[str, Any]) -> str:
    chain = vuln.get("from")
    if not isinstance(chain, list) or not chain:
        return ""
    if len(chain) <= 2:
        return "direct"
    return f"transitive ({len(chain) - 2} deep)"


def _where(vuln: dict[str, Any]) -> str:
    pkg = str(vuln.get("packageName") or vuln.get("name") or "")
    version = str(vuln.get("version") or "")
    if pkg and version:
        return f"{pkg}@{version}"
    chain = vuln.get("from")
    if isinstance(chain, list) and chain:
        return str(chain[-1])
    return pkg or version


def _join(value: Any) -> str:
    if isinstance(value, list):
        return ", ".join(str(v) for v in value)
    return str(value or "")


def _risk_score(vuln: dict[str, Any]) -> float:
    for key in ("riskScore", "risk_score", "cvssScore"):
        if vuln.get(key) is not None:
            try:
                return float(vuln[key])
            except (TypeError, ValueError):
                return 0.0
    return 0.0


def parse_snyk_sca(d: Any) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for vuln, project_manager, target_file in _iter_vulnerabilities(d):
        identifiers = vuln.get("identifiers") if isinstance(vuln.get("identifiers"), dict) else {}
        cves = identifiers.get("CVE") if isinstance(identifiers, dict) else []
        cwes = identifiers.get("CWE") if isinstance(identifiers, dict) else []
        cve = str(cves[0]) if isinstance(cves, list) and cves else ""
        eco = eco_norm(vuln.get("packageManager") or project_manager)
        fixed = vuln.get("fixedIn")
        more_info = vuln.get("moreInfo")
        url = ""
        if isinstance(more_info, list) and more_info:
            url = str(more_info[0])
        elif isinstance(more_info, str):
            url = more_info

        identifier = str(vuln.get("id") or vuln.get("title") or "")
        findings.append(
            {
                "source": "Snyk",
                "category": "vulns",
                "id": identifier,
                "severity": norm_sev(vuln.get("severity")),
                "where": _where(vuln),
                "detail": str(vuln.get("description") or vuln.get("title") or ""),
                "ecosystem": eco,
                "layer": layer_of(eco),
                "fixed_in": str(fixed[0]) if isinstance(fixed, list) and fixed else str(fixed or ""),
                "cve": cve,
                "url": url or cve_link(identifier) or cve_link(cve),
                "cwe": _join(cwes),
                "dep_chain": _dep_chain(vuln),
                "epss": "",
                "risk_score": _risk_score(vuln),
                "file": target_file,
                "line": 0,
            }
        )
    return findings

