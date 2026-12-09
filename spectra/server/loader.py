from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from spectra.parsers import (
    parse_gitleaks,
    parse_grype,
    parse_sbom,
    parse_semgrep,
    parse_semgrep_sarif,
    parse_snyk_code,
    parse_snyk_sca,
)
from spectra.utils import OS_ECOS, RISK_WEIGHT, SECRET_WEIGHT, make_uid, repo_type_label, sev_breakdown


def _load(path: Path) -> Any:
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, json.JSONDecodeError):
        return None


def _normalize_finding(finding: dict[str, Any]) -> dict[str, Any]:
    defaults = {
        "uid": "",
        "source": "",
        "category": "",
        "id": "",
        "severity": "info",
        "where": "",
        "detail": "",
        "ecosystem": "",
        "layer": "app",
        "fixed_in": "",
        "cve": "",
        "url": "",
        "cwe": "",
        "dep_chain": "",
        "epss": "",
        "risk_score": 0.0,
        "file": "",
        "line": 0,
    }
    normalized = defaults | {k: v for k, v in finding.items() if k in defaults}
    try:
        normalized["line"] = max(0, int(normalized["line"] or 0))
    except (TypeError, ValueError):
        normalized["line"] = 0
    normalized["file"] = str(normalized["file"] or "")
    return normalized


def _source_path(root: Path) -> str:
    """Where the scanned project lives. Recorded in meta.json by `spectra scan`; older reports
    fall back to the default layout, where reports/ sits next to the project folders."""
    meta = _load(root / "meta.json")
    if isinstance(meta, dict) and meta.get("source_path"):
        return str(meta["source_path"])
    guess = root.resolve().parent.parent / root.name
    return str(guess) if guess.is_dir() else ""


def _stamp(project: str, findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    stamped: list[dict[str, Any]] = []
    for finding in findings:
        item = _normalize_finding(finding)
        item["uid"] = make_uid(project, item["category"], item["source"], item["id"], item["where"], item["detail"])
        stamped.append(item)
    return stamped


def load_project(pdir: str) -> dict[str, Any]:
    root = Path(pdir)
    name = root.name

    vulns = parse_grype(_load(root / "grype.json")) + parse_snyk_sca(_load(root / "snyk-sca.json"))
    sem = parse_semgrep(_load(root / "semgrep.json"))
    if not sem:
        sem = parse_semgrep_sarif(_load(root / "semgrep.sarif"))
    sast = sem + parse_snyk_code(_load(root / "snyk-code.sarif"))
    secrets = parse_gitleaks(_load(root / "gitleaks.json"))
    components, method, eco_counts = parse_sbom(_load(root / "sbom.cdx.json"), _load(root / "sbom.spdx.json"))

    vulns = _stamp(name, vulns)
    sast = _stamp(name, sast)
    secrets = _stamp(name, secrets)
    all_findings = vulns + sast + secrets
    risk_score = sum(RISK_WEIGHT.get(f["severity"], 0) for f in vulns + sast) + SECRET_WEIGHT * len(secrets)

    return {
        "name": name,
        "source_path": _source_path(root),
        "risk_score": int(risk_score),
        "components": components,
        "os_packages": sum(eco_counts.get(eco, 0) for eco in OS_ECOS),
        "scan_method": method,
        "repo_type": repo_type_label(eco_counts),
        "ecosystem_counts": eco_counts,
        "tools_ran": {
            "syft": (root / "sbom.cdx.json").exists() or (root / "sbom.spdx.json").exists(),
            "grype": (root / "grype.json").exists(),
            "gitleaks": (root / "gitleaks.json").exists(),
            "semgrep": (root / "semgrep.json").exists() or (root / "semgrep.sarif").exists(),
            "snyk_sca": (root / "snyk-sca.json").exists(),
            "snyk_code": (root / "snyk-code.sarif").exists(),
        },
        "breakdown": sev_breakdown(all_findings),
        "counts": {"vulns": len(vulns), "sast": len(sast), "secrets": len(secrets)},
        "findings": {"vulns": vulns, "sast": sast, "secrets": secrets},
    }


def load_all(reports_dir: str) -> dict[str, Any]:
    root = Path(reports_dir)
    projects = []
    if root.exists():
        for child in sorted(root.iterdir(), key=lambda p: p.name.lower()):
            if child.is_dir():
                projects.append(load_project(str(child)))
    projects.sort(key=lambda p: p["risk_score"], reverse=True)

    all_findings: list[dict[str, Any]] = []
    total_secrets = 0
    total_components = 0
    n_image = 0
    n_source = 0
    for project in projects:
        buckets = project.get("findings", {})
        for bucket in ("vulns", "sast", "secrets"):
            all_findings.extend(buckets.get(bucket, []))
        total_secrets += project.get("counts", {}).get("secrets", 0)
        total_components += project.get("components", 0)
        if project.get("scan_method") == "image":
            n_image += 1
        else:
            n_source += 1

    return {
        "generated": datetime.now(timezone.utc).isoformat(),
        "reports_dir": str(root.resolve()),
        "projects": projects,
        "totals": sev_breakdown(all_findings),
        "total_secrets": total_secrets,
        "total_components": total_components,
        "total_findings": len(all_findings),
        "project_count": len(projects),
        "n_image": n_image,
        "n_source": n_source,
    }

