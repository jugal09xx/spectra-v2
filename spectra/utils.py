from __future__ import annotations

import hashlib
from collections import Counter
from typing import Any, Iterable

SEV_ORDER = ["critical", "high", "medium", "low", "info"]
RISK_WEIGHT = {"critical": 100, "high": 25, "medium": 5, "low": 1, "info": 0}
SECRET_WEIGHT = 40

OS_ECOS = {"deb", "apk", "rpm", "alpm", "apkindex"}

ECO_LABEL = {
    "nuget": ".NET",
    "dotnet": ".NET",
    "npm": "Node/JS",
    "yarn": "Node/JS",
    "pypi": "Python",
    "maven": "Java",
    "java-archive": "Java",
    "go-module": "Go",
    "golang": "Go",
    "go": "Go",
    "gem": "Ruby",
    "composer": "PHP",
    "cargo": "Rust",
    "deb": "Debian",
    "apk": "Alpine",
    "rpm": "RPM",
}

EXCLUDE_DIRS = {
    "reports",
    "node_modules",
    ".git",
    "vendor",
    ".venv",
    "venv",
    "env",
    "dist",
    "build",
    "target",
    "__pycache__",
    "__MACOSX",
    ".vs",
    "bin",
    "obj",
    ".idea",
    ".gradle",
}


def norm_sev(s: Any) -> str:
    raw = str(s or "").strip().lower()
    aliases = {
        "error": "high",
        "warning": "medium",
        "warn": "medium",
        "note": "info",
        "none": "info",
        "moderate": "medium",
        "negligible": "info",
        "unknown": "info",
    }
    sev = aliases.get(raw, raw)
    return sev if sev in SEV_ORDER else "info"


def sarif_sev(result: dict[str, Any]) -> str:
    props = result.get("properties") or {}
    if isinstance(props, dict) and props.get("severity"):
        return norm_sev(props.get("severity"))
    return norm_sev(result.get("level"))


def eco_norm(s: Any) -> str:
    raw = str(s or "").strip().lower()
    raw = raw.replace("pkg:", "").replace("_", "-")
    aliases = {
        "node": "npm",
        "nodejs": "npm",
        "javascript": "npm",
        "js": "npm",
        "python": "pypi",
        "pip": "pypi",
        "dotnet": "nuget",
        ".net": "nuget",
        "msbuild": "nuget",
        "gradle": "maven",
        "java": "maven",
        "go": "go-module",
        "golang": "go-module",
        "ruby": "gem",
        "php": "composer",
        "rust": "cargo",
        "alpine": "apk",
        "debian": "deb",
        "ubuntu": "deb",
        "redhat": "rpm",
        "centos": "rpm",
        "rocky": "rpm",
        "fedora": "rpm",
    }
    return aliases.get(raw, raw)


def layer_of(eco: Any) -> str:
    return "os" if eco_norm(eco) in OS_ECOS else "app"


def eco_from_purl(purl: Any) -> str:
    raw = str(purl or "")
    if not raw.startswith("pkg:"):
        return ""
    rest = raw[4:]
    eco = rest.split("/", 1)[0].split("@", 1)[0].split("?", 1)[0]
    return eco_norm(eco)


def cve_link(identifier: Any) -> str:
    ident = str(identifier or "")
    upper = ident.upper()
    if upper.startswith("CVE-"):
        return f"https://nvd.nist.gov/vuln/detail/{ident}"
    if upper.startswith("GHSA-"):
        return f"https://github.com/advisories/{ident}"
    if upper.startswith("SNYK-"):
        return f"https://security.snyk.io/vuln/{ident}"
    return ""


def make_uid(project: Any, category: Any, source: Any, identifier: Any, where: Any, detail: Any) -> str:
    parts = [project, category, source, identifier, where, detail]
    raw = "|".join(str(p or "") for p in parts)
    return hashlib.sha1(raw.encode("utf-8", errors="replace")).hexdigest()[:12]


def repo_type_label(eco_counts: dict[str, int]) -> str:
    if not eco_counts:
        return "Unknown"
    ordered = Counter(eco_counts).most_common()
    labels: list[str] = []
    seen: set[str] = set()
    for eco, _count in ordered:
        label = ECO_LABEL.get(eco_norm(eco), eco or "Unknown")
        if label not in seen:
            labels.append(label)
            seen.add(label)
        if len(labels) == 2:
            break
    return " + ".join(labels) if labels else "Unknown"


def sev_breakdown(findings: Iterable[dict[str, Any]]) -> dict[str, int]:
    counts = {sev: 0 for sev in SEV_ORDER}
    for finding in findings:
        counts[norm_sev(finding.get("severity"))] += 1
    return counts


def severity_at_or_above(severity: str, gate: str) -> bool:
    try:
        return SEV_ORDER.index(norm_sev(severity)) <= SEV_ORDER.index(norm_sev(gate))
    except ValueError:
        return False

