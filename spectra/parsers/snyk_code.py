from __future__ import annotations

from typing import Any

from spectra.utils import norm_sev, sarif_sev


def _rules_by_id(run: dict[str, Any]) -> dict[str, dict[str, Any]]:
    tool = run.get("tool") if isinstance(run.get("tool"), dict) else {}
    driver = tool.get("driver") if isinstance(tool.get("driver"), dict) else {}
    rules = driver.get("rules") if isinstance(driver.get("rules"), list) else []
    out: dict[str, dict[str, Any]] = {}
    for rule in rules:
        if isinstance(rule, dict) and rule.get("id"):
            out[str(rule["id"])] = rule
    return out


def _rule_sev(rule: dict[str, Any]) -> str:
    props = rule.get("properties") if isinstance(rule.get("properties"), dict) else {}
    for key in ("severity", "problem.severity"):
        if props.get(key):
            return norm_sev(props[key])
    default_config = rule.get("defaultConfiguration")
    if isinstance(default_config, dict) and default_config.get("level"):
        return norm_sev(default_config["level"])
    return "info"


def _location(result: dict[str, Any]) -> tuple[str, int]:
    locations = result.get("locations")
    if not isinstance(locations, list) or not locations:
        return "", 0
    physical = locations[0].get("physicalLocation") if isinstance(locations[0], dict) else {}
    if not isinstance(physical, dict):
        return "", 0
    artifact = physical.get("artifactLocation") if isinstance(physical.get("artifactLocation"), dict) else {}
    region = physical.get("region") if isinstance(physical.get("region"), dict) else {}
    line = region.get("startLine")
    return str(artifact.get("uri") or ""), line if isinstance(line, int) and line > 0 else 0


def _where(result: dict[str, Any]) -> str:
    path, line = _location(result)
    return f"{path}:{line}" if path and line else path


def _message(result: dict[str, Any]) -> str:
    message = result.get("message")
    if isinstance(message, dict):
        return str(message.get("text") or "")
    return str(message or "")


def _parse_sarif(d: dict[str, Any] | None, source: str) -> list[dict[str, Any]]:
    if not isinstance(d, dict) or not isinstance(d.get("runs"), list):
        return []
    findings: list[dict[str, Any]] = []
    for run in d["runs"]:
        if not isinstance(run, dict) or not isinstance(run.get("results"), list):
            continue
        rules = _rules_by_id(run)
        for result in run["results"]:
            if not isinstance(result, dict):
                continue
            rule_id = str(result.get("ruleId") or "")
            sev = sarif_sev(result)
            if sev == "info" and rule_id in rules:
                sev = _rule_sev(rules[rule_id])
            file, line = _location(result)
            findings.append(
                {
                    "source": source,
                    "category": "sast",
                    "id": rule_id,
                    "severity": sev,
                    "where": _where(result),
                    "detail": _message(result),
                    "ecosystem": "code",
                    "layer": "code",
                    "fixed_in": "",
                    "cve": "",
                    "url": "",
                    "cwe": "",
                    "dep_chain": "",
                    "epss": "",
                    "risk_score": 0.0,
                    "file": file,
                    "line": line,
                }
            )
    return findings


def parse_snyk_code(d: dict[str, Any] | None) -> list[dict[str, Any]]:
    return _parse_sarif(d, "Snyk Code")

