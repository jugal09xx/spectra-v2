from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from spectra.parsers import (
    parse_gitleaks,
    parse_grype,
    parse_semgrep,
    parse_snyk_code,
    parse_snyk_sca,
)
from spectra.server import api as api_module
from spectra.server import editor
from spectra.server.app import create_app


@pytest.fixture()
def project(tmp_path: Path) -> Path:
    root = tmp_path / "work" / "shop"
    (root / "src").mkdir(parents=True)
    (root / "src" / "app.py").write_text("a\nb\neval(x)\n", encoding="utf-8")
    (root / "package-lock.json").write_text(
        '{\n  "name": "shop",\n  "packages": {\n    "node_modules/lodash": {\n      "version": "4.17.20"\n    }\n  },\n  "dependencies": {\n    "lodash": "^4.17.20"\n  }\n}\n',
        encoding="utf-8",
    )
    (tmp_path / "secret.txt").write_text("outside", encoding="utf-8")
    return root


def test_resolve_file_variants(project: Path):
    app = (project / "src" / "app.py").resolve()
    assert editor.resolve_file(project, "src/app.py") == app
    assert editor.resolve_file(project, "/src/app.py") == app  # grype-style root-relative
    assert editor.resolve_file(project, str(app)) == app  # gitleaks-style absolute
    assert editor.resolve_file(project, app.as_uri()) == app  # SARIF file:// URI
    assert editor.resolve_file(project, "src/missing.py") is None
    assert editor.resolve_file(project, "") is None


def test_resolve_file_refuses_paths_outside_project(project: Path):
    assert editor.resolve_file(project, "../../secret.txt") is None
    assert editor.resolve_file(project, str(project.parent.parent / "secret.txt")) is None


def test_package_name_and_find_line(project: Path):
    assert editor.package_name("lodash@4.17.20") == "lodash"
    assert editor.package_name("@scope/pkg@1.0.0") == "@scope/pkg"
    assert editor.package_name("@scope/pkg") == "@scope/pkg"
    assert editor.find_line(project / "package-lock.json", "lodash") == 9  # quoted key beats "node_modules/lodash" on line 4
    assert editor.find_line(project / "package-lock.json", "react") == 0


def test_target_for_vuln_finds_manifest_line_and_os_falls_back_to_dockerfile(project: Path):
    finding = {"file": "/package-lock.json", "line": 0, "category": "vulns", "where": "lodash@4.17.20", "layer": "app"}
    assert editor.target_for(finding, project) == ((project / "package-lock.json").resolve(), 9)
    (project / "Dockerfile").write_text("FROM debian\n", encoding="utf-8")
    os_finding = {"file": "/usr/lib/x", "line": 0, "category": "vulns", "where": "openssl@3", "layer": "os"}
    assert editor.target_for(os_finding, project)[0] == (project / "Dockerfile").resolve()
    with pytest.raises(editor.EditorError) as exc:
        editor.target_for({"file": "", "layer": "code"}, project)
    assert exc.value.status == 404


def test_parsers_record_file_and_line():
    g = parse_gitleaks([{"File": "/abs/shop/.env", "StartLine": 4, "RuleID": "aws"}])[0]
    assert (g["file"], g["line"]) == ("/abs/shop/.env", 4)
    s = parse_semgrep({"results": [{"check_id": "a.b", "path": "src/app.py", "start": {"line": 3}, "extra": {}}]})[0]
    assert (s["file"], s["line"]) == ("src/app.py", 3)
    sarif = {"runs": [{"results": [{"ruleId": "r", "locations": [{"physicalLocation": {"artifactLocation": {"uri": "src/x.js"}, "region": {"startLine": 7}}}]}]}]}
    c = parse_snyk_code(sarif)[0]
    assert (c["file"], c["line"], c["where"]) == ("src/x.js", 7, "src/x.js:7")
    gr = parse_grype({"matches": [{"vulnerability": {"id": "CVE-1"}, "artifact": {"name": "lodash", "version": "1", "locations": [{"path": "/package-lock.json"}]}}]})[0]
    assert (gr["file"], gr["line"]) == ("/package-lock.json", 0)
    sca = parse_snyk_sca([{"displayTargetFile": "package.json", "packageManager": "npm", "vulnerabilities": [{"id": "SNYK-1", "packageName": "lodash", "version": "1"}]}])[0]
    assert sca["file"] == "package.json"


def _reports(tmp_path: Path, project: Path) -> Path:
    reports = tmp_path / "reports"
    out = reports / project.name
    out.mkdir(parents=True)
    (out / "meta.json").write_text(json.dumps({"source_path": str(project)}), encoding="utf-8")
    sem = {"results": [{"check_id": "x.eval", "path": "src/app.py", "start": {"line": 3}, "extra": {"severity": "ERROR", "message": "eval"}}]}
    (out / "semgrep.json").write_text(json.dumps(sem), encoding="utf-8")
    return reports


def _client(reports: Path, host: str = "127.0.0.1") -> TestClient:
    return TestClient(create_app(str(reports), editor="code"), client=(host, 50000))


def _uid(client: TestClient) -> str:
    findings = client.get("/api/findings").json()
    assert findings[0]["file"] == "src/app.py"
    return findings[0]["uid"]


def test_open_endpoint_launches_editor_with_project_root(tmp_path: Path, project: Path, monkeypatch):
    calls = []
    monkeypatch.setattr(api_module, "find_editor", lambda preferred: "/usr/bin/code")
    monkeypatch.setattr(api_module, "launch", lambda *args: calls.append(args))
    client = _client(_reports(tmp_path, project))
    res = client.post(f"/api/open/{_uid(client)}")
    assert res.status_code == 200, res.text
    assert calls == [("/usr/bin/code", project.resolve(), (project / "src" / "app.py").resolve(), 3)]
    assert client.get("/api/projects").json()[0]["source_path"] == str(project)


def test_open_endpoint_guards(tmp_path: Path, project: Path, monkeypatch):
    monkeypatch.setattr(api_module, "find_editor", lambda preferred: None)
    monkeypatch.setattr(api_module, "launch", lambda *args: pytest.fail("must not launch"))
    reports = _reports(tmp_path, project)
    client = _client(reports)
    uid = _uid(client)
    assert client.post("/api/open/nope").status_code == 404
    assert client.post(f"/api/open/{uid}", headers={"Origin": "https://evil.example"}).status_code == 403
    res = client.post(f"/api/open/{uid}")
    assert res.status_code == 503 and "not found on PATH" in res.json()["detail"]
    remote = _client(reports, host="192.168.1.20")
    assert remote.post(f"/api/open/{uid}").status_code == 403
