from __future__ import annotations

import subprocess
import sys
import time
from pathlib import Path

import pytest
from click.testing import CliRunner

from spectra.cli import main as cli
from spectra.cli import scanner


@pytest.fixture()
def base(tmp_path: Path) -> Path:
    for name in ["api", "web-admin", "web-shop", "legacy"]:
        (tmp_path / name).mkdir()
        (tmp_path / name / "main.py").write_text("print(1)\n", encoding="utf-8")
    return tmp_path


def run(args, base: Path, **kwargs):
    return CliRunner().invoke(cli.main, ["scan", "-b", str(base), "-c", str(base / "none.yaml"), *args], **kwargs)


def test_list_projects_with_filters(base: Path):
    result = run(["--list-projects", "-p", "web-*,api", "-x", "web-shop"], base)
    assert result.exit_code == 0, result.output
    assert result.output.split() == ["api", "web-admin"]


def test_unknown_project_is_usage_error(base: Path):
    result = run(["--list-projects", "-p", "nope"], base)
    assert result.exit_code == 2 and "No project matches: nope" in result.output


def test_config_projects_used_when_no_flags(base: Path):
    (base / "spectra.yaml").write_text("exclude_projects: [legacy, 'web-*']\n", encoding="utf-8")
    result = CliRunner().invoke(cli.main, ["scan", "-b", str(base), "-c", str(base / "spectra.yaml"), "--list-projects"])
    assert result.output.split() == ["api"]


def test_interactive_select(base: Path):
    result = run(["--list-projects", "-i"], base, input="9\n1,3\n")
    assert "out of range" in result.output
    assert result.output.strip().splitlines()[-2:] == ["api", "web-admin"]


def test_scan_updates_grype_db_once_then_scans_selected(base: Path, monkeypatch):
    events = []
    monkeypatch.setattr(cli, "print_tool_table", lambda **kw: None)
    monkeypatch.setattr(cli, "check_tools", lambda: {"grype": True, "semgrep": True})
    monkeypatch.setattr(cli, "detect_supported_flags", lambda: frozenset({"--config", "--jobs"}))
    monkeypatch.setattr(cli, "update_grype_db", lambda log: events.append(("db", Path(log).name)) or (True, "updated"))
    monkeypatch.setattr(cli, "scan_project", lambda p, r, **kw: events.append(("scan", Path(p).name, kw["grype_db_fresh"], kw["semgrep_settings"].jobs)))
    result = run(["--no-auth", "-p", "api,legacy", "--semgrep-jobs", "2"], base)
    assert result.exit_code == 0, result.output
    assert events == [("db", "grype-db.log"), ("scan", "api", True, 2), ("scan", "legacy", True, 2)]


def test_scan_db_failure_warns_and_skip_flag(base: Path, monkeypatch):
    events = []
    monkeypatch.setattr(cli, "print_tool_table", lambda **kw: None)
    monkeypatch.setattr(cli, "check_tools", lambda: {"grype": True})
    monkeypatch.setattr(cli, "update_grype_db", lambda log: events.append("db") or (False, "network down"))
    monkeypatch.setattr(cli, "scan_project", lambda p, r, **kw: events.append(kw["grype_db_fresh"]))
    result = run(["--no-auth", "-p", "api"], base)
    assert result.exit_code == 0 and "grype db update failed (network down)" in result.output
    assert events == ["db", False]
    events.clear()
    run(["--no-auth", "-p", "api", "--skip-db-update"], base)
    assert events == [False]


def test_run_timeout_kills_process_tree(tmp_path: Path):
    marker = tmp_path / "grandchild-survived"
    # Parent spawns a grandchild that writes a marker after 3s; both must die at the 1s timeout.
    grandchild = f"import time, pathlib; time.sleep(3); pathlib.Path(r'{marker}').write_text('x')"
    parent = f"import subprocess, sys, time; subprocess.Popen([sys.executable, '-c', {grandchild!r}]); time.sleep(30)"
    log = tmp_path / "scan.log"
    start = time.monotonic()
    code = scanner._run([sys.executable, "-c", parent], str(tmp_path), str(log), timeout=1)
    assert code == scanner.TIMEOUT_EXIT
    assert time.monotonic() - start < 10
    time.sleep(3.5)
    assert not marker.exists()
    assert "timed out after 1s" in log.read_text(encoding="utf-8")


def test_update_grype_db_reports_result(tmp_path: Path, monkeypatch):
    def fake_run(cmd, **kw):
        assert cmd == ["grype", "db", "update"]
        return subprocess.CompletedProcess(cmd, 0, stdout="Vulnerability database updated to latest version!\n", stderr="")

    monkeypatch.setattr(scanner.subprocess, "run", fake_run)
    ok, msg = scanner.update_grype_db(str(tmp_path / "grype-db.log"))
    assert ok and msg == "Vulnerability database updated to latest version!"


def test_last_error_picks_semgrep_error_line(tmp_path: Path):
    log = tmp_path / "scan.log"
    log.write_text("$ gitleaks dir .\nold error from gitleaks\n", encoding="utf-8")
    offset = log.stat().st_size
    with open(log, "a", encoding="utf-8") as fh:
        fh.write(
            "$ semgrep scan --exclude-minified-files\nUsage: semgrep scan [OPTIONS]\n\n"
            "Error: No such option '--exclude-minified-files'.\n"
        )
    assert scanner._last_error(str(log), offset) == "Error: No such option '--exclude-minified-files'."
