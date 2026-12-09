from __future__ import annotations

from pathlib import Path

import pytest

from spectra.cli import semgrep as sg
from spectra.cli.discovery import filter_projects, parse_selection, split_patterns

PROJECTS = [f"/w/{n}" for n in ["api", "web-admin", "web-shop", "Legacy-CRM", "sandbox"]]


def names(paths):
    return [Path(p).name for p in paths]


def test_split_patterns_flattens_repeats_and_commas():
    assert split_patterns(("api, web-*", "sandbox")) == ["api", "web-*", "sandbox"]
    assert split_patterns("a,,b") == ["a", "b"]
    assert split_patterns(None) == []


def test_filter_include_glob_case_insensitive_and_exclude():
    assert names(filter_projects(PROJECTS, ["WEB-*", "legacy-crm"], [])) == ["web-admin", "web-shop", "Legacy-CRM"]
    assert names(filter_projects(PROJECTS, [], ["web-*", "sandbox"])) == ["api", "Legacy-CRM"]
    assert names(filter_projects(PROJECTS, ["web-*"], ["*-shop"])) == ["web-admin"]
    assert filter_projects(PROJECTS, [], []) == PROJECTS


def test_filter_unknown_include_fails_loudly():
    with pytest.raises(ValueError, match="No project matches: apii"):
        filter_projects(PROJECTS, ["apii"], [])


@pytest.mark.parametrize(
    ("text", "expected"),
    [("1,3", [0, 2]), ("2-4", [1, 2, 3]), ("4-2", [1, 2, 3]), ("all", [0, 1, 2, 3, 4]), ("1 5 1", [0, 4])],
)
def test_parse_selection(text, expected):
    assert parse_selection(text, 5) == expected


@pytest.mark.parametrize("text", ["0", "6", "x", "1-a", ""])
def test_parse_selection_rejects_bad_input(text):
    with pytest.raises(ValueError):
        parse_selection(text, 5)


def test_auto_limits_fit_memory_budget():
    jobs, per_job = sg.auto_limits(cpus=4, avail_mb=3000)  # small VM
    assert jobs == 1 and per_job == 1800
    jobs, per_job = sg.auto_limits(cpus=16, avail_mb=32000)
    assert jobs == sg.MAX_AUTO_JOBS
    assert jobs * per_job <= 32000 * sg.MEMORY_BUDGET_SHARE
    assert sg.auto_limits(cpus=1, avail_mb=None) == (1, sg.FALLBACK_JOB_MEMORY_MB)


def test_resolve_settings_cli_overrides_config(monkeypatch):
    monkeypatch.setattr(sg, "available_memory_mb", lambda: 8000)
    monkeypatch.setattr(sg, "cpu_count", lambda: 4)
    s = sg.resolve_settings({"jobs": 3, "max_memory_mb": 1000, "run_timeout": 60, "exclude": "tests"})
    assert (s.jobs, s.max_memory_mb, s.run_timeout, s.exclude) == (3, 1000, 60, ["tests"])
    s = sg.resolve_settings({"jobs": 3}, jobs=1, max_memory_mb=0)
    assert (s.jobs, s.max_memory_mb) == (1, 0)
    with pytest.raises(ValueError):
        sg.resolve_settings({"jobs": "lots"})


def test_build_command_limits_and_reports_exclusion(tmp_path):
    root = tmp_path / "proj"
    out_dir = root / "reports" / "proj"  # --single layout: reports inside the project
    settings = sg.SemgrepSettings(jobs=2, max_memory_mb=1500, nice=0, exclude=["tests"])
    cmd = sg.build_command(settings, "p/python", root, out_dir)
    joined = " ".join(cmd)
    assert cmd[:2] == ["semgrep", "scan"]
    assert "--jobs 2" in joined and "--max-memory 1500" in joined
    assert "--exclude-minified-files" not in cmd  # support unknown -> leave newer flags out
    assert "--exclude=node_modules" in cmd and "--exclude=tests" in cmd
    assert "--exclude=/reports" in cmd
    assert cmd[-1] == "."


def test_build_command_no_reports_exclusion_when_outside(tmp_path):
    cmd = sg.build_command(sg.SemgrepSettings(jobs=1, max_memory_mb=0, nice=0), "p/default", tmp_path / "proj", tmp_path / "reports" / "proj")
    assert not any(arg.startswith("--exclude=/") for arg in cmd)


HELP_1_188 = "Usage: semgrep scan [OPTIONS]\n" + "\n".join(
    f"  {flag} VALUE"
    for flag in ["--config", "--metrics", "--jobs", "--max-memory", "--timeout", "--timeout-threshold",
                 "--max-target-bytes", "--exclude", "--exclude-binary-files", "--exclude-rule", "--json-output", "--sarif-output"]
)


def test_detect_supported_flags_parses_help(monkeypatch):
    import subprocess

    monkeypatch.setattr(sg.subprocess, "run", lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, HELP_1_188, ""))
    flags = sg.detect_supported_flags()
    assert "--max-memory" in flags and "--exclude-minified-files" not in flags

    monkeypatch.setattr(sg.subprocess, "run", lambda cmd, **kw: subprocess.CompletedProcess(cmd, 2, "", "boom"))
    assert sg.detect_supported_flags() is None

    def missing(cmd, **kw):
        raise FileNotFoundError(cmd[0])

    monkeypatch.setattr(sg.subprocess, "run", missing)
    assert sg.detect_supported_flags() is None


def test_build_command_respects_detected_flags(tmp_path):
    root, out = tmp_path / "p", tmp_path / "reports" / "p"
    old = sg.SemgrepSettings(jobs=2, max_memory_mb=1000, nice=0, supported_flags=frozenset({"--config", "--jobs", "--timeout"}))
    cmd = sg.build_command(old, "p/default", root, out)
    assert "--jobs" in cmd and "--timeout" in cmd
    assert "--max-memory" not in cmd and "--exclude-minified-files" not in cmd
    assert sg.unsupported_tunables(old) == ["--max-memory", "--timeout-threshold", "--max-target-bytes", "--exclude-minified-files"]

    new = sg.SemgrepSettings(jobs=2, max_memory_mb=1000, nice=0, supported_flags=frozenset({"--jobs", "--max-memory", "--exclude-minified-files"}))
    assert "--exclude-minified-files" in sg.build_command(new, "p/default", root, out)
