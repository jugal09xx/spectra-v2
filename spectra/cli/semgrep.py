"""Semgrep resource limits.

Semgrep runs several worker processes in parallel and, by default, places no memory cap on
them (``--max-memory 0``). On a small VM that pushes the guest into swap and freezes it. The
settings here bound parallelism and per-worker memory, lower CPU priority, and skip code that
is expensive to scan but rarely worth it (vendored, built, minified bundles).
"""

from __future__ import annotations

import os
import re
import shutil
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

# Path components that are vendored, generated or build output. Semgrep's own default ignore
# list only applies when a repo has no .semgrepignore, so these are always passed explicitly.
SEMGREP_EXCLUDES = [
    ".git",
    "node_modules",
    "bower_components",
    "vendor",
    "dist",
    "build",
    "target",
    "bin",
    "obj",
    "out",
    "coverage",
    ".next",
    ".nuxt",
    ".venv",
    "venv",
    "__pycache__",
    ".gradle",
    ".idea",
    ".vs",
    "__MACOSX",
    "*.min.js",
    "*.min.css",
    "*.map",
    "*.bundle.js",
]

# Share of currently available RAM that all Semgrep workers together may use.
MEMORY_BUDGET_SHARE = 0.6
# Rough working-set size of one Semgrep worker running a large registry ruleset.
MB_PER_JOB = 1536
MAX_AUTO_JOBS = 4
MIN_JOB_MEMORY_MB = 768
MAX_JOB_MEMORY_MB = 8192
FALLBACK_JOB_MEMORY_MB = 2048

# Resource flags SPECTRA adds on top of the base command. Semgrep exits without scanning on an
# unknown option, so if a version rejects one of these the scanner drops it and retries.
# (Don't trust `semgrep scan --help` for this: on 1.188 it is printed by the OCaml front end and
# lists options, e.g. --exclude-minified-files, that the Python `scan` parser rejects.)
TUNABLE_FLAGS = ("--jobs", "--max-memory", "--timeout", "--timeout-threshold", "--max-target-bytes")
# Both front ends' wording: Python "No such option '--x'", OCaml "unknown option '--x'".
_UNKNOWN_OPTION = re.compile(r"(?:No such|unknown) option:? '?(--[A-Za-z0-9-]+)", re.IGNORECASE)


@dataclass(slots=True)
class SemgrepSettings:
    jobs: int
    max_memory_mb: int
    timeout: int = 5  # semgrep 1.188's `scan` accepts integers only ("'5.0' is not a valid integer")
    timeout_threshold: int = 3
    max_target_bytes: int = 1_000_000
    run_timeout: int = 3600
    nice: int = 10
    exclude: list[str] = field(default_factory=list)
    # Tunable flags the installed Semgrep rejected during this run.
    disabled_flags: set[str] = field(default_factory=set)

    def describe(self) -> str:
        mem = f"{self.max_memory_mb} MiB/job" if self.max_memory_mb else "no memory cap"
        limit = f"{self.run_timeout}s run limit" if self.run_timeout else "no run limit"
        return f"semgrep: {self.jobs} job(s), {mem}, {limit}"


def available_memory_mb() -> int | None:
    """Available RAM in MiB from /proc/meminfo (Linux). None where it can't be read."""
    try:
        with open("/proc/meminfo", "r", encoding="utf-8") as fh:
            for line in fh:
                if line.startswith("MemAvailable:"):
                    return int(line.split()[1]) // 1024
    except (OSError, ValueError, IndexError):
        pass
    return None


def cpu_count() -> int:
    counter = getattr(os, "process_cpu_count", None) or os.cpu_count
    return max(1, counter() or 1)


def _is_auto(value: Any) -> bool:
    return value is None or str(value).strip().lower() in {"", "auto"}


def _as_int(value: Any, name: str) -> int:
    try:
        return int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"semgrep.{name} must be an integer or 'auto', got {value!r}") from exc


def auto_limits(cpus: int, avail_mb: int | None) -> tuple[int, int]:
    """Pick (jobs, per-job MiB) that keep total Semgrep memory within the RAM budget."""
    jobs = max(1, min(cpus - 1, MAX_AUTO_JOBS))
    if avail_mb is None:
        return jobs, FALLBACK_JOB_MEMORY_MB
    budget = int(avail_mb * MEMORY_BUDGET_SHARE)
    jobs = max(1, min(jobs, budget // MB_PER_JOB))
    per_job = min(MAX_JOB_MEMORY_MB, max(MIN_JOB_MEMORY_MB, budget // jobs))
    return jobs, per_job


def resolve_settings(cfg: dict[str, Any] | None, jobs: int | None = None, max_memory_mb: int | None = None) -> SemgrepSettings:
    """Merge the ``semgrep:`` block of spectra.yaml with CLI overrides; CLI wins."""
    cfg = cfg or {}
    if not isinstance(cfg, dict):
        raise TypeError("semgrep config must be a mapping")
    auto_jobs, auto_mem = auto_limits(cpu_count(), available_memory_mb())

    jobs_value = jobs if jobs is not None else cfg.get("jobs")
    mem_value = max_memory_mb if max_memory_mb is not None else cfg.get("max_memory_mb")
    resolved_jobs = auto_jobs if _is_auto(jobs_value) else max(1, _as_int(jobs_value, "jobs"))
    if _is_auto(mem_value):
        # Keep the total within budget when only the job count was overridden.
        resolved_mem = auto_mem if resolved_jobs == auto_jobs else max(MIN_JOB_MEMORY_MB, auto_mem * auto_jobs // resolved_jobs)
    else:
        resolved_mem = max(0, _as_int(mem_value, "max_memory_mb"))

    extra = cfg.get("exclude") or []
    if isinstance(extra, str):
        extra = [extra]
    return SemgrepSettings(
        jobs=resolved_jobs,
        max_memory_mb=resolved_mem,
        timeout=max(0, round(float(cfg.get("timeout", 5)))),
        timeout_threshold=_as_int(cfg.get("timeout_threshold", 3), "timeout_threshold"),
        max_target_bytes=_as_int(cfg.get("max_target_bytes", 1_000_000), "max_target_bytes"),
        run_timeout=_as_int(cfg.get("run_timeout", 3600), "run_timeout"),
        nice=_as_int(cfg.get("nice", 10), "nice"),
        exclude=[str(e) for e in extra],
    )


def rejected_flag(output: str) -> str | None:
    """The tunable flag Semgrep refused as an unknown option, if that's why it failed."""
    match = _UNKNOWN_OPTION.search(output)
    return match.group(1) if match and match.group(1) in TUNABLE_FLAGS else None


def build_command(settings: SemgrepSettings, ruleset: str, root: Path, out_dir: Path) -> list[str]:
    cmd = [
        "semgrep",
        "scan",
        "--config",
        ruleset,
        "--metrics=off",
        "--disable-version-check",
    ]
    tunables = {
        "--jobs": settings.jobs,
        "--max-memory": settings.max_memory_mb,
        "--timeout": settings.timeout,
        "--timeout-threshold": settings.timeout_threshold,
        "--max-target-bytes": settings.max_target_bytes,
    }
    for flag, value in tunables.items():
        if flag not in settings.disabled_flags:
            cmd += [flag, str(value)]
    excludes = list(SEMGREP_EXCLUDES)
    # With --single, reports/ lives inside the project; don't scan our own SBOM/JSON output.
    try:
        reports_rel = out_dir.parent.resolve().relative_to(root.resolve())
        if reports_rel.parts:
            excludes.append(f"/{reports_rel.as_posix()}")
    except ValueError:
        pass
    for pattern in dict.fromkeys(excludes + settings.exclude):
        cmd.append(f"--exclude={pattern}")
    cmd += [
        f"--sarif-output={out_dir / 'semgrep.sarif'}",
        f"--json-output={out_dir / 'semgrep.json'}",
        ".",
    ]
    if settings.nice > 0 and os.name == "posix" and shutil.which("nice"):
        cmd = ["nice", "-n", str(settings.nice)] + cmd
    return cmd
