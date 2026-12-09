"""Semgrep resource limits.

Semgrep runs several worker processes in parallel and, by default, places no memory cap on
them (``--max-memory 0``). On a small VM that pushes the guest into swap and freezes it. The
settings here bound parallelism and per-worker memory, lower CPU priority, and skip code that
is expensive to scan but rarely worth it (vendored, built, minified).
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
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

# Flags whose availability varies by Semgrep version. Long-standing ones are passed unless the
# installed Semgrep's --help shows they're missing; newer ones only when --help confirms them.
# (An unknown option makes Semgrep exit before scanning anything.)
NEWER_FLAGS = frozenset({"--exclude-minified-files"})


@dataclass(slots=True)
class SemgrepSettings:
    jobs: int
    max_memory_mb: int
    timeout: float = 5.0
    timeout_threshold: int = 3
    max_target_bytes: int = 1_000_000
    run_timeout: int = 3600
    nice: int = 10
    exclude: list[str] = field(default_factory=list)
    # Options the installed `semgrep scan --help` lists; None if that couldn't be determined.
    supported_flags: frozenset[str] | None = None

    def supports(self, flag: str) -> bool:
        if self.supported_flags is None:
            return flag not in NEWER_FLAGS
        return flag in self.supported_flags

    def describe(self) -> str:
        mem = f"{self.max_memory_mb} MiB/job" if self.max_memory_mb else "no memory cap"
        limit = f"{self.run_timeout}s run limit" if self.run_timeout else "no run limit"
        return f"semgrep: {self.jobs} job(s), {mem}, {limit}"


def detect_supported_flags(timeout: int = 60) -> frozenset[str] | None:
    """Options accepted by the installed ``semgrep scan``, parsed from its --help output."""
    try:
        proc = subprocess.run(
            ["semgrep", "scan", "--help"],
            check=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    flags = frozenset(re.findall(r"--[a-z0-9][a-z0-9-]*", f"{proc.stdout}\n{proc.stderr}"))
    # A real help page lists dozens of options; anything less means we didn't get one.
    return flags if "--config" in flags and len(flags) > 10 else None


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
        timeout=float(cfg.get("timeout", 5.0)),
        timeout_threshold=_as_int(cfg.get("timeout_threshold", 3), "timeout_threshold"),
        max_target_bytes=_as_int(cfg.get("max_target_bytes", 1_000_000), "max_target_bytes"),
        run_timeout=_as_int(cfg.get("run_timeout", 3600), "run_timeout"),
        nice=_as_int(cfg.get("nice", 10), "nice"),
        exclude=[str(e) for e in extra],
    )


def unsupported_tunables(settings: SemgrepSettings) -> list[str]:
    """Resource flags SPECTRA would like to pass but the installed Semgrep lacks."""
    wanted = ["--jobs", "--max-memory", "--timeout", "--timeout-threshold", "--max-target-bytes", *sorted(NEWER_FLAGS)]
    return [flag for flag in wanted if not settings.supports(flag)]


def build_command(settings: SemgrepSettings, ruleset: str, root: Path, out_dir: Path) -> list[str]:
    cmd = [
        "semgrep",
        "scan",
        "--config",
        ruleset,
        "--metrics=off",
        "--disable-version-check",
    ]
    tunables: list[tuple[str, str | None]] = [
        ("--jobs", str(settings.jobs)),
        ("--max-memory", str(settings.max_memory_mb)),
        ("--timeout", str(settings.timeout)),
        ("--timeout-threshold", str(settings.timeout_threshold)),
        ("--max-target-bytes", str(settings.max_target_bytes)),
        ("--exclude-minified-files", None),
    ]
    for flag, value in tunables:
        if settings.supports(flag):
            cmd += [flag] if value is None else [flag, value]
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
