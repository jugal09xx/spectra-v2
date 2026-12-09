from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from spectra import __version__
from spectra.cli.docker import build_image, remove_image
from spectra.cli.semgrep import (
    TUNABLE_FLAGS,
    SemgrepSettings,
    build_command,
    rejected_flag,
    resolve_settings,
)
from spectra.server.loader import load_project

TIMEOUT_EXIT = 124


def _popen_group_kwargs() -> dict[str, Any]:
    # Own process group, so a timeout can kill the tool together with every worker it spawned
    # (semgrep forks semgrep-core processes that would otherwise keep holding memory).
    if os.name == "posix":
        return {"start_new_session": True}
    return {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP}


def _kill_tree(proc: subprocess.Popen[str]) -> None:
    if proc.poll() is not None:
        return
    try:
        if os.name == "posix":
            os.killpg(proc.pid, signal.SIGKILL)
        else:
            subprocess.run(["taskkill", "/F", "/T", "/PID", str(proc.pid)], check=False, capture_output=True)
    except (OSError, ProcessLookupError):
        proc.kill()


def _run(
    cmd: list[str],
    cwd: str,
    log_path: str,
    env: dict[str, str] | None = None,
    verbose: bool = False,
    timeout: float | None = None,
) -> int:
    with open(log_path, "a", encoding="utf-8") as log:
        log.write(f"\n$ {' '.join(cmd)}\n")
        log.flush()
        try:
            proc = subprocess.Popen(
                cmd,
                cwd=cwd,
                env=env,
                stdout=subprocess.PIPE if verbose else log,
                stderr=subprocess.STDOUT,
                text=True,
                encoding="utf-8",
                errors="replace",
                **_popen_group_kwargs(),
            )
        except OSError as exc:
            log.write(f"failed to run command: {exc}\n")
            return 127

        timed_out = threading.Event()
        timer: threading.Timer | None = None
        if timeout and timeout > 0:
            def on_timeout() -> None:
                timed_out.set()
                _kill_tree(proc)

            timer = threading.Timer(timeout, on_timeout)
            timer.daemon = True
            timer.start()
        try:
            if verbose:
                assert proc.stdout is not None
                for line in proc.stdout:
                    sys.stdout.write(line)
                    sys.stdout.flush()
                    log.write(line)
            proc.wait()
        except KeyboardInterrupt:
            # The child is in its own process group and won't see Ctrl+C; take it down with us.
            _kill_tree(proc)
            raise
        finally:
            if timer:
                timer.cancel()

        if timed_out.is_set():
            log.write(f"\n!! timed out after {timeout:g}s; process tree killed\n")
            return TIMEOUT_EXIT
        return proc.returncode


def update_grype_db(log_path: str, timeout: int = 900) -> tuple[bool, str]:
    """Run ``grype db update`` once. Returns (succeeded, last line of output)."""
    with open(log_path, "a", encoding="utf-8") as log:
        log.write(f"\n[{datetime.now(timezone.utc).isoformat()}] $ grype db update\n")
        try:
            proc = subprocess.run(
                ["grype", "db", "update"],
                check=False,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout,
            )
        except subprocess.TimeoutExpired:
            log.write(f"timed out after {timeout}s\n")
            return False, f"timed out after {timeout}s"
        except OSError as exc:
            log.write(f"failed to start: {exc}\n")
            return False, str(exc)
        output = f"{proc.stdout}\n{proc.stderr}".strip()
        log.write(output + f"\nexit code {proc.returncode}\n")
    last = next((line.strip() for line in reversed(output.splitlines()) if line.strip()), "")
    return proc.returncode == 0, last


def _log_size(log_path: str) -> int:
    try:
        return os.path.getsize(log_path)
    except OSError:
        return 0


def _log_since(log_path: str, offset: int) -> str:
    try:
        with open(log_path, "rb") as fh:
            fh.seek(offset)
            return fh.read().decode("utf-8", errors="replace")
    except OSError:
        return ""


def _last_error(log_path: str, offset: int) -> str:
    """Most informative line a tool wrote to the log since ``offset``."""
    text = _log_since(log_path, offset)
    lines = [line.strip() for line in text.splitlines() if line.strip() and not line.startswith("$ ")]
    errors = [line for line in lines if "error" in line.lower()]
    picked = (errors or lines or [""])[-1]
    return picked[:300]


def _load_json(path: Path) -> Any:
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, json.JSONDecodeError):
        return None


def _write_empty_json(path: Path, value: Any) -> None:
    if not path.exists():
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(value, fh)


def _write_meta(out_dir: Path, root: Path, run_ts: str, docker: bool) -> None:
    meta = {
        "source_path": str(root),
        "run_ts": run_ts,
        "scanned_at": datetime.now(timezone.utc).isoformat(),
        "docker": docker,
        "spectra_version": __version__,
    }
    with open(out_dir / "meta.json", "w", encoding="utf-8") as fh:
        json.dump(meta, fh, indent=2)


def _parse_results(name: str, out_dir: str) -> dict[str, Any]:
    project = load_project(out_dir)
    project["name"] = name
    return project


def scan_project(
    proj_dir: str,
    reports_dir: str,
    *,
    run_ts: str,
    docker: bool = False,
    dockerfile: str | None = None,
    keep_images: bool = False,
    deps_only: bool = False,
    semgrep_config: str = "p/default",
    semgrep_settings: SemgrepSettings | None = None,
    grype_db_fresh: bool = False,
    snyk_auth: bool = False,
    verbose: bool = False,
) -> dict[str, Any]:
    root = Path(proj_dir).resolve()
    out_dir = Path(reports_dir).resolve() / root.name
    out_dir.mkdir(parents=True, exist_ok=True)
    log_path = str(out_dir / "scan.log")
    image_tag: str | None = None
    _write_meta(out_dir, root, run_ts, docker)

    # The DB was refreshed once for this run; skip grype's own update check on every call.
    grype_env = {**os.environ, "GRYPE_DB_AUTO_UPDATE": "false"} if grype_db_fresh else None

    if docker:
        image_tag = build_image(str(root), dockerfile, run_ts, log_path)

    try:
        scan_src = image_tag or f"dir:{root}"
        cdx_path = out_dir / "sbom.cdx.json"
        spdx_path = out_dir / "sbom.spdx.json"
        _run(
            [
                "syft",
                scan_src,
                "-o",
                f"cyclonedx-json={cdx_path}",
                "-o",
                f"spdx-json={spdx_path}",
            ],
            cwd=str(root),
            log_path=log_path,
            verbose=verbose,
        )

        grype_src = f"sbom:{cdx_path}" if cdx_path.exists() else f"dir:{root}"
        _run(["grype", grype_src, "-o", "json", "--file", str(out_dir / "grype.json")], str(root), log_path, env=grype_env, verbose=verbose)
        _run(["grype", grype_src, "-o", "table", "--file", str(out_dir / "grype.txt")], str(root), log_path, env=grype_env, verbose=verbose)

        if snyk_auth:
            _run(["snyk", "test", "--all-projects", f"--json-file-output={out_dir / 'snyk-sca.json'}"], str(root), log_path, verbose=verbose)

        if not deps_only:
            _run(
                [
                    "gitleaks",
                    "dir",
                    str(root),
                    "--report-format",
                    "json",
                    "--report-path",
                    str(out_dir / "gitleaks.json"),
                    "--exit-code",
                    "0",
                    "-v",
                ],
                str(root),
                log_path,
                verbose=verbose,
            )
            _write_empty_json(out_dir / "gitleaks.json", [])

            settings = semgrep_settings or resolve_settings(None)
            semgrep_json = out_dir / "semgrep.json"
            # Drop last run's output so a killed/failed run can't masquerade as fresh results.
            for stale in (semgrep_json, out_dir / "semgrep.sarif"):
                stale.unlink(missing_ok=True)
            # Retry without any resource flag this Semgrep version rejects (at most once per flag).
            for _attempt in range(len(TUNABLE_FLAGS) + 1):
                log_offset = _log_size(log_path)
                code = _run(
                    build_command(settings, semgrep_config, root, out_dir),
                    str(root),
                    log_path,
                    verbose=verbose,
                    timeout=settings.run_timeout or None,
                )
                flag = None if semgrep_json.exists() else rejected_flag(_log_since(log_path, log_offset))
                if not flag or flag in settings.disabled_flags:
                    break
                settings.disabled_flags.add(flag)
                print(f"{root.name}: this semgrep doesn't support {flag}; retrying without it", file=sys.stderr)
            semgrep_data = _load_json(semgrep_json)
            if code == TIMEOUT_EXIT:
                print(
                    f"{root.name}: warning: semgrep exceeded {settings.run_timeout}s and was stopped "
                    "(raise semgrep.run_timeout in spectra.yaml or narrow the ruleset)",
                    file=sys.stderr,
                )
            elif isinstance(semgrep_data, dict) and isinstance(semgrep_data.get("results"), list):
                print(f"{root.name}: semgrep reported {len(semgrep_data['results'])} finding(s)", file=sys.stderr)
            elif not semgrep_json.exists():
                reason = _last_error(log_path, log_offset) or "see scan.log"
                print(f"{root.name}: warning: semgrep failed (exit {code}): {reason}", file=sys.stderr)

            if snyk_auth:
                _run(["snyk", "code", "test", f"--sarif-file-output={out_dir / 'snyk-code.sarif'}"], str(root), log_path, verbose=verbose)
    finally:
        if image_tag and not keep_images:
            remove_image(image_tag, log_path)

    return _parse_results(root.name, str(out_dir))
