from __future__ import annotations

import subprocess
import sys


def _run_quiet(cmd: list[str]) -> subprocess.CompletedProcess[str] | None:
    try:
        return subprocess.run(cmd, text=True, capture_output=True, timeout=15)
    except (OSError, subprocess.SubprocessError):
        return None


def snyk_is_authenticated() -> bool:
    proc = _run_quiet(["snyk", "config", "get", "api"])
    if proc is None or proc.returncode != 0:
        return False
    return bool(proc.stdout.strip())


def semgrep_is_authenticated() -> bool:
    proc = _run_quiet(["semgrep", "login", "--status"])
    if proc is None:
        return False
    combined = f"{proc.stdout}\n{proc.stderr}".lower()
    return proc.returncode == 0 and ("logged in" in combined or "authenticated" in combined)


def preflight_auth(has_snyk: bool, has_semgrep: bool, *, interactive: bool = True, err: bool = False) -> dict[str, bool]:
    stream = sys.stderr if err else sys.stdout
    auth = {"snyk": False, "semgrep": False}
    if has_snyk:
        auth["snyk"] = snyk_is_authenticated()
        if interactive and not auth["snyk"]:
            print("Snyk is installed but not authenticated. Run `snyk auth` to enable Snyk scans.", file=stream)
    if has_semgrep:
        auth["semgrep"] = semgrep_is_authenticated()
        if interactive and not auth["semgrep"]:
            print("Semgrep is installed. Run `semgrep login` if your ruleset requires auth.", file=stream)
    return auth
