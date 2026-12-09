"""Open a finding's file in VS Code, with the project folder as the workspace.

The browser can't start local programs, so the dashboard asks the SPECTRA server (which runs on
the same machine) to run ``code <project-root> --goto <file>:<line>``. Requests name a finding
by uid only; the path comes from scan results and must resolve inside the project folder.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlparse

EDITOR_CANDIDATES = ("code", "code-insiders", "codium")
MAX_SEARCH_BYTES = 5_000_000
# cmd.exe metacharacters: VS Code's CLI is a .cmd shim on Windows, so refuse args containing them.
_WINDOWS_UNSAFE = re.compile(r'["%^&|<>!]')


class EditorError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status
        self.message = message


def find_editor(preferred: str | None = None) -> str | None:
    for name in [preferred] if preferred else EDITOR_CANDIDATES:
        path = shutil.which(name)
        if path:
            return path
    return None


def _candidates(root: Path, raw: str) -> list[Path]:
    out: list[Path] = []
    for value in dict.fromkeys([raw, unquote(raw)]):
        if value.startswith("file:"):
            value = unquote(urlparse(value).path)
            if re.match(r"^/[A-Za-z]:", value):  # file:///C:/x -> C:/x
                value = value[1:]
        path = Path(value)
        if path.is_absolute():
            out.append(path)
        # Grype reports manifest paths relative to the scan root with a leading slash.
        out.append(root / value.lstrip("/\\"))
    return out


def resolve_file(root: Path, raw: str) -> Path | None:
    """Map a finding's file reference to an existing file inside ``root``."""
    if not raw:
        return None
    root = root.resolve()
    for candidate in _candidates(root, raw):
        try:
            resolved = candidate.resolve()
        except (OSError, RuntimeError):
            continue
        if resolved.is_file() and resolved.is_relative_to(root):
            return resolved
    return None


def package_name(where: str) -> str:
    """'lodash@4.17.20' -> 'lodash'; '@scope/pkg@1.0' -> '@scope/pkg'."""
    if "@" in where[1:]:
        return where.rsplit("@", 1)[0]
    return where


def find_line(path: Path, needle: str) -> int:
    """1-based line of the first quoted, then bare, occurrence of ``needle``; 0 if absent."""
    if not needle:
        return 0
    try:
        if path.stat().st_size > MAX_SEARCH_BYTES:
            return 0
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return 0
    bare = re.compile(rf"(?<![\w.@/-]){re.escape(needle)}(?![\w-])")
    for matcher in (
        lambda line: f'"{needle}"' in line or f"'{needle}'" in line,
        lambda line: bare.search(line) is not None,
    ):
        for number, line in enumerate(lines, start=1):
            if matcher(line):
                return number
    return 0


def target_for(finding: dict[str, Any], root: Path) -> tuple[Path, int]:
    """Pick the file and line to open for a finding."""
    target = resolve_file(root, str(finding.get("file") or ""))
    line = int(finding.get("line") or 0)
    if target is None and finding.get("layer") == "os":
        dockerfile = root / "Dockerfile"
        if dockerfile.is_file():
            return dockerfile.resolve(), 0
    if target is None:
        if finding.get("file"):
            raise EditorError(404, f"File '{finding['file']}' was not found under {root}.")
        raise EditorError(404, "This finding has no source file recorded.")
    if line <= 0 and finding.get("category") == "vulns":
        line = find_line(target, package_name(str(finding.get("where") or "")))
    return target, line


def launch(editor: str, root: Path, target: Path, line: int, wait_seconds: float = 5.0) -> None:
    goto = f"{target}:{line}" if line > 0 else str(target)
    cmd = [editor, str(root), "--goto", goto]
    if os.name == "nt" and any(_WINDOWS_UNSAFE.search(arg) for arg in cmd[1:]):
        raise EditorError(400, "Path contains characters that can't be passed safely to the editor on Windows.")

    kwargs: dict[str, Any] = {"stdin": subprocess.DEVNULL, "stdout": subprocess.DEVNULL}
    if os.name == "posix":
        kwargs["start_new_session"] = True
    else:
        kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW | subprocess.CREATE_NEW_PROCESS_GROUP

    # The `code` CLI hands off to the running VS Code and exits within a second or so. Wait
    # briefly so failures (e.g. refusing to run as root) reach the dashboard instead of vanishing.
    with tempfile.TemporaryFile(mode="w+", encoding="utf-8", errors="replace") as err:
        try:
            proc = subprocess.Popen(cmd, stderr=err, **kwargs)
        except OSError as exc:
            raise EditorError(500, f"Could not start {editor}: {exc}") from exc
        try:
            code = proc.wait(timeout=wait_seconds)
        except subprocess.TimeoutExpired:
            return  # still running (first launch); treat as success
        if code != 0:
            err.seek(0)
            detail = err.read().strip().splitlines()
            message = detail[-1] if detail else f"exit code {code}"
            if os.name == "posix" and hasattr(os, "geteuid") and os.geteuid() == 0:
                message += " (VS Code refuses to run as root; run `spectra serve` as a normal user)"
            raise EditorError(500, f"Editor failed: {message}")
