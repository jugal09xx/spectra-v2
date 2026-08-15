from __future__ import annotations

from pathlib import Path

from spectra.utils import EXCLUDE_DIRS


def _is_project_dir(path: Path) -> bool:
    if not path.is_dir() or path.name in EXCLUDE_DIRS:
        return False
    for child in path.iterdir():
        if child.name in EXCLUDE_DIRS:
            continue
        if child.is_file():
            return True
        if child.is_dir() and any(child.iterdir()):
            return True
    return False


def discover_projects(base_dir: str, single: bool, output_dir: str) -> list[str]:
    base = Path(base_dir).resolve()
    output = Path(output_dir).resolve()
    if single:
        return [str(base)]

    projects: list[Path] = []
    for child in sorted(base.iterdir(), key=lambda p: p.name.lower()):
        if child.resolve() == output or child.name in EXCLUDE_DIRS:
            continue
        if _is_project_dir(child):
            projects.append(child.resolve())

    return [str(p) for p in projects] or [str(base)]

