from __future__ import annotations

from collections.abc import Iterable, Sequence
from fnmatch import fnmatchcase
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


def split_patterns(values: Iterable[str] | str | None) -> list[str]:
    """Flatten repeatable and comma-separated pattern options into a clean list."""
    if values is None:
        return []
    if isinstance(values, str):
        values = [values]
    out: list[str] = []
    for value in values:
        out.extend(part.strip() for part in str(value).split(",") if part.strip())
    return out


def _matches(name: str, pattern: str) -> bool:
    return fnmatchcase(name.lower(), pattern.lower())


def filter_projects(projects: Sequence[str], include: Sequence[str], exclude: Sequence[str]) -> list[str]:
    """Keep projects whose directory name matches any include pattern and no exclude pattern.

    Patterns are case-insensitive shell globs (``api-*``, ``*-legacy``) or plain names.
    Raises ValueError when an include pattern matches nothing, so typos fail loudly.
    """
    names = {p: Path(p).name for p in projects}
    selected = list(projects)
    if include:
        unmatched = [pat for pat in include if not any(_matches(n, pat) for n in names.values())]
        if unmatched:
            available = ", ".join(sorted(names.values(), key=str.lower)) or "(none)"
            raise ValueError(f"No project matches: {', '.join(unmatched)}. Available: {available}")
        selected = [p for p in selected if any(_matches(names[p], pat) for pat in include)]
    if exclude:
        selected = [p for p in selected if not any(_matches(names[p], pat) for pat in exclude)]
    return selected


def parse_selection(text: str, count: int) -> list[int]:
    """Parse a picker answer such as ``1,3,5-7`` or ``all`` into sorted 0-based indices."""
    raw = text.strip().lower()
    if raw in {"all", "*", "a"}:
        return list(range(count))
    picked: set[int] = set()
    for token in raw.replace(" ", ",").split(","):
        if not token:
            continue
        if "-" in token:
            start_s, _, end_s = token.partition("-")
            if not (start_s.isdigit() and end_s.isdigit()):
                raise ValueError(f"Invalid range: {token}")
            start, end = int(start_s), int(end_s)
            if start > end:
                start, end = end, start
            numbers = range(start, end + 1)
        elif token.isdigit():
            numbers = range(int(token), int(token) + 1)
        else:
            raise ValueError(f"Invalid selection: {token}")
        for number in numbers:
            if not 1 <= number <= count:
                raise ValueError(f"{number} is out of range (1-{count})")
            picked.add(number - 1)
    if not picked:
        raise ValueError("Nothing selected")
    return sorted(picked)
