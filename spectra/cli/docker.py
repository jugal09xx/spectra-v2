from __future__ import annotations

import re
import subprocess
from pathlib import Path


def slugify(value: str) -> str:
    slug = re.sub(r"[^a-zA-Z0-9_.-]+", "-", value.strip().lower()).strip("-")
    return slug or "project"


def build_image(proj_dir: str, dockerfile: str | None, run_ts: str, log_path: str) -> str | None:
    root = Path(proj_dir).resolve()
    dockerfile_path = root / dockerfile if dockerfile else root / "Dockerfile"
    if not dockerfile_path.exists():
        return None

    tag = f"spectra-scan/{slugify(root.name)}:{run_ts}"
    cmd = ["docker", "build", "-t", tag, "-f", str(dockerfile_path), str(root)]
    with open(log_path, "a", encoding="utf-8") as log:
        log.write(f"\n$ {' '.join(cmd)}\n")
        try:
            proc = subprocess.run(cmd, stdout=log, stderr=log)
        except OSError as exc:
            log.write(f"docker build failed to start: {exc}\n")
            return None
    return tag if proc.returncode == 0 else None


def remove_image(tag: str, log_path: str) -> None:
    with open(log_path, "a", encoding="utf-8") as log:
        subprocess.run(["docker", "rmi", "-f", tag], stdout=log, stderr=log)

