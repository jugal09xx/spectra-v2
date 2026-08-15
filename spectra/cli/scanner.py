from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

from spectra.cli.docker import build_image, remove_image
from spectra.server.loader import load_project


def _run(cmd: list[str], cwd: str, log_path: str, env: dict[str, str] | None = None, verbose: bool = False) -> int:
    with open(log_path, "a", encoding="utf-8") as log:
        log.write(f"\n$ {' '.join(cmd)}\n")
        log.flush()
        try:
            if verbose:
                proc = subprocess.Popen(
                    cmd,
                    cwd=cwd,
                    env=env,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                )
                assert proc.stdout is not None
                for line in proc.stdout:
                    sys.stdout.write(line)
                    sys.stdout.flush()
                    log.write(line)
                proc.wait()
                return proc.returncode
            proc = subprocess.run(cmd, cwd=cwd, env=env, stdout=log, stderr=log)
            return proc.returncode
        except OSError as exc:
            log.write(f"failed to run command: {exc}\n")
            return 127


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


def _summarize(name: str, out_dir: str) -> dict[str, Any]:
    return _parse_results(name, out_dir)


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
    snyk_auth: bool = False,
    verbose: bool = False,
) -> dict[str, Any]:
    root = Path(proj_dir).resolve()
    out_dir = Path(reports_dir).resolve() / root.name
    out_dir.mkdir(parents=True, exist_ok=True)
    log_path = str(out_dir / "scan.log")
    image_tag: str | None = None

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
        _run(["grype", grype_src, "-o", "json", "--file", str(out_dir / "grype.json")], str(root), log_path, verbose=verbose)
        _run(["grype", grype_src, "-o", "table", "--file", str(out_dir / "grype.txt")], str(root), log_path, verbose=verbose)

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

            semgrep_json = out_dir / "semgrep.json"
            _run(
                [
                    "semgrep",
                    "scan",
                    "--config",
                    semgrep_config,
                    "--metrics=off",
                    "--disable-version-check",
                    f"--sarif-output={out_dir / 'semgrep.sarif'}",
                    f"--json-output={semgrep_json}",
                    ".",
                ],
                str(root),
                log_path,
                verbose=verbose,
            )
            semgrep_data = _load_json(semgrep_json)
            if isinstance(semgrep_data, dict) and isinstance(semgrep_data.get("results"), list):
                print(f"{root.name}: semgrep reported {len(semgrep_data['results'])} finding(s)")
            elif not semgrep_json.exists():
                print(f"{root.name}: warning: semgrep.json was not created")

            if snyk_auth:
                _run(["snyk", "code", "test", f"--sarif-file-output={out_dir / 'snyk-code.sarif'}"], str(root), log_path, verbose=verbose)
    finally:
        if image_tag and not keep_images:
            remove_image(image_tag, log_path)

    return _summarize(root.name, str(out_dir))

