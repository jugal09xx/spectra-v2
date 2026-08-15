from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import click
import uvicorn
import yaml

from spectra import __version__
from spectra.cli.auth import preflight_auth
from spectra.cli.discovery import discover_projects
from spectra.cli.doctor import check_tools, print_install_help, print_tool_table
from spectra.cli.scanner import scan_project
from spectra.server.app import create_app
from spectra.server.loader import load_all
from spectra.utils import SEV_ORDER, severity_at_or_above


def _summary_text(summary: dict[str, Any]) -> str:
    totals = summary.get("totals", {})
    lines = [
        "SPECTRA scan summary",
        f"Generated: {summary.get('generated', '')}",
        f"Projects: {summary.get('project_count', 0)}",
        f"Findings: {summary.get('total_findings', 0)}",
        f"Secrets: {summary.get('total_secrets', 0)}",
        f"Components: {summary.get('total_components', 0)}",
        "",
        "Severity:",
    ]
    for sev in SEV_ORDER:
        lines.append(f"  {sev}: {totals.get(sev, 0)}")
    return "\n".join(lines) + "\n"


def _severity_gate_count(summary: dict[str, Any], gate: str) -> int:
    count = 0
    for project in summary.get("projects", []):
        findings = project.get("findings", {})
        for bucket in ("vulns", "sast", "secrets"):
            for finding in findings.get(bucket, []):
                if severity_at_or_above(finding.get("severity", "info"), gate):
                    count += 1
    return count


def _find_ui_dir(ui_dir: str | None) -> Path | None:
    candidates = []
    if ui_dir:
        candidates.append(Path(ui_dir))
    candidates.append(Path.cwd() / "ui")
    candidates.append(Path(__file__).resolve().parents[2] / "ui")
    for candidate in candidates:
        if (candidate / "package.json").exists():
            return candidate.resolve()
    return None


def _load_config(path: str | None) -> dict[str, Any]:
    candidates = [Path(path)] if path else [Path("spectra.yaml")]
    for candidate in candidates:
        if not candidate.exists():
            continue
        try:
            with open(candidate, "r", encoding="utf-8") as fh:
                data = yaml.safe_load(fh) or {}
        except (OSError, yaml.YAMLError) as exc:
            raise click.ClickException(f"Could not read config {candidate}: {exc}") from exc
        if not isinstance(data, dict):
            raise click.ClickException(f"Config must be a mapping: {candidate}")
        return data
    return {}


@click.group()
def main() -> None:
    """SPECTRA security scanning and triage."""


@main.command()
@click.option("-b", "--base", "base_dir", default=".", type=click.Path(file_okay=False), help="Parent directory of projects.")
@click.option("-s", "--single", is_flag=True, help="Treat --base as a single project.")
@click.option("-o", "--output", "output_dir", type=click.Path(file_okay=False), help="Reports output directory.")
@click.option("--docker", "docker_mode", is_flag=True, help="Build Docker images for high-fidelity SBOMs.")
@click.option("--dockerfile", type=click.Path(dir_okay=False), help="Dockerfile path relative to project root.")
@click.option("--keep-images", is_flag=True, help="Keep Docker images after SBOM generation.")
@click.option("--no-auth", is_flag=True, help="Skip Snyk and Semgrep auth preflight.")
@click.option("--deps-only", is_flag=True, help="Run SBOM and Grype only; skip SAST and secrets.")
@click.option("--severity-gate", type=click.Choice(SEV_ORDER, case_sensitive=False), help="Exit 2 if findings at or above this severity exist.")
@click.option("-c", "--config", "config_file", type=click.Path(dir_okay=False), help="Path to spectra.yaml.")
@click.option("--semgrep-config", default="p/default", show_default=True, help="Semgrep ruleset.")
@click.option("--json", "json_output", is_flag=True, help="Output summary JSON to stdout.")
@click.option("-v", "--verbose", is_flag=True, help="Stream tool output to terminal in real time.")
def scan(
    base_dir: str,
    single: bool,
    output_dir: str | None,
    docker_mode: bool,
    dockerfile: str | None,
    keep_images: bool,
    no_auth: bool,
    deps_only: bool,
    severity_gate: str | None,
    config_file: str | None,
    semgrep_config: str,
    json_output: bool,
    verbose: bool,
) -> None:
    """Scan one project or a parent directory of projects."""
    config = _load_config(config_file)
    semgrep_config = str(config.get("semgrep_config") or semgrep_config)
    severity_gate = severity_gate or (str(config.get("severity_gate") or "") or None)
    if severity_gate and severity_gate.lower() not in SEV_ORDER:
        raise click.ClickException(f"Invalid severity_gate in config: {severity_gate}")
    deps_only = deps_only or bool(config.get("deps_only", False))
    docker_mode = docker_mode or bool(config.get("docker", False))

    base = Path(base_dir).resolve()
    reports = Path(output_dir).resolve() if output_dir else base / "reports"
    reports.mkdir(parents=True, exist_ok=True)

    print_tool_table(err=json_output)
    tools = check_tools()
    auth = {"snyk": False, "semgrep": False}
    if not no_auth:
        auth = preflight_auth(tools.get("snyk", False), tools.get("semgrep", False), interactive=True, err=json_output)

    projects = discover_projects(str(base), single, str(reports))
    run_ts = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")
    for project in projects:
        click.echo(f"Scanning {project}...", err=json_output)
        scan_project(
            project,
            str(reports),
            run_ts=run_ts,
            docker=docker_mode,
            dockerfile=dockerfile,
            keep_images=keep_images,
            deps_only=deps_only,
            semgrep_config=semgrep_config,
            snyk_auth=auth["snyk"],
            verbose=verbose,
        )

    summary = load_all(str(reports))
    with open(reports / "summary.json", "w", encoding="utf-8") as fh:
        json.dump(summary, fh, indent=2)
    with open(reports / "summary.txt", "w", encoding="utf-8") as fh:
        fh.write(_summary_text(summary))

    if json_output:
        click.echo(json.dumps(summary, indent=2))
    else:
        click.echo(_summary_text(summary))

    if severity_gate:
        gated = _severity_gate_count(summary, severity_gate)
        if gated:
            click.echo(f"Severity gate failed: {gated} finding(s) at or above {severity_gate}.", err=True)
            sys.exit(2)


@main.command()
@click.option("--port", default=8080, show_default=True, type=int)
@click.option("--reports", "reports_dir", default="./reports", show_default=True, type=click.Path(file_okay=False))
@click.option("--host", default="127.0.0.1", show_default=True)
@click.option("--dev", is_flag=True, help="Also launch the Vite dev server.")
@click.option("--ui-dir", type=click.Path(file_okay=False), help="Path to the ui directory.")
def serve(port: int, reports_dir: str, host: str, dev: bool, ui_dir: str | None) -> None:
    """Serve the API and dashboard."""
    reports = Path(reports_dir).resolve()
    if not reports.exists():
        raise click.ClickException(f"Reports directory does not exist: {reports}")

    ui_proc: subprocess.Popen[str] | None = None
    try:
        if dev:
            ui_path = _find_ui_dir(ui_dir)
            if not ui_path:
                raise click.ClickException("Could not find ui/package.json.")
            package_manager = "pnpm" if shutil.which("pnpm") else "npm" if shutil.which("npm") else ""
            if not package_manager:
                raise click.ClickException("Neither pnpm nor npm is available on PATH.")
            ui_proc = subprocess.Popen([package_manager, "run", "dev"], cwd=str(ui_path), text=True)
            click.echo(f"Started Vite dev server in {ui_path}")
        uvicorn.run(create_app(str(reports)), host=host, port=port, log_level="warning")
    finally:
        if ui_proc and ui_proc.poll() is None:
            ui_proc.terminate()


@main.command()
@click.option("--install", is_flag=True, help="Show install guidance for missing tools.")
def doctor(install: bool) -> None:
    """Check external tool availability."""
    print_tool_table()
    if install:
        print_install_help()


@main.command(name="config")
@click.option("--edit", is_flag=True, help="Open spectra.yaml in $EDITOR.")
def config_cmd(edit: bool) -> None:
    """Show or edit the default config file."""
    path = Path("spectra.yaml").resolve()
    if edit:
        editor = os.environ.get("EDITOR")
        if not editor:
            raise click.ClickException("$EDITOR is not set.")
        subprocess.run([editor, str(path)])
    else:
        click.echo(str(path))


@main.command()
def version() -> None:
    """Print SPECTRA version."""
    click.echo(__version__)


if __name__ == "__main__":
    main()
