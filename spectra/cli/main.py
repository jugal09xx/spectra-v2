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
from spectra.cli.discovery import (
    discover_projects,
    filter_projects,
    parse_selection,
    split_patterns,
)
from spectra.cli.doctor import check_tools, print_install_help, print_tool_table
from spectra.cli.scanner import scan_project, update_grype_db
from spectra.cli.semgrep import detect_supported_flags, resolve_settings, unsupported_tunables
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


def _pick_projects(projects: list[str], err: bool) -> list[str]:
    click.echo("Discovered projects:", err=err)
    for index, project in enumerate(projects, start=1):
        click.echo(f"  {index:>3}) {Path(project).name}", err=err)
    while True:
        answer = click.prompt("Projects to scan (e.g. 1,3,5-7 or all)", default="all", err=err)
        try:
            return [projects[i] for i in parse_selection(answer, len(projects))]
        except ValueError as exc:
            click.echo(f"  {exc}", err=err)


def _select_projects(
    projects: list[str],
    config: dict[str, Any],
    include_opt: tuple[str, ...],
    exclude_opt: tuple[str, ...],
    interactive: bool,
    err: bool,
) -> list[str]:
    # CLI patterns replace the config's list rather than merging with it.
    include = split_patterns(include_opt) or split_patterns(config.get("projects"))
    exclude = split_patterns(exclude_opt) or split_patterns(config.get("exclude_projects"))
    try:
        selected = filter_projects(projects, include, exclude)
    except ValueError as exc:
        raise click.UsageError(str(exc)) from exc
    if interactive and selected:
        selected = _pick_projects(selected, err)
    return selected


@click.group()
def main() -> None:
    """SPECTRA security scanning and triage."""


@main.command()
@click.option("-b", "--base", "base_dir", default=".", type=click.Path(file_okay=False), help="Parent directory of projects.")
@click.option("-s", "--single", is_flag=True, help="Treat --base as a single project.")
@click.option(
    "-p",
    "--project",
    "include_projects",
    multiple=True,
    help="Only scan these project dirs (name or glob, e.g. 'api-*'). Repeatable or comma-separated.",
)
@click.option(
    "-x",
    "--exclude-project",
    "exclude_projects",
    multiple=True,
    help="Skip these project dirs (name or glob). Repeatable or comma-separated.",
)
@click.option("-i", "--select", "interactive_select", is_flag=True, help="Pick projects to scan from a numbered list.")
@click.option("--list-projects", is_flag=True, help="List the projects that would be scanned, then exit.")
@click.option("-o", "--output", "output_dir", type=click.Path(file_okay=False), help="Reports output directory.")
@click.option("--docker", "docker_mode", is_flag=True, help="Build Docker images for high-fidelity SBOMs.")
@click.option("--dockerfile", type=click.Path(dir_okay=False), help="Dockerfile path relative to project root.")
@click.option("--keep-images", is_flag=True, help="Keep Docker images after SBOM generation.")
@click.option("--no-auth", is_flag=True, help="Skip Snyk and Semgrep auth preflight.")
@click.option("--deps-only", is_flag=True, help="Run SBOM and Grype only; skip SAST and secrets.")
@click.option("--severity-gate", type=click.Choice(SEV_ORDER, case_sensitive=False), help="Exit 2 if findings at or above this severity exist.")
@click.option("-c", "--config", "config_file", type=click.Path(dir_okay=False), help="Path to spectra.yaml.")
@click.option("--semgrep-config", default=None, help="Semgrep ruleset (overrides spectra.yaml; default p/default).")
@click.option("--semgrep-jobs", type=click.IntRange(min=1), help="Parallel semgrep workers (default: sized to CPU/RAM).")
@click.option("--semgrep-max-memory", type=click.IntRange(min=0), help="Per-worker semgrep memory cap in MiB; 0 = unlimited.")
@click.option("--skip-db-update", is_flag=True, help="Don't run 'grype db update' before scanning (offline use).")
@click.option("--json", "json_output", is_flag=True, help="Output summary JSON to stdout.")
@click.option("-v", "--verbose", is_flag=True, help="Stream tool output to terminal in real time.")
def scan(
    base_dir: str,
    single: bool,
    include_projects: tuple[str, ...],
    exclude_projects: tuple[str, ...],
    interactive_select: bool,
    list_projects: bool,
    output_dir: str | None,
    docker_mode: bool,
    dockerfile: str | None,
    keep_images: bool,
    no_auth: bool,
    deps_only: bool,
    severity_gate: str | None,
    config_file: str | None,
    semgrep_config: str | None,
    semgrep_jobs: int | None,
    semgrep_max_memory: int | None,
    skip_db_update: bool,
    json_output: bool,
    verbose: bool,
) -> None:
    """Scan one project or a parent directory of projects."""
    config = _load_config(config_file)
    semgrep_config = semgrep_config or str(config.get("semgrep_config") or "p/default")
    severity_gate = severity_gate or (str(config.get("severity_gate") or "") or None)
    if severity_gate and severity_gate.lower() not in SEV_ORDER:
        raise click.ClickException(f"Invalid severity_gate in config: {severity_gate}")
    deps_only = deps_only or bool(config.get("deps_only", False))
    docker_mode = docker_mode or bool(config.get("docker", False))
    grype_cfg = config.get("grype") if isinstance(config.get("grype"), dict) else {}
    update_db = not skip_db_update and bool(grype_cfg.get("update_db", True))
    try:
        semgrep_settings = resolve_settings(config.get("semgrep"), jobs=semgrep_jobs, max_memory_mb=semgrep_max_memory)
    except (TypeError, ValueError) as exc:
        raise click.ClickException(f"Invalid semgrep config: {exc}") from exc
    if single and (include_projects or exclude_projects or interactive_select):
        raise click.UsageError("--project/--exclude-project/--select cannot be combined with --single.")

    base = Path(base_dir).resolve()
    reports = Path(output_dir).resolve() if output_dir else base / "reports"

    projects = discover_projects(str(base), single, str(reports))
    if not single:
        projects = _select_projects(projects, config, include_projects, exclude_projects, interactive_select, json_output)
    if list_projects:
        for project in projects:
            click.echo(Path(project).name)
        return
    if not projects:
        raise click.ClickException("No projects selected for scanning.")

    reports.mkdir(parents=True, exist_ok=True)
    print_tool_table(err=json_output)
    tools = check_tools()
    auth = {"snyk": False, "semgrep": False}
    if not no_auth:
        auth = preflight_auth(tools.get("snyk", False), tools.get("semgrep", False), interactive=True, err=json_output)

    grype_db_fresh = False
    if update_db and tools.get("grype"):
        click.echo("Updating Grype vulnerability database...", err=json_output)
        grype_db_fresh, message = update_grype_db(str(reports / "grype-db.log"))
        if grype_db_fresh:
            click.echo(f"  {message or 'Grype DB is up to date.'}", err=json_output)
        else:
            click.echo(
                f"  WARNING: grype db update failed ({message or 'see grype-db.log'}); "
                "scanning with the existing database.",
                err=True,
            )
    elif not update_db:
        click.echo("Skipping Grype DB update.", err=json_output)

    if not deps_only and tools.get("semgrep"):
        semgrep_settings.supported_flags = detect_supported_flags()
        click.echo(semgrep_settings.describe(), err=json_output)
        if semgrep_settings.supported_flags is None:
            click.echo("  (couldn't read `semgrep scan --help`; skipping version-dependent flags)", err=json_output)
        skipped = unsupported_tunables(semgrep_settings)
        if skipped:
            click.echo(f"  not supported by this semgrep, skipped: {', '.join(skipped)}", err=json_output)

    click.echo(f"Scanning {len(projects)} project(s): {', '.join(Path(p).name for p in projects)}", err=json_output)
    run_ts = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")
    for index, project in enumerate(projects, start=1):
        click.echo(f"[{index}/{len(projects)}] Scanning {project}...", err=json_output)
        scan_project(
            project,
            str(reports),
            run_ts=run_ts,
            docker=docker_mode,
            dockerfile=dockerfile,
            keep_images=keep_images,
            deps_only=deps_only,
            semgrep_config=semgrep_config,
            semgrep_settings=semgrep_settings,
            grype_db_fresh=grype_db_fresh,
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
@click.option(
    "--editor",
    envvar="SPECTRA_EDITOR",
    help="Editor CLI for 'open in VS Code' (default: first of code, code-insiders, codium on PATH).",
)
def serve(port: int, reports_dir: str, host: str, dev: bool, ui_dir: str | None, editor: str | None) -> None:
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
        uvicorn.run(create_app(str(reports), editor=editor), host=host, port=port, log_level="warning")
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
