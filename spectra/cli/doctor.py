from __future__ import annotations

import shutil
import sys
from dataclasses import dataclass

TOOLS = ["syft", "grype", "gitleaks", "semgrep", "snyk"]


@dataclass(slots=True)
class ToolStatus:
    name: str
    path: str | None

    @property
    def present(self) -> bool:
        return bool(self.path)


def check_tools() -> dict[str, bool]:
    return {tool: shutil.which(tool) is not None for tool in TOOLS}


def get_tool_statuses() -> list[ToolStatus]:
    return [ToolStatus(tool, shutil.which(tool)) for tool in TOOLS]


def print_tool_table(*, err: bool = False) -> None:
    out = sys.stderr if err else sys.stdout
    print("Tool       Status    Path", file=out)
    print("---------  --------  ----", file=out)
    for status in get_tool_statuses():
        label = "ok" if status.present else "missing"
        print(f"{status.name:<9}  {label:<8}  {status.path or '-'}", file=out)


def print_install_help() -> None:
    print("Install the missing tools with your preferred package manager:")
    print("  syft/grype: https://github.com/anchore/syft and https://github.com/anchore/grype")
    print("  gitleaks: https://github.com/gitleaks/gitleaks")
    print("  semgrep: pipx install semgrep")
    print("  snyk: npm install -g snyk")
