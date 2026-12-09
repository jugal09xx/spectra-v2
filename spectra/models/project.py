from __future__ import annotations

from dataclasses import asdict, dataclass, field


@dataclass(slots=True)
class Project:
    name: str
    source_path: str = ""
    risk_score: int = 0
    components: int = 0
    os_packages: int = 0
    scan_method: str = "source"
    repo_type: str = "Unknown"
    ecosystem_counts: dict[str, int] = field(default_factory=dict)
    tools_ran: dict[str, bool] = field(default_factory=dict)
    breakdown: dict[str, int] = field(default_factory=dict)
    counts: dict[str, int] = field(default_factory=dict)
    findings: dict[str, list[dict[str, object]]] = field(default_factory=dict)

    def to_dict(self) -> dict[str, object]:
        return asdict(self)

