from __future__ import annotations

from dataclasses import asdict, dataclass


@dataclass(slots=True)
class Finding:
    uid: str = ""
    source: str = ""
    category: str = ""
    id: str = ""
    severity: str = "info"
    where: str = ""
    detail: str = ""
    ecosystem: str = ""
    layer: str = "app"
    fixed_in: str = ""
    cve: str = ""
    url: str = ""
    cwe: str = ""
    dep_chain: str = ""
    epss: str = ""
    risk_score: float = 0.0
    file: str = ""
    line: int = 0

    def to_dict(self) -> dict[str, object]:
        return asdict(self)

