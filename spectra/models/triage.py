from __future__ import annotations

from dataclasses import asdict, dataclass


@dataclass(slots=True)
class TriageEntry:
    status: str = ""
    note: str = ""

    def to_dict(self) -> dict[str, str]:
        return asdict(self)

