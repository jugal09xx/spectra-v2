from __future__ import annotations

import json
import threading
from pathlib import Path
from typing import Any


class TriageStore:
    def __init__(self, reports_dir: str):
        self.path = Path(reports_dir) / "triage.json"
        self._lock = threading.Lock()
        self._data = self._load()

    def _load(self) -> dict[str, Any]:
        try:
            with open(self.path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
        except (OSError, json.JSONDecodeError):
            data = {"version": 2, "marks": {}}
        if not isinstance(data, dict) or not isinstance(data.get("marks"), dict):
            return {"version": 2, "marks": {}}
        data["version"] = 2
        return data

    def _save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(self._data, fh, indent=2)
        tmp.replace(self.path)

    @staticmethod
    def _clean(entry: Any) -> dict[str, str]:
        if not isinstance(entry, dict):
            return {"status": "", "note": ""}
        status = str(entry.get("status") or "")
        if status not in {"", "tp", "fp"}:
            status = ""
        return {"status": status, "note": str(entry.get("note") or "")}

    def get(self, uid: str) -> dict[str, str]:
        with self._lock:
            return self._clean(self._data.get("marks", {}).get(uid))

    def patch(self, uid: str, status: str | None = None, note: str | None = None) -> dict[str, str]:
        with self._lock:
            marks = self._data.setdefault("marks", {})
            current = self._clean(marks.get(uid))
            if status is not None:
                current["status"] = status if status in {"", "tp", "fp"} else ""
            if note is not None:
                current["note"] = note
            if current["status"] == "" and current["note"] == "":
                marks.pop(uid, None)
            else:
                marks[uid] = current
            self._save()
            return current

    def export_all(self) -> dict[str, dict[str, str]]:
        with self._lock:
            return {uid: self._clean(entry) for uid, entry in self._data.get("marks", {}).items()}

    def import_all(self, marks: dict[str, Any]) -> int:
        with self._lock:
            clean = {str(uid): self._clean(entry) for uid, entry in marks.items() if isinstance(uid, str)}
            self._data = {"version": 2, "marks": clean}
            self._save()
            return len(clean)

