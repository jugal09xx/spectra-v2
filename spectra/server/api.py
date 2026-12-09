from __future__ import annotations

from copy import deepcopy
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from fastapi import APIRouter, HTTPException, Query, Request
from pydantic import BaseModel, Field

from spectra.server.editor import EditorError, find_editor, launch, target_for
from spectra.server.loader import load_all
from spectra.server.triage_store import TriageStore

LOOPBACK_HOSTS = {"127.0.0.1", "::1", "localhost"}


def _is_loopback(host: str | None) -> bool:
    return bool(host) and (host in LOOPBACK_HOSTS or host.startswith("127."))


def _require_local(request: Request) -> None:
    """Only the person sitting at this machine may launch programs on it."""
    client = request.client.host if request.client else None
    if not _is_loopback(client):
        raise HTTPException(status_code=403, detail="Opening files is only allowed from this machine.")
    origin = request.headers.get("origin")
    if origin and not _is_loopback(urlparse(origin).hostname):
        raise HTTPException(status_code=403, detail="Cross-origin request refused.")


class TriagePatch(BaseModel):
    status: str | None = Field(default=None)
    note: str | None = Field(default=None)


class TriageImport(BaseModel):
    marks: dict[str, dict[str, str]] = Field(default_factory=dict)


def create_api_router(reports_dir: str, editor: str | None = None) -> APIRouter:
    router = APIRouter(prefix="/api")
    store = TriageStore(reports_dir)
    cache: dict[str, Any] = {"data": None, "index": {}}

    def get_data(refresh: bool = False) -> dict[str, Any]:
        if refresh or cache["data"] is None:
            cache["data"] = load_all(reports_dir)
            cache["index"] = {
                finding["uid"]: (project, finding)
                for project in cache["data"]["projects"]
                for bucket in ("vulns", "sast", "secrets")
                for finding in project["findings"].get(bucket, [])
            }
        return cache["data"]

    def with_triage(finding: dict[str, Any]) -> dict[str, Any]:
        out = deepcopy(finding)
        out["triage"] = store.get(out["uid"])
        return out

    def project_with_triage(project: dict[str, Any]) -> dict[str, Any]:
        out = deepcopy(project)
        for bucket in ("vulns", "sast", "secrets"):
            out["findings"][bucket] = [with_triage(f) for f in out["findings"].get(bucket, [])]
        return out

    @router.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @router.get("/summary")
    def summary(refresh: bool = False) -> dict[str, Any]:
        data = get_data(refresh)
        return {
            "generated": data["generated"],
            "reports_dir": data["reports_dir"],
            "totals": data["totals"],
            "total_secrets": data["total_secrets"],
            "total_components": data["total_components"],
            "total_findings": data["total_findings"],
            "project_count": data["project_count"],
            "n_image": data["n_image"],
            "n_source": data["n_source"],
        }

    @router.get("/projects")
    def projects(refresh: bool = False) -> list[dict[str, Any]]:
        data = get_data(refresh)
        output = []
        for project in data["projects"]:
            item = deepcopy(project)
            item.pop("findings", None)
            output.append(item)
        return output

    @router.get("/projects/{name}")
    def project(name: str, refresh: bool = False) -> dict[str, Any]:
        data = get_data(refresh)
        for item in data["projects"]:
            if item["name"] == name:
                return project_with_triage(item)
        raise HTTPException(status_code=404, detail="Project not found")

    @router.get("/findings")
    def findings(
        refresh: bool = False,
        project: str | None = None,
        category: str | None = None,
        severity: str | None = None,
        layer: str | None = None,
        status: str | None = None,
        source: str | None = None,
        q: str | None = Query(default=None),
    ) -> list[dict[str, Any]]:
        data = get_data(refresh)
        q_norm = (q or "").lower()
        rows: list[dict[str, Any]] = []
        for proj in data["projects"]:
            if project and proj["name"] != project:
                continue
            for bucket in ("vulns", "sast", "secrets"):
                for finding in proj["findings"].get(bucket, []):
                    triage = store.get(finding["uid"])
                    if category and finding.get("category") != category:
                        continue
                    if severity and finding.get("severity") != severity:
                        continue
                    if layer and finding.get("layer") != layer:
                        continue
                    if source and finding.get("source") != source:
                        continue
                    if status == "untriaged" and triage["status"] != "":
                        continue
                    if status in {"tp", "fp"} and triage["status"] != status:
                        continue
                    if q_norm:
                        hay = " ".join(
                            str(finding.get(key, ""))
                            for key in ("id", "where", "detail", "cve", "ecosystem", "cwe")
                        ).lower()
                        if q_norm not in hay:
                            continue
                    row = deepcopy(finding)
                    row["project"] = proj["name"]
                    row["triage"] = triage
                    rows.append(row)
        return rows

    @router.patch("/triage/{uid}")
    def patch_triage(uid: str, patch: TriagePatch) -> dict[str, str]:
        return store.patch(uid, patch.status, patch.note)

    @router.get("/triage/export")
    def export_triage() -> dict[str, Any]:
        return {"version": 2, "marks": store.export_all()}

    @router.post("/triage/import")
    def import_triage(body: TriageImport) -> dict[str, int]:
        return {"imported": store.import_all(body.marks)}

    @router.post("/open/{uid}")
    def open_in_editor(uid: str, request: Request) -> dict[str, Any]:
        _require_local(request)
        get_data()
        hit = cache["index"].get(uid)
        if hit is None:
            raise HTTPException(status_code=404, detail="Finding not found. Reload the dashboard.")
        project, finding = hit
        source = project.get("source_path") or ""
        root = Path(source) if source else None
        if root is None or not root.is_dir():
            looked = f" (looked in {source})" if source else ""
            raise HTTPException(
                status_code=404,
                detail=f"Source folder for project '{project['name']}' was not found{looked}. "
                "Rescan it so SPECTRA records its location.",
            )
        editor_path = find_editor(editor)
        if not editor_path:
            raise HTTPException(
                status_code=503,
                detail=f"Editor CLI '{editor or 'code'}' not found on PATH. In VS Code run "
                "'Shell Command: Install code command in PATH', or start serve with --editor.",
            )
        try:
            target, line = target_for(finding, root)
            launch(editor_path, root.resolve(), target, line)
        except EditorError as exc:
            raise HTTPException(status_code=exc.status, detail=exc.message) from exc
        return {"opened": str(target), "line": line, "project_root": str(root.resolve())}

    @router.post("/reload")
    def reload_data() -> dict[str, int]:
        data = get_data(refresh=True)
        return {"project_count": data["project_count"]}

    return router

