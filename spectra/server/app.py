from __future__ import annotations

from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from spectra.server.api import create_api_router


def create_app(reports_dir: str, editor: str | None = None) -> FastAPI:
    app = FastAPI(title="SPECTRA", docs_url="/api/docs", openapi_url="/api/openapi.json")
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )
    app.include_router(create_api_router(reports_dir, editor=editor))

    static_dir = Path(__file__).parent / "static"
    index = static_dir / "index.html"
    assets = static_dir / "assets"
    if assets.exists():
        app.mount("/assets", StaticFiles(directory=str(assets)), name="assets")

    if index.exists():
        @app.get("/")
        def root() -> FileResponse:
            return FileResponse(index)

        @app.get("/{path:path}")
        def spa(path: str) -> FileResponse:
            if path.startswith("api/"):
                raise HTTPException(status_code=404, detail="Not found")
            return FileResponse(index)
    else:
        @app.get("/")
        def root_no_static() -> JSONResponse:
            return JSONResponse({"message": "SPECTRA API is running. Open /api/docs for API documentation."})

    return app

