import secrets
import threading
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import Field

from . import ledger, release
from .schema import Model
from .valuation import pretty


class ExportRequest(Model):
    out: str = Field(min_length=1)
    strict: bool = False
    reason: str | None = Field(default=None, max_length=1024)


def create_app(db, token, port=8741, key=None):
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    lock = threading.Lock()
    host = f"127.0.0.1:{port}"

    @app.middleware("http")
    async def secure(request: Request, call_next):
        if (
            request.headers.get("host") != host
            or request.headers.get("origin", "http://" + host) != "http://" + host
        ):
            return JSONResponse({"detail": "Loopback only"}, 403)
        if request.url.path.startswith("/api") and not secrets.compare_digest(
            request.headers.get("authorization", "").encode(), ("Bearer " + token).encode()
        ):
            return JSONResponse({"detail": "Use the session link from the terminal"}, 401)
        response = await call_next(request)
        response.headers.update(
            {
                "Cache-Control": "no-store",
                "Referrer-Policy": "no-referrer",
                "X-Content-Type-Options": "nosniff",
                "X-Frame-Options": "DENY",
                "Content-Security-Policy": "default-src 'self'; connect-src 'self'; style-src 'self' 'unsafe-inline'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
            }
        )
        return response

    @app.exception_handler(ValueError)
    async def invalid(request, error):
        return JSONResponse(
            {"detail": str(error) if type(error) is ValueError else "Validation failed"}, 409
        )

    @app.get("/api/runs")
    def runs():
        with lock, ledger.connect(db) as con:
            return [
                dict(id=i, created=t, name=Path(root).name)
                for i, t, root in con.execute(
                    "select id,created,metadata->>'root' from runs order by created desc"
                ).fetchall()
            ]

    @app.get("/api/runs/{rid}")
    def detail(rid: str):
        with lock, ledger.connect(db) as con:
            run = ledger.load(con, rid)
            root = Path(run["root"])
            return dict(
                id=rid,
                created=run["created"],
                dossier=run["dossier"],
                serialized=pretty(run["dossier"]),
                findings=run["findings"],
                weights=run["weights"],
                verified=True,
                ephemeral=key is None,
                destination=str(root.parent / ("clean-" + rid[:8])),
                audit=run["audit"],
            )

    @app.post("/api/runs/{rid}/decision")
    def decision(rid: str, d: ledger.Decision):
        with lock, ledger.connect(db) as con:
            return ledger.decide(con, ledger.load(con, rid), d)

    @app.post("/api/runs/{rid}/preview")
    def preview(rid: str, d: ledger.Decision):
        with lock, ledger.connect(db) as con:
            items = ledger.changes(ledger.load(con, rid), d)
            return [dict(id=f["id"], replacement=f["replacement"]) for f in items]

    @app.post("/api/runs/{rid}/export")
    def export(rid: str, e: ExportRequest):
        with lock:
            try:
                return release.export(db, rid, Path(e.out), key, e.strict, e.reason)
            except FileExistsError:
                raise ValueError("Choose a new export directory") from None
            except OSError:
                raise ValueError("Check source and destination permissions") from None

    app.mount("/", StaticFiles(directory=Path(__file__).parent / "static", html=True))
    return app
