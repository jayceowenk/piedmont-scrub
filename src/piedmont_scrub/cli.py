"""Command surface. Keep the machine stream separate from status and warnings."""

import functools
import secrets
import shlex
from contextlib import nullcontext
from pathlib import Path

import typer
from cryptography.exceptions import InvalidSignature
from rich.console import Console
from rich.table import Table

from . import crypto, ledger, release, scan
from .schema import settings
from .valuation import brief, pretty

app = typer.Typer(
    no_args_is_help=True,
    pretty_exceptions_enable=False,
    help="Piedmont Licensing Group • Offline valuation and governed release.",
)
console = Console()
err = Console(stderr=True)
DB = Path(".piedmont/state.duckdb")


def command(func):
    @app.command()
    @functools.wraps(func)
    def wrapped(*args, **kwargs):
        try:
            return func(*args, **kwargs)
        except Exception as exc:
            msg = (
                "Invalid signature"
                if isinstance(exc, InvalidSignature)
                else str(exc)
                if type(exc) is ValueError
                else f"{type(exc).__name__}. Check local inputs and permissions."
            )
            if kwargs.get("json"):
                print(pretty({"error": msg}))
            else:
                err.print("Error • " + msg, style="bold red", markup=False)
            raise typer.Exit(1) from None

    return wrapped


def notice(key):
    if key is None:
        err.print("Ephemeral Ed25519 key • use --sign-key for persistent identity.", style="yellow")


def summary(signed):
    p = signed["payload"]
    v = p["valuation"]
    t = Table(title="PIEDMONT   /   Metadata valuation", border_style="cyan")
    t.add_column("Signal")
    t.add_column("Measured", justify="right")
    t.add_row("Assets", f"{p['files']} included · {p['excluded']} excluded")
    t.add_row("Code / records", f"{p['code']['loc']:,} LOC · {p['data']['rows']:,} rows")
    t.add_row("Findings", str(sum(p["findings"].values())))
    t.add_row("Readiness", f"{v['score']}/100 · {v['tier']}")
    t.add_row("Annual USD · low / base / high", f"{v['low']:,} / {v['base']:,} / {v['high']:,}")
    console.print(t)
    console.print(
        "Illustrative non-exclusive model • Ed25519 signed • disclosure checks passed", style="cyan"
    )


@command
def inspect(
    path: Path,
    out: Path = Path("dossier.json"),
    html: Path | None = None,
    policy: Path | None = None,
    sign_key: Path | None = None,
    valuation: Path | None = None,
    json: bool = False,
):
    """Write a signed aggregate dossier and optional standalone executive brief."""
    for dest in (out, html):
        scan.external(path, dest)
    notice(sign_key)
    with nullcontext() if json else err.status("Profiling and checking disclosures…"):
        dossier = scan.analyze(path, *settings(policy, valuation), sign_key, bool(html))["dossier"]
        crypto.write(out, pretty(dossier).encode())
        if html:
            crypto.write(html, brief(dossier).encode())
    if json:
        print(pretty(dossier))
    else:
        summary(dossier)


@command
def scrub(
    path: Path,
    policy: Path | None = None,
    db: Path = DB,
    sign_key: Path | None = None,
    valuation: Path | None = None,
    json: bool = False,
):
    """Plan edits and save local evidence. No source changes."""
    scan.external(path, db)
    notice(sign_key)
    with nullcontext() if json else err.status("Scanning and recording findings…"):
        run = scan.analyze(path, *settings(policy, valuation), sign_key)
        rid = ledger.save(db, run)
    if json:
        print(pretty(dict(run_id=rid, findings=len(run["findings"]), db=str(db))))
    else:
        summary(run["dossier"])
        console.print("Run", rid, "• piedmont-scrub review --db", shlex.quote(str(db)), markup=False)


@command
def review(
    db: Path = DB, port: int = typer.Option(8741, min=1024, max=65535), sign_key: Path | None = None
):
    """Serve the private review console. Open the full printed fragment link."""
    import uvicorn

    from .server import create_app

    with ledger.connect(db):
        pass
    token = secrets.token_urlsafe(32)
    notice(sign_key)
    server = create_app(db, token, port, sign_key)
    print(f"http://127.0.0.1:{port}/#{token}", flush=True)
    uvicorn.run(server, host="127.0.0.1", port=port, proxy_headers=False, access_log=False, ws="none")


@command
def export(
    run_id: str = typer.Option(...),
    out: Path = typer.Option(...),
    db: Path = DB,
    require_all_approved: bool = False,
    override_reason: str | None = None,
    sign_key: Path | None = None,
    json: bool = False,
):
    """Stage, validate, sign and publish the reviewed copy into a new directory."""
    notice(sign_key)
    with nullcontext() if json else err.status("Validating and signing release…"):
        result = release.export(db, run_id, out, sign_key, require_all_approved, override_reason)
    if json:
        print(pretty(result))
    else:
        console.print("Verified release", result["path"], style="green", markup=False)


@command
def approve(
    run_id: str = typer.Option(...),
    db: Path = DB,
    all_pending: bool = typer.Option(False, "--all-pending"),
    json: bool = False,
):
    """Explicitly accept every pending proposal after offline review."""
    if not all_pending:
        raise ValueError("Explicit --all-pending required")
    with ledger.connect(db) as con:
        count = ledger.decide(
            con, ledger.load(con, run_id), ledger.Decision(id=1, status="APPROVED", scope="all")
        )
    print(pretty(dict(approved=count)) if json else f"Approved {count} pending proposals")


@command
def keygen(out: Path = Path("key.pem"), json: bool = False):
    """Create a private Ed25519 PEM and matching .pub file without overwriting."""
    pub = crypto.keygen(out)
    print(pretty(dict(private=str(out), public=str(pub))) if json else f"Created {out} and {pub}")


@command
def verify(artifact: Path, pubkey: Path | None = None, json: bool = False):
    """Verify schema, signature and applicable directory inventory. Pin signer with --pubkey."""
    kind = crypto.verify(artifact, pubkey)
    if not pubkey:
        err.print("Embedded key only • identity unpinned", style="yellow")
    print(pretty(dict(valid=True, kind=kind, pinned=bool(pubkey))) if json else f"Valid • {kind}")


@command
def demo(workdir: Path = Path("piedmont_demo"), json: bool = False):
    """Generate a fictional finance portfolio with history, dossier and review queue."""
    from .demo import demo as generate

    with nullcontext() if json else err.status("Building the Meridian Finance demonstration…"):
        rid, dossier, db, key = generate(workdir)
    cmd = shlex.join(["piedmont-scrub", "review", "--db", str(db), "--sign-key", str(key)])
    if json:
        print(pretty(dict(run_id=rid, dossier=dossier, review=cmd)))
    else:
        summary(dossier)
        console.print("Run", rid)
        print(cmd)
