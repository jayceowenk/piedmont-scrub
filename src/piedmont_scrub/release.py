from collections import Counter, defaultdict
from pathlib import Path
from tempfile import TemporaryDirectory

from . import code, crypto, ledger, tables
from .scan import external, snapshot
from .schema import Attestation
from .valuation import pretty


def materialize(run, stage):
    root = Path(run["root"])
    if root.is_symlink():
        raise ValueError("Source changed")
    parent = root if root.is_dir() else root.parent
    groups = defaultdict(list)
    for f in run["findings"]:
        groups[f["path"]].append(f)
    for item in run["files"]:
        rel = Path(item["path"])
        if rel.is_absolute() or ".." in rel.parts:
            raise ValueError("Unsafe path")
        original = parent / rel
        if original.resolve() != original:
            raise ValueError("Source link detected")
        if item["format"] == "SQLite" and any(
            Path(str(original) + s).exists() for s in ("-wal", "-journal")
        ):
            raise ValueError("SQLite checkpoint changed. Rescan required.")
        dest = stage / rel
        dest.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        hits = groups[item["path"]]
        with snapshot(original) as (snap, sha):
            if item["sha"] != sha:
                raise ValueError("Source changed. Rescan required.")
            if item["format"]:
                edits = defaultdict(list)
                for hit in hits:
                    edits[(hit["table"], hit["column"], hit["row"])].append(hit)
                tables.process(snap, item["format"], out=dest, edits=edits)
            else:
                text = tables.edit(snap.read_bytes().decode(), hits)
                code.validate(rel, text)
                crypto.write(dest, text.encode())


def export(db, rid, out, key_path=None, strict=False, reason=None):
    with ledger.connect(db) as con:
        run = ledger.load(con, rid)
        external(Path(run["root"]), out)
        if out.is_symlink() or out.exists():
            raise ValueError("Use a new destination directory")
        if strict and any(f["status"] not in ("APPROVED", "MODIFIED") for f in run["findings"]):
            raise ValueError("Every finding needs approval")
        blocked = any(
            f["severity"] in ("HIGH", "CRITICAL") and f["status"] == "PENDING" for f in run["findings"]
        )
        if blocked and len((reason or "").strip()) < 8:
            raise ValueError("Resolve high risks or document an override")
        out = out.resolve()
        out.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        with TemporaryDirectory(dir=out.parent) as tmp:
            stage = Path(tmp)
            materialize(run, stage)
            inventory = crypto.inventory(stage)
            counts = Counter(f["status"] for f in run["findings"])
            ledger.log(
                con,
                run,
                "EXPORT",
                dict(
                    destination=str(out),
                    reason=reason,
                    inventory=crypto.digest(crypto.canonical(inventory)),
                ),
            )
            events = run["audit"]
            attestation = Attestation(
                kind="sanitization/v1",
                run_id=rid,
                policy_hash=run["dossier"]["payload"]["policy_hash"],
                dossier_hash=crypto.digest(crypto.canonical(run["dossier"])),
                files=inventory,
                resolutions={s: counts[s] for s in ["PENDING", "APPROVED", "REJECTED", "MODIFIED"]},
                audit_head=events[-1]["hash"],
                events=len(events),
                reviewers=len({e["actor"] for e in events if e["action"] not in ("SCAN", "EXPORT")}),
                override=blocked,
                reason_hash=crypto.digest(reason.encode()) if reason else None,
            )
            signed = crypto.sign(attestation, key_path)
            crypto.write(stage / crypto.MANIFEST, pretty(signed).encode())
            crypto.verify(stage / crypto.MANIFEST)
            stage.rename(out)
    return dict(path=str(out), attestation=signed, ephemeral=not key_path)
