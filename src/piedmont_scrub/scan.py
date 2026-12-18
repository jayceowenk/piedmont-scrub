import fnmatch
import hashlib
import secrets
import shutil
import tempfile
from collections import Counter
from contextlib import contextmanager
from pathlib import Path

from . import code, crypto, tables
from .detectors import SECRETS, Engine
from .schema import Data, Dossier
from .valuation import LeakGuard, brief, estimate, pretty


def external(root, dest):
    if dest and dest.resolve().is_relative_to(root.resolve()):
        raise ValueError("Output must be outside source")


@contextmanager
def snapshot(path):
    if path.is_symlink() or not path.is_file():
        raise ValueError("Expected regular file")
    with tempfile.TemporaryDirectory() as d:
        snap = Path(d) / "snapshot"
        shutil.copyfile(path, snap)
        with snap.open("rb") as f:
            sha = hashlib.file_digest(f, "sha256").hexdigest()
        yield snap, sha


def discover(root, policy, excluded):
    def walk(path):
        if (
            path.is_symlink()
            or path.name in {".git", ".hg", ".svn", ".piedmont"}
            or any(
                fnmatch.fnmatch(path.name, p) or fnmatch.fnmatch(path.relative_to(root).as_posix(), p)
                for p in policy.ignore
            )
        ):
            excluded.append(1)
        elif path.is_dir():
            for item in sorted(path.iterdir()):
                yield from walk(item)
        elif path.is_file():
            yield path
        else:
            excluded.append(1)

    if not root.exists() or root.is_symlink():
        raise ValueError("Invalid source path")
    if root.is_file():
        yield root
    else:
        for path in sorted(root.iterdir()):
            yield from walk(path)


def analyze(path, policy, weights, key_path=None, html=False):
    if path.is_symlink():
        raise ValueError("Refusing symbolic link")
    root = path.resolve(strict=True)
    parent = root if root.is_dir() else root.parent
    key = secrets.token_bytes(32)
    engine = Engine(policy, key)
    guard = LeakGuard()
    analysis = code.Analysis()
    files, findings, profiles, excluded = [], [], [], []
    formats = Counter()
    disk = 0
    for source in discover(root, policy, excluded):
        rel = source.relative_to(parent)
        if rel.as_posix() == crypto.MANIFEST:
            raise ValueError("Reserved filename")
        if key_path and source.samefile(key_path):
            raise ValueError("Signing key must be outside input")
        fmt = tables.FORMATS.get(source.suffix.lower())
        guard.add(source.name)
        with snapshot(source) as (snap, sha):
            size = snap.stat().st_size
            if fmt:
                if fmt == "SQLite" and any(Path(str(source) + s).exists() for s in ("-wal", "-journal")):
                    raise ValueError("Checkpoint SQLite before scanning")
                stats, hits = tables.process(snap, fmt, engine=engine, guard=guard)
                profiles += stats
                formats[fmt] += 1
                disk += size
            else:
                try:
                    text = snap.read_bytes().decode("utf8")
                except UnicodeDecodeError:
                    excluded.append(1)
                    continue
                if "\0" in text:
                    excluded.append(1)
                    continue
                for line in text.splitlines():
                    guard.add(line.strip())
                regions = analysis.add(rel, text, guard)
                hits = []
                for hit in engine.scan(text, regions=regions):
                    start = hit["start"]
                    left = text.rfind("\n", 0, start) + 1
                    right = text.find("\n", hit["end"])
                    hits.append(
                        dict(
                            **hit,
                            line=text.count("\n", 0, start) + 1,
                            col=start - left + 1,
                            context=text[left : right if right >= 0 else None],
                            offset=start - left,
                        )
                    )
            files.append(dict(path=rel.as_posix(), sha=sha, size=size, format=fmt))
            for hit in hits:
                guard.add(hit["original"], hit["entity"] in SECRETS or len(hit["original"]) >= 6)
                findings.append(
                    dict(
                        **hit,
                        id=len(findings) + 1,
                        path=rel.as_posix(),
                        asset="Dataset" if fmt else "Code",
                        status="PENDING",
                    )
                )
    if not files:
        raise ValueError("No supported assets")
    metrics = analysis.finish(parent)
    data = Data(
        inventory=dict(formats),
        tables=profiles,
        rows=sum(t.rows for t in profiles),
        columns=sum(len(t.columns) for t in profiles),
        cells=sum(t.rows * len(t.columns) for t in profiles),
        disk_bytes=disk,
        logical_bytes=sum(t.logical_bytes for t in profiles),
    )
    counts = dict(Counter(f["entity"] for f in findings))
    dossier = Dossier(
        kind="metadata-valuation/v1",
        files=len(files),
        bytes=sum(f["size"] for f in files),
        excluded=len(excluded),
        code=metrics,
        data=data,
        findings=counts,
        policy_hash=crypto.digest(crypto.canonical(policy.model_dump())),
        model_hash=crypto.digest(crypto.canonical(weights.model_dump())),
        valuation=estimate(
            metrics,
            data,
            counts,
            weights,
            sum(f["asset"] == "Code" and f["entity"] in SECRETS for f in findings),
        ),
    )
    signed = crypto.sign(dossier, key_path)
    guard.verify(pretty(signed), crypto.canonical(signed).decode(), brief(signed) if html else "")
    return dict(
        root=str(root),
        files=files,
        findings=findings,
        dossier=signed,
        secret=key.hex(),
        policy=policy.model_dump(),
        weights=weights.model_dump(),
    )
