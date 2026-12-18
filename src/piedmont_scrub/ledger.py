import datetime
import getpass
import json
import os
import uuid
from contextlib import contextmanager
from typing import Literal

import duckdb
from pydantic import Field

from .crypto import canonical, check, digest
from .detectors import replace
from .schema import Model, Strategy
from .tables import CONFIG


class Decision(Model):
    id: int
    status: Literal["APPROVED", "REJECTED", "MODIFIED"]
    scope: Literal["one", "similar", "column", "all"] = "one"
    minimum: float = Field(default=0.9, ge=0, le=1)
    strategy: Strategy | None = None
    replacement: str | None = Field(default=None, max_length=4096)


def now():
    return datetime.datetime.now(datetime.UTC).isoformat()


def state_hash(run):
    return digest(canonical({k: v for k, v in run.items() if k != "audit"}))


@contextmanager
def connect(path, create=False):
    path = path.absolute()
    if path.is_symlink() or (not create and not path.is_file()):
        raise ValueError("Expected a private ledger")
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with duckdb.connect(str(path), config=CONFIG) as con:
        os.chmod(path, 0o600)
        con.execute("begin transaction")
        try:
            if create:
                con.execute("""
                create table if not exists runs(id varchar primary key, created varchar, metadata json);
                create table if not exists assets(run_id varchar, idx int, item json, primary key(run_id,idx));
                create table if not exists findings(run_id varchar, id int, item json, primary key(run_id,id));
                create table if not exists audit(run_id varchar, seq int, event json, primary key(run_id,seq));
                create or replace view queue as select run_id,id,item->>'path' as path,item->>'asset' as asset,
                    item->>'entity' as entity,item->>'severity' as severity,item->>'status' as status,
                    item->>'detector' as detector, (item->>'confidence')::double as confidence,
                    item->>'original' as original,item->>'replacement' as replacement from findings;
                """)
            yield con
            con.execute("commit")
        except Exception:
            con.execute("rollback")
            raise


def log(con, run, action, detail):
    events = run["audit"]
    event = dict(
        action=action,
        time=now(),
        actor=getpass.getuser(),
        detail=detail,
        state=state_hash(run),
        previous=events[-1]["hash"] if events else "0" * 64,
    )
    event["hash"] = digest(canonical(event))
    con.execute("insert into audit values(?,?,?)", [run["id"], len(events), json.dumps(event)])
    events.append(event)


def save(path, scan):
    rid = uuid.uuid4().hex
    run = dict(**scan, id=rid, created=now(), audit=[])
    with connect(path, True) as con:
        metadata = {k: v for k, v in run.items() if k not in ("findings", "files", "audit")}
        con.execute("insert into runs values (?,?,?)", [rid, run["created"], json.dumps(metadata)])
        for table, key in [("assets", "files"), ("findings", "findings")]:
            con.execute(
                f"insert into {table} select ?,key::integer+1,value from json_each(?)",
                [rid, json.dumps(run[key])],
            )
        log(con, run, "SCAN", {})
    return rid


def load(con, rid):
    row = con.execute("select metadata from runs where id=?", [rid]).fetchone()
    if not row:
        raise ValueError("Unknown run")
    run = json.loads(row[0])
    for table, key, field, order in [
        ("assets", "files", "item", "idx"),
        ("findings", "findings", "item", "id"),
        ("audit", "audit", "event", "seq"),
    ]:
        run[key] = [
            json.loads(v)
            for (v,) in con.execute(
                f"select {field} from {table} where run_id=? order by {order}", [rid]
            ).fetchall()
        ]
    check(run["dossier"])
    last = "0" * 64
    for event in run["audit"]:
        actual = digest(canonical({k: v for k, v in event.items() if k != "hash"}))
        if actual != event["hash"] or event["previous"] != last:
            raise ValueError("Broken audit chain")
        last = actual
    if not run["audit"] or run["audit"][-1]["state"] != state_hash(run):
        raise ValueError("Ledger state mismatch")
    return run


def changes(run, d):
    selected = next((f for f in run["findings"] if f["id"] == d.id), None)
    if not selected:
        raise ValueError("Unknown finding")
    if d.scope == "column" and selected["asset"] != "Dataset":
        raise ValueError("Select a dataset")
    if d.scope in ("all", "similar") and d.status != "APPROVED":
        raise ValueError("Bulk approval only")
    if d.status == "MODIFIED" and not (d.strategy or d.replacement):
        raise ValueError("Specify a replacement")
    result = []
    for item in run["findings"]:
        if d.scope == "one" and item != selected:
            continue
        if d.scope in ("similar", "all") and item["status"] != "PENDING":
            continue
        if d.scope == "similar" and (
            item["entity"] != selected["entity"] or item["confidence"] <= d.minimum
        ):
            continue
        if d.scope == "column" and any(item.get(k) != selected[k] for k in ("path", "table", "column")):
            continue
        f = dict(item, status=d.status)
        if d.status == "MODIFIED":
            f["strategy"] = d.strategy or "custom"
            f["replacement"] = (
                replace(f["original"], f["entity"], d.strategy, bytes.fromhex(run["secret"]))
                if d.strategy
                else d.replacement
            )
            if f["original"] == f["replacement"]:
                raise ValueError("Replacement must differ")
        result.append(f)
    if not result:
        raise ValueError("No eligible findings")
    return result


def decide(con, run, d):
    changed = changes(run, d)
    for f in changed:
        run["findings"][f["id"] - 1] = f
    con.execute(
        """update findings set item=x.value from json_each(?) x
        where findings.run_id=? and findings.id=(x.value->>'id')::int""",
        [json.dumps(changed), run["id"]],
    )
    log(
        con,
        run,
        d.status,
        dict(
            ids=[f["id"] for f in changed],
            scope=d.scope,
            strategy=d.strategy,
            minimum=d.minimum,
            replacement_hash=digest((d.replacement or "").encode()),
        ),
    )
    return len(changed)
