"""One scratch DuckDB connection per snapshot. Never install extensions."""

import json
import math
import re
import sqlite3
from contextlib import closing
from itertools import islice

import duckdb

from .schema import Column, Table

FORMATS = {
    ".csv": "CSV",
    ".parquet": "Parquet",
    ".jsonl": "JSONL",
    ".ndjson": "JSONL",
    ".sqlite": "SQLite",
    ".sqlite3": "SQLite",
    ".db": "SQLite",
}
CONFIG = {
    "autoinstall_known_extensions": False,
    "autoload_known_extensions": False,
    "threads": 2,
    "preserve_insertion_order": True,
}


def quote(name):
    return '"' + name.replace('"', '""') + '"'


def batch(rows):
    while block := list(islice(rows, 2048)):
        yield block


def sources(con, path, fmt):
    if fmt == "SQLite":
        with closing(sqlite3.connect(path.as_uri() + "?mode=ro&immutable=1", uri=True)) as db:
            db.execute("pragma trusted_schema=off")
            for name, kind in db.execute(
                "select name,type from pragma_table_list where schema='main' and substr(name,1,7)!='sqlite_' order by name"
            ):
                if kind == "view":
                    continue
                if kind != "table":
                    raise ValueError("Virtual tables are unsupported")
                cur = db.execute("select * from " + quote(name))
                names = [d[0] for d in cur.description]
                types = {0: "BIGINT", 1: "DOUBLE", 2: "VARCHAR"}
                # SQLite is dynamically typed. Infer across all rows to avoid silent truncation.
                kinds = [0] * len(names)
                for row in cur:
                    for i, v in enumerate(row):
                        if isinstance(v, bytes):
                            raise ValueError("SQLite BLOB requires separate review")
                        kinds[i] = max(kinds[i], 2 if isinstance(v, str) else int(isinstance(v, float)))
                con.execute(
                    "create or replace table src ("
                    + ",".join(quote(n) + " " + types[k] for n, k in zip(names, kinds, strict=True))
                    + ")"
                )
                for rows in batch(iter(db.execute("select * from " + quote(name)))):
                    con.executemany("insert into src values (" + ",".join("?" * len(names)) + ")", rows)
                yield name
        return
    reader = {
        "CSV": "read_csv(?,header=true,all_varchar=true,strict_mode=true,sample_size=-1)",
        "Parquet": "read_parquet(?,hive_partitioning=false)",
        "JSONL": "read_json_auto(?,format='newline_delimited',sample_size=-1,convert_strings_to_integers=false)",
    }[fmt]
    con.execute("create table src as select * from " + reader, [str(path)])
    yield ""


def text_type(con, col):
    # Infer without rewriting identifiers with leading zeroes.
    checks = ["BIGINT", "DOUBLE", "DATE", "TIMESTAMP", "BOOLEAN"]
    stats = con.execute(
        "select count("
        + col
        + "),"
        + ",".join(f"count(try_cast({col} as {t}))" for t in checks)
        + " from src"
    ).fetchone()
    n = stats[0]
    for t, count in zip(checks, stats[1:], strict=True):
        if n and n == count:
            return t, 1.0
    best = max(stats[1:]) / max(n, 1)
    return "VARCHAR", best if best >= 0.75 else 1.0


def profile(con, fmt, columns):
    n = con.execute("select count(*) from src").fetchone()[0]
    unique = con.execute("select count(*) from (select distinct * from src)").fetchone()[0]
    dup = 1 - unique / n if n else 0.0
    result = []
    size = 0
    consistency = []
    for name, raw in columns:
        q = quote(name)
        t = raw.split("(")[0]
        if t == "VARCHAR":
            t, ratio = text_type(con, q)
            consistency.append(ratio)
        else:
            consistency.append(1.0)
        valid, distinct, h, length = con.execute(f"""select count({q}),count(distinct {q}),entropy({q}),
            sum(strlen(cast({q} as varchar))) from src""").fetchone()
        size += length or 0
        age = span = interval = None
        if t.startswith("TIMESTAMP") or t == "DATE":
            age, span = (
                con.execute(f"""select datediff('day',max(try_cast({q} as timestamp)),current_date),
                datediff('day',min(try_cast({q} as timestamp)),max(try_cast({q} as timestamp))) from src""").fetchone()
            )
            if age is not None:
                age = max(0, age)
            if distinct > 1 and span is not None:
                interval = round(span / (distinct - 1), 3)
        if t == "TIMESTAMP WITH TIME ZONE":
            t = "TIMESTAMPTZ"
        if t not in Column.model_fields["dtype"].annotation.__args__:
            t = "OTHER"
        result.append(
            Column(
                dtype=t,
                null_ratio=round(1 - valid / n, 5) if n else 0.0,
                distinct_ratio=round(distinct / max(1, valid), 5),
                entropy=min(1.0, round(h / math.log2(distinct), 5)) if distinct > 1 else 0.0,
                age_days=age,
                span_days=span,
                interval_days=interval,
            )
        )
    consistency = sum(consistency) / len(result)
    missing = sum(c.null_ratio for c in result) / len(result)
    return Table(
        format=fmt,
        rows=n,
        columns=result,
        logical_bytes=size,
        duplicate_ratio=round(dup, 5),
        consistency=round(consistency, 5),
        cleanliness=round((1 - dup) * (1 - missing) * consistency, 5) if n else 0.0,
    )


def rows(con):
    cur = con.execute("select * from src order by rowid")
    i = 0
    while block := cur.fetchmany(2048):
        for row in block:
            yield i, row
            i += 1


def edit(text, edits):
    for f in sorted(edits, key=lambda item: item["start"], reverse=True):
        a, b = f["start"], f["end"]
        if text[a:b] != f["original"]:
            raise ValueError("Stale review span")
        if f["status"] != "REJECTED":
            text = text[:a] + f["replacement"] + text[b:]
    return text


def save(con, out, fmt, name, cols):
    if fmt == "SQLite":
        with closing(sqlite3.connect(out)) as db:
            db.execute("create table " + quote(name) + " (" + ",".join(quote(c) for c, _ in cols) + ")")
            db.executemany(
                "insert into " + quote(name) + " values (" + ",".join("?" * len(cols)) + ")",
                (r for _, r in rows(con)),
            )
            db.commit()
    else:
        options = {
            "CSV": "csv, header true",
            "Parquet": "parquet, compression zstd",
            "JSONL": "json, array false",
        }[fmt]
        con.execute(f"copy (select * from src order by rowid) to ? (format {options})", [str(out)])


def process(path, fmt, *, engine=None, guard=None, out=None, edits=None):
    tables = []
    found = []
    with duckdb.connect(config=CONFIG) as con:
        for name in sources(con, path, fmt):
            cols = [(d[0], str(d[1])) for d in con.execute("select * from src limit 0").description]
            if any(
                c.lower() == "rowid" or re.search(r"BLOB|STRUCT\(|MAP\(|\[\]|UNION\(", t)
                for c, t in cols
            ):
                raise ValueError("Flatten binary, nested or rowid fields before scanning")
            if out:
                # Collect edits by column. Revalidate original spans in one ordered pass.
                updates = {}
                local = {(col, i): items for (table, col, i), items in edits.items() if table == name}
                if local:
                    for i, row in rows(con):
                        for (col, _), v in zip(cols, row, strict=True):
                            items = local.pop((col, i), None)
                            if items and any(f["status"] != "REJECTED" for f in items):
                                updates.setdefault(col, []).append(
                                    {"pos": i, "val": edit(str(v), items)}
                                )
                    if local:
                        raise ValueError("Stale table edit")
                    for col, values in updates.items():
                        q = quote(col)
                        con.execute(f"alter table src alter column {q} type varchar")
                        con.execute(
                            f"""update src set {q}=patch.val from
                            (select (value->>'pos')::bigint as pos, value->>'val' as val from json_each(?)) patch
                            where src.rowid=patch.pos""",
                            [json.dumps(values)],
                        )
                save(con, out, fmt, name, cols)
                continue
            stats = profile(con, fmt, cols)
            if fmt == "Parquet":
                stats.parquet_uncompressed_bytes, stats.parquet_compressed_bytes = con.execute(
                    "select sum(total_uncompressed_size),sum(total_compressed_size) from parquet_metadata(?)",
                    [str(path)],
                ).fetchone()
            tables.append(stats)
            for label in [name, *(col for col, _ in cols)]:
                for match in engine.scan(label):
                    guard.add(match["original"], True)
            for i, row in rows(con):
                for (col, _), v in zip(cols, row, strict=True):
                    if v is None:
                        continue
                    text = str(v)
                    guard.add(text)
                    for hit in engine.scan(text, col):
                        found.append(
                            dict(**hit, table=name, column=col, row=i, context=text, offset=hit["start"])
                        )
    if out and fmt == "SQLite" and not out.exists():
        with closing(sqlite3.connect(out)) as db:
            db.execute("vacuum")
    return tables, found
