import ast
import csv
import json
import socket
import sqlite3

import duckdb
import pytest
from cryptography.exceptions import InvalidSignature
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from piedmont_scrub import crypto, ledger, release, scan
from piedmont_scrub.cli import app
from piedmont_scrub.demo import demo
from piedmont_scrub.detectors import Engine, iban, luhn
from piedmont_scrub.schema import settings
from piedmont_scrub.server import create_app
from piedmont_scrub.valuation import LeakGuard


@pytest.fixture
def project(tmp_path):
    root = tmp_path / "input"
    root.mkdir()
    (root / "secret.lee@example.test.py").write_text(
        "# SPDX-License-Identifier: GPL-3.0-only\n# 公開 Contact: Lena Case\n"
        'def lookup():\n    """PrivateDocCanary"""\n    return "AKIAIOSFODNN7EXAMPLE"\n'
    )
    (root / "contacts.csv").write_text(
        "account_id,email,metric\nACCT-1234,lee@example.test,3\nACCT-1234,lee@example.test,3\nACCT-4321,,5\n"
    )
    return root


def stage(project):
    db = project.parent / "ledger.duckdb"
    return db, ledger.save(db, scan.analyze(project, *settings()))


def test_demo_offline_and_provenance(tmp_path, monkeypatch):
    def deny(*a, **kw):
        pytest.fail("Unexpected network")

    monkeypatch.setattr(socket.socket, "connect", deny)
    monkeypatch.setattr(socket, "getaddrinfo", deny)
    rid, dossier, db, key = demo(tmp_path / "demo")
    p = dossier["payload"]
    assert p["data"]["rows"] == 1208
    parquet = next(t for t in p["data"]["tables"] if t["format"] == "Parquet")
    assert parquet["parquet_uncompressed_bytes"] > parquet["parquet_compressed_bytes"] > 0
    assert p["code"]["git"]["authors"] == 3
    assert p["code"]["git"]["days_365"] == 16
    assert p["code"]["functions"] >= 3
    assert p["code"]["parse_errors"] == 0
    assert set(p["findings"]) >= {
        "AWS_ACCESS_KEY",
        "STRIPE_KEY",
        "JWT",
        "DB_URI",
        "CREDIT_CARD",
        "SSN",
        "PERSON",
        "PHONE",
        "EMAIL",
    }
    assert round(sum(p["valuation"]["factors"].values())) == p["valuation"]["score"]
    with ledger.connect(db) as con:
        run = ledger.load(con, rid)
        for suffix in ("json", "html"):
            raw = (tmp_path / "demo" / ("dossier." + suffix)).read_text()
            for f in run["findings"]:
                assert f["original"] not in raw
                assert f["path"] not in raw
        ledger.decide(con, run, ledger.Decision(id=1, scope="all", status="APPROVED"))
    out = tmp_path / "clean"
    result = release.export(db, rid, out, key, strict=True)
    assert len(result["attestation"]["payload"]["files"]) == p["files"]
    crypto.verify(out / crypto.MANIFEST, key.with_suffix(".pub"))
    assert b"AKIA" not in (out / "settlement.py").read_bytes()
    ast.parse((out / "settlement.py").read_text())
    with (out / "customers.csv").open() as f:
        token = next(csv.DictReader(f))["account_id"]
    with duckdb.connect() as con:
        assert (
            token
            == con.execute(
                "select account_id from read_parquet(?) where payment_no=0",
                [str(out / "payments.parquet")],
            ).fetchone()[0]
        )
    assert token.startswith("tok_")
    (out / "hidden.txt").touch()
    with pytest.raises(ValueError):
        crypto.verify(out / crypto.MANIFEST)
    (out / "hidden.txt").unlink()
    (out / "settlement.py").write_text("changed")
    with pytest.raises(ValueError):
        crypto.verify(out / crypto.MANIFEST)


def test_report(project, tmp_path):
    key = tmp_path / "sign.pem"
    pub = crypto.keygen(key)
    other = crypto.keygen(tmp_path / "another.pem")
    out = tmp_path / "d.json"
    result = CliRunner().invoke(
        app, ["inspect", str(project), "--out", str(out), "--json", "--sign-key", str(key)]
    )
    assert result.exit_code == 0, result.output
    obj = json.loads(result.stdout)
    p = obj["payload"]
    assert p["code"]["doc_coverage"] == 1
    assert p["code"]["copyleft"]
    assert p["data"]["tables"][0]["duplicate_ratio"] == pytest.approx(1 / 3, abs=0.00001)
    assert p["data"]["tables"][0]["columns"][1]["null_ratio"] == pytest.approx(1 / 3, abs=0.00001)
    assert p["data"]["tables"][0]["columns"][0]["entropy"] == pytest.approx(0.9183, abs=0.001)
    for value in [
        "lee@example.test",
        "PrivateDocCanary",
        "Lena Case",
        "ACCT-1234",
        "contacts.csv",
        "account_id",
    ]:
        assert value not in result.stdout
    crypto.verify(out, pub)
    with pytest.raises(ValueError):
        crypto.verify(out, other)
    p["bytes"] += 1
    with pytest.raises(InvalidSignature):
        crypto.check(obj)
    p["raw"] = "no"
    with pytest.raises(ValueError):
        crypto.check(obj)


@pytest.mark.parametrize("value", ["script</a>", 'literal"quote', "customer@example.test", "abc"])
def test_leak_guard(value):
    guard = LeakGuard()
    guard.add(value, True)
    with pytest.raises(ValueError):
        guard.verify(json.dumps({"value": value}))


def test_release_controls(project, tmp_path):
    db, rid = stage(project)
    out = tmp_path / "out"
    with pytest.raises(ValueError, match="Resolve"):
        release.export(db, rid, out)
    with pytest.raises(ValueError, match="approval"):
        release.export(db, rid, out, strict=True, reason="risk accepted")
    with pytest.raises(ValueError, match="outside"):
        release.export(db, rid, project / "out")
    assert not out.exists()
    res = release.export(db, rid, out, reason="risk accepted")
    assert res["attestation"]["payload"]["override"]
    assert "risk accepted" not in json.dumps(res)
    assert "AKIA" not in next(out.glob("*.py")).read_text()
    assert "AKIA" in next(project.glob("*.py")).read_text()
    (project / "contacts.csv").write_text("changed")
    with pytest.raises(ValueError, match="Rescan"):
        release.export(db, rid, tmp_path / "second", reason="risk accepted")
    assert not (tmp_path / "second").exists()
    with ledger.connect(db) as con:
        run = ledger.load(con, rid)
        assert run["audit"][-1]["detail"]["reason"] == "risk accepted"
        con.execute("update findings set item='{}' where id=1")
    with ledger.connect(db) as con, pytest.raises(ValueError, match="state mismatch"):
        ledger.load(con, rid)


def test_jsonl_and_sqlite(tmp_path, project):
    (project / "in.jsonl").write_text(
        '{"memo":"Ask lee@example.test","value":5}\n{"memo":null,"value":8}\n'
    )
    with sqlite3.connect(project / "test.sqlite") as con:
        con.executescript("""create table "records 1" (email text, amount int);
          insert into "records 1" values('lee@example.test',2);
          create table "records 2" (ssn text);insert into "records 2" values('900-12-3456');
          create trigger never_run before update on "records 1" begin select raise(abort,'stop');end;""")
    db, rid = stage(project)
    out = tmp_path / "out"
    release.export(db, rid, out, reason="fixture override")
    rows = [json.loads(line) for line in (out / "in.jsonl").read_text().splitlines()]
    assert rows[1] == dict(memo=None, value=8)
    with sqlite3.connect(out / "test.sqlite") as con:
        email = con.execute('select email from "records 1"').fetchone()[0]
        assert email.endswith("@example.invalid")
        assert rows[0]["memo"] == "Ask " + email
        assert con.execute('select ssn from "records 2"').fetchone()[0].startswith("h_")
        assert not con.execute("select * from sqlite_schema where type='trigger'").fetchall()


def test_auth_and_review(project):
    db, rid = stage(project)
    api = TestClient(create_app(db, "token"), base_url="http://127.0.0.1:8741")
    assert api.get("/").status_code == 200
    path = "/api/runs/" + rid
    assert api.get(path).status_code == 401
    api.headers.update({"Authorization": "Bearer token"})
    for header in ("Origin", "Host"):
        assert api.get(path, headers={header: "http://other.test"}).status_code == 403
    data = api.get(path)
    assert "no-store" in data.headers["Cache-Control"]
    assert "secret" not in data.json()
    f = next(x for x in data.json()["findings"] if x["entity"] == "EMAIL")
    d = dict(id=f["id"], scope="column", status="MODIFIED", strategy="redact")
    preview = api.post(path + "/preview", json=d).json()
    assert len(preview) == 2
    assert api.post(path + "/decision", json=d).json() == 2
    assert api.get(path).json()["findings"][f["id"] - 1]["replacement"] == preview[0]["replacement"]
    assert api.post(path + "/export", json={"out": str(project.parent / "test")}).status_code == 409


def test_detectors_and_policy(tmp_path):
    assert luhn("4111 1111 1111 1111") and not luhn("4111111111111112")
    assert iban("GB82 WEST 1234 5698 7654 32") and not iban("GB83 WEST 1234 5698 7654 32")
    policy = tmp_path / "policy.yaml"
    policy.write_text("rules:\n  EMAIL: {enabled: false}\n  PERSON: {confidence: 0.99}\n")
    detector = Engine(settings(policy)[0], b"key")
    assert not list(detector.scan("Owner: Lena Case <lee@example.test>"))
    assert any(f["detector"] == "entropy" for f in detector.scan("z3UbHLRt9gFBcVAaWxm1rPQS7"))
    assert next(detector.scan("123456789", "ssn"))["detector"] == "schema"


def test_empty_git_and_symlink(project):
    (project / "outside").symlink_to("/etc/passwd")
    (project / "binary").write_bytes(b"abc\0")
    assert scan.analyze(project, *settings())["dossier"]["payload"]["excluded"] == 2


def test_invalid_edit_is_never_published(tmp_path):
    src = tmp_path / "x.py"
    src.write_text('s="foo@example.test"')
    db, rid = stage(src)
    with ledger.connect(db) as con:
        ledger.decide(
            con, ledger.load(con, rid), ledger.Decision(id=1, status="MODIFIED", replacement='"')
        )
    out = tmp_path / "out"
    with pytest.raises(ValueError, match="syntax"):
        release.export(db, rid, out)
    assert not out.exists()


def test_local_presidio(monkeypatch):
    spacy = pytest.importorskip("spacy")
    pytest.importorskip("presidio_analyzer")
    pytest.importorskip("presidio_anonymizer")
    from piedmont_scrub.detectors import local_presidio

    nlp = spacy.blank("en")
    nlp.add_pipe("entity_ruler").add_patterns([{"label": "PERSON", "pattern": "Nobby Clemens"}])
    monkeypatch.setattr(spacy, "load", lambda _: nlp)
    monkeypatch.setattr(spacy.cli, "download", lambda *_: pytest.fail("No downloads"))
    policy = settings()[0]
    policy.rules["PERSON"].strategy = "redact"
    engine = Engine(policy, b"key")
    engine.nlp = local_presidio("test")
    finding = next(engine.scan("Nobby Clemens"))
    assert finding["detector"] == "presidio"
    assert finding["replacement"] == "REDACTED_PERSON"


def test_missing_model_and_config(tmp_path, monkeypatch):
    import importlib.metadata

    def missing(_):
        raise importlib.metadata.PackageNotFoundError()

    monkeypatch.setattr(importlib.metadata, "version", missing)
    policy, model = settings()
    policy.nlp_model = "en_core_web_lg"
    src = tmp_path / "input"
    src.mkdir()
    (src / "config.json").write_text('{"password":"my hidden pass phrase"}')
    (src / ".env").write_text("STRIPE_KEY=sk_test_FAKEDEMOONLY")
    (src / "job.js").write_text('const value = "📎 lena@example.test";')
    with pytest.warns(UserWarning, match="offline rules"):
        data = scan.analyze(src, policy, model)
    assert data["dossier"]["payload"]["findings"] == {"STRIPE_KEY": 1, "SECRET": 1, "EMAIL": 1}
    db = tmp_path / "db"
    rid = ledger.save(db, data)
    out = tmp_path / "out"
    release.export(db, rid, out, reason="synthetic test")
    assert json.loads((out / "config.json").read_text()) == {"password": "REDACTED_SECRET"}
    assert (out / ".env").read_text() == "STRIPE_KEY=REDACTED_STRIPE_KEY"
    assert (out / "job.js").read_text().startswith('const value = "📎 contact-')


def test_readiness_and_rates(project, tmp_path):
    custom = tmp_path / "custom.yaml"
    custom.write_text("minimum_usd: 30000\ncommercial: 40\n")
    a = scan.analyze(project, *settings())["dossier"]["payload"]
    b = scan.analyze(project, *settings(valuation=custom))["dossier"]["payload"]
    assert a["model_hash"] != b["model_hash"]
    assert a["valuation"]["potential"] + 18000 == b["valuation"]["potential"]


def test_short_numeric_ids_and_schema(tmp_path):
    path = tmp_path / "t.csv"
    path.write_text("customer_id,score\n1,10\n2,20\n")
    data = scan.analyze(path, *settings())
    assert len(data["findings"]) == 2
    assert all(f["entity"] == "ACCOUNT_ID" for f in data["findings"])


def test_rejection_retains_original_and_strict_gate(tmp_path):
    path = tmp_path / "t.txt"
    path.write_text("notify demo@example.test")
    db, rid = stage(path)
    with ledger.connect(db) as con:
        ledger.decide(con, ledger.load(con, rid), ledger.Decision(id=1, status="REJECTED"))
    out = tmp_path / "clean"
    with pytest.raises(ValueError, match="approval"):
        release.export(db, rid, out, strict=True)
    release.export(db, rid, out)
    assert (out / path.name).read_bytes() == path.read_bytes()


def test_published_dossier(pytestconfig):
    sample = pytestconfig.rootpath / "examples" / "meridian"
    dossier = sample / "dossier.json"
    assert crypto.verify(dossier, sample / "demo.pub") == "metadata-valuation/v1"
    payload = json.loads(dossier.read_text(encoding="utf8"))["payload"]
    assert payload["data"]["rows"] == 1208
    assert payload["valuation"]["base"] == 40453
    assert sum(payload["findings"].values()) == 74
