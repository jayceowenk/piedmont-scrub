"""Disposable fictional finance workspace. No Git executable or credentials needed."""

import csv
import datetime
import time

import duckdb
from dulwich import porcelain
from dulwich.repo import Repo

from . import crypto, ledger, scan
from .schema import settings
from .tables import CONFIG
from .valuation import brief, pretty

PYTHON = '''# SPDX-License-Identifier: MIT
# Contact: Elena Torres <elena.torres@example.test>
ACCESS_KEY = "AKIAIOSFODNN7EXAMPLE"
DATABASE = "postgresql://app:fictionalpass@localhost/billing"

class Settlement:
    """Allocate receivables across settlement windows."""
    def allocate(self, batches, reserve):
        """Yield funded payments after risk checks."""
        for batch in batches:
            if batch.active and not batch.frozen:
                for payment in batch.payments:
                    if payment.currency == "USD":
                        if payment.total > reserve:
                            continue
                        reserve -= payment.total
                        yield payment
                    elif payment.pending:
                        break
'''
TS = """// SPDX-License-Identifier: Apache-2.0
const billingKey = "sk_test_FAKEDEMOONLY";
const bearer = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJkZW1vIn0.fakeSignature123";
type Invoice = { amount: number, settled: boolean };
// Escalations go to ar-team@example.test
export function exposure(invoices: Invoice[]): number {
  return invoices.reduce((sum, item) => {
    if (item.settled) return sum;
    return item.amount > 0 ? sum + item.amount : sum;
  }, 0);
}
"""
SQL = """-- owner: Liam Anderson
SELECT region, SUM(total) AS gross
FROM invoices
WHERE assigned_to = 'ops-team@example.test'
GROUP BY region
HAVING SUM(total) > 100;
"""


def generate(root):
    root.mkdir(mode=0o700)
    files = {
        "settlement.py": PYTHON,
        "receivables.ts": TS,
        "exposure.sql": SQL,
        "test_settlement.py": "from settlement import Settlement\n\ndef test_empty():\n    assert list(Settlement().allocate([], 0)) == []\n",
        "requirements.txt": "# Standard library only\n",
    }
    with Repo.init(str(root)) as repo:
        for i, (age, message) in enumerate(
            zip(
                [354, 283, 196, 122, 94, 85, 72, 59, 46, 36, 28, 21, 15, 9, 4, 1],
                [
                    "Initialize ledger",
                    "Add client model",
                    "Add gross exposure",
                    "Test allocation",
                    "Record dependencies",
                    "Document cutoffs",
                    "Specify accruals",
                    "Add FX policy",
                    "Track settlement windows",
                    "Include exception policy",
                    "Update reserves",
                    "Define billing owner",
                    "Set review cadence",
                    "Add reconciliation rules",
                    "Document fees",
                    "Update close schedule",
                ],
                strict=True,
            )
        ):
            name = list(files)[i] if i < len(files) else "README.md"
            if i < len(files):
                (root / name).write_text(files[name])
            else:
                with (root / name).open("a") as f:
                    f.write("- " + message + "\n")
            porcelain.add(repo, paths=[str(root / name)])
            who = [
                b"Elena <elena@example.test>",
                b"Pat <pat@example.test>",
                b"Drew <drew@example.test>",
            ][i % 3]
            stamp = int(time.time()) - age * 86400
            porcelain.commit(
                repo,
                message=message.encode(),
                author=who,
                committer=who,
                author_timestamp=stamp,
                commit_timestamp=stamp,
                no_verify=True,
                sign=False,
            )
    today = datetime.date.today()
    with (root / "customers.csv").open("w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(
            [
                "account_id",
                "full_name",
                "customer_email",
                "ssn",
                "phone",
                "card_number",
                "region",
                "opened_at",
                "balance_usd",
            ]
        )
        for i, name in enumerate(
            [
                "Elena Torres",
                "Liam Anderson",
                "Mira Bennett",
                "Kai Collins",
                "Noah Hughes",
                "Mae Parker",
                "Ari Stone",
                "Sofia Davis",
            ]
        ):
            writer.writerow(
                [
                    f"ACCT-{9300 + i}",
                    name,
                    name.lower().replace(" ", ".") + "@example.test",
                    f"900-12-{4010 + i}",
                    f"202-555-01{10 + i}",
                    "4111111111111111" if i % 2 else "4242424242424242",
                    ["West", "Central", "East"][i % 3],
                    today - datetime.timedelta(days=130 + i * 3),
                    None if i % 4 == 0 else 41.5 * i,
                ]
            )
    with duckdb.connect(config=CONFIG) as con:
        con.execute(
            """copy (select i as payment_no,case when i%76=0 then 'ACCT-'||cast(9300+(i//76)%8 as varchar) end as account_id,
            current_date - cast(i%125 as integer) as paid_at,round(83.4+i*1.91,2) as amount_usd,
            case when i%7=0 then null when i%3=0 then 'Wire' else 'Card' end as channel,
            case when i=54 then 'Notify ar-team@example.test' else null end as memo
            from range(1200) t(i)) to ? (format parquet)""",
            [str(root / "payments.parquet")],
        )


def demo(workdir):
    workdir = workdir.resolve()
    workdir.mkdir(parents=True, mode=0o700, exist_ok=True)
    if any(workdir.iterdir()):
        raise ValueError("Choose an empty demo directory")
    root = workdir / "meridian-finance"
    generate(root)
    key = workdir / "demo.pem"
    crypto.keygen(key)
    db = workdir / ".piedmont/state.duckdb"
    run = scan.analyze(root, *settings(), key, True)
    crypto.write(workdir / "dossier.json", pretty(run["dossier"]).encode())
    crypto.write(workdir / "dossier.html", brief(run["dossier"]).encode())
    return ledger.save(db, run), run["dossier"], db, key
