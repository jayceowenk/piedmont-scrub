<p align="center">
  <img src="docs/images/mark.svg" width="64" alt="">
</p>

<h1 align="center">Piedmont Scrub</h1>

<p align="center"><strong>Explore the licensing value of private code and data while keeping the originals on your machine.</strong></p>

<p align="center">
  <a href="https://github.com/jayceowenk/piedmont-scrub/releases/latest">Download</a> ·
  <a href="#try-the-demo">Try the demo</a> ·
  <a href="examples/meridian/dossier.json">Inspect a signed dossier</a> ·
  <a href="docs/operations.md">Operator guide</a> ·
  <a href="ARCHITECTURE.md">Architecture</a>
</p>

A prospective buyer asks for a sample. Your security team wants to know what’s in it. Finance wants to know whether the deal is worth pursuing. With Piedmont Scrub, you can start that conversation with a signed summary of the assets before deciding what to share.

The CLI runs locally. It measures a repository or dataset, estimates a non-exclusive annual licensing range, and opens a private review queue for sensitive findings. You decide which edits to apply and when to export a separate copy.

![Piedmont Scrub dashboard showing the fictional Meridian Finance portfolio, readiness score and what-if controls](docs/images/valuation.png)

## Try the demo

Choose the [Python wheel or Linux offline kit](https://github.com/jayceowenk/piedmont-scrub/releases/latest) for a ready-made build. To run from source, use Python 3.11 or newer in a checkout of this repository. The wheel includes the React interface and local fonts. Once installed, the default workflow runs offline without a model download, Node.js or a cloud account.

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install .
piedmont-scrub demo
```

Run the review command printed by the demo, then open the full loopback URL in your browser. Keep that URL private. Its fragment grants access to your session. For an isolated machine, follow the [air-gapped installation guide](docs/operations.md#air-gapped-installation).

### Follow one decision from scan to release

The fictional **Meridian Finance** team has a settlement engine, a customer list and a payments table. Its 16 commits and 1,208 records include planted credentials and personal information.

1. **Estimate the opportunity.** Open *Model contributions*. In the [sample dossier](examples/meridian/dossier.json), four exposed credentials cost 17.31 readiness points. Move *Secrets remediated* to see how the estimate changes. The original signed figures stay intact.
2. **Review an edit.** Filter the queue to datasets. In the [column preview](docs/operations.md#review-a-column), try deterministic tokens. Identical account IDs can still join across CSV and Parquet within one run.
3. **Check the release gate.** Open *Export center* with unresolved high-risk findings. The gate blocks export until you resolve them or document an override. Strict mode requires approval or modification of every finding.

Want to check the signature without running a scan? The repository includes a synthetic dossier and its demo public key.

```bash
piedmont-scrub verify examples/meridian/dossier.json --pubkey examples/meridian/demo.pub
```

## What stays private?

| Artifact | What it contains | How to handle it |
| --- | --- | --- |
| Signed dossier | Aggregate code metrics, positional column statistics, risks and pricing assumptions | Review small cohorts before sharing. Paths, column names and raw samples are excluded. |
| DuckDB ledger | Original spans, file paths, proposed edits, reviewer actions and a pseudonym key | Keep on protected local storage. The ledger is unencrypted. |
| Sanitized copy | Files rebuilt from the reviewed plan, including retained false positives | Check residual content, filenames and licensing rights before release. |
| Signed attestation | Relative filenames, SHA-256 inventory, decision counts and audit-chain digest | Keep at the release root and verify against a trusted public key. |

## How it works

| Command | What happens locally |
| --- | --- |
| `inspect` | Tree-sitter measures Python, JavaScript, TypeScript and SQL. Local Git history adds activity and contributor concentration. DuckDB profiles CSV, Parquet, flat JSONL and SQLite. |
| `scrub` | Schema and syntax context, checksums, entropy and pattern recognizers propose edits. Optional Presidio support uses an installed English model. |
| `review` | A FastAPI server on `127.0.0.1` serves the bundled React console. Each decision enters a hash-chained audit log. |
| `export` | Source hashes must still match the scan. Edits go to a new directory after staging, validation and Ed25519 signing. |
| `verify` | Check the signed JSON offline. For a release, also detect changed, extra or missing files. Pin the expected signer with `--pubkey`. |

The [valuation model](policies/default_valuation.yaml) makes the rates and deductions editable. The demo’s **74/100** readiness score turns a modeled **$54,666** annual potential into a **$40,453** base estimate. These are illustrative assumptions. A buyer’s budget, the rights you hold and the license terms determine what a deal can actually earn.

See the [scoring formulas](DESIGN_DECISIONS.md#economics), [default detection policy](policies/default_policy.yaml), [operating limits](docs/operations.md#operating-limits) and [security guidance](SECURITY.md). Detection can miss sensitive data. Signatures establish integrity and do not certify that an export is safe to distribute.

---

**Piedmont Licensing Group** · Turn Data Into Revenue

[Contribute](CONTRIBUTING.md) · [Apache 2.0](LICENSE) · [Third-party notices](THIRD_PARTY_NOTICES.txt)
