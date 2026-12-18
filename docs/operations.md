# Operator guide

[Back to Piedmont Scrub](../README.md)

## Air-gapped installation

Stage dependencies on a connected machine with the same OS, architecture and Python version as the destination. From a fresh checkout, build a wheelhouse with the compiled UI and default rules.

```bash
python3 -m pip install build
python3 -m build --wheel
mkdir -p offline/wheels
python3 -m pip download --only-binary=:all: -d offline/wheels dist/*.whl
(cd offline && sha256sum wheels/* > SHA256SUMS)
```

Transfer the offline directory through your dependency review process. Verify the checksum list through a trusted channel. A local checksum list alone cannot authenticate its publisher.

On the isolated machine, run the following commands inside the transferred directory. The example uses CPython 3.12 on Linux x86-64.

```bash
sha256sum -c SHA256SUMS
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install --no-index --find-links wheels piedmont-scrub
piedmont-scrub demo
```

## Review a real workspace

Keep outputs, state and keys outside the source. Use a read-only, quiescent local snapshot. The default ledger path is relative to your working directory.

```bash
umask 077
piedmont-scrub keygen --out intake.pem
piedmont-scrub inspect /data/snapshot --out dossier.json --html dossier.html --sign-key intake.pem
piedmont-scrub verify dossier.json --pubkey intake.pub
piedmont-scrub scrub /data/snapshot --db .piedmont/state.duckdb --sign-key intake.pem
piedmont-scrub review --db .piedmont/state.duckdb --port 8741 --sign-key intake.pem
```

1. **Valuation** shows the measured portfolio and signed base case. Move sliders to simulate recovering risk and freshness points. Use Zero-exposure proof to inspect and download the exact signed JSON. The HTML brief embeds that JSON. Its surrounding presentation is unsigned.
2. **Review queue** filters by severity, asset, entity, detector and status. Press J or K to navigate, A to approve or R to retain a false positive. Edit text or preview a strategy across a column. Column changes replace earlier decisions for that column. Similar approval affects pending findings of the same type above 90% confidence across the run.
3. **Export center** requires a new destination. Pending critical and high findings block publication unless the reviewer records an override of at least eight characters. Any pending items receive the proposed edit. Rejected items retain the original. Strict mode permits only approved or modified findings. Review filenames and residual business data before release.

You can also export after closing the server. Replace RUN_ID with the identifier printed by scrub. The API and CLI use the same transaction and checks.

```bash
piedmont-scrub export --run-id RUN_ID --out clean --require-all-approved --sign-key intake.pem
piedmont-scrub verify clean/SANITIZATION_ATTESTATION.json --pubkey intake.pub
```

Use `--override-reason` for an audited exception in normal mode. For controlled batch jobs, `piedmont-scrub approve --run-id RUN_ID --all-pending` accepts all pending proposals explicitly. The DuckDB view `queue` contains sensitive local evidence for offline review. Every non-server command supports `--json` on stdout. Warnings go to stderr. Failures return a nonzero exit code.

## Review a column

In the Meridian demo, open **Review queue**, set the asset filter to **Dataset**, select an SSN finding and choose **Edit**. Switch to `tokenize_deterministic` to preview tokens. The checkbox applies this decision to all findings in the column, even those previously reviewed.

![A local reviewer previews deterministic tokens across a fictional customer column](images/review.png)

Equal input strings receive the same token across files within a run. This preserves joins, but it also exposes repetition. For columns with different whitespace, punctuation or capitalization, normalize the source in a separate approved preparation step if matching is required.

## Policy and valuation

Both scan commands accept `--policy profile.yaml` and `--valuation rates.yaml`. Overrides merge into [the rule set](../policies/default_policy.yaml) by entity and [the model](../policies/default_valuation.yaml) by weight. An ignore list replaces the default list. Each document is validated. For example, a policy file can contain

```yaml
confidence: 0.75
rules:
  EMAIL:
    strategy: tokenize_deterministic
    severity: HIGH
  PHONE:
    strategy: mask_partial
  PERSON:
    confidence: 0.8
```

Strategies include `redact`, `hash_salted`, `mask_partial`, `synthetic_surrogate` and `tokenize_deterministic`. Rule options include `enabled`, `confidence`, `severity` and `strategy`. Hashes cover the resolved policy and weights. An independent scrub has a fresh pseudonym key.

For optional English NLP, preinstall the `nlp` extra and a trusted, locally installed spaCy English package. Set `nlp_model: en_core_web_sm` in your policy. The adapter registers Presidio recognizers and uses Presidio Anonymizer for their redaction. A missing package triggers a warning and local rules. The default profile uses local patterns, contextual heuristics, checksums, schema evidence, entropy and syntax alone.

## Operating limits

- The dossier contains aggregate measurements, positional column statistics and fixed labels. The private ledger, demo keys, local URL, sanitized copy and path-bearing attestation have different sensitivities. Store them on protected local storage. Disable browser sync and extensions in the review profile. Never publish the server through a tunnel or reverse proxy.
- UTF-8 source and flat tables are supported. Python, JS/JSX, TS/TSX and SQL use Tree-sitter. Config validation covers JSON, TOML and YAML. Other text receives pattern-based scanning. Grammar checks cannot guarantee successful builds or equivalent semantics. Ignored entries, VCS internals, links, special files, non-UTF-8 and NUL-bearing text are omitted. A directory exclusion counts once.
- CSV expects a header. JSONL uses one flat object per line. Parquet and SQLite must contain scalar columns. Flatten nested types, binary columns and reserved rowid fields first. Checkpoint SQLite before scanning. Export creates data-only SQLite tables without triggers, indexes, constraints or views. DuckDB may normalize CSV quoting, JSON types and missing fields. Tokenized numeric columns become strings.
- Detections are probabilistic in coverage. Check escaped values, split credentials, identifiers, names, custom formats and false positives manually. Partial masks retain suffixes. Do not distribute unreviewed files. Per-column statistics can disclose population structure. Review small cohorts.
- The ledger is unencrypted and stores original spans and a per-run key. Use private filesystem permissions and an appropriate retention schedule. Scans snapshot one file at a time. Plan memory for the largest table, evidence index, findings and the browser queue. Use separate runs for very large collections. Local snapshots and publication staging require disk space.
- Without `--sign-key` each operation generates and discards an ephemeral key. Without `--pubkey` verification checks integrity against the embedded key only. Always pin keys for governance. Keep the manifest at the release root.
