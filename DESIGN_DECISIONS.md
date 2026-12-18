# Engineering decisions

## Five additions

1. **Stale review protection.** Bind every source to its scan digest. A changed file forces a rescan so an old offset cannot corrupt a newer revision. New files never silently enter the copy.
2. **Private, joinable pseudonyms.** Use a random per-run HMAC key across files. Related tables retain equality without a global tracking identifier. Equality and frequency remain observable within an export.
3. **Transactional release.** Stage and validate all files in a sibling directory. Publish only after successful signing. Require a new output path to avoid mixing old and new exports. This costs additional disk.
4. **Tamper-evident review history.** Chain decision records with SHA-256 and anchor the head in the signed attestation. Check the chain and decision state at release. A privileged pre-signing rewrite of the whole ledger remains possible.
5. **Closed inventory verification.** Reject extra, missing, symlinked and changed files, even when every listed checksum matches. Keep release notes outside the signed tree.

## Trust decisions

Use a schema allowlist as the primary disclosure control and independent value matching as defense in depth. Aggregate numbers and fixed schema vocabulary can coincide with short source values. Literal substring exclusion for arbitrary inputs such as 0 or the word code is mathematically incompatible with a numeric JSON report. Treat collisions conservatively for distinctive strings and all detected secrets. Suppress raw dates, column names, path hashes and author identities. Use deterministic policy/model hashes for provenance.

Pending lower-severity findings receive proposed edits. An override never silently passes through a pending critical secret. Rejection is an explicit false-positive decision retaining the original. Strict approval excludes rejected findings. Use a private, access-controlled filesystem for the unencrypted ledger and signing keys. The local reviewer is the authenticated session operator, with no claim of organizational identity.

## Disclosure and signing

The dossier schema admits fixed enums, hashes and numeric summaries. The serializer never accepts arbitrary reporting labels. No source file hash is included in the dossier because it could confirm the presence of known content. The private Aho–Corasick index compares raw, HTML-escaped and JSON-escaped forms of complete lines, syntax literals, filenames, scalar cells and findings against the outgoing JSON and requested HTML. Distinctive values of six or more characters and detected secrets of every length use substring checks. Three-to-five character non-secret values use quoted checks. Smaller values rely on the typed projection. Common vocabulary may produce a conservative refusal. A match aborts publication without printing the match. The guard is complementary to schema validation and cannot establish differential privacy.

Canonical input to Ed25519 is compact UTF-8 JSON of the payload with sorted keys, no NaN and Python JSON number formatting. Duplicate object keys fail verification. The browser downloads server-rendered JSON so JavaScript cannot turn signed floats into integers. Key files are unencrypted PKCS#8 and SubjectPublicKeyInfo PEM. The audit head commits to action, local actor, timestamp, detail, state digest and previous hash for each event. An override reason stays in the ledger. Only its digest leaves in the attestation. Ledger commit and filesystem rename are separate durability domains. Recover from a host crash by verifying both the release and the latest audit record.

The review service checks Host and Origin, requires an unpredictable bearer token on all API requests, disables proxy trust, framing, API docs and caching, and sets a same-origin content security policy. The URL fragment is removed into session storage. Restarting the service invalidates it. The reviewer identity is the server's operating-system user. Concurrent reviewers should coordinate since the last recorded decision governs.

## Measurement choices

Tree-sitter counts syntax nodes, identifier occurrences, class and function declarations, and function entries plus branching nodes as a cyclomatic proxy. Depth includes syntax nodes. Comment ratio counts comment-bearing lines over physical lines. Documentation uses leading docstrings or adjacent documentation comments. Test paths and manifests are heuristics. SPDX tags and license files feed a fixed family allowlist. Copyleft signals require counsel. Dulwich reads reachable HEAD history locally. Concentration reports the minimum number of authors accounting for half of commits and normalized entropy. Author IDs are hashed in memory and discarded.

DuckDB reads local snapshots and computes exact grouped statistics. SQLite uses immutable read-only access, quoted identifiers and a data-only rebuild to avoid executing stored logic. DuckDB extension installation and automatic loading are disabled. Snapshots and DuckDB materialization trade zero-copy throughput for digest binding, repeatable row offsets and safe transformation. Native files never pass through a pandas conversion. Logical bytes sum UTF-8 lengths of rendered non-null cells. Physical bytes measure files. Parquet also reports compressed and uncompressed column-chunk sizes.

Distinct ratio uses non-null rows. Entropy divides Shannon bits by log2 of observed cardinality and returns zero for constants. Timestamp metrics use elapsed days, span and span per distinct interval. Cleanliness multiplies completeness, unique row share and consistency. A text field that almost parses as numeric, date or boolean receives its best matching share when at least 75% parse. Otherwise it is treated as text. Native types are consistent by construction.

## Economics

The estimate is a transparent scenario, with no private sales comparables or claim of market calibration. Readiness adds weighted baseline, scale, structural signal, quality, freshness and format diversity, then deducts secret density, PII density and copyleft risk. Scale saturates at 100,000 combined lines and cells. Structure blends nodes per line and normalized column entropy. Quality combines documentation, test ratio, manifests, parse success and table cleanliness. Freshness uses commits in 90 days and exponential decay over 180 days from the newest timestamp. Secret density uses the larger of per-line and per-row rates so unrelated volume cannot dilute code risk. Risk terms saturate at the YAML thresholds. The dashboard scenarios recover a fraction of deductions and freshness headroom without modifying the signed evidence.

Full-readiness potential equals minimum USD plus the square root of LOC times its rate plus the square root of cell count times its rate. Diminishing marginal volume limits the effect of duplication. Base multiplies potential by the bounded readiness fraction. Low and high multiply the rounded base by configured rates. Review model suitability and calibrate against authorized commercial evidence before relying on estimates.

## Detection and delivery

The default path avoids installing or downloading a large model. Optional Presidio uses an explicit registry and an installed-only spaCy loader. Handwritten rules run alongside it and overlapping matches form one interval, favoring explicit secret formats. Character offsets keep multibyte text aligned with human review. Automatic replacements use conservative ASCII. Hand-edited replacements are literal source text, with post-edit syntax validation as the final gate. Neither source code nor repository tests run during intake. Settings, local keys and any NLP package must be trusted.

Apache-2.0 was selected for its explicit patent grant and enterprise redistribution terms. The React bundle includes locally served fonts and icons with third-party notices. Python dependencies are packaged separately for staging on the target OS and interpreter.
