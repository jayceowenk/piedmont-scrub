# Security guidance

## Reporting a problem

If you find a way to disclose source data, bypass a review gate or verify a modified release, please use **Security → Report a vulnerability** if available. Otherwise, contact the repository owner privately. If you need a reporting channel, open a generic request for private contact without disclosing the issue.

Include the affected version, operating system, command, expected behavior and a minimal reproduction using invented values. Never attach a real ledger, customer records, private key, access URL or production repository. Rotate any real credential that may have been exposed.

## Before reviewing sensitive material

- Use an isolated machine or VPC, a stable source snapshot, a private temporary directory and an encrypted volume. Keep signing keys and the unencrypted DuckDB ledger outside the input tree.
- Use a dedicated browser profile with sync and extensions disabled. Keep review on loopback. Stop the server after review to invalidate its session token.
- Obtain the expected Ed25519 public key through an independent trusted channel. A key shipped alongside a document can demonstrate the verification procedure but cannot establish who issued it.
- Inspect rejected findings, partial masks, retained file paths, ignored entries and small populations. Deterministic tokens reveal equality. Aggregates can reveal structure even when no literal sample is present.
- Verify the final manifest in place. Check the files for business-sensitive content and run your own build and compliance checks before sharing them.

Read the [threat model](ARCHITECTURE.md#threat-model) and [disclosure controls](DESIGN_DECISIONS.md#disclosure-and-signing) before deployment. The project makes no claim of regulatory certification or independent security audit.
