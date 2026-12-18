"""Only these types may cross the reporting boundary."""

from pathlib import Path
from typing import Annotated, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator

Hash = Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]
Ratio = Annotated[float, Field(ge=0, le=1)]
Count = Annotated[int, Field(ge=0)]
Strategy = Literal[
    "redact", "hash_salted", "mask_partial", "synthetic_surrogate", "tokenize_deterministic"
]
Severity = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"]
Entity = Literal[
    "AWS_ACCESS_KEY",
    "STRIPE_KEY",
    "JWT",
    "DB_URI",
    "PRIVATE_KEY",
    "SECRET",
    "HIGH_ENTROPY",
    "SSN",
    "CREDIT_CARD",
    "IBAN",
    "EMAIL",
    "PHONE",
    "PERSON",
    "ACCOUNT_ID",
    "ADDRESS",
    "IP_ADDRESS",
]
Language = Literal["Python", "JavaScript", "TypeScript", "SQL", "Config", "Text", "Other"]
Format = Literal["CSV", "JSONL", "Parquet", "SQLite"]


class Model(BaseModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, strict=True)


class Rule(Model):
    severity: Severity
    strategy: Strategy = "redact"
    confidence: Ratio | None = None
    enabled: bool = True


class Policy(Model):
    ignore: list[str]
    confidence: Ratio
    entropy_threshold: float = Field(ge=0, le=8)
    nlp_model: Annotated[str, Field(pattern=r"^en_core_web_(sm|md|lg|trf)$")] | None = None
    rules: dict[Entity, Rule]


class Weights(Model):
    baseline: Count
    scale: Count
    structure: Count
    quality: Count
    freshness: Count
    diversity: Count
    secret_penalty: Count
    pii_penalty: Count
    copyleft_penalty: Count
    secret_density: Ratio
    pii_density: Ratio
    institutional: Count
    commercial: Count
    minimum_usd: Count
    usd_per_sqrt_loc: Count
    usd_per_sqrt_cell: Count
    low_multiplier: Ratio
    high_multiplier: float = Field(ge=1)

    @model_validator(mode="after")
    def bounds(self):
        if (
            not self.secret_density
            or not self.pii_density
            or not self.commercial < self.institutional <= 100
        ):
            raise ValueError("Invalid valuation thresholds")
        return self


def settings(policy=None, valuation=None):
    base = Path(__file__).parent / "policies"
    if not base.exists():
        base = Path(__file__).parents[2] / "policies"

    def read(p):
        return yaml.safe_load(p.read_text(encoding="utf8"))

    config = read(base / "default_policy.yaml")
    if policy:
        custom = read(policy)
        for entity, rule in custom.pop("rules", {}).items():
            config["rules"].setdefault(entity, {}).update(rule)
        config.update(custom)
    weights = read(base / "default_valuation.yaml")
    if valuation:
        weights.update(read(valuation))
    return Policy(**config), Weights(**weights)


class History(Model):
    days_30: Count = 0
    days_90: Count = 0
    days_365: Count = 0
    span_days: Count = 0
    authors: Count = 0
    bus_factor: Count = 0
    entropy: Ratio = 0.0


class Lines(Model):
    files: Count = 0
    loc: Count = 0
    blank: Count = 0
    comment_ratio: Ratio = 0.0


class Code(Model):
    languages: dict[Language, Lines]
    loc: Count
    nodes_per_line: float
    max_depth: Count
    avg_depth: float
    complexity: Count
    functions: Count
    classes: Count
    symbols: Count
    parse_errors: Count
    test_ratio: float
    doc_coverage: Ratio
    manifests: Count
    licenses: list[
        Literal["MIT", "Apache-2.0", "BSD", "GPL", "AGPL", "LGPL", "MPL", "ISC", "Other SPDX"]
    ]
    copyleft: bool
    git: History


class Column(Model):
    dtype: Literal[
        "VARCHAR",
        "BIGINT",
        "INTEGER",
        "HUGEINT",
        "SMALLINT",
        "TINYINT",
        "UBIGINT",
        "DOUBLE",
        "FLOAT",
        "BOOLEAN",
        "TIMESTAMP",
        "TIMESTAMPTZ",
        "DATE",
        "TIME",
        "DECIMAL",
        "OTHER",
    ]
    null_ratio: Ratio
    distinct_ratio: Ratio
    entropy: Ratio
    age_days: Count | None
    span_days: Count | None
    interval_days: float | None


class Table(Model):
    format: Format
    rows: Count
    columns: list[Column]
    logical_bytes: Count
    parquet_uncompressed_bytes: Count | None = None
    parquet_compressed_bytes: Count | None = None
    duplicate_ratio: Ratio
    consistency: Ratio
    cleanliness: Ratio


class Data(Model):
    inventory: dict[Format, int]
    tables: list[Table]
    rows: Count
    columns: Count
    cells: Count
    disk_bytes: Count
    logical_bytes: Count


class Factors(Model):
    baseline: float
    scale: float
    structure: float
    quality: float
    freshness: float
    diversity: float
    secrets: float
    pii: float
    copyleft: float


class Value(Model):
    score: Annotated[int, Field(ge=0, le=100)]
    tier: Literal["Institutional Grade", "Commercial", "Needs Prep"]
    low: Count
    base: Count
    high: Count
    potential: Count
    factors: Factors


class Dossier(Model):
    kind: Literal["metadata-valuation/v1"]
    policy_hash: Hash
    model_hash: Hash
    files: Count
    excluded: Count
    bytes: Count
    code: Code
    data: Data
    findings: dict[Entity, int]
    valuation: Value


class Attestation(Model):
    kind: Literal["sanitization/v1"]
    run_id: Annotated[str, Field(pattern=r"^[a-f0-9]{32}$")]
    policy_hash: Hash
    dossier_hash: Hash
    files: dict[str, Hash]
    resolutions: dict[Literal["PENDING", "APPROVED", "REJECTED", "MODIFIED"], Count]
    audit_head: Hash
    events: Count
    reviewers: Count
    override: bool
    reason_hash: Hash | None


class Signed(Model):
    payload: Dossier | Attestation = Field(discriminator="kind")
    public_key: Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]
    signature: Annotated[str, Field(pattern=r"^[a-f0-9]{128}$")]
