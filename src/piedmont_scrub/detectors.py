"""Offline recognizers and policy resolution. Offsets are Unicode character indices."""

import hmac
import importlib.metadata
import math
import re
from collections import Counter
from dataclasses import dataclass

SECRETS = {"AWS_ACCESS_KEY", "STRIPE_KEY", "JWT", "DB_URI", "PRIVATE_KEY", "SECRET", "HIGH_ENTROPY"}
PATTERNS = {
    "PRIVATE_KEY": r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]+?-----END [A-Z ]*PRIVATE KEY-----",
    "AWS_ACCESS_KEY": r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b",
    "STRIPE_KEY": r"\b(?:sk|rk)_(?:live|test)_[a-zA-Z0-9]{12,}",
    "JWT": r"\beyJ[\w-]{4,}\.[\w-]{4,}\.[\w-]{4,}",
    "DB_URI": r"""(?i)\b(?:postgres(?:ql)?|mongodb(?:\+srv)?|mysql|rediss?|mssql)://[^\s'"<>\x60]+""",
    "EMAIL": r"(?i)(?<![\w.+-])[\w.+%-]+@[\w.-]+\.[a-z]{2,}\b",
    "SSN": r"(?<!\d)\d{3}[- ]\d{2}[- ]\d{4}(?!\d)",
    "PHONE": r"(?<!\d)(?:\+?1[ .-]?)?\(?\d{3}\)?[ .-]\d{3}[ .-]\d{4}(?!\d)|\+[1-9]\d{7,14}\b",
    "CREDIT_CARD": r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)",
    "IBAN": r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]){11,30}\b",
    "ACCOUNT_ID": r"(?i)\b(?:acct|cust|account)[-_][a-z0-9-]{4,}\b",
    "IP_ADDRESS": r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b",
    "ADDRESS": r"(?i)\b\d{1,6} (?:[\w.-]+ ){1,4}(?:street|st|ave|avenue|rd|road|lane|blvd)\b",
    "PERSON": r"(?i:\b(?:customer|name|owner|contact|author|by|client|patient|employee|reviewer|for|from|to)\b[ :=\-'\"]+)([A-Z][a-z]+(?: [A-Z][a-z]+){1,2})\b",
    "SECRET": r"""(?i)(?:passw(?:or)?d|pwd|api[_-]?key|secret(?:[_-]?(?:access[_-]?)?key)?|token|authorization|credential)["']?\s*[:=]\s*(?:["]((?:\\.|[^"\\\n]){3,})["]|'((?:\\.|[^'\\\n]){3,})'|\x60([^\x60\n]{3,})\x60|(?:Bearer )?([^"'\s,;}\x60]{3,}))""",
    "HIGH_ENTROPY": r"(?<![\w+/-])[a-zA-Z0-9_+/-]{24,}={0,2}(?![\w+/-])",
}
FIELDS = {
    "EMAIL": r"e_?mail",
    "SSN": r"ssn|social_security",
    "PERSON": r"(?:(?:first|last|given|family|customer|full|employee|client|cardholder|contact)_?)?name$",
    "PHONE": r"phone|mobile|telephone",
    "CREDIT_CARD": r"card_?(?:number|no)?$|cc_num|pan$",
    "IBAN": r"iban",
    "ACCOUNT_ID": r"(?:account|acct|customer|internal|client)_?(?:id|number|no)$",
    "ADDRESS": r"address",
    "SECRET": r"passw(?:or)?d|token|api_?key|secret|credential",
}


def entropy(values):
    counts = Counter(values)
    total = counts.total()
    return -sum((n / total) * math.log2(n / total) for n in counts.values())


def luhn(s):
    digits = [int(i) for i in s if i.isdecimal()][::-1]
    return (
        13 <= len(digits) <= 19
        and len(set(digits)) > 1
        and sum(d if i % 2 == 0 else 2 * d - (9 if d > 4 else 0) for i, d in enumerate(digits)) % 10 == 0
    )


def iban(s):
    s = s.replace(" ", "")
    return len(s) <= 34 and int("".join(str(int(c, 36)) for c in s[4:] + s[:4])) % 97 == 1


def replace(value, entity, strategy, key):
    code = hmac.digest(key, value.encode(), "sha256").hex()
    match strategy:
        case "redact":
            return "REDACTED_" + entity
        case "hash_salted":
            return "h_" + code
        case "mask_partial":
            return (
                "".join("X" if c.isalnum() else c for c in value[:-4]) + value[-4:]
                if len(value) > 6
                else "XXXX"
            )
        case "tokenize_deterministic":
            return "tok_" + code[:24]
        case "synthetic_surrogate":
            if entity == "EMAIL":
                return "contact-" + code[:16] + "@example.invalid"
            if entity == "PERSON":
                return "Client " + code[:12].upper()
            return "sample_" + code[:20]
    raise ValueError("Unknown strategy")


@dataclass(frozen=True)
class Match:
    start: int
    end: int
    entity: str
    score: float
    detector: str


def local_presidio(model):
    # Never instantiate the default engine, which may download a model.
    import spacy
    from presidio_analyzer import AnalyzerEngine, Pattern, PatternRecognizer, RecognizerRegistry
    from presidio_analyzer.nlp_engine import SpacyNlpEngine
    from presidio_analyzer.predefined_recognizers import SpacyRecognizer
    from presidio_anonymizer import AnonymizerEngine

    class InstalledOnly(SpacyNlpEngine):
        def load(self):
            self.nlp = {"en": spacy.load(model)}

    registry = RecognizerRegistry()
    registry.add_recognizer(SpacyRecognizer())
    registry.add_recognizer(
        PatternRecognizer(
            supported_entity="ACCOUNT_ID", patterns=[Pattern("internal", PATTERNS["ACCOUNT_ID"], 0.95)]
        )
    )
    return AnalyzerEngine(registry=registry, nlp_engine=InstalledOnly()), AnonymizerEngine()


class Engine:
    def __init__(self, policy, key):
        self.policy, self.key = policy, key
        self.patterns = {e: re.compile(p) for e, p in PATTERNS.items()}
        self.nlp = None
        if policy.nlp_model:
            try:
                importlib.metadata.version(policy.nlp_model)
                self.nlp = local_presidio(policy.nlp_model)
            except (importlib.metadata.PackageNotFoundError, ImportError):
                import warnings

                warnings.warn("Local NLP unavailable. Using offline rules only.", stacklevel=2)

    def candidates(self, text, column, regions):
        if column:
            field = re.sub(r"(?<=[a-z])(?=[A-Z])", "_", column).lower()
            for entity, pattern in FIELDS.items():
                if re.search("(?:^|_)(" + pattern + ")", field):
                    yield Match(0, len(text), entity, 0.99, "schema")
        for entity, pattern in self.patterns.items():
            for m in pattern.finditer(text):
                a, b = m.span(m.lastindex or 0)
                value = text[a:b]
                if entity == "CREDIT_CARD" and not luhn(value):
                    continue
                if entity == "IBAN" and not iban(value):
                    continue
                detector = "regex"
                score = 0.98
                if entity == "PERSON":
                    score = 0.8
                if entity == "HIGH_ENTROPY":
                    if entropy(value) < self.policy.entropy_threshold:
                        continue
                    score, detector = 0.81, "entropy"
                elif any(start <= a and b <= end for start, end in regions):
                    score, detector = min(1, score + 0.02), "ast"
                yield Match(a, b, entity, score, detector)
        if self.nlp:
            for r in self.nlp[0].analyze(text=text, language="en", entities=["PERSON", "ACCOUNT_ID"]):
                yield Match(r.start, r.end, r.entity_type, r.score, "presidio")

    def scan(self, text, column="", regions=()):
        if not text.strip():
            return
        matches = []
        for m in self.candidates(text, column, regions):
            rule = self.policy.rules[m.entity]
            minimum = rule.confidence if rule.confidence is not None else self.policy.confidence
            if rule.enabled and m.score >= minimum:
                matches.append(m)
        # Union overlap groups so a smaller high-confidence span cannot leave a secret suffix.
        for m in merge(matches):
            rule = self.policy.rules[m.entity]
            raw = text[m.start : m.end]
            proposal = replace(raw, m.entity, rule.strategy, self.key)
            if self.nlp and m.detector == "presidio" and rule.strategy == "redact":
                from presidio_anonymizer.entities import OperatorConfig, RecognizerResult

                proposal = (
                    self.nlp[1]
                    .anonymize(
                        text=raw,
                        analyzer_results=[RecognizerResult(m.entity, 0, len(raw), m.score)],
                        operators={"DEFAULT": OperatorConfig("replace", {"new_value": proposal})},
                    )
                    .text
                )
            yield dict(
                start=m.start,
                end=m.end,
                entity=m.entity,
                confidence=m.score,
                detector=m.detector,
                severity=rule.severity,
                original=raw,
                replacement=proposal,
                strategy=rule.strategy,
            )


def merge(matches):
    group = []
    end = 0
    for m in sorted(matches, key=lambda x: x.start):
        if group and m.start >= end:
            yield union(group, end)
            group = []
        group.append(m)
        end = max(end, m.end)
    if group:
        yield union(group, end)


def union(group, end):
    best = max(
        group,
        key=lambda m: (
            m.entity in SECRETS - {"HIGH_ENTROPY", "SECRET"},
            m.entity == "SECRET",
            m.entity != "HIGH_ENTROPY",
            m.score,
            m.end - m.start,
        ),
    )
    return Match(group[0].start, end, best.entity, best.score, best.detector)
