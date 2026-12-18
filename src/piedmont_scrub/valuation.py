import html
import json
import math
from statistics import mean

import ahocorasick

from .detectors import SECRETS
from .schema import Factors, Value


class LeakGuard:
    """Private evidence index. Never include matching values in diagnostics."""

    def __init__(self):
        self.index = ahocorasick.Automaton()
        self.short = set()

    def add(self, text, detected=False):
        if not text:
            return
        if len(text) < 6 and not detected:
            self.short.add(text)
            return
        for variant in {text, html.escape(text), json.dumps(text, ensure_ascii=False)[1:-1]}:
            self.index.add_word(variant, True)

    def verify(self, *artifacts):
        if len(self.index):
            self.index.make_automaton()
        for serialized in artifacts:
            if len(self.index) and next(self.index.iter(serialized), None):
                raise ValueError("Disclosure check failed. No dossier released.")
            if any(json.dumps(s, ensure_ascii=False) in serialized for s in self.short if len(s) >= 3):
                raise ValueError("Short literal disclosure check failed")


def estimate(code, data, counts, w, code_secrets=0):
    secrets = sum(n for k, n in counts.items() if k in SECRETS)
    pii = sum(counts.values()) - secrets
    units = max(1, data.cells + code.loc)
    qualities = []
    structures = []
    freshness = []
    if code.loc:
        qualities.append(
            (
                min(1, code.test_ratio * 4)
                + code.doc_coverage
                + bool(code.manifests)
                + (1 - code.parse_errors / max(1, sum(lang.files for lang in code.languages.values())))
            )
            / 4
        )
        structures.append(min(1, code.nodes_per_line / 6))
        freshness.append(min(1, code.git.days_90 / 12))
    if data.tables:
        qualities.append(mean(t.cleanliness for t in data.tables))
        columns = [c for t in data.tables for c in t.columns]
        structures.append(mean(c.entropy for c in columns))
        ages = [c.age_days for c in columns if c.age_days is not None]
        freshness.append(math.exp(-min(ages) / 180) if ages else 0.0)
    factors = Factors(
        **{
            k: round(v, 2)
            for k, v in dict(
                baseline=w.baseline,
                scale=w.scale * min(1, math.log10(units) / 5),
                structure=w.structure * mean(structures or [0]),
                quality=w.quality * mean(qualities or [0]),
                freshness=w.freshness * mean(freshness or [0]),
                diversity=w.diversity * min(1, (len(code.languages) + len(data.inventory)) / 5),
                secrets=-w.secret_penalty
                * min(
                    1,
                    max(code_secrets / max(1, code.loc), (secrets - code_secrets) / max(1, data.rows))
                    / w.secret_density,
                ),
                pii=-w.pii_penalty * min(1, pii / (max(1, data.rows + code.loc) * w.pii_density)),
                copyleft=-w.copyleft_penalty * code.copyleft,
            ).items()
        }
    )
    score = min(100, max(0, round(sum(factors.model_dump().values()))))
    potential = round(
        w.minimum_usd
        + w.usd_per_sqrt_loc * math.sqrt(code.loc)
        + w.usd_per_sqrt_cell * math.sqrt(data.cells)
    )
    base = round(potential * score / 100)
    return Value(
        score=score,
        tier="Institutional Grade"
        if score >= w.institutional
        else "Commercial"
        if score >= w.commercial
        else "Needs Prep",
        potential=potential,
        low=round(base * w.low_multiplier),
        base=base,
        high=round(base * w.high_multiplier),
        factors=factors,
    )


def pretty(obj):
    return json.dumps(obj, indent=2, sort_keys=True, ensure_ascii=False, allow_nan=False)


def brief(signed):
    p = signed["payload"]
    v = p["valuation"]
    rows = "".join(f"<tr><td>{k.title()}</td><td>{n:+.2f}</td></tr>" for k, n in v["factors"].items())
    return f"""<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none';style-src 'unsafe-inline'">
<title>Licensing brief • Piedmont</title><style>
body{{background:#091426;color:#e5f2ff;max-width:800px;margin:auto;padding:6%;font:17px/1.65 system-ui}}
h2,b,summary{{color:#51dccc}}h1{{font-size:clamp(2rem,5vw,4rem);line-height:1.1}}
table{{width:100%;margin-bottom:2em}}td{{border-bottom:1px solid #254050}}td+td{{text-align:right}}
pre{{overflow:auto;font-size:13px}}summary{{cursor:pointer}}</style>
<b>PIEDMONT &nbsp; / &nbsp; LICENSING GROUP</b>
<h1>USD {v["base"]:,} per year</h1>Non-exclusive scenario &nbsp; USD {v["low"]:,} – {v["high"]:,}
<h2>{v["score"]} / 100 &nbsp; {v["tier"]}</h2>
<p>{p["files"]:,} assets · {p["code"]["loc"]:,} lines · {p["data"]["rows"]:,} records · {p["excluded"]} exclusions</p>
<table><caption>Readiness contributions in points</caption>{rows}</table>
<p>Illustrative model only. Validate ownership, rights and buyer demand before relying on these estimates.</p>
<details><summary>Signed metadata · verify the JSON offline</summary><pre>{html.escape(pretty(signed))}</pre></details></html>"""
