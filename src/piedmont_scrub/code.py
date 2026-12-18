import ast
import hashlib
import json
import math
import re
import time
import tomllib
from collections import Counter, defaultdict
from functools import lru_cache

import tree_sitter_javascript
import tree_sitter_python
import tree_sitter_sql
import tree_sitter_typescript
import yaml
from dulwich.repo import Repo
from tree_sitter import Language, Parser

from .detectors import entropy
from .schema import Code, History, Lines

LANG = {
    ".py": "Python",
    ".pyi": "Python",
    ".js": "JavaScript",
    ".jsx": "JavaScript",
    ".mjs": "JavaScript",
    ".ts": "TypeScript",
    ".tsx": "TypeScript",
    ".sql": "SQL",
}
GRAMMARS = {
    "Python": tree_sitter_python.language,
    "JavaScript": tree_sitter_javascript.language,
    "TypeScript": tree_sitter_typescript.language_typescript,
    "TSX": tree_sitter_typescript.language_tsx,
    "SQL": tree_sitter_sql.language,
}
MANIFESTS = {
    "package.json",
    "pyproject.toml",
    "requirements.txt",
    "cargo.toml",
    "pom.xml",
    "go.mod",
    "gemfile",
}
FUNCTIONS = {
    "function_definition",
    "function_declaration",
    "method_definition",
    "arrow_function",
    "function_expression",
    "lambda",
    "create_function",
}
BRANCHES = {
    "if_statement",
    "elif_clause",
    "for_statement",
    "while_statement",
    "except_clause",
    "catch_clause",
    "case_statement",
    "case_clause",
    "switch_case",
    "conditional_expression",
    "ternary_expression",
    "boolean_operator",
    "&&",
    "||",
    "when_clause",
}


def language(path):
    ext = path.suffix.lower()
    if ext in LANG:
        return LANG[ext]
    if ext in (".yaml", ".yml", ".toml", ".json", ".ini", ".cfg") or path.name.startswith(".env"):
        return "Config"
    if ext in (".txt", ".md", ".rst", ""):
        return "Text"
    return "Other"


@lru_cache
def grammar(name):
    return Language(GRAMMARS[name]())


def parse(path, raw):
    name = "TSX" if path.suffix.lower() == ".tsx" else language(path)
    if name in GRAMMARS:
        return Parser(grammar(name)).parse(raw).root_node


def validate(path, text):
    root = parse(path, text.encode())
    if root and root.has_error:
        raise ValueError("Scrubbed source failed syntax validation")
    match path.suffix.lower():
        case ".py" | ".pyi":
            ast.parse(text)
        case ".json":
            json.loads(text)
        case ".toml":
            tomllib.loads(text)
        case ".yaml" | ".yml":
            list(yaml.safe_load_all(text))


def history(root):
    if not (root / ".git").is_dir() or (root / ".git").is_symlink():
        return History()
    authors = Counter()
    dates = []
    with Repo(str(root)) as repo:
        if b"HEAD" not in repo.refs:
            return History()
        for entry in repo.get_walker():
            commit = entry.commit
            authors[hashlib.sha256(commit.author).digest()] += 1
            dates.append(commit.commit_time)
    if not dates:
        return History()
    n = 0
    bus_factor = 0
    for _, c in authors.most_common():
        bus_factor += 1
        n += c
        if n >= len(dates) / 2:
            break
    now = time.time()
    return History(
        **{f"days_{d}": sum(0 <= now - t <= 86400 * d for t in dates) for d in (30, 90, 365)},
        span_days=(max(dates) - min(dates)) // 86400,
        authors=len(authors),
        bus_factor=bus_factor,
        entropy=round(entropy(authors) / math.log2(len(authors)), 4) if len(authors) > 1 else 0.0,
    )


class Analysis:
    def __init__(self):
        self.lines = defaultdict(Lines)
        self.count = Counter()
        self.licenses = set()

    def add(self, path, text, guard):
        lang = language(path)
        info = self.lines[lang]
        lines = text.splitlines()
        info.files += 1
        info.loc += len(lines)
        info.blank += sum(not x.strip() for x in lines)
        c = self.count
        c[
            "tests"
            if re.search(r"(^|[/_.-])(tests?|spec)([/_.-]|$)", path.as_posix(), re.IGNORECASE)
            else "source"
        ] += len(lines)
        c["manifests"] += path.name.lower() in MANIFESTS
        for lic in re.findall(r"(?i)SPDX-License-Identifier:\s*([^\n]+)", text) + (
            [text] if path.name.lower().startswith(("license", "copying")) else []
        ):
            found = set()
            for label, pattern in {
                "MIT": r"\bMIT\b|permission is hereby granted",
                "Apache-2.0": "Apache",
                "AGPL": "AGPL|Affero",
                "LGPL": "LGPL|Lesser General",
                "GPL": r"\bGPL|GNU GENERAL PUBLIC",
                "BSD": "BSD",
                "MPL": "MPL|Mozilla Public License",
                "ISC": r"\bISC\b",
            }.items():
                if re.search(pattern, lic, re.IGNORECASE):
                    found.add(label)
            self.licenses.update(found or {"Other SPDX"})
        raw = text.encode()
        root = parse(path, raw)
        if root is None:
            c[lang] += sum(x.lstrip().startswith(("#", "//", "--")) for x in lines)
            return []
        c["parse_errors"] += int(root.has_error)
        comments = set()
        regions = []
        # Tree-sitter offsets are UTF-8 bytes, while the ledger indexes Python strings.
        offsets = [0]
        for line in text.splitlines(True):
            offsets.append(offsets[-1] + len(line))

        def char(point):
            return (
                offsets[point.row] + len(lines[point.row].encode()[: point.column].decode())
                if point.row < len(lines)
                else len(text)
            )

        stack = [(root, 0)]
        while stack:
            node, depth = stack.pop()
            t = node.type
            c["nodes"] += 1
            c["depth"] += depth
            c["max"] = max(c["max"], depth)
            c["complexity"] += t in BRANCHES or t in FUNCTIONS
            c["symbols"] += t in ("identifier", "property_identifier", "type_identifier")
            if t in FUNCTIONS or t in ("class_definition", "class_declaration"):
                c["functions" if t in FUNCTIONS else "classes"] += 1
                body = node.child_by_field_name("body")
                previous = node.prev_named_sibling
                if (
                    body
                    and body.named_child_count
                    and body.named_children[0].text.startswith((b'"', b"'"))
                ) or (previous and "comment" in previous.type):
                    c["documented"] += 1
            if "comment" in t:
                comments.update(range(node.start_point.row, node.end_point.row + 1))
            if "comment" in t or t in (
                "string",
                "string_literal",
                "template_string",
                "literal",
                "concatenated_string",
            ):
                regions.append((char(node.start_point), char(node.end_point)))
                guard.add(node.text.decode().strip(" '\"\n"))
            stack.extend((child, depth + 1) for child in node.children)
        c[lang] += len(comments)
        return regions

    def finish(self, root):
        c = self.count
        loc = sum(x.loc for x in self.lines.values())
        for lang, info in self.lines.items():
            info.comment_ratio = min(1.0, round(c[lang] / max(1, info.loc), 4))
        return Code(
            languages=dict(self.lines),
            loc=loc,
            nodes_per_line=round(c["nodes"] / max(1, loc), 2),
            max_depth=c["max"],
            avg_depth=round(c["depth"] / max(1, c["nodes"]), 2),
            **{
                k: c[k]
                for k in ("complexity", "functions", "classes", "symbols", "parse_errors", "manifests")
            },
            test_ratio=round(c["tests"] / max(1, c["source"]), 3),
            doc_coverage=round(c["documented"] / max(1, c["functions"] + c["classes"]), 3),
            licenses=sorted(self.licenses),
            copyleft=bool(self.licenses & {"GPL", "AGPL", "LGPL", "MPL"}),
            git=history(root),
        )
