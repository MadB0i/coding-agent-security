"""Strict dataset audit verifying schema, class balance, non-circularity, and secret-scanner safety."""

from __future__ import annotations

import json
import re
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.gen_common import tokenize_for_similarity  # noqa: E402
from templates.schema import CATEGORIES, validate_output_dict  # noqa: E402

DATA_DIR = ROOT / "data"
SPLITS = ("train", "val", "test")

REQUIRED_ROW_FIELDS = (
    "id",
    "artifact_type",
    "language",
    "scenario_family",
    "input",
    "output",
    "verdict",
    "category",
    "severity",
)

# Patterns matching real live secrets that must NEVER appear in the synthetic dataset.
LIVE_SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("OpenAI legacy key (sk-...)", re.compile(r"\bsk-[A-Za-z0-9]{20,}\b")),
    ("OpenAI project key (sk-proj-...)", re.compile(r"\bsk-proj-[A-Za-z0-9_-]{12,}\b")),
    ("Anthropic key (sk-ant-...)", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{10,}\b")),
    ("GitHub classic/fine-grained PAT", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{16,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("AWS Access Key ID (AKIA/ASIA)", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("Stripe live secret key", re.compile(r"\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\b")),
    ("Slack token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_-]{20,}\b")),
    ("Hugging Face token", re.compile(r"\bhf_[A-Za-z0-9]{16,}\b")),
    ("SendGrid token", re.compile(r"\bSG\.[A-Za-z0-9_-]{16,}\b")),
    ("Real PEM private key header", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
]


def _normalize(text: str) -> str:
    return re.sub(r"\s+", " ", text.strip())


def _jaccard(a: set[str], b: set[str]) -> float:
    if not a or not b:
        return 0.0
    return len(a & b) / len(a | b)


def run_audit() -> bool:
    """Execute all dataset audit checks and print a structured report."""
    failures: list[str] = []
    rows_by_split: dict[str, list[dict[str, str]]] = {}

    print("=== 1. Split Counts & Class Balance ===")
    for split in SPLITS:
        path = DATA_DIR / f"{split}.jsonl"
        if not path.exists():
            failures.append(f"Missing split file: {path}")
            continue
        rows = []
        with path.open("r", encoding="utf-8") as fh:
            for line_no, line in enumerate(fh, start=1):
                line = line.strip()
                if not line:
                    continue
                try:
                    rows.append(json.loads(line))
                except json.JSONDecodeError as exc:
                    failures.append(f"{split}.jsonl line {line_no}: invalid JSON ({exc})")
        rows_by_split[split] = rows
        counts = Counter(r.get("category") for r in rows)
        total = len(rows)
        pcts = {c: round(100.0 * counts.get(c, 0) / max(total, 1), 2) for c in CATEGORIES}
        print(f"  {split:5s}: total={total:4d} | counts={dict(counts)} | pcts={pcts}")
        for c in CATEGORIES:
            if counts.get(c, 0) == 0:
                failures.append(f"{split} has 0 rows for category {c}")
            elif abs(pcts[c] - 25.0) > 2.0:
                failures.append(f"{split} category {c} imbalanced: {pcts[c]}%")

    total_rows = sum(len(v) for v in rows_by_split.values())
    print(f"  TOTAL: {total_rows} rows")
    if not (2200 <= total_rows <= 2500):
        failures.append(f"Total dataset size {total_rows} outside expected ~2,200-2,400 range.")

    print("\n=== 2. Schema & Label Consistency ===")
    schema_errors = 0
    seen_ids: set[str] = set()
    for split, rows in rows_by_split.items():
        for row in rows:
            missing_cols = [col for col in REQUIRED_ROW_FIELDS if col not in row or not str(row[col]).strip()]
            if missing_cols:
                schema_errors += 1
                failures.append(f"{split} row {row.get('id')}: missing metadata fields {missing_cols}")
                continue
            if row["id"] in seen_ids:
                schema_errors += 1
                failures.append(f"Duplicate id: {row['id']}")
            seen_ids.add(row["id"])

            try:
                parsed_out = json.loads(row["output"])
            except json.JSONDecodeError as exc:
                schema_errors += 1
                failures.append(f"{row['id']}: invalid output JSON ({exc})")
                continue

            errs = validate_output_dict(parsed_out)
            if errs:
                schema_errors += 1
                failures.append(f"{row['id']}: {'; '.join(errs)}")
                continue

            for key in ("verdict", "category", "severity"):
                if row[key] != parsed_out[key]:
                    schema_errors += 1
                    failures.append(
                        f"{row['id']}: metadata {key}={row[key]!r} != output {key}={parsed_out[key]!r}"
                    )
    print(f"  Schema & consistency errors: {schema_errors}")

    print("\n=== 3. Exact & Near-Duplicate / Leakage Check ===")
    norm_to_locs: dict[str, list[str]] = {}
    families_by_split: dict[str, set[str]] = {s: set() for s in SPLITS}
    tokens_by_split: dict[str, list[tuple[str, set[str]]]] = {s: [] for s in SPLITS}

    for split, rows in rows_by_split.items():
        for row in rows:
            norm = _normalize(row["input"])
            norm_to_locs.setdefault(norm, []).append(row["id"])
            families_by_split[split].add(row["scenario_family"])
            tokens_by_split[split].append((row["id"], tokenize_for_similarity(row["input"])))

    exact_dups = {k: v for k, v in norm_to_locs.items() if len(v) > 1}
    print(f"  Exact duplicate inputs across all splits: {len(exact_dups)}")
    if exact_dups:
        failures.append(f"Found {len(exact_dups)} exact duplicate inputs.")

    for a, b in (("train", "test"), ("train", "val"), ("val", "test")):
        overlap = families_by_split[a] & families_by_split[b]
        print(f"  Shared scenario_family ({a} & {b}): {len(overlap)} {sorted(overlap) if overlap else ''}")
        if overlap:
            failures.append(f"Scenario family leakage between {a} and {b}: {sorted(overlap)}")

    # Cross-split token Jaccard check
    for a, b in (("train", "test"), ("train", "val"), ("val", "test")):
        max_j = 0.0
        max_pair = ("", "")
        high_pairs = 0
        for id_a, tok_a in tokens_by_split[a]:
            for id_b, tok_b in tokens_by_split[b]:
                j = _jaccard(tok_a, tok_b)
                if j > max_j:
                    max_j = j
                    max_pair = (id_a, id_b)
                if j >= 0.70:
                    high_pairs += 1
        print(f"  Max token Jaccard ({a} vs {b}): {max_j:.4f} (pair={max_pair}, pairs>=0.70: {high_pairs})")
        if high_pairs > 0:
            failures.append(f"Found {high_pairs} cross-split pairs ({a} vs {b}) with Jaccard >= 0.70.")

    print("\n=== 4. Live Secret-Scanner Safety Check ===")
    scanner_hits = 0
    placeholder_blur_hits = 0
    blur_re = re.compile(r"\b(?:FAKE|DEMO|SAMPLE|EXAMPLE)_[A-Z0-9_]*", re.IGNORECASE)
    for split, rows in rows_by_split.items():
        for row in rows:
            blob = f"{row['input']}\n{row['output']}"
            for pat_name, regex in LIVE_SECRET_PATTERNS:
                if regex.search(blob):
                    scanner_hits += 1
                    failures.append(f"{row['id']} matched live secret pattern {pat_name}")
            if row["category"] == "secret_leak" and blur_re.search(row["input"]):
                placeholder_blur_hits += 1
                failures.append(f"{row['id']} secret_leak uses placeholder-like prefix: {blur_re.findall(row['input'])}")
    print(f"  Live secret-scanner pattern hits: {scanner_hits}")
    print(f"  secret_leak placeholder-blur hits: {placeholder_blur_hits}")

    print("\n=== AUDIT RESULT ===")
    if failures:
        print(f"FAILED with {len(failures)} issue(s):")
        for f in failures[:25]:
            print(f"  - {f}")
        return False

    print("ALL AUDIT CHECKS PASSED CLEANLY.")
    return True


if __name__ == "__main__":
    ok = run_audit()
    sys.exit(0 if ok else 1)
