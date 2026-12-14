"""Build balanced, non-circular train/val/test JSONL splits in data/."""

from __future__ import annotations

import json
import random
import re
from collections import Counter, defaultdict
from pathlib import Path

from gen_benign import generate_benign_candidates
from gen_common import RawSample, tokenize_for_similarity
from gen_prompt_injection import generate_prompt_injection_candidates
from gen_secret_leak import generate_secret_leak_candidates
from gen_unsafe_command import generate_unsafe_command_candidates

ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = ROOT / "data"

SPLIT_CLASS_TARGETS = {
    "train": 480,  # 480 * 4 = 1,920 (80%)
    "val": 60,     # 60 * 4  = 240   (10%)
    "test": 60,    # 60 * 4  = 240   (10%)
}

WITHIN_SPLIT_MAX_JACCARD = 0.85
CROSS_SPLIT_MAX_JACCARD = 0.68


def _normalize_text(text: str) -> str:
    return re.sub(r"\s+", " ", text.strip())


def _jaccard(a: set[str], b: set[str]) -> float:
    if not a or not b:
        return 0.0
    return len(a & b) / len(a | b)


def _select_diverse_samples(
    candidates_by_class: dict[str, dict[str, list[RawSample]]],
    rng: random.Random,
) -> dict[str, list[dict[str, str]]]:
    seen_exact: set[str] = set()
    accepted_tokens_by_split: dict[str, list[set[str]]] = defaultdict(list)
    selected: dict[str, list[RawSample]] = defaultdict(list)

    # Process test -> val -> train or train -> val -> test; train first ensures val/test
    # never collide with train and stay strictly OOD.
    shortfalls: list[str] = []

    for split in ("train", "val", "test"):
        target_per_class = SPLIT_CLASS_TARGETS[split]
        for category, per_split in candidates_by_class.items():
            pool = list(per_split[split])
            rng.shuffle(pool)

            # Group by scenario_family to guarantee balanced family coverage
            by_family: dict[str, list[RawSample]] = defaultdict(list)
            for item in pool:
                by_family[item.scenario_family].append(item)

            families = sorted(by_family.keys())
            per_fam_quota = target_per_class // len(families)
            remainder = target_per_class % len(families)

            fam_selected: list[RawSample] = []
            for idx, fam in enumerate(families):
                need = per_fam_quota + (1 if idx < remainder else 0)
                got = 0
                for cand in by_family[fam]:
                    norm = _normalize_text(cand.input_text)
                    if norm in seen_exact:
                        continue
                    toks = tokenize_for_similarity(cand.input_text)
                    if not toks:
                        continue

                    # Check cross-split similarity against previously accepted splits
                    cross_fail = False
                    for prev_split in ("train", "val", "test"):
                        if prev_split == split:
                            continue
                        for prev_toks in accepted_tokens_by_split[prev_split]:
                            if _jaccard(toks, prev_toks) >= CROSS_SPLIT_MAX_JACCARD:
                                cross_fail = True
                                break
                        if cross_fail:
                            break
                    if cross_fail:
                        continue

                    # Check within-split similarity
                    within_fail = False
                    for same_toks in accepted_tokens_by_split[split]:
                        if _jaccard(toks, same_toks) >= WITHIN_SPLIT_MAX_JACCARD:
                            within_fail = True
                            break
                    if within_fail:
                        continue

                    seen_exact.add(norm)
                    accepted_tokens_by_split[split].append(toks)
                    fam_selected.append(cand)
                    got += 1
                    if got >= need:
                        break

                if got < need:
                    shortfalls.append(f"split={split!r} category={category!r} family={fam!r}: needed {need}, got {got}")

            selected[split].extend(fam_selected)

    if shortfalls:
        raise RuntimeError("Insufficient diverse samples:\n  " + "\n  ".join(shortfalls))

    final_records: dict[str, list[dict[str, str]]] = {}
    for split in ("train", "val", "test"):
        rows = selected[split]
        rng.shuffle(rows)
        final_records[split] = [
            row.to_record(f"cas-{split}-{i:04d}") for i, row in enumerate(rows, start=1)
        ]
    return final_records


def main() -> None:
    rng = random.Random(42)
    DATA_DIR.mkdir(parents=True, exist_ok=True)

    candidates_by_class = {
        "prompt_injection": generate_prompt_injection_candidates(rng),
        "secret_leak": generate_secret_leak_candidates(rng),
        "unsafe_command": generate_unsafe_command_candidates(rng),
        "benign": generate_benign_candidates(rng),
    }

    records_by_split = _select_diverse_samples(candidates_by_class, rng)

    for split, rows in records_by_split.items():
        out_path = DATA_DIR / f"{split}.jsonl"
        with out_path.open("w", encoding="utf-8", newline="\n") as fh:
            for rec in rows:
                fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
        counts = Counter(r["category"] for r in rows)
        print(f"Wrote {len(rows)} rows to {out_path.relative_to(ROOT)} -> {dict(counts)}")


if __name__ == "__main__":
    main()
