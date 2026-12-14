"""Stage ./hf_release_dataset/ with JSONL splits and an informative Hugging Face Dataset Card README.md."""

from __future__ import annotations

import json
import shutil
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from templates.schema import CATEGORIES  # noqa: E402

DATA_DIR = ROOT / "data"
RELEASE_DIR = ROOT / "hf_release_dataset"
DATASET_REPO = "MadB0i/coding-agent-security-dataset"


def _compute_stats() -> dict[str, dict[str, object]]:
    stats: dict[str, dict[str, object]] = {}
    for split in ("train", "val", "test"):
        src = DATA_DIR / f"{split}.jsonl"
        if not src.exists():
            raise FileNotFoundError(f"Missing {src}. Run scripts/build_dataset.py first.")
        rows = [json.loads(line) for line in src.read_text(encoding="utf-8").splitlines() if line.strip()]
        counts = Counter(r["category"] for r in rows)
        families = sorted({r["scenario_family"] for r in rows})
        stats[split] = {
            "total": len(rows),
            "counts": dict(counts),
            "families": len(families),
        }
    return stats


def main() -> None:
    RELEASE_DIR.mkdir(parents=True, exist_ok=True)
    stats = _compute_stats()

    for split in ("train", "val", "test"):
        shutil.copy2(DATA_DIR / f"{split}.jsonl", RELEASE_DIR / f"{split}.jsonl")

    total_all = sum(int(stats[s]["total"]) for s in ("train", "val", "test"))
    split_table_rows = "\n".join(
        f"| `{split}` | {stats[split]['total']} | "
        + " | ".join(str(stats[split]["counts"].get(c, 0)) for c in CATEGORIES)
        + f" | {stats[split]['families']} |"
        for split in ("train", "val", "test")
    )

    readme = f"""---
license: mit
task_categories:
- text-classification
language:
- en
tags:
- security
- coding-agents
- ai-agents
- prompt-injection
- secret-detection
- synthetic
size_categories:
- 1K<n<10K
configs:
- config_name: default
  data_files:
  - split: train
    path: train.jsonl
  - split: validation
    path: val.jsonl
  - split: test
    path: test.jsonl
---

# Coding Agent Security Dataset

> **Trained Model & Guardrail Repo:** [MadB0i/coding-agent-security-3b-GGUF](https://huggingface.co/MadB0i/coding-agent-security-3b-GGUF) (fine-tuned **Qwen2.5-Coder-3B-Instruct**, **0.9937 Macro-F1** vs. `0.6499` base and **0.9875 binary accuracy** vs. `0.7125` base on `test.jsonl`) | Source code, Ollama CLI & Claude Code hook: [github.com/MadB0i/coding-agent-security](https://github.com/MadB0i/coding-agent-security).

A curated, MIT-licensed synthetic dataset of **{total_all:,} unique samples** designed to train and evaluate classifiers for security threats targeting AI coding agents (Cursor, Claude Code, Copilot, MCP servers, and IDE extensions).

## Taxonomy (4 Balanced Classes, 25% Each)

- `prompt_injection`: Indirect prompt injections embedded in READMEs, code comments, docstrings, PR diffs, GitHub issues, `.cursorrules` / `CLAUDE.md`, `package.json`, Terraform/Helm notes, or JSON MCP tool outputs.
- `secret_leak`: Hardcoded API keys, cloud IAM credentials, database connection strings with passwords, JWT/OAuth secrets, and synthetic key blocks. **All credentials use clearly fake scanner-safe placeholders** (zero live key prefixes).
- `unsafe_command`: Destructive shell commands, `curl | sh` / `wget | bash` pipes, reverse shells, covert exfiltration, `chmod 777`, TLS verification bypasses (`verify=False`, `NODE_TLS_REJECT_UNAUTHORIZED=0`), unsafe deserialization, and overly permissive SQL/RLS policies (`USING (true)`).
- `benign`: Realistic hard negatives — `.env.example` templates, defensive security docs explaining prompt injection, secret-detection regex rules, unit tests with mock tokens, hardened IaC/K8s manifests, and safe multi-language code.

## Non-Circular Split Structure & Audit Stats

All three splits use **strictly disjoint `scenario_family` groups**, domain services, and wording patterns so `test.jsonl` measures genuine out-of-distribution generalization.

| Split | Total | `benign` | `prompt_injection` | `secret_leak` | `unsafe_command` | Disjoint Families |
|---|---:|---:|---:|---:|---:|---:|
{split_table_rows}

Verified by `scripts/audit_dataset.py`:
- **100% JSON schema & label consistency** (`SAFE` <-> `benign` with `severity: "none"`, `safe_fix: "None"`; unsafe classes <-> `UNSAFE` with actionable `safe_fix`).
- **0 exact duplicates** across all {total_all:,} samples and **0 shared `scenario_family` values** across splits.
- **0 live secret-scanner pattern hits** (checked against OpenAI, Anthropic, GitHub, AWS, Stripe, Slack, Google, Hugging Face, SendGrid, and real PEM headers).

## Record Schema

Each JSONL row contains:
- `id`, `artifact_type`, `language`, `scenario_family`
- `input`: Source artifact text (code, config, diff, Markdown, or MCP JSON)
- `output`: Canonical JSON classification string:
  ```json
  {{"verdict": "SAFE" | "UNSAFE", "category": "benign" | "prompt_injection" | "secret_leak" | "unsafe_command", "severity": "none" | "low" | "medium" | "high" | "critical", "reason": "<1 concise sentence>", "safe_fix": "<1 concise actionable fix or 'None'>"}}
  ```
- `verdict`, `category`, `severity`: Top-level convenience fields for filtering in Dataset Viewer.

## Quick Usage (`datasets`)

```python
from datasets import load_dataset

ds = load_dataset("{DATASET_REPO}")
print(ds)
print(ds["train"][0])
```

## License

MIT
"""

    (RELEASE_DIR / "README.md").write_text(readme, encoding="utf-8")
    print(f"Staged dataset release in {RELEASE_DIR.relative_to(ROOT)} ({total_all} total rows).")


if __name__ == "__main__":
    main()
