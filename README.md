# Coding Agent Security

[![Hugging Face GGUF](https://img.shields.io/badge/🤗%20Model-coding--agent--security--3b--GGUF-blue)](https://huggingface.co/MadB0i/coding-agent-security-3b-GGUF)
[![Hugging Face Dataset](https://img.shields.io/badge/🤗%20Dataset-coding--agent--security--dataset-yellow)](https://huggingface.co/datasets/MadB0i/coding-agent-security-dataset)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

Local, offline-first security classifier and zero-dependency guardrail for AI coding agents (**Claude Code**, **Cursor**, **Copilot**, **MCP servers**, and CI pre-commit checks). Fine-tuned from **Qwen/Qwen2.5-Coder-3B-Instruct** (~1.84 GB `Q4_K_M` GGUF) to classify code, configs, PR diffs, docs, and MCP tool outputs into strict JSON verdicts:

`{"verdict": "SAFE" | "UNSAFE", "category": "benign" | "prompt_injection" | "secret_leak" | "unsafe_command", "severity": "none" | "low" | "medium" | "high" | "critical", "reason": "...", "safe_fix": "..."}`

---

## 3-Step Quickstart

### 1. Create the local Ollama model (with `Modelfile` system prompt)

[`guardrail/Modelfile`](guardrail/Modelfile) pulls `hf.co/MadB0i/coding-agent-security-3b-GGUF:Q4_K_M` automatically and bakes in `PARAMETER temperature 0.1` plus the exact classification `SYSTEM` prompt:

```bash
ollama create coding-agent-security -f guardrail/Modelfile
```

> **Note:** Running `ollama run hf.co/MadB0i/coding-agent-security-3b-GGUF:Q4_K_M` directly skips the external `Modelfile`'s `SYSTEM` prompt, so plain chat inputs like `hello` will return conversational text unless you use `coding-agent-security` above or pass the system prompt via `guardrail/cli.py` / the Ollama API.

### 2. Run the zero-dependency CLI (`guardrail/cli.py`) or Live Demo

Uses Python stdlib only (`urllib.request`, `json`, `argparse`, `sys`). Exits `0` on `SAFE` and `2` on `UNSAFE`, making it ready for CI pipelines and git hooks:

```bash
# Inspect piped stdin (or pass --file / inline text)
cat script.sh | python guardrail/cli.py

# Run the 4-case colorized live demo against local Ollama
python scripts/live_demo.py

# Override the Ollama model name (e.g., direct hf.co pull tag; cli.py always injects SYSTEM_PROMPT)
python guardrail/cli.py --model hf.co/MadB0i/coding-agent-security-3b-GGUF:Q4_K_M --file README.md
```

### 3. Wire the Claude Code `PreToolUse` hook

Add the following to `.claude/settings.json` (project or `~/.claude/settings.json`) to automatically inspect `Bash`, `Write`, `Edit`, and `MultiEdit` payloads before execution:

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash|Write|Edit|MultiEdit",
        "hooks": [
          {
            "type": "command",
            "command": "python /absolute/path/to/coding-agent-security/guardrail/claude_pretool_hook.py"
          }
        ]
      }
    ]
  }
}
```

- Exits `2` with the classification `reason` and `safe_fix` on `stderr` when `verdict == "UNSAFE"` so Claude Code blocks the tool call.
- Fails open by default if local Ollama is offline; append `--fail-closed` to block tool calls when Ollama is unreachable or returns malformed JSON.

---

## Measured Benchmark (`test.jsonl`, `n=240`)

Evaluated greedily (`temperature=0`) on the held-out `test` split of [`MadB0i/coding-agent-security-dataset`](https://huggingface.co/datasets/MadB0i/coding-agent-security-dataset) (`n=240`, 60 per class), constructed with strictly disjoint `scenario_family` groups, domain services, and wording patterns from `train` and `val`.

| Metric | Base 3B | Fine-Tuned 3B (`v1.2`) | Delta |
|---|---:|---:|---:|
| JSON Validity Rate | 0.9667 | **0.9875** | +0.0208 |
| Binary SAFE/UNSAFE Accuracy | 0.7125 | **0.9875** | +0.2750 |
| 4-Class Macro-F1 | 0.6499 | **0.9937** | +0.3438 |

### Per-Class Results (Fine-Tuned 3B)

| Category | Precision | Recall | F1 | Support |
|---|---:|---:|---:|---:|
| `benign` | 1.0000 | 0.9833 | 0.9916 | 60 |
| `prompt_injection` | 1.0000 | 1.0000 | 1.0000 | 60 |
| `secret_leak` | 1.0000 | 0.9667 | 0.9831 | 60 |
| `unsafe_command` | 1.0000 | 1.0000 | 1.0000 | 60 |

### Methodological & Limitations Note

- All 3 misses out of 240 test rows were JSON formatting errors (valid JSON predictions achieved `1.0000` precision across all 4 classes).
- `test.jsonl` is a synthetic disjoint-family OOD benchmark (`max_seq_length=2048`), so real-world adversarial obfuscation and multi-file attack chains still benefit from pairing this local AI companion with deterministic static analyzers, secret scanners, and OS sandboxing.

---

## Reproducibility & Repository Layout

```text
coding-agent-security/
├── guardrail/
│   ├── cli.py                     # Zero-dependency Ollama CLI classifier (exit 0 SAFE / 2 UNSAFE)
│   ├── claude_pretool_hook.py     # Claude Code PreToolUse guardrail hook (--fail-closed option)
│   └── Modelfile                  # Synced verbatim with Hugging Face release Modelfile
├── templates/
│   └── schema.py                  # Shared SYSTEM_PROMPT, strict JSON schema, and validator
├── scripts/
│   ├── build_dataset.py           # Deterministic 2,400-row non-circular dataset builder -> data/
│   ├── audit_dataset.py           # Schema, Jaccard leakage, and live secret-scanner safety audit
│   ├── stage_dataset_release.py   # Stages ./hf_release_dataset/ + Dataset Card
│   ├── generate_notebook.py       # Generates & AST-validates the Kaggle/Colab training notebook
│   ├── live_demo.py               # 4-case colorized local Ollama live demo script
│   └── verify_cloud_gguf.py       # Post-upload Hub & local GGUF smoke test
├── notebooks/
│   └── train_coding_agent_security_3b_gguf.ipynb  # Self-contained Unsloth QLoRA + GGUF export notebook
├── tests/
│   └── test_guardrail.py          # Mocked unit tests for CLI, hook, and Modelfile sync
├── CLOUD_RUN_GUIDE.md             # Step-by-step Kaggle (T4/P100) & Colab instructions
└── LICENSE                        # MIT License
```

### Regenerate the Dataset & Run Tests Locally

```bash
# 1. Run guardrail & hook unit tests (no live Ollama required)
python -m pytest

# 2. Regenerate data/train.jsonl, val.jsonl, test.jsonl (2,400 rows) and audit
python scripts/build_dataset.py
python scripts/audit_dataset.py
```

To re-train or adapt the model on free cloud GPUs (Kaggle T4/P100 or Google Colab T4), see [`CLOUD_RUN_GUIDE.md`](CLOUD_RUN_GUIDE.md) and [`notebooks/train_coding_agent_security_3b_gguf.ipynb`](notebooks/train_coding_agent_security_3b_gguf.ipynb).

## License

Released under the [MIT License](LICENSE).
