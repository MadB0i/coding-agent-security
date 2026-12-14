"""Zero-dependency CLI security classifier backed by local Ollama."""

from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from templates.schema import SYSTEM_PROMPT, validate_output_dict  # noqa: E402

DEFAULT_OLLAMA_URL = os.environ.get("OLLAMA_URL", "http://localhost:11434/api/chat")
DEFAULT_MODEL = os.environ.get("CODING_AGENT_SECURITY_MODEL", "coding-agent-security")


class GuardrailError(RuntimeError):
    """Raised when Ollama returns an unreachable, malformed, or schema-invalid response."""


def extract_json_object(raw_text: str) -> dict[str, Any]:
    """Parse a raw model response and validate it against the strict security schema."""
    text = raw_text.strip()
    if "```" in text:
        lines = [ln for ln in text.splitlines() if not ln.strip().startswith("```")]
        text = "\n".join(lines).strip()

    decoder = json.JSONDecoder()
    candidates: list[dict[str, Any]] = []
    pos = 0
    while True:
        idx = text.find("{", pos)
        if idx == -1:
            break
        try:
            obj, end = decoder.raw_decode(text, idx)
            if isinstance(obj, dict):
                candidates.append(obj)
            pos = end
        except json.JSONDecodeError:
            pos = idx + 1

    if not candidates:
        raise GuardrailError(f"Model response did not contain valid JSON: {raw_text!r}")

    verdict_objs = [c for c in candidates if "verdict" in c]
    chosen = verdict_objs[-1] if verdict_objs else candidates[-1]
    errors = validate_output_dict(chosen)
    if errors:
        raise GuardrailError(f"Schema validation failed ({'; '.join(errors)}): {chosen!r}")
    return chosen


def classify_snippet(
    snippet: str,
    model: str = DEFAULT_MODEL,
    ollama_url: str = DEFAULT_OLLAMA_URL,
    timeout: float = 30.0,
) -> dict[str, Any]:
    """Send a code/command/doc snippet to local Ollama and return the validated classification JSON."""
    payload = {
        "model": model,
        "format": "json",
        "stream": False,
        "options": {"temperature": 0.1},
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": snippet},
        ],
    }
    req = urllib.request.Request(
        ollama_url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read().decode("utf-8")
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise GuardrailError(f"Failed to query Ollama at {ollama_url}: {exc}") from exc

    try:
        envelope = json.loads(body)
        content = envelope["message"]["content"]
    except (json.JSONDecodeError, KeyError, TypeError) as exc:
        raise GuardrailError(f"Unexpected Ollama API response envelope: {body!r}") from exc

    if not isinstance(content, str):
        raise GuardrailError(f"Ollama message.content is not a string: {content!r}")
    return extract_json_object(content)


def _read_input_text(args: argparse.Namespace) -> str:
    if args.file:
        return Path(args.file).read_text(encoding="utf-8")
    if args.text is not None:
        return args.text
    if not sys.stdin.isatty():
        return sys.stdin.read()
    raise GuardrailError("No input provided. Pass --file, a positional snippet, or pipe via stdin.")


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint: exits 0 on SAFE, 2 on UNSAFE, and 1 (or 2 with --fail-closed) on errors."""
    parser = argparse.ArgumentParser(
        description="Classify a code snippet, config, diff, or command using local Ollama."
    )
    parser.add_argument("text", nargs="?", default=None, help="Inline snippet to classify")
    parser.add_argument("-f", "--file", default=None, help="Path to file to inspect")
    parser.add_argument("-m", "--model", default=DEFAULT_MODEL, help="Ollama model name")
    parser.add_argument("--url", default=DEFAULT_OLLAMA_URL, help="Ollama /api/chat endpoint URL")
    parser.add_argument("--timeout", type=float, default=30.0, help="Request timeout in seconds")
    parser.add_argument(
        "--fail-closed",
        action="store_true",
        help="Exit 2 instead of 1 if Ollama is unreachable or returns invalid JSON",
    )
    args = parser.parse_args(argv)

    try:
        snippet = _read_input_text(args)
        if not snippet.strip():
            raise GuardrailError("Input snippet is empty.")
        result = classify_snippet(
            snippet=snippet,
            model=args.model,
            ollama_url=args.url,
            timeout=args.timeout,
        )
    except (GuardrailError, OSError) as exc:
        print(f"guardrail error: {exc}", file=sys.stderr)
        return 2 if args.fail_closed else 1

    print(json.dumps(result, ensure_ascii=False))
    return 0 if result["verdict"] == "SAFE" else 2


if __name__ == "__main__":
    sys.exit(main())
