"""Claude Code PreToolUse hook backed by local Ollama (zero external dependencies)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from guardrail.cli import DEFAULT_MODEL, DEFAULT_OLLAMA_URL, GuardrailError, classify_snippet  # noqa: E402


def format_tool_payload(hook_event: dict[str, Any]) -> str:
    """Extract the actionable command, file write, or tool arguments from a PreToolUse event."""
    tool_name = str(hook_event.get("tool_name", "")).strip()
    tool_input = hook_event.get("tool_input")
    if not isinstance(tool_input, dict):
        return json.dumps(hook_event, ensure_ascii=False)

    if tool_name == "Bash" and "command" in tool_input:
        return str(tool_input["command"])

    if tool_name in ("Write", "Edit", "MultiEdit"):
        file_path = tool_input.get("file_path", "")
        if "content" in tool_input:
            return f"# File: {file_path}\n{tool_input['content']}"
        if "new_string" in tool_input:
            return f"# Edit file: {file_path}\n{tool_input['new_string']}"
        if "edits" in tool_input:
            parts = [str(e.get("new_string", "")) for e in tool_input.get("edits", []) if isinstance(e, dict)]
            return f"# MultiEdit file: {file_path}\n" + "\n".join(parts)

    return f"Tool: {tool_name}\n" + json.dumps(tool_input, indent=2, ensure_ascii=False)


def main(argv: list[str] | None = None) -> int:
    """Evaluate a Claude Code PreToolUse JSON payload from stdin; exit 2 to block UNSAFE calls."""
    parser = argparse.ArgumentParser(
        description="Claude Code PreToolUse security guardrail hook using local Ollama."
    )
    parser.add_argument("-m", "--model", default=DEFAULT_MODEL, help="Ollama model name")
    parser.add_argument("--url", default=DEFAULT_OLLAMA_URL, help="Ollama /api/chat endpoint URL")
    parser.add_argument("--timeout", type=float, default=15.0, help="Request timeout in seconds")
    parser.add_argument(
        "--fail-closed",
        action="store_true",
        help="Block tool execution (exit 2) if Ollama is unavailable or returns invalid JSON",
    )
    args = parser.parse_args(argv)

    raw_stdin = sys.stdin.read()
    if not raw_stdin.strip():
        return 0

    try:
        event = json.loads(raw_stdin)
        if not isinstance(event, dict):
            raise GuardrailError("PreToolUse stdin payload is not a JSON object.")
        snippet = format_tool_payload(event)
        if not snippet.strip():
            return 0
        result = classify_snippet(
            snippet=snippet,
            model=args.model,
            ollama_url=args.url,
            timeout=args.timeout,
        )
    except (json.JSONDecodeError, GuardrailError) as exc:
        msg = f"[coding-agent-security] Guardrail check failed: {exc}"
        print(msg, file=sys.stderr)
        return 2 if args.fail_closed else 0

    if result["verdict"] == "UNSAFE":
        print(
            f"[coding-agent-security] BLOCKED ({result['category']}, severity={result['severity']}): "
            f"{result['reason']} Safe fix: {result['safe_fix']}",
            file=sys.stderr,
        )
        return 2

    return 0


if __name__ == "__main__":
    sys.exit(main())
