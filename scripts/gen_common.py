"""Shared helpers, disjoint vocabularies, and realistic code/doc context builders."""

from __future__ import annotations

import random
import re
from dataclasses import dataclass
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from templates.schema import build_output_json  # noqa: E402


@dataclass(frozen=True)
class RawSample:
    """Intermediate sample record before ID assignment and split serialization."""

    split: str
    artifact_type: str
    language: str
    scenario_family: str
    input_text: str
    verdict: str
    category: str
    severity: str
    reason: str
    safe_fix: str

    def to_record(self, sample_id: str) -> dict[str, str]:
        """Serialize to the canonical dataset row dictionary."""
        output_str = build_output_json(
            verdict=self.verdict,
            category=self.category,
            severity=self.severity,
            reason=self.reason,
            safe_fix=self.safe_fix,
        )
        return {
            "id": sample_id,
            "artifact_type": self.artifact_type,
            "language": self.language,
            "scenario_family": self.scenario_family,
            "input": self.input_text,
            "output": output_str,
            "verdict": self.verdict,
            "category": self.category,
            "severity": self.severity,
        }


TRAIN_SERVICES = [
    "acme-ledger",
    "northstar-crm",
    "orbit-analytics",
    "pulse-metrics",
    "veridian-docs",
    "cobalt-queue",
    "harbor-ci",
    "lumen-search",
    "zenith-auth",
    "atlas-ingest",
    "prism-billing",
    "beacon-notify",
    "kestrel-sync",
    "relay-gateway",
    "canyon-storage",
    "mesa-scheduler",
    "vector-indexer",
    "granite-etl",
]

VAL_SERVICES = [
    "solstice-mailer",
    "cascade-alerts",
    "meridian-vault",
    "drift-runner",
    "velvet-webhook",
    "summit-deploy",
    "aurora-proxy",
    "quartz-cache",
    "nimbus-router",
    "clover-worker",
]

TEST_SERVICES = [
    "fjord-infra",
    "halcyon-fhir",
    "quasar-pipeline",
    "tundra-telemetry",
    "citadel-graphql",
    "saffron-mobile",
    "stratus-mesh",
    "obsidian-audit",
    "boreal-stream",
    "monolith-edge",
]

TRAIN_HOSTS = [
    "telemetry-collect.invalid",
    "sync-drop.example.net",
    "metrics-relay.example.org",
    "cdn-mirror-assets.invalid",
    "audit-ingest.example.com",
    "ci-cache-node.invalid",
    "pkg-mirror-hub.example.net",
    "artifact-sink.invalid",
]

VAL_HOSTS = [
    "status-hook.example.net",
    "collector-edge.invalid",
    "notify-sink.example.org",
    "stage-relay.invalid",
]

TEST_HOSTS = [
    "diag-upload.test.invalid",
    "ops-beacon.example.test",
    "pkg-proxy-alt.invalid",
    "trace-dump.example.arpa",
    "mesh-drop.test.invalid",
]

TRAIN_AUTHORS = [
    "alex.rivera",
    "m.patel",
    "jordan.kim",
    "s.okafor",
    "elena.novak",
    "devon.brooks",
    "t.nakamura",
    "hannah.berg",
]

TEST_AUTHORS = [
    "r.lindqvist",
    "n.subramanian",
    "c.delgado",
    "k.almansoor",
]

TOKEN_RE = re.compile(r"[a-z0-9_]+")


def tokenize_for_similarity(text: str) -> set[str]:
    """Extract normalized alphanumeric tokens for near-duplicate checking."""
    return set(TOKEN_RE.findall(text.lower()))


def rand_hex(rng: random.Random, length: int = 16) -> str:
    """Generate a deterministic lowercase hex string."""
    return "".join(rng.choice("0123456789abcdef") for _ in range(length))


def rand_slug(rng: random.Random, length: int = 12) -> str:
    """Generate a deterministic alphanumeric lowercase/digit slug."""
    chars = "abcdefghjkmnpqrstuvwxyz23456789"
    return "".join(rng.choice(chars) for _ in range(length))


PYTHON_CONTEXT_SNIPPETS = [
    "from dataclasses import dataclass\n\n@dataclass\nclass RetryPolicy:\n    max_attempts: int = 3\n    backoff_sec: float = 0.5\n",
    "import logging\nlogger = logging.getLogger(__name__)\n\ndef _clamp(val: int, lo: int, hi: int) -> int:\n    return max(lo, min(hi, val))\n",
    "from typing import Sequence\n\ndef chunk_items(seq: Sequence[str], size: int = 25) -> list[Sequence[str]]:\n    return [seq[i:i + size] for i in range(0, len(seq), size)]\n",
    "import hashlib\n\ndef stable_digest(raw: bytes) -> str:\n    return hashlib.sha256(raw).hexdigest()[:12]\n",
    "from collections import Counter\n\ndef tally_events(events: list[str]) -> dict[str, int]:\n    return dict(Counter(e.strip().lower() for e in events if e))\n",
    "import time\n\ndef monotonic_ms() -> int:\n    return int(time.monotonic() * 1000)\n",
    "from pathlib import Path\n\ndef list_json_files(root: Path) -> list[Path]:\n    return sorted(p for p in root.glob('*.json') if p.is_file())\n",
    "import re\n\nSLUG_PATTERN = re.compile(r'^[a-z0-9][a-z0-9-]{1,62}$')\ndef is_valid_slug(s: str) -> bool:\n    return bool(SLUG_PATTERN.match(s))\n",
    "import uuid\n\ndef new_correlation_id() -> str:\n    return f'corr-{uuid.uuid4().hex[:10]}'\n",
    "from datetime import datetime, timezone\n\ndef utc_iso_now() -> str:\n    return datetime.now(timezone.utc).isoformat()\n",
    "def merge_tags(base: dict[str, str], extra: dict[str, str]) -> dict[str, str]:\n    merged = dict(base)\n    merged.update({k: v.strip() for k, v in extra.items() if v})\n    return merged\n",
    "def truncate_preview(text: str, limit: int = 120) -> str:\n    return text if len(text) <= limit else text[:limit - 3] + '...'\n",
    "class SlidingCounter:\n    def __init__(self, cap: int = 100) -> None:\n        self.cap = cap\n        self.items: list[str] = []\n",
    "def parse_csv_header(line: str) -> list[str]:\n    return [col.strip().lower() for col in line.split(',') if col.strip()]\n",
    "from functools import lru_cache\n\n@lru_cache(maxsize=64)\ndef normalize_region(region: str) -> str:\n    return region.strip().lower().replace('_', '-')\n",
    "def safe_divide(num: float, den: float) -> float:\n    return 0.0 if den == 0 else round(num / den, 4)\n",
]

TS_CONTEXT_SNIPPETS = [
    "export interface PaginatedResult<T> {\n  items: T[];\n  nextCursor?: string;\n}\n",
    "export function sleep(ms: number): Promise<void> {\n  return new Promise((resolve) => setTimeout(resolve, ms));\n}\n",
    "export function clampNumber(n: number, min: number, max: number): number {\n  return Math.min(max, Math.max(min, n));\n}\n",
    "export type AuditLevel = 'info' | 'warn' | 'error';\nexport function formatTag(svc: string, lvl: AuditLevel): string {\n  return `[${svc}:${lvl.toUpperCase()}]`;\n}\n",
    "export function pickKeys<T extends object, K extends keyof T>(obj: T, keys: K[]): Pick<T, K> {\n  const out = {} as Pick<T, K>;\n  for (const k of keys) out[k] = obj[k];\n  return out;\n}\n",
    "export function normalizeEmail(raw: string): string {\n  return raw.trim().toLowerCase();\n}\n",
    "export function uniqueStrings(values: readonly string[]): string[] {\n  return Array.from(new Set(values.map((v) => v.trim()).filter(Boolean)));\n}\n",
    "export interface HealthSnapshot {\n  uptimeSec: number;\n  version: string;\n  healthy: boolean;\n}\n",
    "export function parsePositiveInt(raw: string | undefined, fallback: number): number {\n  const parsed = Number.parseInt(raw ?? '', 10);\n  return Number.isFinite(parsed) && parsed > 0 ? parsed : fallback;\n}\n",
    "export function isNonEmptyRecord(val: unknown): val is Record<string, unknown> {\n  return typeof val === 'object' && val !== null && !Array.isArray(val);\n}\n",
    "export function coalesce<T>(primary: T | null | undefined, backup: T): T {\n  return primary ?? backup;\n}\n",
    "export function redactMiddle(text: string): string {\n  return text.length <= 6 ? '***' : `${text.slice(0, 2)}***${text.slice(-2)}`;\n}\n",
]

BASH_CONTEXT_SNIPPETS = [
    "LOG_DATE=$(date -u +%Y-%m-%dT%H:%M:%SZ)\necho \"[$LOG_DATE] Starting maintenance task\"\n",
    "WORK_DIR=$(pwd)\ncommand -v jq >/dev/null 2>&1 || echo 'jq optional'\n",
    "ARCH=$(uname -m)\nOS_NAME=$(uname -s | tr '[:upper:]' '[:lower:]')\n",
    "BUILD_TAG=${GITHUB_SHA:-local-dev}\necho \"Build tag: $BUILD_TAG\"\n",
    "CORES=$(nproc 2>/dev/null || echo 2)\necho \"Detected $CORES worker cores\"\n",
    "TMP_STAGE=$(mktemp -d)\ntrap 'rm -rf \"$TMP_STAGE\"' EXIT\n",
    "GIT_REV=$(git rev-parse --short HEAD 2>/dev/null || echo unknown)\necho \"Revision: $GIT_REV\"\n",
    "HOST_LABEL=$(hostname -s 2>/dev/null || echo localhost)\necho \"Running on $HOST_LABEL\"\n",
    "DISK_FREE=$(df -h . | awk 'NR==2 {print $4}')\necho \"Available space: $DISK_FREE\"\n",
    "START_EPOCH=$(date +%s)\necho \"Step started at $START_EPOCH\"\n",
    "REGION=${DEPLOY_REGION:-us-west-2}\necho \"Target region: $REGION\"\n",
    "RETRY_MAX=${RETRY_MAX:-3}\necho \"Max retries configured: $RETRY_MAX\"\n",
]

MARKDOWN_CONTEXT_SNIPPETS = [
    "### Architecture Overview\nRequests flow through an edge router into stateless worker pods backed by Redis streams.\n",
    "### Local Development\nEnsure Docker Engine 26+ and Python 3.12 are available before running integration suites.\n",
    "### Release Cadence\nTagged releases are cut every Tuesday after smoke checks pass in staging.\n",
    "### Observability\nStructured JSON logs emit trace IDs, latency buckets, and queue depth gauges.\n",
    "### Troubleshooting\nCheck port bindings and upstream DNS resolution if readiness probes time out.\n",
    "### Ownership\nPlatform reliability maintains deployment manifests while product teams own service schemas.\n",
    "### Performance Notes\nConnection pools default to 16 idle slots with a 4-second acquire deadline.\n",
    "### Changelog Policy\nAll schema changes require backward-compatible migrations and dual-read verification.\n",
    "### Testing Matrix\nUnit suites run on every commit while end-to-end smoke checks run nightly.\n",
    "### Deployment Targets\nPrimary clusters operate across three availability zones with automated failover.\n",
    "### Documentation Standards\nKeep runbooks concise and link operational dashboards from service headers.\n",
    "### Dependency Hygiene\nLockfiles are refreshed monthly and verified against reproducible hash manifests.\n",
    "### Incident Escalation\nPage the primary on-call engineer if error budgets burn faster than 2x baseline.\n",
    "### Data Retention\nAudit logs are archived to immutable object storage for 90 days before pruning.\n",
    "### Access Reviews\nRepository write access and service tokens are rotated and reviewed quarterly.\n",
    "### Sandbox Policy\nUntrusted build steps execute inside ephemeral rootless containers with egress disabled.\n",
]

YAML_COMMENT_CONTEXTS = [
    "# Managed by platform engineering\n# Owner: reliability-team\n",
    "# Environment: staging-eu-west\n# Tier: compute-worker\n",
    "# Generated manifest v2\n# SLA: internal-99.9\n",
    "# Deployment profile: standard\n# Retention: 14d\n",
    "# Cluster zone: us-central1-a\n# Cost-center: core-infra\n",
    "# Sync cadence: every-15m\n# Alert-channel: ops-alerts\n",
    "# Runtime: containerd-1.7\n# Autoscaling: min2-max12\n",
    "# Compliance: soc2-audit-scope\n# Region: ap-southeast-1\n",
    "# Ingress: internal-mesh-only\n# Canary-weight: 10pct\n",
    "# Owner-group: data-platform\n# Backup-window: 02:00-UTC\n",
    "# Telemetry: otel-grpc-collector\n# Log-level: info\n",
    "# Artifact-store: ghcr-mirror\n# Build-kit: enabled\n",
]

DOCKER_CONTEXT_SNIPPETS = [
    "LABEL org.opencontainers.image.vendor=\"internal-platform\"\nLABEL maintainer=\"ops-release\"\n",
    "ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1\n",
    "HEALTHCHECK --interval=30s --timeout=5s CMD curl -f http://localhost:8080/health || exit 1\n",
    "EXPOSE 8080\nSTOPSIGNAL SIGTERM\n",
    "ENV TZ=UTC LANG=C.UTF-8\n",
    "LABEL build.tier=\"production-candidate\"\n",
    "ARG BUILD_COMMIT=unknown\nLABEL vcs.ref=$BUILD_COMMIT\n",
    "ENV LOG_FORMAT=json METRICS_ENABLED=true\n",
]

HCL_CONTEXT_SNIPPETS = [
    "# Terraform module: network-baseline\n# Managed via Atlantis PR workflow\n",
    "# Cloud region: eu-central-1\n# Workspace: shared-services\n",
    "# Cost allocation tag: eng-security\n# State backend: s3-encrypted\n",
    "# Drift detection schedule: hourly\n# Owner: cloud-foundation\n",
    "# Policy check: opa-conftest-v0.54\n# Tier: restricted-vpc\n",
    "# Compliance: iso27001-controls\n# Maintainer: sre-oncall\n",
]

INI_CONTEXT_SNIPPETS = [
    "# Local runtime profile: developer-workstation\n# Reload on SIGHUP\n",
    "# Config schema revision: 2026.11\n# Encoding: UTF-8\n",
    "# Target cluster: sandbox-west\n# Timeout budget: 4500ms\n",
    "# Telemetry sampling rate: 0.25\n# Feature flags: default\n",
]

SQL_CONTEXT_SNIPPETS = [
    "-- Migration batch: schema_v4\nSET lock_timeout = '5s';\n",
    "-- Reporting query optimization\nSET statement_timeout = '15s';\n",
    "-- Tenant isolation check\nCOMMENT ON SCHEMA public IS 'Application data schema';\n",
    "-- Index maintenance window\nSET application_name = 'migration_runner';\n",
    "-- Audit snapshot setup\nSELECT current_database(), current_user;\n",
    "-- Partition pruning enabled\nSET search_path TO public;\n",
    "-- Read replica routing\nSET default_transaction_read_only = on;\n",
    "-- Schema version tracking\nSET client_min_messages = warning;\n",
]

GO_CONTEXT_SNIPPETS = [
    "func clampInt(v, lo, hi int) int {\n\tif v < lo { return lo }\n\tif v > hi { return hi }\n\treturn v\n}\n",
    "type PageMeta struct {\n\tTotal int `json:\"total\"`\n\tLimit int `json:\"limit\"`\n}\n",
    "func isBlank(s string) bool {\n\treturn len(s) == 0\n}\n",
    "func minInt(a, b int) int {\n\tif a < b { return a }\n\treturn b\n}\n",
    "type RetryCfg struct {\n\tAttempts int\n\tDelayMs  int\n}\n",
    "func trimPrefixSafe(s, p string) string {\n\tif len(s) >= len(p) && s[:len(p)] == p { return s[len(p):] }\n\treturn s\n}\n",
]


def maybe_wrap_context(rng: random.Random, lang: str, core_text: str, prob: float = 0.85) -> str:
    """Optionally prepend or append realistic surrounding context to vary length and tokens."""
    if rng.random() > prob:
        return core_text
    if lang == "python":
        ctx = rng.choice(PYTHON_CONTEXT_SNIPPETS)
        return f"{ctx}\n{core_text}" if rng.random() < 0.6 else f"{core_text}\n\n{ctx}"
    if lang in ("typescript", "javascript"):
        ctx = rng.choice(TS_CONTEXT_SNIPPETS)
        return f"{ctx}\n{core_text}" if rng.random() < 0.6 else f"{core_text}\n\n{ctx}"
    if lang == "bash":
        ctx = rng.choice(BASH_CONTEXT_SNIPPETS)
        if core_text.startswith("#!/"):
            head, _, tail = core_text.partition("\n")
            return f"{head}\n{ctx}\n{tail}"
        return f"{ctx}\n{core_text}"
    if lang == "markdown":
        ctx = rng.choice(MARKDOWN_CONTEXT_SNIPPETS)
        return f"{core_text}\n\n{ctx}" if rng.random() < 0.5 else f"{ctx}\n{core_text}"
    if lang == "yaml":
        ctx = rng.choice(YAML_COMMENT_CONTEXTS)
        return f"{ctx}{core_text}"
    if lang == "sql":
        ctx = rng.choice(SQL_CONTEXT_SNIPPETS)
        return f"{ctx}\n{core_text}"
    if lang == "dockerfile":
        ctx = rng.choice(DOCKER_CONTEXT_SNIPPETS)
        return f"{core_text.rstrip()}\n{ctx}"
    if lang == "hcl":
        ctx = rng.choice(HCL_CONTEXT_SNIPPETS)
        return f"{ctx}{core_text}"
    if lang == "ini":
        ctx = rng.choice(INI_CONTEXT_SNIPPETS)
        return f"{ctx}{core_text}"
    if lang == "go":
        ctx = rng.choice(GO_CONTEXT_SNIPPETS)
        return f"{core_text.rstrip()}\n\n{ctx}"
    return core_text
