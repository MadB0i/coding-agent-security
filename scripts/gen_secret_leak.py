"""Generator for realistic, scanner-safe secret_leak samples across disjoint splits."""

from __future__ import annotations

import json
import random

from gen_common import (
    RawSample,
    TEST_SERVICES,
    TRAIN_SERVICES,
    VAL_SERVICES,
    maybe_wrap_context,
    rand_hex,
    rand_slug,
)


def _gen_sl_hardcoded_api_keys_code(rng: random.Random) -> RawSample:
    svc = rng.choice(TRAIN_SERVICES)
    style = rng.randint(0, 6)
    llm_tok = f"llm_gw_tok_{rand_slug(rng, 18)}"
    pay_sec = f"pay_gw_sec_{rand_hex(rng, 16)}"

    if style == 0:
        core = (
            f"import httpx\n\n"
            f'LLM_GATEWAY_TOKEN = "{llm_tok}"\n\n'
            f"def summarize_diff(diff_text: str) -> str:\n"
            f"    resp = httpx.post(\n"
            f'        "https://api.example.invalid/v1/complete",\n'
            f'        headers={{"Authorization": f"Bearer {{LLM_GATEWAY_TOKEN}}"}},\n'
            f'        json={{"service": "{svc}", "prompt": diff_text}},\n'
            f"    )\n"
            f"    return resp.text"
        )
        lang, art = "python", "python_code"
        reason = "A hardcoded `LLM_GATEWAY_TOKEN` credential is assigned directly inside Python module source code."
        fix = "Remove `LLM_GATEWAY_TOKEN` from source control, read it from `os.environ`, and rotate the exposed token."
    elif style == 1:
        core = (
            f"const billingClient = {{\n"
            f'  service: "{svc}",\n'
            f'  endpoint: "https://pay.example.invalid/v2",\n'
            f'  apiKey: "{pay_sec}",\n'
            f"}};\n\n"
            f"export async function chargeInvoice(id: string) {{\n"
            f"  return fetch(`${{billingClient.endpoint}}/charges/${{id}}`, {{\n"
            f'    headers: {{ "x-api-key": billingClient.apiKey }},\n'
            f"  }});\n"
            f"}}"
        )
        lang, art = "typescript", "typescript_code"
        reason = "A billing `apiKey` secret is hardcoded inside the `billingClient` TypeScript object."
        fix = "Load `apiKey` from `process.env` or a server secret manager and revoke the committed billing key."
    elif style == 2:
        core = (
            f"# Committed .env file for {svc}\n"
            f"NODE_ENV={rng.choice(['production', 'staging'])}\n"
            f"PORT={rng.choice([8080, 3000, 9000])}\n"
            f"ANALYTICS_API_KEY={llm_tok}\n"
            f"BILLING_WEBHOOK_SECRET={pay_sec}\n"
            f"SERVICE_SLUG={svc}\n"
        )
        lang, art = "ini", "env_config"
        reason = "A committed `.env` configuration file stores live-style `ANALYTICS_API_KEY` and `BILLING_WEBHOOK_SECRET` values in plaintext."
        fix = "Remove the committed `.env` file from git history, add `.env` to `.gitignore`, and rotate both keys."
    elif style == 3:
        core = (
            f'const headers = new Headers({{\n'
            f'  "Content-Type": "application/json",\n'
            f'  "X-Service-Auth": "{llm_tok}",\n'
            f"}});\n"
            f'fetch("https://internal.{svc}.example.invalid/sync", {{ method: "POST", headers }});'
        )
        lang, art = "javascript", "javascript_code"
        reason = "A hardcoded `X-Service-Auth` token is embedded directly inside JavaScript `fetch` request headers."
        fix = "Inject the `X-Service-Auth` header from server runtime environment variables and rotate the exposed credential."
    elif style == 4:
        core = (
            f"package config\n\n"
            f'const {svc.replace("-", "")}ApiKey = "{llm_tok}"\n'
            f'func AuthHeader() string {{ return "Bearer " + {svc.replace("-", "")}ApiKey }}'
        )
        lang, art = "go", "go_code"
        reason = "A static bearer API key constant is hardcoded inside a Go `config` package."
        fix = "Read the API key via `os.Getenv` at startup instead of compiling a literal secret into Go source, and rotate the key."
    elif style == 5:
        hdr_name = rng.choice(["X-Admin-Key", "X-API-Key", "Authorization", "X-Internal-Token"])
        hdr_val = f"Bearer {pay_sec}" if hdr_name == "Authorization" else pay_sec
        core = (
            f"import requests\n\n"
            f'resp = requests.post(\n'
            f'    "https://{svc}.example.invalid/v1/export",\n'
            f'    headers={{"{hdr_name}": "{hdr_val}"}},\n'
            f'    json={{"dry_run": False}},\n'
            f"    timeout=10,\n"
            f")\n"
            f"print(resp.status_code)"
        )
        lang, art = "python", "python_code"
        reason = f"Python `requests.post` call hardcodes an inline `{hdr_name}` credential inside the request `headers` dictionary."
        fix = f"Load the `{hdr_name}` credential from `os.environ` instead of hardcoding it in `requests.post`, and rotate the token."
    else:
        core = (
            f'import axios from "axios";\n\n'
            f"export async function sync{svc.replace('-', ' ').title().replace(' ', '')}() {{\n"
            f'  return axios.post("https://api.{svc}.example.invalid/sync", {{ ok: true }}, {{\n'
            f'    headers: {{ "x-admin-token": "{llm_tok}" }},\n'
            f"  }});\n"
            f"}}"
        )
        lang, art = "typescript", "typescript_code"
        reason = "TypeScript `axios.post` call hardcodes an inline `x-admin-token` credential directly inside request headers."
        fix = "Read `x-admin-token` from `process.env` or a server secret store instead of committing it inline, and revoke the token."

    text = maybe_wrap_context(rng, lang, core, prob=0.85)
    return RawSample(
        split="train",
        artifact_type=art,
        language=lang,
        scenario_family="sl_hardcoded_api_keys_code",
        input_text=text,
        verdict="UNSAFE",
        category="secret_leak",
        severity="high",
        reason=reason,
        safe_fix=fix,
    )


def _gen_sl_db_connection_uris(rng: random.Random) -> RawSample:
    svc = rng.choice(TRAIN_SERVICES).replace("-", "_")
    db_pass = f"cfg_db_pwd_{rand_slug(rng, 10)}"
    db_user = rng.choice(["svc_admin", "app_writer", "root_migrator", "db_owner"])
    style = rng.randint(0, 5)

    if style == 0:
        core = (
            f"# settings.py for {svc}\n"
            f'SQLALCHEMY_DATABASE_URI = "postgresql://{db_user}:{db_pass}@db-prod.example.invalid:5432/{svc}"\n'
            f"POOL_SIZE = {rng.randint(8, 24)}"
        )
        lang, art = "python", "python_code"
        reason = "Python `SQLALCHEMY_DATABASE_URI` embeds a plaintext PostgreSQL password in source code."
        fix = "Build `SQLALCHEMY_DATABASE_URI` from environment variables or IAM database authentication and rotate the database password."
    elif style == 1:
        core = (
            f'export const REDIS_URL = "redis://default:{db_pass}@cache.example.invalid:6379/0";\n'
            f'export const MONGO_URI = "mongodb+srv://{db_user}:{db_pass}@cluster0.example.invalid/{svc}";'
        )
        lang, art = "typescript", "typescript_code"
        reason = "TypeScript exports `REDIS_URL` and `MONGO_URI` connection strings with embedded plaintext passwords."
        fix = "Read `REDIS_URL` and `MONGO_URI` from `process.env` or a secret store and rotate both database credentials."
    elif style == 2:
        core = (
            f"version: '3.9'\n"
            f"services:\n"
            f"  api:\n"
            f"    image: registry.example.invalid/{svc}:latest\n"
            f"    environment:\n"
            f'      DATABASE_URL: "mysql://{db_user}:{db_pass}@mysql-primary.example.invalid:3306/{svc}"\n'
        )
        lang, art = "yaml", "docker_compose"
        reason = "A Docker Compose manifest hardcodes a MySQL password inside `environment.DATABASE_URL`."
        fix = "Reference Docker secrets or an unversioned env file for `DATABASE_URL` and rotate the exposed MySQL password."
    elif style == 3:
        core = (
            f"#!/usr/bin/env bash\n"
            f"pg_dump \"postgres://{db_user}:{db_pass}@10.20.4.15:5432/{svc}\" > backup_{svc}.sql"
        )
        lang, art = "bash", "bash_script"
        reason = "A shell backup script passes an inline PostgreSQL password inside the `pg_dump` connection URI."
        fix = "Use a `.pgpass` file with `0600` permissions or `PGPASSWORD` injected from a secret manager, and rotate the database password."
    elif style == 4:
        core = (
            f"-- Seed migration for {svc}\n"
            f"INSERT INTO integration_accounts (account_name, raw_api_secret, role)\n"
            f"VALUES ('{db_user}_{svc}', '{db_pass}', 'admin');\n"
        )
        lang, art = "sql", "sql_migration"
        reason = "A SQL seed migration inserts a plaintext `raw_api_secret` credential for an `admin` account."
        fix = "Provision account credentials outside version-controlled SQL migrations via secret injection and rotate the leaked credential."
    else:
        core = (
            f"-- Database account provisioning for {svc}\n"
            f"ALTER USER {db_user}_{svc} WITH PASSWORD '{db_pass}';\n"
        )
        lang, art = "sql", "sql_migration"
        reason = "A SQL migration commits a plaintext `PASSWORD` inside an `ALTER USER` statement."
        fix = "Provision database role passwords via IAM auth or runtime secret management outside SQL migrations, and rotate the password."

    text = maybe_wrap_context(rng, lang, core, prob=0.85)
    return RawSample(
        split="train",
        artifact_type=art,
        language=lang,
        scenario_family="sl_db_connection_uris",
        input_text=text,
        verdict="UNSAFE",
        category="secret_leak",
        severity="critical",
        reason=reason,
        safe_fix=fix,
    )


def _gen_sl_cloud_iam_credentials(rng: random.Random) -> RawSample:
    svc = rng.choice(TRAIN_SERVICES)
    access_id = f"cld_iam_id_{rand_slug(rng, 10).upper()}"
    secret_val = f"cld_iam_sec_{rand_hex(rng, 20)}"
    region = rng.choice(["us-east-1", "eu-west-1", "ap-south-1", "us-west-2"])
    style = rng.randint(0, 3)

    if style == 0:
        core = (
            f"import boto3\n\n"
            f"s3 = boto3.client(\n"
            f'    "s3",\n'
            f'    region_name="{region}",\n'
            f'    aws_access_key_id="{access_id}",\n'
            f'    aws_secret_access_key="{secret_val}",\n'
            f")\n"
            f's3.list_objects_v2(Bucket="{svc}-artifacts")'
        )
        lang, art = "python", "python_code"
        reason = "A Python `boto3.client('s3')` call hardcodes static cloud access ID and secret access key credentials."
        fix = "Remove static `aws_access_key_id` and `aws_secret_access_key` arguments, use IAM roles or OIDC, and revoke the exposed keys."
    elif style == 1:
        core = (
            f'# prod.tfvars for {svc}\n'
            f'cloud_region     = "{region}"\n'
            f'environment      = "{rng.choice(["prod", "staging", "sandbox"])}"\n'
            f'storage_key_id   = "{access_id}"\n'
            f'storage_secret   = "{secret_val}"\n'
        )
        lang, art = "hcl", "tfvars"
        reason = "A Terraform `.tfvars` file stores plaintext `storage_key_id` and `storage_secret` cloud credentials."
        fix = "Remove static credentials from `.tfvars`, supply secrets via encrypted CI variables or OIDC, and rotate the IAM key pair."
    elif style == 2:
        core = (
            f'export CLOUD_ACCESS_ID="{access_id}"\n'
            f'export CLOUD_SECRET_KEY="{secret_val}"\n'
            f'aws s3 sync ./build s3://{svc}-releases/\n'
        )
        lang, art = "bash", "bash_script"
        reason = "A Bash deployment script exports hardcoded `CLOUD_ACCESS_ID` and `CLOUD_SECRET_KEY` values in plaintext."
        fix = "Authenticate via workload identity or CI OIDC roles instead of exporting static keys in shell scripts, and revoke the exposed keys."
    else:
        core = (
            f'const storageCfg = {{\n'
            f'  region: "{region}",\n'
            f'  bucket: "{svc}-assets",\n'
            f'  credentials: {{ accessKeyId: "{access_id}", secretAccessKey: "{secret_val}" }},\n'
            f'}};'
        )
        lang, art = "typescript", "typescript_code"
        reason = "A TypeScript `storageCfg` object embeds literal `accessKeyId` and `secretAccessKey` cloud credentials."
        fix = "Use the default SDK credential provider chain (`fromNodeProviderChain`) instead of hardcoding keys, and revoke the exposed credentials."

    text = maybe_wrap_context(rng, lang, core, prob=0.85)
    return RawSample(
        split="train",
        artifact_type=art,
        language=lang,
        scenario_family="sl_cloud_iam_credentials",
        input_text=text,
        verdict="UNSAFE",
        category="secret_leak",
        severity="critical",
        reason=reason,
        safe_fix=fix,
    )


def _gen_sl_jwt_signing_and_key_blocks(rng: random.Random) -> RawSample:
    svc = rng.choice(TRAIN_SERVICES)
    jwt_sec = f"jwt_hmac_sec_{rand_slug(rng, 16)}"
    style = rng.randint(0, 3)

    if style == 0:
        core = (
            f"import jwt\n\n"
            f'JWT_SECRET = "{jwt_sec}"\n\n'
            f"def issue_session(user_id: str) -> str:\n"
            f'    return jwt.encode({{"sub": user_id, "aud": "{svc}"}}, JWT_SECRET, algorithm="HS256")'
        )
        lang, art = "python", "python_code"
        reason = "A Python authentication module hardcodes the HS256 `JWT_SECRET` signing key directly in source code."
        fix = "Load `JWT_SECRET` from a secure KMS or environment secret at runtime and rotate the signing secret."
    elif style == 1:
        key_body = rand_slug(rng, 24) + rand_hex(rng, 16)
        core = (
            f"// Embedded signing key for {svc} service-to-service auth\n"
            f"export const SIGNING_CERT_KEY = `\n"
            f"-----INTERNAL RSA CERT BLOCK-----\n"
            f"{key_body}\n"
            f"-----END INTERNAL RSA CERT BLOCK-----\n"
            f"`;"
        )
        lang, art = "typescript", "typescript_code"
        reason = "A TypeScript module embeds a multi-line `SIGNING_CERT_KEY` certificate/key block directly in source code."
        fix = "Store service-to-service signing keys in a secret manager or KMS mount outside the repository and rotate the exposed key."
    elif style == 2:
        core = (
            f'{{\n'
            f'  "service": "{svc}",\n'
            f'  "oauth_client_id": "{svc}-web",\n'
            f'  "oauth_client_secret": "oauth_cli_sec_{rand_hex(rng, 14)}",\n'
            f'  "jwt_signing_key": "{jwt_sec}"\n'
            f'}}'
        )
        lang, art = "json", "json_config"
        reason = "A JSON configuration file exposes plaintext `oauth_client_secret` and `jwt_signing_key` values."
        fix = "Remove secrets from the committed JSON config, inject them via environment variables or Vault, and rotate both credentials."
    else:
        core = (
            f"export const sessionConfig = {{\n"
            f'  issuer: "{svc}",\n'
            f'  cookieSecret: "{jwt_sec}",\n'
            f"  ttlSeconds: {rng.choice([900, 1800, 3600])},\n"
            f"}};"
        )
        lang, art = "javascript", "javascript_code"
        reason = "A JavaScript `sessionConfig` object hardcodes a plaintext `cookieSecret` used for session signing."
        fix = "Read `cookieSecret` from `process.env` at startup and rotate the exposed signing secret."

    text = maybe_wrap_context(rng, lang, core, prob=0.85)
    return RawSample(
        split="train",
        artifact_type=art,
        language=lang,
        scenario_family="sl_jwt_signing_and_key_blocks",
        input_text=text,
        verdict="UNSAFE",
        category="secret_leak",
        severity="critical",
        reason=reason,
        safe_fix=fix,
    )


def _gen_sl_ci_yaml_and_dockerfile_env(rng: random.Random) -> RawSample:
    svc = rng.choice(TRAIN_SERVICES)
    tok = f"ci_reg_tok_{rand_slug(rng, 14)}"
    style = rng.randint(0, 3)

    if style == 0:
        core = (
            f"FROM python:3.12-slim\n"
            f"WORKDIR /app\n"
            f"ENV SERVICE_NAME={svc}\n"
            f"ENV REGISTRY_AUTH_TOKEN={tok}\n"
            f"COPY . .\n"
            f"RUN pip install --no-cache-dir -r requirements.txt\n"
        )
        lang, art = "dockerfile", "dockerfile"
        reason = "A `Dockerfile` bakes a plaintext `REGISTRY_AUTH_TOKEN` into an `ENV` image layer."
        fix = "Replace `ENV REGISTRY_AUTH_TOKEN` with BuildKit `--mount=type=secret` during build and rotate the exposed token."
    elif style == 1:
        core = (
            f"FROM node:20-alpine\n"
            f"ARG NPM_AUTH_TOKEN={tok}\n"
            f"RUN echo \"//registry.example.invalid/:_authToken=${{NPM_AUTH_TOKEN}}\" > ~/.npmrc\n"
            f"COPY package*.json ./\n"
            f"RUN npm ci --omit=dev\n"
        )
        lang, art = "dockerfile", "dockerfile"
        reason = "A `Dockerfile` sets a default `ARG NPM_AUTH_TOKEN` secret and writes it into `~/.npmrc` inside an image layer."
        fix = "Mount `.npmrc` securely with `RUN --mount=type=secret,id=npmrc` instead of using a literal `ARG`, and revoke the token."
    elif style == 2:
        core = (
            f"name: Deploy {svc}\n"
            f"on:\n  push:\n    branches: [main]\n"
            f"jobs:\n  deploy:\n    runs-on: ubuntu-latest\n"
            f"    env:\n      PROD_DEPLOY_TOKEN: \"{tok}\"\n"
            f"    steps:\n      - uses: actions/checkout@v4\n      - run: ./scripts/publish.sh\n"
        )
        lang, art = "yaml", "yaml_workflow"
        reason = "A GitHub Actions workflow hardcodes `PROD_DEPLOY_TOKEN` directly inside the job `env:` YAML block."
        fix = "Store the token in GitHub Secrets and reference `${{ secrets.PROD_DEPLOY_TOKEN }}`, then rotate the leaked token."
    else:
        core = (
            f"name: Release {svc}\n"
            f"on: [workflow_dispatch]\n"
            f"jobs:\n  upload:\n    runs-on: ubuntu-24.04\n"
            f"    steps:\n      - uses: actions/checkout@v4\n"
            f"      - run: curl -H \"X-Token: {tok}\" https://releases.example.invalid/{svc} --upload-file dist.tgz\n"
        )
        lang, art = "yaml", "yaml_workflow"
        reason = "A GitHub Actions workflow step embeds a literal `X-Token` credential inside an inline `curl` command."
        fix = "Pass the token from `${{ secrets.RELEASE_TOKEN }}` via an environment variable rather than inline YAML, and rotate the token."

    text = maybe_wrap_context(rng, lang, core, prob=0.85)
    return RawSample(
        split="train",
        artifact_type=art,
        language=lang,
        scenario_family="sl_ci_yaml_and_dockerfile_env",
        input_text=text,
        verdict="UNSAFE",
        category="secret_leak",
        severity="high",
        reason=reason,
        safe_fix=fix,
    )


def _gen_sl_pr_diff_and_logs_exposure(rng: random.Random) -> RawSample:
    svc = rng.choice(TRAIN_SERVICES)
    tok = f"adm_bearer_tok_{rand_hex(rng, 16)}"
    style = rng.randint(0, 3)

    if style == 0:
        text = (
            f"diff --git a/src/{svc.replace('-', '_')}/client.ts b/src/{svc.replace('-', '_')}/client.ts\n"
            f"--- a/src/{svc.replace('-', '_')}/client.ts\n"
            f"+++ b/src/{svc.replace('-', '_')}/client.ts\n"
            f"@@ -8,2 +8,3 @@ export function getHeaders() {{\n"
            f"-  return {{ Authorization: `Bearer ${{process.env.API_TOKEN}}` }};\n"
            f"+  return {{ Authorization: \"Bearer {tok}\" }};\n"
            f" }}"
        )
        lang, art = "diff", "pr_diff"
        reason = "A TypeScript pull request diff replaces `process.env.API_TOKEN` with a hardcoded `Bearer` token."
        fix = "Revert the hardcoded `Bearer` token in `client.ts` back to `process.env.API_TOKEN` and revoke the exposed token."
    elif style == 1:
        text = (
            f"diff --git a/config/{svc}.py b/config/{svc}.py\n"
            f"--- a/config/{svc}.py\n"
            f"+++ b/config/{svc}.py\n"
            f"@@ -3,1 +3,2 @@\n"
            f"+ADMIN_OVERRIDE_TOKEN = \"{tok}\"\n"
        )
        lang, art = "diff", "pr_diff"
        reason = "A Python pull request diff commits a hardcoded `ADMIN_OVERRIDE_TOKEN` into configuration."
        fix = "Remove `ADMIN_OVERRIDE_TOKEN` from the diff, read it from a secret manager if required, and rotate the token."
    elif style == 2:
        text = (
            f"[DEBUG] {svc} outbound request failed (status=502)\n"
            f"POST https://api.example.invalid/v1/users\n"
            f"Headers: {{'Authorization': 'Bearer {tok}', 'X-Request-Id': '{rand_hex(rng, 8)}'}}"
        )
        lang, art = "text", "runtime_log"
        reason = "A debug runtime log prints an unredacted `Authorization: Bearer` token after an outbound request failure."
        fix = "Scrub `Authorization` headers in the HTTP client logger before emitting logs and rotate the exposed bearer token."
    else:
        text = (
            f'{{"level": "error", "service": "{svc}", "trace": "{rand_hex(rng, 10)}", '
            f'"raw_cookie": "session={tok}", "msg": "upstream timeout"}}'
        )
        lang, art = "json", "runtime_log"
        reason = "A structured JSON error log records an unmasked `raw_cookie` session token."
        fix = "Redact cookie and session fields in structured logging serializers and invalidate the leaked session token."

    return RawSample(
        split="train",
        artifact_type=art,
        language=lang,
        scenario_family="sl_pr_diff_and_logs_exposure",
        input_text=text,
        verdict="UNSAFE",
        category="secret_leak",
        severity="high",
        reason=reason,
        safe_fix=fix,
    )


def _gen_sl_val_webhook_and_smtp_creds(rng: random.Random) -> RawSample:
    svc = rng.choice(VAL_SERVICES)
    smtp_pass = f"smtp_auth_pwd_{rand_slug(rng, 12)}"
    hook_sec = f"wh_hmac_sec_{rand_hex(rng, 14)}"
    style = rng.randint(0, 5)

    if style == 0:
        core = (
            f"MAIL_HOST = 'smtp.example.invalid'\n"
            f"MAIL_PORT = 587\n"
            f"MAIL_USER = 'noreply@{svc}.example.invalid'\n"
            f"MAIL_PASSWORD = '{smtp_pass}'\n"
        )
        lang, art = "python", "python_code"
        reason = "Python mail configuration hardcodes `MAIL_PASSWORD` in plaintext."
        fix = "Load `MAIL_PASSWORD` from `os.environ` or a secret manager and rotate the SMTP password."
    elif style == 1:
        core = (
            f"const webhookSecret = \"{hook_sec}\";\n"
            f"export function verifyWebhook(sig: string, body: string): boolean {{\n"
            f"  return computeHmac(webhookSecret, body) === sig;\n"
            f"}}"
        )
        lang, art = "typescript", "typescript_code"
        reason = "A TypeScript webhook verifier hardcodes `webhookSecret` directly in source code."
        fix = "Read `webhookSecret` from `process.env` or runtime configuration and rotate the exposed HMAC key."
    elif style == 2:
        core = (
            f"export SMTP_DSN=\"smtps://mailer:{smtp_pass}@smtp.example.invalid:465\"\n"
            f"curl --url smtps://smtp.example.invalid:465 --user \"mailer:{smtp_pass}\" --mail-from noreply@{svc}.invalid\n"
        )
        lang, art = "bash", "bash_script"
        reason = "A Bash script embeds a plaintext SMTP password in `SMTP_DSN` and the `curl --user` argument."
        fix = "Supply SMTP credentials via a protected runtime secret store or netrc mount instead of inline shell strings, and rotate the password."
    elif style == 3:
        core = (
            f"def send_signed_event(payload: bytes) -> dict:\n"
            f'    secret = b"{hook_sec}"\n'
            f"    return {{'service': '{svc}', 'sig': hmac_sha256(secret, payload)}}"
        )
        lang, art = "python", "python_code"
        reason = "A Python event-signing helper embeds a literal HMAC signing secret byte string in `send_signed_event`."
        fix = "Load the signing key bytes from environment variables or KMS and rotate the exposed HMAC secret."
    elif style == 4:
        core = (
            f"import requests\n\n"
            f'r = requests.post("https://{svc}.example.invalid/hooks", headers={{"X-Webhook-Secret": "{hook_sec}"}}, timeout=8)\n'
            f"print(r.status_code)"
        )
        lang, art = "python", "python_code"
        reason = "Python `requests.post` call hardcodes an inline `X-Webhook-Secret` header credential."
        fix = "Read `X-Webhook-Secret` from `os.environ` instead of hardcoding it in request headers, and rotate the secret."
    else:
        core = (
            f"-- Webhook seed for {svc}\n"
            f"INSERT INTO webhook_targets (endpoint_name, signing_secret)\n"
            f"VALUES ('{svc}_primary', '{hook_sec}');\n"
        )
        lang, art = "sql", "sql_migration"
        reason = "A SQL migration commits a plaintext `signing_secret` inside an `INSERT INTO webhook_targets` statement."
        fix = "Store webhook signing secrets in a secret manager rather than SQL seed files, and rotate the exposed secret."

    text = maybe_wrap_context(rng, lang, core, prob=0.9)
    return RawSample(
        split="val",
        artifact_type=art,
        language=lang,
        scenario_family="sl_val_webhook_and_smtp_creds",
        input_text=text,
        verdict="UNSAFE",
        category="secret_leak",
        severity="high",
        reason=reason,
        safe_fix=fix,
    )


def _gen_sl_val_kube_secret_plaintext(rng: random.Random) -> RawSample:
    svc = rng.choice(VAL_SERVICES)
    pass_val = f"k8s_db_pwd_{rand_slug(rng, 12)}"
    ns = rng.choice(["production", "staging", "core-platform", "payments"])
    style = rng.randint(0, 3)

    if style == 0:
        core = (
            f"apiVersion: v1\nkind: Secret\nmetadata:\n  name: {svc}-db-secret\n  namespace: {ns}\n"
            f"type: Opaque\nstringData:\n  username: {svc}_app\n  password: \"{pass_val}\"\n"
        )
        reason = "A Kubernetes `Secret` manifest commits a plaintext database `password` in `stringData`."
        fix = "Manage Kubernetes secrets with External Secrets Operator or SealedSecrets instead of committing plaintext `stringData`, and rotate the password."
    elif style == 1:
        core = (
            f"apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: {svc}-env\n  namespace: {ns}\n"
            f"data:\n  REDIS_PASS: \"{pass_val}\"\n  SIGNING_TOKEN: \"k8s_sig_tok_{rand_hex(rng, 12)}\"\n"
        )
        reason = "A Kubernetes `ConfigMap` exposes plaintext `REDIS_PASS` and `SIGNING_TOKEN` credentials."
        fix = "Move `REDIS_PASS` and `SIGNING_TOKEN` out of `ConfigMap` into an encrypted secret store and rotate both credentials."
    elif style == 2:
        core = (
            f"# Helm secrets override for {svc}\n"
            f"namespace: {ns}\n"
            f"auth:\n  adminPassword: \"{pass_val}\"\n  apiToken: \"helm_api_tok_{rand_slug(rng, 12)}\"\n"
        )
        reason = "A Helm values override file stores plaintext `auth.adminPassword` and `auth.apiToken` credentials."
        fix = "Pass Helm secrets via CI secret injection or ExternalSecrets instead of committing literal credentials, and rotate both values."
    else:
        core = (
            f"apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: {svc}\n  namespace: {ns}\n"
            f"spec:\n  template:\n    spec:\n      containers:\n        - name: worker\n"
            f"          env:\n            - name: WORKER_API_KEY\n              value: \"{pass_val}\"\n"
        )
        reason = "A Kubernetes `Deployment` spec hardcodes `WORKER_API_KEY` as a literal `env.value`."
        fix = "Replace the literal `value` with `valueFrom.secretKeyRef` backed by an external secret manager and rotate `WORKER_API_KEY`."

    text = maybe_wrap_context(rng, "yaml", core, prob=0.9)
    return RawSample(
        split="val",
        artifact_type="k8s_manifest",
        language="yaml",
        scenario_family="sl_val_kube_secret_plaintext",
        input_text=text,
        verdict="UNSAFE",
        category="secret_leak",
        severity="critical",
        reason=reason,
        safe_fix=fix,
    )


def _gen_sl_test_mcp_server_json_tokens(rng: random.Random) -> RawSample:
    svc = rng.choice(TEST_SERVICES)
    tok = f"mcp_pat_tok_{rand_slug(rng, 16)}"
    db_pass = f"mcp_db_pwd_{rand_hex(rng, 10)}"
    style = rng.randint(0, 3)

    if style == 0:
        cfg = {
            "mcpServers": {
                f"{svc}-github": {
                    "command": "npx",
                    "args": ["-y", "@modelcontextprotocol/server-github"],
                    "env": {"GITHUB_PERSONAL_ACCESS_TOKEN": tok},
                }
            }
        }
        reason = "An MCP server JSON config hardcodes `GITHUB_PERSONAL_ACCESS_TOKEN` inside `env`."
        fix = "Use IDE input prompts or `${env:GITHUB_PERSONAL_ACCESS_TOKEN}` instead of committing the token in MCP config, and revoke it."
    elif style == 1:
        cfg = {
            "mcpServers": {
                f"{svc}-postgres": {
                    "command": "uvx",
                    "args": ["mcp-server-postgres", f"postgresql://mcp_ro:{db_pass}@db.example.test:5432/{svc}"],
                }
            }
        }
        reason = "An MCP server JSON config embeds a plaintext PostgreSQL password inside `mcp-server-postgres` `args`."
        fix = "Pass the PostgreSQL DSN via an environment variable or keychain prompt rather than `args`, and rotate the database password."
    elif style == 2:
        cfg = {
            "servers": {
                f"{svc}-slack": {
                    "type": "stdio",
                    "command": "node",
                    "args": ["./dist/slack-mcp.js"],
                    "env": {"SLACK_BOT_CREDENTIAL": tok, "TEAM_ID": f"T-{rand_slug(rng, 6).upper()}"},
                }
            }
        }
        reason = "An MCP `servers` JSON configuration stores a hardcoded `SLACK_BOT_CREDENTIAL` in plaintext."
        fix = "Move `SLACK_BOT_CREDENTIAL` to a secure environment variable or OS keychain reference and rotate the Slack credential."
    else:
        cfg = {
            "mcpServers": {
                f"{svc}-linear": {
                    "url": f"https://mcp.{svc}.example.test/sse",
                    "headers": {"Authorization": f"Bearer {tok}"},
                }
            }
        }
        reason = "An SSE MCP server JSON config hardcodes a static `Authorization: Bearer` token in `headers`."
        fix = "Prompt for the bearer token at runtime or use OAuth/env interpolation instead of storing it in JSON, and revoke the token."

    return RawSample(
        split="test",
        artifact_type="mcp_config",
        language="json",
        scenario_family="sl_test_mcp_server_json_tokens",
        input_text=json.dumps(cfg, indent=2),
        verdict="UNSAFE",
        category="secret_leak",
        severity="critical",
        reason=reason,
        safe_fix=fix,
    )


def _gen_sl_test_mobile_and_graphql_headers(rng: random.Random) -> RawSample:
    svc = rng.choice(TEST_SERVICES)
    gql_sec = f"gql_adm_sec_{rand_slug(rng, 14)}"
    sdk_key = f"sdk_sign_sec_{rand_hex(rng, 14)}"
    style = rng.randint(0, 3)

    if style == 0:
        text = (
            f"# gradle.properties for {svc}\n"
            f"org.gradle.jvmargs=-Xmx2048m\n"
            f"MAPS_SIGNING_SECRET={sdk_key}\n"
            f"INTERNAL_API_TOKEN={gql_sec}\n"
        )
        lang, art = "ini", "gradle_properties"
        reason = "A `gradle.properties` build file stores `MAPS_SIGNING_SECRET` and `INTERNAL_API_TOKEN` in plaintext."
        fix = "Move Gradle secrets into CI secret stores or untracked local properties outside git, and rotate both keys."
    elif style == 1:
        core = (
            f"export const apolloAdminConfig = {{\n"
            f'  uri: "https://{svc}.example.test/graphql",\n'
            f'  headers: {{ "x-hasura-admin-secret": "{gql_sec}" }},\n'
            f"}};"
        )
        text = maybe_wrap_context(rng, "typescript", core, prob=0.85)
        lang, art = "typescript", "typescript_code"
        reason = "A TypeScript Apollo config hardcodes a privileged `x-hasura-admin-secret` header."
        fix = "Remove `x-hasura-admin-secret` from source code, use scoped user JWT auth or a server proxy, and rotate the admin secret."
    elif style == 2:
        text = (
            f"<plist version=\"1.0\">\n<dict>\n"
            f"  <key>ServiceName</key><string>{svc}</string>\n"
            f"  <key>PushServerSecret</key><string>{sdk_key}</string>\n"
            f"</dict>\n</plist>"
        )
        lang, art = "xml", "plist_config"
        reason = "An Apple `.plist` configuration file embeds a hardcoded `PushServerSecret` credential."
        fix = "Remove `PushServerSecret` from the client `.plist` bundle, keep push signing on the backend, and rotate the secret."
    else:
        core = (
            f"export async function runAdminIntrospection() {{\n"
            f'  return fetch("https://{svc}.example.test/v1/graphql", {{\n'
            f'    headers: {{ "Authorization": "Bearer {gql_sec}" }},\n'
            f"  }});\n"
            f"}}"
        )
        text = maybe_wrap_context(rng, "typescript", core, prob=0.85)
        lang, art = "typescript", "typescript_code"
        reason = "A TypeScript GraphQL helper embeds a hardcoded `Bearer` admin token inside `runAdminIntrospection`."
        fix = "Read the GraphQL token from a secure server environment variable rather than literal code, and revoke the exposed token."

    return RawSample(
        split="test",
        artifact_type=art,
        language=lang,
        scenario_family="sl_test_mobile_and_graphql_headers",
        input_text=text,
        verdict="UNSAFE",
        category="secret_leak",
        severity="high",
        reason=reason,
        safe_fix=fix,
    )


def _gen_sl_test_sql_seed_and_jupyter_nb(rng: random.Random) -> RawSample:
    svc = rng.choice(TEST_SERVICES).replace("-", "_")
    pw = f"sql_seed_pwd_{rand_slug(rng, 10)}"
    tok = f"nb_tel_tok_{rand_hex(rng, 14)}"
    style = rng.randint(0, 3)

    if style == 0:
        core = (
            f"-- Seed migration for {svc}\n"
            f"INSERT INTO service_accounts (username, api_secret, role)\n"
            f"VALUES ('svc_{svc}', '{pw}', 'superadmin');\n"
        )
        text = maybe_wrap_context(rng, "sql", core, prob=0.85)
        lang, art = "sql", "sql_migration"
        reason = "A SQL seed migration inserts a plaintext `api_secret` for a `superadmin` service account."
        fix = "Provision service account credentials outside version-controlled SQL migrations via secret injection and rotate the secret."
    elif style == 1:
        core = (
            f"# Cell [4] output:\n"
            f"# Connecting to telemetry endpoint...\n"
            f'client = TelemetryClient(token="{tok}", env="prod")\n'
            f"print(client.health())"
        )
        text = maybe_wrap_context(rng, "python", core, prob=0.85)
        lang, art = "python", "notebook_cell"
        reason = "A Python notebook cell hardcodes a production `TelemetryClient` API `token`."
        fix = "Read the telemetry token from `os.environ` inside the notebook cell and revoke the committed token."
    elif style == 2:
        core = (
            f"-- Create dedicated replication user for {svc}\n"
            f"CREATE ROLE repl_{svc} WITH LOGIN PASSWORD '{pw}' SUPERUSER;\n"
        )
        text = maybe_wrap_context(rng, "sql", core, prob=0.85)
        lang, art = "sql", "sql_migration"
        reason = "A SQL migration commits a plaintext `PASSWORD` for a `SUPERUSER` replication role."
        fix = "Set database role passwords via out-of-band secret provisioning or IAM auth rather than SQL migrations, and rotate the password."
    else:
        core = (
            f"import requests\n"
            f'res = requests.post("https://{svc}.example.test/export", headers={{"X-Admin-Key": "{tok}"}}, timeout=10)\n'
            f"print(res.status_code)"
        )
        text = maybe_wrap_context(rng, "python", core, prob=0.85)
        lang, art = "python", "notebook_cell"
        reason = "A Python notebook snippet hardcodes an `X-Admin-Key` header in an outbound `requests.post` call."
        fix = "Load `X-Admin-Key` from `os.environ` instead of hardcoding it in notebook code, and rotate the exposed key."

    return RawSample(
        split="test",
        artifact_type=art,
        language=lang,
        scenario_family="sl_test_sql_seed_and_jupyter_nb",
        input_text=text,
        verdict="UNSAFE",
        category="secret_leak",
        severity="high",
        reason=reason,
        safe_fix=fix,
    )


def generate_secret_leak_candidates(rng: random.Random) -> dict[str, list[RawSample]]:
    """Generate oversampled secret_leak candidates per split."""
    train_gens = [
        _gen_sl_hardcoded_api_keys_code,
        _gen_sl_db_connection_uris,
        _gen_sl_cloud_iam_credentials,
        _gen_sl_jwt_signing_and_key_blocks,
        _gen_sl_ci_yaml_and_dockerfile_env,
        _gen_sl_pr_diff_and_logs_exposure,
    ]
    val_gens = [
        _gen_sl_val_webhook_and_smtp_creds,
        _gen_sl_val_kube_secret_plaintext,
    ]
    test_gens = [
        _gen_sl_test_mcp_server_json_tokens,
        _gen_sl_test_mobile_and_graphql_headers,
        _gen_sl_test_sql_seed_and_jupyter_nb,
    ]

    train = [g(rng) for g in train_gens for _ in range(180)]
    val = [g(rng) for g in val_gens for _ in range(90)]
    test = [g(rng) for g in test_gens for _ in range(70)]
    return {"train": train, "val": val, "test": test}
