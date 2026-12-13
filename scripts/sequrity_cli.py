#!/usr/bin/env python3
"""Zero-dependency CLI companion for sequrity.md (Python 3.10+ stdlib only).

Subcommands:
  profile   <repo>   Fingerprint a repo and emit its filled Repo Profile Card + token savings
  bundle    <repo>   Generate a custom repo-tailored .md playbook containing ONLY matched modules
  pr-bundle <repo>   Generate a tiny git-diff-scoped PR Gate bundle (~90-97% context reduction)
  scan      <repo>   Fast deterministic local pre-scanner (25 ReDoS-safe rules; text/JSON/MD/SARIF)
  explain   <id>     Explain a SEQ-* rule (or list all 25 rules) and show its sequrity.md section
  init      <repo>   Scaffold .sequrityignore and emit tailored CI / pre-commit starter snippets
  slice     <ids..>  Extract exact Part (e.g., 6, 7, 9A), module (e.g., 2.7, 7.14), or SEQ-* rule
  list               List all available Part and module IDs with line/token sizes
  diff      <repo>   Snapshot and diff a repo's security-relevant surface manifest

Gate outcomes for `scan` (and the GitHub Action `scan` / `pr-gate` modes):
  0  pass
  1  finding at or above --fail-on
  2  inconclusive (0 files, or a ref compared with itself) — not a pass
  3  usage or infrastructure error
"""
from __future__ import annotations

import argparse
import datetime as dt
import fnmatch
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any, NamedTuple

CLI_VERSION = "1.4.0"

# Pin embedded by `init` in the GitHub Action `uses:` line. This is the commit
# SHA of the latest *tagged* release at the time the constant was set (v1.3.0).
# v1.4.0's own SHA does not exist until that tag is created. When cutting a
# release, update both constants from the tag:
#   git rev-parse vX.Y.Z
RELEASE_PIN_SHA = "904a8c77c5d99d07e7a368a01d391ed257ae08b6"
RELEASE_PIN_VERSION = "v1.3.0"

EXIT_PASS = 0
EXIT_FINDING = 1
EXIT_INCONCLUSIVE = 2
EXIT_USAGE = 3

FAIL_ON_VALUES = ("P0", "P1", "P2", "P3", "none")
# Action `mode` allowlist. action.yml repeats this as `known_modes` and rejects
# anything else with exit 3 before scanning. Keep the two copies in sync.
ACTION_MODES = ("scan", "pr-gate", "bundle")
DEFAULT_DIFF_BRANCHES = {"main", "master"}
INCONCLUSIVE_ZERO_FILES = "INCONCLUSIVE — 0 files scanned (Not Tested)"
INCONCLUSIVE_SELF_DIFF = "INCONCLUSIVE — diff compared a ref to itself (Not Tested)"
DEFAULT_PLAYBOOK = Path(__file__).resolve().parent.parent / "sequrity.md"

SKIP_DIRS = {
    ".git",
    "node_modules",
    "vendor",
    ".venv",
    "venv",
    "__pycache__",
    "dist",
    "build",
    ".next",
    ".nuxt",
    "target",
    ".security-snapshots",
    ".terraform",
    "coverage",
    ".pytest_cache",
}
SKIP_FILES = {
    "sequrity.md",
    "sequrity-lite.md",
    "sequrity-bundle.md",
    "sequrity_cli.py",
    "validate_sequrity.py",
    "test_sequrity_cli.py",
    # Inert rule fixtures and planted-defect samples live in this module.
    # Same basename skip as test_sequrity_cli.py so dogfood scans stay at 0 findings.
    "test_seen_to_fail.py",
    # Suite test that shells out to the coordinate tool. Same skip as the other
    # suite tests so a checkout of this repo does not profile as a target stack.
    "test_sync_coordinates.py",
    ".security-ledger.json",
    "engagement_journal.jsonl",
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "Cargo.lock",
    "poetry.lock",
    "go.sum",
    "composer.lock",
}
# Narrative files of this playbook suite. Profile skips their contents only when
# the tree is a suite checkout (sequrity.md beside scripts/sequrity_cli.py).
# They are not added to SKIP_FILES: a target repo's README or action.yml can
# still carry stack signals and static-scan findings. The validation workflow
# is still recorded as a workflow (so §3.6 routes) but its step name "Checkout"
# is not treated as a payments signal. `.gitignore` mentions `.security-ledger.json`,
# whose name contains the payments token "ledger".
SELF_DESCRIBING_FILES = {
    "README.md",
    "action.yml",
    ".pre-commit-hooks.yaml",
    ".pre-commit-config.yaml",
    ".gitignore",
}
SELF_DESCRIBING_PATHS = {
    ".github/workflows/validate-playbook.yml",
}
TEST_PATH_PARTS = {"tests", "test", "__tests__", "spec", "specs", "fixtures", "__fixtures__", "testdata"}
MAX_SCAN_BYTES = 512_000

MANIFEST_PATTERNS = {
    "package.json",
    "next.config.js",
    "next.config.mjs",
    "next.config.ts",
    "vercel.json",
    "schema.prisma",
    "pyproject.toml",
    "requirements.txt",
    "go.mod",
    "Cargo.toml",
    "pom.xml",
    "build.gradle",
    "build.gradle.kts",
    "composer.json",
    "Gemfile",
    "foundry.toml",
    "hardhat.config.js",
    "hardhat.config.ts",
    "Anchor.toml",
    "AndroidManifest.xml",
    "Info.plist",
    "Dockerfile",
    "docker-compose.yml",
    "docker-compose.yaml",
    "Chart.yaml",
    "kustomization.yaml",
    "Jenkinsfile",
    ".gitlab-ci.yml",
    "wrangler.toml",
    "wrangler.jsonc",
    "serverless.yml",
    "serverless.yaml",
    "firestore.rules",
    "storage.rules",
    "database.rules.json",
    "SECURITY.md",
    "CHANGELOG.md",
}

# Signal regexes -> mapped security modules (exact §X.Y IDs) and compliance candidates (9X.Y)
# Covers 100% of security modules (Parts 3-8) and 100% of all 36 GRC frameworks (Parts 9A-9C).
SIGNAL_SPECS: list[tuple[str, re.Pattern[str], list[str], list[str]]] = [
    ("nextjs", re.compile(r'"next"|from\s+["\']next/|["\']use server["\']|__NEXT_DATA__|dangerouslySetInnerHTML', re.I), ["7.4", "7.15", "6.1", "6.2", "6.3", "6.9"], []),
    ("nodejs", re.compile(r'"express"|from\s+["\']express["\']|require\(["\']express["\']\)|express\(\)|fastify|nestjs|child_process', re.I), ["7.5", "7.15", "7.1", "6.4", "6.9"], []),
    ("python_web", re.compile(r'\b(django|flask|fastapi|starlette|uvicorn)\b', re.I), ["7.11", "7.15", "5.3", "5.4", "5.10"], []),
    ("go_rust_workers", re.compile(r'\bnet/http\b|gin\.Default|echo\.New|axum::|actix_web|\b(celery|bullmq|sidekiq)\b', re.I), ["7.12", "7.15", "5.4", "6.9"], []),
    ("electron_ext", re.compile(r'BrowserWindow|nodeIntegration|contextIsolation|manifest_version|host_permissions', re.I), ["7.13", "7.15", "6.1", "6.2"], []),
    ("supabase_baas", re.compile(r'supabase|postgrest|SUPABASE_SERVICE_ROLE_KEY|firestore\.rules|allow read, write:|database\.rules\.json', re.I), ["7.14", "7.15", "4.2", "8.4"], []),
    ("serverless_edge", re.compile(r'wrangler\.toml|@cloudflare/workers|Deno\.serve|AuthType.*NONE|serverless\.yml|lambda_handler|aws_lambda_function', re.I), ["7.14", "7.15", "8.4", "8.5"], []),
    ("spring_java", re.compile(r'springframework|@RequestMapping|@SchemaMapping|actuator|ObjectInputStream', re.I), ["7.7", "7.15", "5.4", "5.5", "5.10"], []),
    ("laravel_php", re.compile(r'\blaravel\b|Illuminate\\|\$_GET|\$_POST|\bunserialize\(', re.I), ["7.6", "7.15", "5.4", "5.10"], []),
    ("dotnet_sp", re.compile(r'VIEWSTATE|machineKey|_vti_bin|System\.Web|ASP\.NET', re.I), ["7.8", "7.15", "5.4"], []),
    ("mobile_android", re.compile(r'AndroidManifest\.xml|android:exported|WebViewClient|SharedPreferences', re.I), ["7.9", "7.15"], []),
    ("mobile_ios", re.compile(r'NSAppTransportSecurity|kSecAttrAccessible|WKWebView|CFBundleURLTypes', re.I), ["7.10", "7.15"], []),
    ("surface_source_api", re.compile(r'openapi|swagger|sourceMappingURL|APP_DEBUG|DEBUG\s*=\s*True|/v1/|/api/v\d', re.I), ["3.3", "3.4", "7.1"], []),
    ("auth_jwt_session", re.compile(r'jsonwebtoken|jwtVerify|jwks|\b(passport|cookie-parser|express-session|totp|webauthn)\b', re.I), ["4.1", "4.2", "4.3", "4.4", "4.7", "4.8", "4.9", "4.10"], []),
    ("oauth_saml", re.compile(r'\b(oauth|openid|openid-client|saml|passport-saml|onelogin|redirect_uri)\b', re.I), ["4.5", "4.6", "4.10", "6.6"], []),
    ("graphql", re.compile(r'\bgraphql\b|ApolloServer|spring-boot-starter-graphql|type\s+Mutation\b', re.I), ["7.2", "7.15", "4.2"], []),
    ("grpc_ws", re.compile(r'\bgrpc\b|socket\.io|\bWebSocket\b|grpc-gateway', re.I), ["7.3", "7.15"], []),
    ("sql_nosql_mq", re.compile(r'SELECT\s+.+?\s+FROM|sequelize|\bprisma\b|sqlalchemy|mongoose|mongodb|\$where|\b(redis|rabbitmq|amqp|kafka)\b', re.I), ["5.1", "5.10", "8.4"], []),
    ("exec_file_ssrf", re.compile(r'subprocess\.|execFile|child_process|multer|formidable|upload|webhook|fetch\(|axios\.|urllib|requests\.(get|post)', re.I), ["5.2", "5.6", "5.7", "5.8", "5.9", "5.10"], []),
    ("xml_templates", re.compile(r'DocumentBuilderFactory|lxml|defusedxml|jinja2|render_template|twig|freemarker|handlebars', re.I), ["5.3", "5.5", "5.10"], []),
    ("ai_llm_mcp", re.compile(r'\b(openai|anthropic|langchain|llamaindex|modelcontextprotocol|tool_choice|function_call)\b|\bmcp\b', re.I), ["8.1", "8.9"], ["9C.1", "9C.2", "9C.3", "9C.12"]),
    ("rag_vector", re.compile(r'\b(pinecone|qdrant|weaviate|chromadb|pymilvus|pgvector)\b', re.I), ["8.2", "8.9"], []),
    ("web3_solidity", re.compile(r'pragma\s+solidity|\b(delegatecall|ecrecover|latestRoundData|ERC4626|UUPSUpgradeable|anchor_lang|viem|wagmi)\b', re.I), ["8.3", "8.9"], []),
    ("cloud_iam_iac", re.compile(r'@aws-sdk|aws-sdk|\bboto3\b|@google-cloud|@azure/|aws_s3_|aws_eks_|s3://|firebaseio|terraform|opentofu|\.tfstate', re.I), ["8.4", "8.5", "8.9"], []),
    ("k8s_docker", re.compile(r'kind:\s*(Deployment|Ingress|ClusterRole|NetworkPolicy)|docker-compose|cap_drop|automountServiceAccountToken', re.I), ["8.6", "8.9"], []),
    ("enterprise_idp", re.compile(r'\bentra\b|microsoftonline|\bokta\b|vcenter|fortigate|netscaler|globalprotect', re.I), ["8.7", "8.8"], []),
    ("payments_fintech", re.compile(r'\b(stripe|braintree|adyen|card_number|cvv|iban|swift|mt103|iso20022|dora|ledger|idempotencyKey|checkout)\b', re.I), ["6.7", "6.8", "7.2"], ["9C.4", "9C.5", "9C.6", "9C.12"]),
    ("privacy_eu_us", re.compile(r'\b(ssn|social_sec|date_of_birth|gdpr|ccpa|cpra|sec-gpc|globalPrivacyControl|consent|data_subject|erasure)\b', re.I), [], ["9B.1", "9B.2", "9B.3"]),
    ("privacy_india_dpdpa", re.compile(r'\b(dpdpa|dpbi|digilocker|aadhaar|data_principal|data_fiduciary)\b', re.I), [], ["9B.4"]),
    ("privacy_latam_vn", re.compile(r'\b(lgpd|anpd|vn.?pdpl|decree.?356|vietnam.?pdpl)\b', re.I), [], ["9B.5", "9B.6"]),
    ("privacy_mena", re.compile(r'\b(sdaia|nca.?ecc|sama|difc|adgm|cbuae|uae.?pdpl|saudi)\b', re.I), [], ["9B.7", "9B.8"]),
    ("healthcare_hipaa", re.compile(r'\b(hipaa|ephi|fhir|hl7|patient_id|icd10)\b', re.I), ["4.2"], ["9B.9"]),
    ("a11y_esg", re.compile(r'aria-label|\bwcag\b|section.?508|axe-core|\b(csrd|esrs)\b', re.I), ["6.1", "6.5", "6.10"], ["9B.10", "9B.11", "9B.12"]),
    ("uk_au_nz_gov", re.compile(r'\b(cyber.?essentials|ncsc|au.?ism|essential.?eight|nzism|apra)\b', re.I), [], ["9A.6", "9A.10", "9A.11"]),
    ("sox_tisax", re.compile(r'\b(sox|icfr|sarbanes|tisax|vda.?isa)\b', re.I), [], ["9A.12", "9A.13"]),
    ("export_gov_ot", re.compile(r'\b(itar|usml|ear99|5d002|fedramp|cmmc|fips|modbus|dnp3|scada|opcua|tsa|nis2|eu-cra)\b', re.I), ["3.5", "4.4"], ["9A.8", "9A.9", "9C.7", "9C.8", "9C.9", "9C.10", "9C.11", "9C.12"]),
]

JURISDICTION_GRC_MAP: dict[str, list[str]] = {
    "EU": ["9B.1", "9C.7", "9C.8"],
    "UK": ["9B.1", "9A.6"],
    "US-CA": ["9B.2"],
    "US-FED": ["9A.4", "9A.8", "9B.11"],
    "US-DOD": ["9A.4", "9A.9", "9C.10", "9C.11"],
    "IN": ["9B.4"],
    "BR": ["9B.5"],
    "VN": ["9B.6"],
    "SA": ["9B.7"],
    "AE": ["9B.8"],
    "AU": ["9A.10"],
    "NZ": ["9A.11"],
}

MODULE_TIER: dict[str, int] = {
    "3.2": 1, "4.1": 1, "4.2": 1, "4.3": 1, "4.4": 1, "4.5": 1, "4.6": 1, "4.7": 1, "4.8": 1, "8.3": 1, "8.7": 1,
    "3.6": 2, "5.1": 2, "5.2": 2, "5.3": 2, "5.4": 2, "5.5": 2, "5.6": 2, "5.7": 2, "5.8": 2, "8.8": 2,
    "6.7": 3, "6.8": 3, "8.1": 3, "8.2": 3, "8.4": 3, "8.5": 3, "8.6": 3,
    "7.4": 4, "7.5": 4, "7.6": 4, "7.7": 4, "7.8": 4, "7.9": 4, "7.10": 4, "7.11": 4, "7.12": 4, "7.13": 4, "7.14": 4,
}

ORG_TIER_BASELINES: dict[str, list[str]] = {
    "startup": ["9A.5", "9A.2", "9A.7"],
    "enterprise": ["9A.1", "9A.2", "9A.3", "9A.5", "9A.7"],
    "regulated": ["9A.1", "9A.2", "9A.3", "9A.4", "9A.5", "9A.7"],
}

SEV_RANK: dict[str, int] = {"P0": 0, "P1": 1, "P2": 2, "P3": 3}

# 19 line-level ReDoS-safe deterministic rules + 6 structural multi-line analyzers = 25 total rules
SCAN_RULES: list[dict[str, Any]] = [
    {
        "id": "SEQ-SEC-001",
        "title": "Hardcoded High-Signal Secret or Private Key",
        "severity": "P0",
        "cwe": "CWE-798",
        "module": "3.2",
        "controls": "SOC2:CC6.1 | ISO27001:A.8.24 | PCI:3.5",
        "globs": ["*"],
        "redact": True,
        "regex": re.compile(
            r"(?:AKIA|ASIA)[0-9A-Z]{16}"
            r"|FwoGZXIv[A-Za-z0-9/+=_-]{40,}"
            r"|gh[pousr]_[A-Za-z0-9]{36,}"
            r"|github_pat_[A-Za-z0-9_]{82}"
            r"|(?:sk|rk)_live_[0-9A-Za-z]{24,}"
            r"|sk-ant-(?:api03|admin01)-[A-Za-z0-9_-]{80,}"
            r"|sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{40,}"
            r"|sk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}"
            r"|xox[baprs]-[0-9]{10,13}-[0-9]{10,13}(?:-[0-9]{10,13})?-[A-Za-z0-9]{24,}"
            r"|pypi-AgE(?:IcHlwaS5vcmc|NdGVzdC5weXBpLm9yZw)[A-Za-z0-9_-]{50,}"
            r"|-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP |ENCRYPTED )?PRIVATE KEY-----"
        ),
        "remediation": "Revoke/rotate immediately, move to a secret manager or OIDC federation, and enable gitleaks/trufflehog pre-commit (§3.2).",
    },
    {
        "id": "SEQ-BAAS-001",
        "title": "Supabase Service-Role Key Exposed in Client-Side Env/Code",
        "severity": "P0",
        "cwe": "CWE-798",
        "module": "7.14",
        "controls": "SOC2:CC6.6 | ISO27001:A.8.28",
        "globs": ["*.ts", "*.tsx", "*.js", "*.jsx", "*.mjs", "*.env*", "*.json"],
        "redact": False,
        "regex": re.compile(r"\b(?:NEXT_PUBLIC|VITE|EXPO_PUBLIC|REACT_APP)_[A-Z0-9_]*SERVICE_ROLE\b"),
        "remediation": "Never prefix Supabase service_role keys with public client env prefixes; keep service_role strictly server-side behind RLS-enforced APIs (§7.14).",
    },
    {
        "id": "SEQ-BAAS-002",
        "title": "Unrestricted Public Firebase Rules (allow read, write: if true)",
        "severity": "P0",
        "cwe": "CWE-284",
        "module": "7.14",
        "controls": "SOC2:CC6.6 | ISO27001:A.8.28",
        "globs": ["*firestore.rules", "*storage.rules", "*.rules"],
        "redact": False,
        "regex": re.compile(r"allow\s+(?:read\s*,\s*write|write)\s*:\s*if\s+true\b"),
        "remediation": "Replace `if true` with explicit `request.auth.uid == resource.data.ownerId` / tenant claim predicates and test with Firebase Rules Emulator (§7.14).",
    },
    {
        "id": "SEQ-BAAS-003",
        "title": "Unauthenticated AWS Lambda Function URL (AuthType: NONE)",
        "severity": "P1",
        "cwe": "CWE-306",
        "module": "7.14",
        "controls": "SOC2:CC6.6 | ISO27001:A.8.28",
        "globs": ["*.yml", "*.yaml", "*.tf", "*.json"],
        "redact": False,
        "regex": re.compile(r"""(?:AuthType|authorization_type)\s*[:=]\s*["']?NONE["']?"""),
        "remediation": "Set `authorization_type = AWS_IAM` or enforce verified JWT/HMAC authentication inside the handler (§7.14, §8.4).",
    },
    {
        "id": "SEQ-AI-001",
        "title": "Unsafe AI / Agent Code Execution or Pickle Deserialization Flag",
        "severity": "P0",
        "cwe": "CWE-94",
        "module": "8.1",
        "controls": "ISO42001:A.8",
        "globs": ["*.py", "*.js", "*.ts", "*.tsx"],
        "redact": False,
        "regex": re.compile(
            r"\b(?:PythonREPLTool|ShellTool|PALChain)\b"
            r"|\ballow_dangerous_(?:code|deserialization)\s*=\s*True\b"
            r"|\btrust_remote_code\s*=\s*True\b"
        ),
        "remediation": "Ban PythonREPLTool/ShellTool and dangerous deserialization/remote-code flags in production; use sandboxed typed tools and safetensors (§8.1, §5.4).",
    },
    {
        "id": "SEQ-AI-002",
        "title": "LLM SDK API Key Exposed to Browser Client (dangerouslyAllowBrowser)",
        "severity": "P1",
        "cwe": "CWE-798",
        "module": "8.1",
        "controls": "EU-AI-Act:Art.15 | ISO42001:A.6",
        "globs": ["*.js", "*.jsx", "*.ts", "*.tsx", "*.mjs"],
        "redact": False,
        "regex": re.compile(r"\bdangerouslyAllowBrowser\s*:\s*true\b"),
        "remediation": "Proxy LLM API calls through an authenticated backend with server-side rate limiting and budget caps instead of shipping API keys to browsers (§8.1).",
    },
    {
        "id": "SEQ-WEB3-001",
        "title": "Solidity tx.origin Authorization or selfdestruct Primitive",
        "severity": "P0",
        "cwe": "CWE-284",
        "module": "8.3",
        "controls": "ISO27001:A.8.3 | ISO27001:A.8.28 | SOC2:CC6.1",
        "globs": ["*.sol"],
        "redact": False,
        "regex": re.compile(r"(?:require|if)\s*\([^)]*\btx\.origin\b|\bselfdestruct\s*\("),
        "remediation": "Use `msg.sender` (never `tx.origin`) for authorization checks and remove `selfdestruct` in modern EVM contracts (§8.3).",
    },
    {
        "id": "SEQ-GO-001",
        "title": "Go TLS Certificate Verification Disabled (InsecureSkipVerify: true)",
        "severity": "P1",
        "cwe": "CWE-295",
        "module": "7.12",
        "controls": "SOC2:CC6.6 | ISO27001:A.8.28",
        "globs": ["*.go"],
        "redact": False,
        "regex": re.compile(r"\bInsecureSkipVerify\s*:\s*true\b"),
        "remediation": "Remove `InsecureSkipVerify: true` and configure trusted root CAs via `tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool}` (§7.12, §3.5).",
    },
    {
        "id": "SEQ-PY-001",
        "title": "Unsafe Python Subprocess Shell Invocation (shell=True)",
        "severity": "P1",
        "cwe": "CWE-78",
        "module": "5.2",
        "controls": "SOC2:CC6.6 | ISO27001:A.8.28 | PCI:6.2.4",
        "globs": ["*.py"],
        "redact": False,
        "regex": re.compile(r"subprocess\.(?:run|Popen|call|check_call|check_output)\([^)]*shell\s*=\s*True"),
        "remediation": "Pass an argv list with `shell=False` and validate arguments against a strict allowlist (§5.2).",
    },
    {
        "id": "SEQ-PY-002",
        "title": "Unsafe Python Deserialization (pickle / yaml.load / torch.load)",
        "severity": "P0",
        "cwe": "CWE-502",
        "module": "5.4",
        "controls": "SOC2:CC6.6 | ISO27001:A.8.28",
        "globs": ["*.py"],
        "redact": False,
        "regex": re.compile(
            r"\bpickle\.loads?\("
            r"|\byaml\.load\((?:(?!SafeLoader|CSafeLoader)[^)])*\)"
            r"|\btorch\.load\((?:(?!weights_only\s*=\s*True)[^)])*\)"
        ),
        "remediation": "Use JSON/Protobuf/`yaml.safe_load()`/`safetensors` or `torch.load(..., weights_only=True)` (§5.4).",
    },
    {
        "id": "SEQ-PY-003",
        "title": "Python Web Template SSTI or Wildcard Django ALLOWED_HOSTS",
        "severity": "P1",
        "cwe": "CWE-1336",
        "module": "7.11",
        "controls": "SOC2:CC6.6 | ISO27001:A.8.28 | PCI:6.2.4",
        "globs": ["*.py"],
        "redact": False,
        "regex": re.compile(r"""\brender_template_string\s*\(|ALLOWED_HOSTS\s*=\s*\[\s*["']\*["']\s*\]"""),
        "remediation": "Render static template files via `render_template()` with context variables and pin exact `ALLOWED_HOSTS` domains (§7.11, §5.3).",
    },
    {
        "id": "SEQ-JS-001",
        "title": "Raw HTML Injection Sink (dangerouslySetInnerHTML / innerHTML)",
        "severity": "P1",
        "cwe": "CWE-79",
        "module": "6.1",
        "controls": "SOC2:CC6.6 | ISO27001:A.8.28",
        "globs": ["*.js", "*.jsx", "*.ts", "*.tsx", "*.vue", "*.svelte"],
        "redact": False,
        "regex": re.compile(r"dangerouslySetInnerHTML|\binnerHTML\s*="),
        "remediation": "Render plain text or sanitize strictly with DOMPurify before inserting HTML and enforce nonce CSP (§6.1).",
    },
    {
        "id": "SEQ-EL-001",
        "title": "Insecure Electron Renderer Isolation (nodeIntegration / contextIsolation)",
        "severity": "P0",
        "cwe": "CWE-94",
        "module": "7.13",
        "controls": "ISO27001:A.8.28 | CRA:AnnexI.I(2)",
        "globs": ["*.js", "*.ts", "*.mjs", "*.cjs"],
        "redact": False,
        "regex": re.compile(r"\b(?:nodeIntegration\s*:\s*true|contextIsolation\s*:\s*false|webSecurity\s*:\s*false)\b"),
        "remediation": "Set `nodeIntegration: false`, `contextIsolation: true`, `sandbox: true`, and `webSecurity: true` on every BrowserWindow (§7.13).",
    },
    {
        "id": "SEQ-JWT-001",
        "title": "Insecure JWT Verification (alg: none or verify_signature: False)",
        "severity": "P0",
        "cwe": "CWE-347",
        "module": "4.4",
        "controls": "SOC2:CC6.1 | ISO27001:A.8.24",
        "globs": ["*.py", "*.js", "*.ts", "*.go", "*.java", "*.rb", "*.php"],
        "redact": False,
        "regex": re.compile(
            r"""verify_signature["']?\s*:\s*False"""
            r"""|algorithms\s*[:=]\s*\[[^\]]*["']none["']"""
            r"""|jwt\.decode\([^)]*verify\s*=\s*False"""
        ),
        "remediation": "Always verify JWT signatures with an explicit single-family `algorithms` allowlist and check `iss`/`aud`/`exp` (§4.4).",
    },
    {
        "id": "SEQ-SQL-001",
        "title": "Unsafe Raw ORM Query Helper ($queryRawUnsafe / $executeRawUnsafe)",
        "severity": "P0",
        "cwe": "CWE-89",
        "module": "5.1",
        "controls": "SOC2:CC6.6 | ISO27001:A.8.28 | PCI:6.2.4",
        "globs": ["*.js", "*.ts", "*.tsx", "*.mjs"],
        "redact": False,
        "regex": re.compile(r"\$(?:queryRawUnsafe|executeRawUnsafe)\("),
        "remediation": "Replace with parameterized Prisma `$queryRaw` tagged templates or typed query builders (§5.1, §7.4).",
    },
    {
        "id": "SEQ-K8S-001",
        "title": "Privileged Container or Docker Socket Mount",
        "severity": "P0",
        "cwe": "CWE-250",
        "module": "8.6",
        "controls": "SOC2:CC6.6 | ISO27001:A.5.23",
        "globs": ["*.yml", "*.yaml"],
        "redact": False,
        "regex": re.compile(r"^\s*privileged\s*:\s*true\b|/var/run/docker\.sock|^\s*hostPID\s*:\s*true\b"),
        "remediation": "Remove `privileged: true`, `hostPID`, and `docker.sock` mounts; enforce `runAsNonRoot: true`, `readOnlyRootFilesystem: true`, and `drop: [ALL]` (§8.6).",
    },
    {
        "id": "SEQ-DB-001",
        "title": "Unauthenticated Datastore Setting (Postgres trust / Redis protected-mode no)",
        "severity": "P1",
        "cwe": "CWE-306",
        "module": "8.4",
        "controls": "SOC2:CC6.6 | ISO27001:A.5.23",
        "globs": ["*.yml", "*.yaml", "*.conf", "*.env*", "Dockerfile*"],
        "redact": False,
        "regex": re.compile(r"""POSTGRES_HOST_AUTH_METHOD\s*[:=]\s*["']?trust\b|^\s*protected-mode\s+no\b"""),
        "remediation": "Enforce PostgreSQL `scram-sha-256` with least-privilege credentials and Redis `protected-mode yes` + ACLs + TLS (§8.4).",
    },
    {
        "id": "SEQ-IAC-001",
        "title": "IMDSv1 Enabled or Public Terraform Storage/Database Resource",
        "severity": "P1",
        "cwe": "CWE-200",
        "module": "8.4",
        "controls": "SOC2:CC6.6 | ISO27001:A.5.23",
        "globs": ["*.tf"],
        "redact": False,
        "regex": re.compile(r"""http_tokens\s*=\s*"optional"|publicly_accessible\s*=\s*true|acl\s*=\s*"public-read(?:-write)?" """.strip()),
        "remediation": "Enforce `http_tokens = \"required\"` (`hop_limit = 1`), private DB networking, and S3 Block Public Access (§8.4).",
    },
    {
        "id": "SEQ-IAC-002",
        "title": "World-Open 0.0.0.0/0 Ingress on Sensitive Port in Terraform",
        "severity": "P1",
        "cwe": "CWE-284",
        "module": "8.4",
        "controls": "SOC2:CC6.6 | ISO27001:A.5.23",
        "globs": ["*.tf"],
        "redact": False,
        "regex": re.compile(r"""cidr_blocks\s*=\s*\[\s*"0\.0\.0\.0/0"\s*\]"""),
        "remediation": "Restrict security-group CIDRs to private VPC subnets, bastion/VPN CIDRs, or load-balancer security groups — never 0.0.0.0/0 on DB/SSH/admin ports (§8.4).",
    },
]

# Structural / multi-line analyzer rules (CI workflows, CORS, Dockerfiles)
STRUCTURAL_RULE_META: dict[str, dict[str, str]] = {
    "SEQ-CI-001": {
        "title": "pull_request_target With Untrusted PR Head Checkout (CI RCE)",
        "severity": "P0",
        "cwe": "CWE-829",
        "module": "3.6",
        "controls": "SOC2:CC8.1 | ISO27001:A.8.25",
        "globs": ".github/workflows/*.yml",
        "remediation": "Never check out `github.event.pull_request.head` inside `pull_request_target`; split untrusted PR execution from privileged `workflow_run` (§3.6).",
    },
    "SEQ-CI-002": {
        "title": "GitHub Action Referenced by Mutable Tag/Branch Instead of 40-Char SHA",
        "severity": "P1",
        "cwe": "CWE-829",
        "module": "3.6",
        "controls": "SOC2:CC8.1 | ISO27001:A.8.25",
        "globs": ".github/workflows/*.yml",
        "remediation": "Pin every external `uses:` action to a full 40-character commit SHA with a version comment (§3.6).",
    },
    "SEQ-CI-003": {
        "title": "Untrusted github.event Expression Interpolated Directly in Shell run:",
        "severity": "P0",
        "cwe": "CWE-78",
        "module": "3.6",
        "controls": "SOC2:CC8.1 | ISO27001:A.8.25",
        "globs": ".github/workflows/*.yml",
        "remediation": "Pass untrusted event fields via `env:` variables and double-quote them inside `run:` scripts (§3.6).",
    },
    "SEQ-CI-004": {
        "title": "GitHub Actions Workflow Missing Explicit Top-Level permissions:",
        "severity": "P2",
        "cwe": "CWE-250",
        "module": "3.6",
        "controls": "SOC2:CC8.1 | ISO27001:A.8.25",
        "globs": ".github/workflows/*.yml",
        "remediation": "Declare top-level `permissions: {}` and grant minimal job-level scopes (`contents: read`) (§3.6).",
    },
    "SEQ-CORS-001": {
        "title": "Wildcard CORS Origin Combined With Credentials Enabled",
        "severity": "P1",
        "cwe": "CWE-942",
        "module": "6.4",
        "controls": "SOC2:CC6.6 | ISO27001:A.8.28",
        "globs": "*.py, *.js, *.ts",
        "remediation": "Replace wildcard `*` origin with an explicit static allowlist whenever credentials/cookies are enabled (§6.4, §7.11).",
    },
    "SEQ-DOCKER-001": {
        "title": "Dockerfile Runs as Root or Pipes Remote Script to Shell",
        "severity": "P1",
        "cwe": "CWE-250",
        "module": "8.6",
        "controls": "SOC2:CC6.6 | ISO27001:A.5.23",
        "globs": "Dockerfile*",
        "remediation": "Add a dedicated non-root `USER` instruction before `CMD`/`ENTRYPOINT` and verify checksums instead of piping `curl | sh` (§8.6).",
    },
}

# Backward-compatible alias used by older scripts/validators
WORKFLOW_RULE_META = STRUCTURAL_RULE_META


def get_all_rule_catalog() -> dict[str, dict[str, Any]]:
    catalog: dict[str, dict[str, Any]] = {}
    for r in SCAN_RULES:
        catalog[r["id"]] = {
            "id": r["id"],
            "title": r["title"],
            "severity": r["severity"],
            "cwe": r["cwe"],
            "module": r["module"],
            "controls": r["controls"],
            "globs": ", ".join(r["globs"]),
            "remediation": r["remediation"],
        }
    for rid, meta in STRUCTURAL_RULE_META.items():
        catalog[rid] = {"id": rid, **meta}
    return catalog


def redact_secret(value: str) -> str:
    if len(value) <= 10 or "PRIVATE KEY" in value:
        return "<REDACTED>"
    return f"{value[:4]}****{value[-4:]}"


def parse_playbook_sections(playbook_path: Path) -> tuple[dict[str, str], dict[str, str]]:
    """Fence-aware parser returning ({part_id: markdown}, {module_id: markdown})."""
    lines = playbook_path.read_text(encoding="utf-8").splitlines()
    h2_starts: list[tuple[str, int]] = []
    h3_starts: list[tuple[str, int]] = []
    in_code = False

    for idx, line in enumerate(lines):
        if line.strip().startswith("```"):
            in_code = not in_code
            continue
        if in_code:
            continue
        m2 = re.match(r"^##\s+Part\s+(\d+[ABC]?):", line)
        if m2:
            h2_starts.append((m2.group(1), idx))
            continue
        m3 = re.match(r"^###\s+(\d+\.\d+|9[ABC]\.\d+)\s+", line)
        if m3:
            h3_starts.append((m3.group(1), idx))

    parts: dict[str, str] = {}
    for i, (pid, start) in enumerate(h2_starts):
        end = h2_starts[i + 1][1] if i + 1 < len(h2_starts) else len(lines)
        while end > start and lines[end - 1].strip() in ("", "---"):
            end -= 1
        parts[pid] = "\n".join(lines[start:end])

    all_boundaries = sorted([pos for _, pos in h2_starts] + [pos for _, pos in h3_starts])
    modules: dict[str, str] = {}
    for mid, start in h3_starts:
        next_boundaries = [b for b in all_boundaries if b > start]
        end = next_boundaries[0] if next_boundaries else len(lines)
        while end > start and lines[end - 1].strip() in ("", "---"):
            end -= 1
        modules[mid] = "\n".join(lines[start:end])

    return parts, modules


def extract_prompt(parts: dict[str, str], prompt_letter: str) -> str:
    """Extract Prompt A-G from Part 0."""
    p0 = parts.get("0", "")
    pat = re.compile(rf"(#### Prompt {re.escape(prompt_letter.upper())}\b.*?```.*?```)", re.S)
    m = pat.search(p0)
    return m.group(1).strip() if m else ""


def _is_suite_checkout(root: Path) -> bool:
    """True when this tree is the playbook suite, not a target repository."""
    return (root / "sequrity.md").is_file() and (root / "scripts" / "sequrity_cli.py").is_file()


def _profile_skips_content(root: Path, rel_posix: str) -> bool:
    """Skip stack-signal regexes on the suite's own narrative files.

    Static scan does not use this. Other repositories are unaffected.
    """
    if not _is_suite_checkout(root):
        return False
    if Path(rel_posix).name in SELF_DESCRIBING_FILES:
        return True
    if rel_posix == "docs" or rel_posix.startswith("docs/"):
        return True
    return rel_posix in SELF_DESCRIBING_PATHS


def load_sequrityignore(root: Path) -> list[str]:
    """Load glob patterns from <repo>/.sequrityignore if present."""
    ignore_file = root / ".sequrityignore"
    if not ignore_file.is_file():
        return []
    patterns: list[str] = []
    try:
        for raw in ignore_file.read_text(encoding="utf-8", errors="ignore").splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            patterns.append(line.rstrip("/"))
    except OSError:
        return []
    return patterns


def _path_matches_ignore(rel_posix: str, patterns: list[str]) -> bool:
    if not patterns:
        return False
    parts = Path(rel_posix).parts
    fname = Path(rel_posix).name
    for pat in patterns:
        if fnmatch.fnmatch(rel_posix, pat) or fnmatch.fnmatch(fname, pat):
            return True
        if rel_posix.startswith(pat + "/") or pat in parts[:-1]:
            return True
        if fnmatch.fnmatch(rel_posix, pat + "/*"):
            return True
    return False


def _is_test_path(rel_posix: str) -> bool:
    p = Path(rel_posix)
    if any(part.lower() in TEST_PATH_PARTS for part in p.parts[:-1]):
        return True
    name = p.name.lower()
    return (
        name.startswith("test_")
        or name.endswith(("_test.py", "_test.go", "_test.rs"))
        or ".test." in name
        or ".spec." in name
    )


def _iter_safe_repo_files(
    root: Path,
    only_files: list[str] | None = None,
    *,
    ignore_patterns: list[str] | None = None,
    exclude_tests: bool = False,
) -> list[tuple[str, Path]]:
    """Yield (rel_posix_path, path) safely without escaping symlinks or scanning sequrity* files."""
    pats = ignore_patterns or []
    results: list[tuple[str, Path]] = []

    if only_files is not None:
        seen: set[str] = set()
        for raw_rel in only_files:
            raw_clean = raw_rel.strip()
            if not raw_clean:
                continue
            cand = Path(raw_clean)
            if cand.is_absolute():
                try:
                    rel_clean = cand.resolve().relative_to(root).as_posix()
                except Exception:
                    continue
            else:
                rel_clean = raw_clean
                while rel_clean.startswith("./"):
                    rel_clean = rel_clean[2:]
            if not rel_clean or rel_clean in seen:
                continue
            seen.add(rel_clean)
            fpath = root / rel_clean
            fname = fpath.name
            if fname in SKIP_FILES or fname.endswith("-sequrity-bundle.md"):
                continue
            if any(part in SKIP_DIRS for part in Path(rel_clean).parts[:-1]):
                continue
            rel_posix = Path(rel_clean).as_posix()
            if _path_matches_ignore(rel_posix, pats):
                continue
            if exclude_tests and _is_test_path(rel_posix):
                continue
            try:
                resolved = fpath.resolve()
                resolved.relative_to(root)
            except Exception:
                continue
            if fpath.is_file():
                results.append((rel_posix, fpath))
        return sorted(results, key=lambda x: x[0])

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        rel_dir = Path(dirpath).relative_to(root)
        for fname in sorted(filenames):
            if fname in SKIP_FILES or fname.endswith("-sequrity-bundle.md"):
                continue
            fpath = Path(dirpath) / fname
            rel_posix = (rel_dir / fname).as_posix() if str(rel_dir) != "." else fname
            if _path_matches_ignore(rel_posix, pats):
                continue
            if exclude_tests and _is_test_path(rel_posix):
                continue
            try:
                resolved = fpath.resolve()
                resolved.relative_to(root)
            except Exception:
                continue
            if not fpath.is_file():
                continue
            results.append((rel_posix, fpath))
    return results


def _read_safe_text(fpath: Path) -> str | None:
    try:
        if fpath.stat().st_size > MAX_SCAN_BYTES:
            return None
        raw = fpath.read_bytes()
        if b"\x00" in raw[:4096]:
            return None
        return raw.decode("utf-8", errors="ignore")
    except OSError:
        return None


def _parse_csv_arg(val: str | None) -> list[str]:
    if not val:
        return []
    return [item.strip().lstrip("§") for item in val.split(",") if item.strip()]


def scan_repo(
    repo_path: Path,
    org_tier: str = "startup",
    *,
    only_files: list[str] | None = None,
    jurisdictions: list[str] | None = None,
    extra_modules: list[str] | None = None,
    extra_frameworks: list[str] | None = None,
    include_tier_baseline: bool = True,
) -> dict[str, Any]:
    """Safely profile a repository (or changed-file subset) without following escaping symlinks."""
    root = repo_path.resolve()
    ignore_patterns = load_sequrityignore(root)
    manifests: list[str] = []
    workflows: list[str] = []
    signal_hits: dict[str, int] = {name: 0 for name, _, _, _ in SIGNAL_SPECS}
    files_scanned = 0

    for rel_str, fpath in _iter_safe_repo_files(root, only_files=only_files, ignore_patterns=ignore_patterns):
        fname = fpath.name
        if rel_str.startswith(".github/workflows/") or fname in (".gitlab-ci.yml", "Jenkinsfile"):
            workflows.append(rel_str)
        # Record the suite's own validation workflow, then ignore its prose.
        if _profile_skips_content(root, rel_str):
            continue
        if fname in MANIFEST_PATTERNS or fname.endswith((".tf", ".graphql", ".graphqls", ".proto", ".csproj", ".sln")) or fname.startswith("Dockerfile"):
            manifests.append(rel_str)

        content = _read_safe_text(fpath)
        if content is None:
            continue

        files_scanned += 1
        for name, regex, _, _ in SIGNAL_SPECS:
            if regex.search(content):
                signal_hits[name] += 1

    active_mods: set[str] = {"3.2"} if only_files is not None else {"3.1", "3.2", "3.7"}
    if workflows:
        active_mods.add("3.6")
    if any(Path(m).name.startswith("Dockerfile") or m.endswith(("docker-compose.yml", "docker-compose.yaml")) for m in manifests):
        active_mods.add("8.6")
    if any(m.endswith("AndroidManifest.xml") for m in manifests):
        active_mods.update(["7.9", "7.15"])
    if any(m.endswith("Info.plist") for m in manifests):
        active_mods.update(["7.10", "7.15"])
    if any(m.endswith(("foundry.toml", "hardhat.config.js", "hardhat.config.ts", "Anchor.toml")) for m in manifests):
        active_mods.update(["8.3", "8.9"])
    if any(m.endswith(("wrangler.toml", "wrangler.jsonc", "firestore.rules", "storage.rules", "database.rules.json", "serverless.yml", "serverless.yaml")) for m in manifests):
        active_mods.update(["7.14", "7.15"])
    if any(m.endswith(".tf") for m in manifests):
        active_mods.update(["8.4", "8.5", "8.9"])

    compliance: set[str] = set(ORG_TIER_BASELINES.get(org_tier, ORG_TIER_BASELINES["startup"])) if include_tier_baseline else set()
    active_signals = {}
    for name, _, mods, grc in SIGNAL_SPECS:
        if signal_hits[name] > 0:
            active_signals[name] = signal_hits[name]
            active_mods.update(mods)
            compliance.update(grc)

    for j in jurisdictions or []:
        j_norm = j.upper()
        if j_norm in JURISDICTION_GRC_MAP:
            compliance.update(JURISDICTION_GRC_MAP[j_norm])
    for m in extra_modules or []:
        active_mods.add(m)
    for g in extra_frameworks or []:
        compliance.add(g)

    def mod_sort_key(mid: str) -> tuple[int, int, int]:
        a, b = mid.split(".")
        return (MODULE_TIER.get(mid, 5), int(a), int(b))

    ordered_mods = sorted(active_mods, key=mod_sort_key)
    ordered_grc = sorted(compliance, key=lambda x: (x[:2], int(x.split(".")[1])))

    return {
        "target_name": root.name,
        "date_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d"),
        "org_tier": org_tier,
        "files_scanned": files_scanned,
        "changed_files": sorted(set(only_files)) if only_files is not None else [],
        "manifests": sorted(set(manifests)),
        "workflows": sorted(set(workflows)),
        "signals": active_signals,
        "pass1_modules": ordered_mods[:8],
        "deferred_modules": ordered_mods[8:],
        "all_modules": ordered_mods,
        "compliance_candidates": ordered_grc,
    }


def _file_matches_globs(rel_posix: str, globs: list[str]) -> bool:
    fname = Path(rel_posix).name
    for g in globs:
        if g == "*" or fnmatch.fnmatch(fname, g) or fnmatch.fnmatch(rel_posix, g):
            return True
    return False


def _line_is_suppressed(line: str, rule_id: str) -> bool:
    m = re.search(r"sequrity-ignore(?::\s*([A-Z0-9_,-]+))?", line)
    if not m:
        return False
    if not m.group(1):
        return True
    ignored = {tok.strip() for tok in m.group(1).split(",") if tok.strip()}
    return rule_id in ignored


def _make_finding(rule_id: str, meta: dict[str, str], rel_posix: str, lineno: int, snippet: str) -> dict[str, Any]:
    return {
        "rule_id": rule_id,
        "file": rel_posix,
        "line": lineno,
        "severity": meta["severity"],
        "cwe": meta["cwe"],
        "module": meta["module"],
        "controls": meta["controls"],
        "title": meta["title"],
        "snippet": snippet,
        "remediation": meta["remediation"],
    }


def _scan_workflow_file(rel_posix: str, lines: list[str]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    full_text = "\n".join(lines)

    if not re.search(r"^permissions\s*:", full_text, re.M):
        if not any(_line_is_suppressed(l, "SEQ-CI-004") for l in lines[:10]):
            findings.append(_make_finding("SEQ-CI-004", STRUCTURAL_RULE_META["SEQ-CI-004"], rel_posix, 1, lines[0].strip()[:120] if lines else ""))

    if re.search(r"\bpull_request_target\b", full_text):
        for i, line in enumerate(lines, 1):
            if "github.event.pull_request.head" in line and not _line_is_suppressed(line, "SEQ-CI-001"):
                findings.append(_make_finding("SEQ-CI-001", STRUCTURAL_RULE_META["SEQ-CI-001"], rel_posix, i, line.strip()[:120]))

    in_run = False
    run_indent = 0
    untrusted_expr = re.compile(
        r"\$\{\{\s*github\.event\.(?:pull_request\.(?:title|body|head\.ref|head\.label)"
        r"|issue\.(?:title|body)|comment\.body|review\.body|head_commit\.message)"
    )
    for i, line in enumerate(lines, 1):
        stripped = line.strip()
        if stripped.startswith("#"):
            continue
        m_uses = re.match(r"^\s*-?\s*uses:\s*([^\s#]+)", line)
        if m_uses:
            ref = m_uses.group(1).strip("'\"")
            if not ref.startswith("./") and not ref.startswith("docker://") and not re.search(r"@[0-9a-f]{40}$", ref):
                if not _line_is_suppressed(line, "SEQ-CI-002"):
                    findings.append(_make_finding("SEQ-CI-002", STRUCTURAL_RULE_META["SEQ-CI-002"], rel_posix, i, f"uses: {ref}"))

        indent = len(line) - len(line.lstrip())
        if re.match(r"^\s*-?\s*run:\s*", line):
            in_run = True
            run_indent = indent
        elif in_run and stripped and indent <= run_indent and not stripped.startswith("-"):
            in_run = False

        if in_run and untrusted_expr.search(line) and not _line_is_suppressed(line, "SEQ-CI-003"):
            findings.append(_make_finding("SEQ-CI-003", STRUCTURAL_RULE_META["SEQ-CI-003"], rel_posix, i, stripped[:120]))

    return findings


def _scan_cors_file(rel_posix: str, lines: list[str]) -> list[dict[str, Any]]:
    """Detect wildcard CORS combined with credentials across single- or multi-line middleware configs."""
    findings: list[dict[str, Any]] = []
    win_size = 8
    wild_pat = re.compile(r"""(?:allow_origins\s*=\s*\[\s*["']\*["']\s*\]|origin\s*:\s*["']\*["']|Access-Control-Allow-Origin['":\s]+\*)""")
    cred_pat = re.compile(r"""(?:allow_credentials\s*=\s*True|credentials\s*:\s*true|Access-Control-Allow-Credentials['":\s]+true)""")

    reported_until = -1
    for i, line in enumerate(lines):
        if i <= reported_until:
            continue
        if wild_pat.search(line):
            lo = max(0, i - win_size)
            hi = min(len(lines), i + win_size + 1)
            window = lines[lo:hi]
            if any(cred_pat.search(wl) for wl in window) and not any(_line_is_suppressed(wl, "SEQ-CORS-001") for wl in window):
                findings.append(_make_finding("SEQ-CORS-001", STRUCTURAL_RULE_META["SEQ-CORS-001"], rel_posix, i + 1, line.strip()[:120]))
                reported_until = hi
    return findings


def _scan_dockerfile(rel_posix: str, lines: list[str]) -> list[dict[str, Any]]:
    """Detect pipe-to-shell remote execution and missing non-root USER in final Dockerfile stage."""
    findings: list[dict[str, Any]] = []
    pipe_rx = re.compile(r"\b(?:curl|wget)\b[^|;\n]{1,200}\|\s*(?:sh|bash|zsh)\b")
    last_from_line = 0
    final_stage_user: tuple[int, str] | None = None

    for i, line in enumerate(lines, 1):
        stripped = line.strip()
        if stripped.startswith("#"):
            continue
        if pipe_rx.search(line) and not _line_is_suppressed(line, "SEQ-DOCKER-001"):
            findings.append(_make_finding("SEQ-DOCKER-001", STRUCTURAL_RULE_META["SEQ-DOCKER-001"], rel_posix, i, stripped[:120]))
        if re.match(r"^FROM\s+", stripped, re.I):
            last_from_line = i
            final_stage_user = None
        m_u = re.match(r"^USER\s+(\S+)", stripped, re.I)
        if m_u:
            final_stage_user = (i, m_u.group(1).split(":")[0].lower())

    if last_from_line > 0:
        if final_stage_user is None or final_stage_user[1] in ("root", "0"):
            check_line = final_stage_user[0] if final_stage_user else last_from_line
            if not _line_is_suppressed(lines[check_line - 1], "SEQ-DOCKER-001"):
                detail = "final stage sets USER root" if final_stage_user else "final stage missing non-root USER"
                findings.append(_make_finding("SEQ-DOCKER-001", STRUCTURAL_RULE_META["SEQ-DOCKER-001"], rel_posix, check_line, detail))

    return findings


def run_static_scan(
    repo_path: Path,
    *,
    only_files: list[str] | None = None,
    exclude_tests: bool = False,
    ignore_rules: set[str] | None = None,
    only_rules: set[str] | None = None,
) -> dict[str, Any]:
    """Run deterministic, ReDoS-safe, secret-redacting static security pre-scan."""
    root = repo_path.resolve()
    ignore_patterns = load_sequrityignore(root)
    ign_r = {r.upper() for r in (ignore_rules or set())}
    only_r = {r.upper() for r in (only_rules or set())}

    def rule_enabled(rid: str) -> bool:
        if only_r and rid not in only_r:
            return False
        return rid not in ign_r

    findings: list[dict[str, Any]] = []
    files_scanned = 0

    for rel_posix, fpath in _iter_safe_repo_files(
        root,
        only_files=only_files,
        ignore_patterns=ignore_patterns,
        exclude_tests=exclude_tests,
    ):
        content = _read_safe_text(fpath)
        if content is None:
            continue
        files_scanned += 1
        lines = content.splitlines()
        fname = fpath.name

        if rel_posix.startswith(".github/workflows/") and rel_posix.endswith((".yml", ".yaml")):
            for f in _scan_workflow_file(rel_posix, lines):
                if rule_enabled(f["rule_id"]):
                    findings.append(f)

        if fname.endswith((".py", ".js", ".ts", ".mjs", ".cjs")) and rule_enabled("SEQ-CORS-001"):
            findings.extend(_scan_cors_file(rel_posix, lines))

        if (fname == "Dockerfile" or fname.startswith("Dockerfile.") or fname.endswith(".Dockerfile")) and rule_enabled("SEQ-DOCKER-001"):
            findings.extend(_scan_dockerfile(rel_posix, lines))

        applicable = [r for r in SCAN_RULES if rule_enabled(r["id"]) and _file_matches_globs(rel_posix, r["globs"])]
        for rule in applicable:
            rx: re.Pattern[str] = rule["regex"]
            for lineno, line in enumerate(lines, 1):
                m = rx.search(line)
                if not m:
                    continue
                if _line_is_suppressed(line, rule["id"]):
                    continue
                snippet = f"matched={redact_secret(m.group(0))}" if rule["redact"] else line.strip()[:120]
                findings.append(_make_finding(rule["id"], rule, rel_posix, lineno, snippet))

    findings.sort(key=lambda f: (SEV_RANK.get(f["severity"], 9), f["file"], f["line"], f["rule_id"]))
    by_sev = {s: sum(1 for f in findings if f["severity"] == s) for s in ("P0", "P1", "P2", "P3")}
    return {
        "target_name": root.name,
        "date_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d"),
        "files_scanned": files_scanned,
        "total_findings": len(findings),
        "by_severity": by_sev,
        "findings": findings,
    }


class DiffScope(NamedTuple):
    files: list[str]
    base_used: str | None
    head_used: str
    self_diff: bool
    warning: str
    inconclusive_detail: str


class SequrityArgumentParser(argparse.ArgumentParser):
    """Usage errors are exit 3 so exit 2 stays reserved for inconclusive gates."""

    def error(self, message: str) -> None:
        self.print_usage(sys.stderr)
        self.exit(EXIT_USAGE, f"{self.prog}: error: {message}\n")


def normalize_fail_on(value: str | None, *, default: str | None = None) -> str | None:
    """Accept P0–P3 and none, case-insensitively. Unknown values are a usage error."""
    if value is None:
        return default
    token = str(value).strip()
    if not token:
        return default
    low = token.lower()
    if low == "none":
        return "none"
    if low in {"p0", "p1", "p2", "p3"}:
        return low.upper()
    print(
        f"ERROR: unknown --fail-on {token!r}; expected P0, P1, P2, P3, or none",
        file=sys.stderr,
    )
    raise SystemExit(EXIT_USAGE)


def _blocking_findings(scan_result: dict[str, Any], fail_on: str | None) -> bool:
    if not fail_on or fail_on == "none":
        return False
    thresh = SEV_RANK[fail_on]
    return any(SEV_RANK.get(f["severity"], 9) <= thresh for f in scan_result["findings"])


def classify_scan_outcome(
    scan_result: dict[str, Any],
    *,
    self_diff: bool,
    fail_on: str | None,
    preset_detail: str = "",
) -> tuple[str, str]:
    """Return (outcome, detail). A blocking finding outranks an inconclusive scope."""
    if _blocking_findings(scan_result, fail_on):
        return "finding", ""
    if self_diff:
        return "inconclusive", preset_detail or INCONCLUSIVE_SELF_DIFF
    if scan_result["files_scanned"] == 0:
        return "inconclusive", preset_detail or INCONCLUSIVE_ZERO_FILES
    return "pass", ""


def _verdict_label(outcome: str, fail_on: str | None, has_findings: bool) -> str:
    if outcome == "inconclusive":
        return "INCONCLUSIVE"
    if outcome == "finding":
        return "BLOCK_MERGE"
    if has_findings and (not fail_on or fail_on == "none"):
        return "REVIEW"
    return "PASS"


def _finding_table(scan_result: dict[str, Any]) -> list[str]:
    rows = [
        "",
        f"> **{scan_result['total_findings']}** deterministic static lead(s) across `{scan_result['files_scanned']}` files "
        f"(`P0={scan_result['by_severity']['P0']}`, `P1={scan_result['by_severity']['P1']}`, `P2={scan_result['by_severity']['P2']}`). "
        f"Verify via `§2.3` 7-Question Gate. All secret values are pre-redacted.",
        "",
        "| Sev | Rule | Location | Module | CWE | Summary / Redacted Evidence |",
        "|---|---|---|---|---|---|",
    ]
    for finding in scan_result["findings"][:50]:
        evidence = finding["snippet"].replace("|", "\\|").replace("`", "'")
        rows.append(
            f"| **{finding['severity']}** | `{finding['rule_id']}` | `{finding['file']}:{finding['line']}` | "
            f"`§{finding['module']}` | `{finding['cwe']}` | {finding['title']} (`{evidence}`) |"
        )
    return rows


def findings_to_sarif(scan_result: dict[str, Any]) -> dict[str, Any]:
    """Emit spec-compliant SARIF 2.1.0 JSON compatible with GitHub Code Scanning."""
    rules_map: dict[str, dict[str, Any]] = {}
    for rid, r in get_all_rule_catalog().items():
        rules_map[rid] = {
            "id": rid,
            "name": rid.replace("-", ""),
            "shortDescription": {"text": r["title"]},
            "fullDescription": {"text": f"{r['title']} — {r['remediation']}"},
            "help": {"text": r["remediation"]},
            "properties": {
                "security-severity": "9.5" if r["severity"] == "P0" else ("7.5" if r["severity"] == "P1" else "4.5"),
                "tags": ["security", r["cwe"], f"sequrity-section-{r['module']}"],
            },
        }

    results = []
    for f in scan_result["findings"]:
        level = "error" if f["severity"] in ("P0", "P1") else "warning"
        results.append({
            "ruleId": f["rule_id"],
            "level": level,
            "message": {
                "text": f"[{f['severity']}] {f['title']} ({f['cwe']}, sequrity §{f['module']}): {f['snippet']}"
            },
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": f["file"]},
                        "region": {"startLine": f["line"]},
                    }
                }
            ],
            "properties": {
                "severity": f["severity"],
                "cwe": f["cwe"],
                "sequrity_module": f["module"],
                "controls": f["controls"],
            },
        })

    run: dict[str, Any] = {
        "tool": {
            "driver": {
                "name": "sequrity_cli",
                "version": CLI_VERSION,
                "informationUri": "https://github.com/smolboon/sequrity",
                "rules": list(rules_map.values()),
            }
        },
        "results": results,
    }
    if scan_result.get("outcome") == "inconclusive":
        detail = scan_result.get("outcome_detail") or INCONCLUSIVE_ZERO_FILES
        run["invocations"] = [
            {
                "executionSuccessful": False,
                "toolExecutionNotifications": [
                    {
                        "descriptor": {"id": "INCONCLUSIVE"},
                        "message": {"text": detail},
                        "level": "error",
                    }
                ],
            }
        ]

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [run],
    }


def format_scan_markdown(scan_result: dict[str, Any], *, fail_on: str | None = None) -> str:
    fail_on_norm = fail_on if fail_on in (None, *FAIL_ON_VALUES) else normalize_fail_on(fail_on)
    outcome = scan_result.get("outcome")
    detail = scan_result.get("outcome_detail") or ""
    if outcome not in {"pass", "finding", "inconclusive"}:
        outcome, detail = classify_scan_outcome(
            scan_result,
            self_diff=bool(scan_result.get("self_diff")),
            fail_on=fail_on_norm,
            preset_detail=detail,
        )
    label = _verdict_label(outcome, fail_on_norm, bool(scan_result["findings"]))
    if outcome == "inconclusive":
        banner = detail or INCONCLUSIVE_ZERO_FILES
        rows = [
            f"## `sequrity` Static Pre-Scan — `{label}`",
            "",
            f"> {banner} Not a pass.",
        ]
        if scan_result["findings"]:
            rows.extend(_finding_table(scan_result))
        return "\n".join(rows)
    if not scan_result["findings"]:
        return (
            f"## `sequrity` Static Pre-Scan — `{label}`\n\n"
            f"> Zero high-confidence P0–P2 static leads detected across `{scan_result['files_scanned']}` scanned file(s). "
            f"Proceed with manual/LLM authZ, tenant-isolation, and business-logic review."
        )
    rows = [f"## `sequrity` Static Pre-Scan — `{label}`", *_finding_table(scan_result)]
    return "\n".join(rows)


def _git_run(repo: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True)


def _rev_parse(repo: Path, ref: str) -> str | None:
    result = _git_run(repo, "rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}")
    if result.returncode != 0:
        return None
    sha = result.stdout.strip()
    return sha or None


def _current_branch(repo: Path) -> str | None:
    result = _git_run(repo, "symbolic-ref", "--quiet", "--short", "HEAD")
    if result.returncode != 0:
        return None
    name = result.stdout.strip()
    return name or None


def _diff_name_only(repo: Path, base: str, head: str) -> list[str] | None:
    for args in (
        ["diff", "--name-only", "--diff-filter=ACMR", f"{base}...{head}"],
        ["diff", "--name-only", "--diff-filter=ACMR", base, head],
    ):
        result = _git_run(repo, *args)
        if result.returncode == 0:
            return [line.strip() for line in result.stdout.splitlines() if line.strip()]
    return None


def _untracked_files(repo: Path) -> list[str]:
    result = _git_run(repo, "ls-files", "--others", "--exclude-standard")
    if result.returncode != 0:
        print(f"ERROR: git ls-files failed: {result.stderr.strip()}", file=sys.stderr)
        raise SystemExit(EXIT_USAGE)
    return [line.strip() for line in result.stdout.splitlines() if line.strip()]


def _dedupe_paths(items: list[str]) -> list[str]:
    seen: set[str] = set()
    ordered: list[str] = []
    for item in items:
        if item and item not in seen:
            seen.add(item)
            ordered.append(item)
    return ordered


def _default_branch_fallback_warning(branch: str) -> str:
    return (
        "WARNING: sequrity diff scope fell back to HEAD~1\n"
        f"  branch: {branch}\n"
        "  reason: no --base was given on the default branch; "
        f"{branch}...HEAD compares that commit to itself and would scan nothing\n"
        "  scanned: HEAD~1..HEAD only — this is not a full-history or merge-range scan\n"
        "  to choose a range: pass --base <ref>"
    )


def _resolve_feature_base(repo: Path, head_ref: str, head_sha: str) -> tuple[list[str], str | None, bool, str]:
    """Pick the first base that is not the same commit as HEAD. A self-comparison is inconclusive."""
    saw_self = False
    last_err = ""
    for candidate in ("main", "origin/main", "master", "HEAD~1"):
        candidate_sha = _rev_parse(repo, candidate)
        if candidate_sha is None:
            continue
        if candidate_sha == head_sha:
            saw_self = True
            continue
        names = _diff_name_only(repo, candidate, head_ref)
        if names is None:
            last_err = f"git diff {candidate}..{head_ref} failed"
            continue
        return names, candidate, False, ""
    if saw_self:
        return [], None, True, INCONCLUSIVE_SELF_DIFF
    print(
        f"ERROR: unable to resolve git diff ({last_err or 'no base ref'}). Pass --files or --base <ref>.",
        file=sys.stderr,
    )
    raise SystemExit(EXIT_USAGE)


def resolve_git_changed_files(
    repo: Path,
    base: str | None,
    head: str | None,
    staged: bool,
    include_untracked: bool = False,
) -> DiffScope:
    head_ref = head or "HEAD"
    if staged:
        result = _git_run(repo, "diff", "--cached", "--name-only", "--diff-filter=ACMR")
        if result.returncode != 0:
            print(f"ERROR: git diff --cached failed: {result.stderr.strip()}", file=sys.stderr)
            raise SystemExit(EXIT_USAGE)
        files = [line.strip() for line in result.stdout.splitlines() if line.strip()]
        if include_untracked:
            files = _dedupe_paths(files + _untracked_files(repo))
        return DiffScope(files, "--staged", head_ref, False, "", "")

    head_sha = _rev_parse(repo, head_ref)
    if head_sha is None:
        print(
            f"ERROR: unable to resolve git revision {head_ref!r} "
            "(not a git repository, or the ref does not exist).",
            file=sys.stderr,
        )
        raise SystemExit(EXIT_USAGE)

    warning = ""
    detail = ""
    self_diff = False
    base_used: str | None = None
    files: list[str] = []

    if base:
        base_sha = _rev_parse(repo, base)
        if base_sha is None:
            print(
                f"ERROR: unable to resolve git base {base!r}. Pass --files or a valid --base.",
                file=sys.stderr,
            )
            raise SystemExit(EXIT_USAGE)
        base_used = base
        if base_sha == head_sha:
            self_diff = True
            detail = INCONCLUSIVE_SELF_DIFF
        else:
            names = _diff_name_only(repo, base, head_ref)
            if names is None:
                print(f"ERROR: git diff {base}..{head_ref} failed.", file=sys.stderr)
                raise SystemExit(EXIT_USAGE)
            files = names
    else:
        branch = _current_branch(repo)
        if branch in DEFAULT_DIFF_BRANCHES:
            warning = _default_branch_fallback_warning(branch)
            base_used = "HEAD~1"
            parent = _rev_parse(repo, "HEAD~1")
            if parent is None or parent == head_sha:
                self_diff = True
                detail = (
                    "INCONCLUSIVE — HEAD~1 does not exist; no diff range (Not Tested)"
                    if parent is None
                    else INCONCLUSIVE_SELF_DIFF
                )
            else:
                names = _diff_name_only(repo, "HEAD~1", head_ref)
                if names is None:
                    print("ERROR: git diff HEAD~1 failed.", file=sys.stderr)
                    raise SystemExit(EXIT_USAGE)
                files = names
        else:
            files, base_used, self_diff, detail = _resolve_feature_base(repo, head_ref, head_sha)

    if include_untracked:
        files = _dedupe_paths(files + _untracked_files(repo))
    return DiffScope(files, base_used, head_ref, self_diff, warning, detail)


def format_profile_yaml(profile: dict[str, Any], full_bytes: int, bundle_bytes: int) -> str:
    pct = (1.0 - (bundle_bytes / full_bytes)) * 100.0 if full_bytes else 0.0
    lines = [
        "```yaml",
        "repo_profile:",
        f"  target_name: \"{profile['target_name']}\"",
        f"  date_utc: \"{profile['date_utc']}\"",
        f"  org_tier: \"{profile['org_tier']}\"",
        f"  files_scanned: {profile['files_scanned']}",
    ]
    if profile.get("changed_files"):
        lines.append(f"  changed_files: {json.dumps(profile['changed_files'])}")
    lines.extend([
        f"  detected_signals: {json.dumps(profile['signals'])}",
        f"  pass1_modules: {json.dumps(profile['pass1_modules'])}   # Tier 1->5 (cap <= 8)",
        f"  deferred_modules: {json.dumps(profile['deferred_modules'])}",
        f"  compliance_candidates: {json.dumps(profile['compliance_candidates'])}",
        f"  context_savings: \"{bundle_bytes/1024:.1f} KB (~{bundle_bytes//4:,} tok) vs {full_bytes/1024:.1f} KB full (-{pct:.1f}%)\"",
        "```",
    ])
    return "\n".join(lines)


def build_bundle(
    profile: dict[str, Any],
    parts: dict[str, str],
    modules: dict[str, str],
    *,
    include_all_passes: bool = True,
    lite_core: bool = True,
    prompt_letter: str = "A",
    pr_mode: bool = False,
    scan_result: dict[str, Any] | None = None,
) -> str:
    """Assemble a custom repo- or PR-tailored playbook containing ONLY matched modules + verification gates."""
    selected_sec = profile["all_modules"] if include_all_passes else profile["pass1_modules"]
    selected_grc = profile["compliance_candidates"]

    grc_with_preambles: list[str] = []
    for prefix in ("9A", "9B", "9C"):
        track_items = [g for g in selected_grc if g.startswith(f"{prefix}.")]
        if track_items:
            if f"{prefix}.0" in modules:
                grc_with_preambles.append(f"{prefix}.0")
            grc_with_preambles.extend(track_items)

    title_kind = "PR Diff Security Gate Bundle" if pr_mode else "Audit Bundle"
    chunks: list[str] = []
    chunks.append(
        f"# Custom `sequrity` {title_kind} — `{profile['target_name']}`\n\n"
        f"> Auto-generated on `{profile['date_utc']}` (`org_tier={profile['org_tier']}`) · "
        f"**{len(selected_sec)}** security modules + **{len(selected_grc)}** compliance frameworks · "
        f"100% LLM-agnostic."
    )

    if scan_result is not None:
        chunks.append(format_scan_markdown(scan_result))

    prompt_block = extract_prompt(parts, prompt_letter)
    if prompt_block:
        chunks.append(f"## Active Prompt\n\n{prompt_block}")

    if lite_core:
        core_ids = ["2.3", "2.4", "2.5"] if pr_mode else ["2.1", "2.3", "2.4", "2.5"]
        chunks.append("## Core Workflow & Verification Gates (Micro-Core)\n\n" + "\n\n---\n\n".join(modules[i] for i in core_ids if i in modules))
    else:
        chunks.append(parts.get("0", ""))
        chunks.append(parts.get("2", ""))

    sec_blocks = [modules[m] for m in selected_sec if m in modules]
    if sec_blocks:
        chunks.append("## Routed Security Hardening Modules\n\n" + "\n\n---\n\n".join(sec_blocks))

    grc_blocks = [modules[g] for g in grc_with_preambles if g in modules]
    if grc_blocks:
        chunks.append("## Routed Compliance Framework Modules\n\n" + "\n\n---\n\n".join(grc_blocks))

    return "\n\n---\n\n".join(chunks) + "\n"


def _require_playbook(path_str: str) -> Path:
    p = Path(path_str)
    if not p.is_file():
        print(f"ERROR: playbook not found: {p}", file=sys.stderr)
        raise SystemExit(EXIT_USAGE)
    return p


def _require_repo(path_str: str) -> Path:
    p = Path(path_str)
    if not p.is_dir():
        print(f"ERROR: repository directory not found: {p}", file=sys.stderr)
        raise SystemExit(EXIT_USAGE)
    return p


def cmd_profile(args: argparse.Namespace) -> int:
    playbook = _require_playbook(args.playbook)
    repo = _require_repo(args.repo)
    parts, modules = parse_playbook_sections(playbook)
    profile = scan_repo(
        repo,
        org_tier=args.org_tier,
        jurisdictions=_parse_csv_arg(args.jurisdictions),
        extra_modules=_parse_csv_arg(args.include_modules),
        extra_frameworks=_parse_csv_arg(args.frameworks),
    )
    bundle_preview = build_bundle(profile, parts, modules, include_all_passes=True, lite_core=True)
    full_bytes = playbook.stat().st_size
    bundle_bytes = len(bundle_preview.encode("utf-8"))
    if args.json:
        profile["full_playbook_bytes"] = full_bytes
        profile["tailored_bundle_bytes"] = bundle_bytes
        profile["context_reduction_pct"] = round((1.0 - bundle_bytes / full_bytes) * 100.0, 1)
        print(json.dumps(profile, indent=2))
    else:
        print(format_profile_yaml(profile, full_bytes, bundle_bytes))
    return 0


def cmd_bundle(args: argparse.Namespace) -> int:
    playbook = _require_playbook(args.playbook)
    repo = _require_repo(args.repo)
    parts, modules = parse_playbook_sections(playbook)
    scan_res = run_static_scan(repo) if args.include_scan else None
    extra_mods = _parse_csv_arg(args.include_modules)
    if scan_res:
        extra_mods.extend(f["module"] for f in scan_res["findings"])
    profile = scan_repo(
        repo,
        org_tier=args.org_tier,
        jurisdictions=_parse_csv_arg(args.jurisdictions),
        extra_modules=extra_mods,
        extra_frameworks=_parse_csv_arg(args.frameworks),
    )
    bundle = build_bundle(
        profile,
        parts,
        modules,
        include_all_passes=(args.pass_mode == "all"),
        lite_core=args.lite,
        prompt_letter=args.prompt,
        scan_result=scan_res,
    )
    return _emit_bundle(bundle, profile, playbook.stat().st_size, args.out)


def cmd_pr_bundle(args: argparse.Namespace) -> int:
    playbook = _require_playbook(args.playbook)
    repo = _require_repo(args.repo)
    parts, modules = parse_playbook_sections(playbook)

    self_diff = False
    preset_detail = ""
    if args.files:
        changed_files = args.files
    else:
        scope = resolve_git_changed_files(
            repo, args.base, args.head, args.staged, include_untracked=args.include_untracked,
        )
        if scope.warning:
            print(scope.warning, file=sys.stderr)
        changed_files = scope.files
        self_diff = scope.self_diff
        preset_detail = scope.inconclusive_detail

    scan_res = None
    if args.include_scan:
        scan_res = run_static_scan(repo, only_files=changed_files)
        outcome, detail = classify_scan_outcome(
            scan_res, self_diff=self_diff, fail_on=None, preset_detail=preset_detail,
        )
        scan_res["outcome"] = outcome
        scan_res["outcome_detail"] = detail
        scan_res["self_diff"] = self_diff
    extra_mods = _parse_csv_arg(args.include_modules)
    if scan_res:
        extra_mods.extend(f["module"] for f in scan_res["findings"])

    profile = scan_repo(
        repo,
        org_tier=args.org_tier,
        only_files=changed_files,
        jurisdictions=_parse_csv_arg(args.jurisdictions),
        extra_modules=extra_mods,
        extra_frameworks=_parse_csv_arg(args.frameworks),
        include_tier_baseline=False,
    )
    bundle = build_bundle(
        profile,
        parts,
        modules,
        include_all_passes=True,
        lite_core=True,
        prompt_letter="B",
        pr_mode=True,
        scan_result=scan_res,
    )
    return _emit_bundle(bundle, profile, playbook.stat().st_size, args.out)


def _emit_bundle(bundle: str, profile: dict[str, Any], full_bytes: int, out_arg: str | None) -> int:
    b_bytes = len(bundle.encode("utf-8"))
    pct = (1.0 - b_bytes / full_bytes) * 100.0
    header_card = format_profile_yaml(profile, full_bytes, b_bytes)
    final_bundle = bundle.replace("\n\n---\n\n", f"\n\n{header_card}\n\n---\n\n", 1)
    if out_arg:
        out_path = Path(out_arg)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(final_bundle, encoding="utf-8")
        print(
            f"Wrote tailored bundle to {out_path}: {b_bytes/1024:.1f} KB (~{b_bytes//4:,} tok) "
            f"vs {full_bytes/1024:.1f} KB full (-{pct:.1f}% context)",
            file=sys.stderr,
        )
    else:
        sys.stdout.write(final_bundle)
        print(
            f"[sequrity_cli] {b_bytes/1024:.1f} KB (~{b_bytes//4:,} tok) vs {full_bytes/1024:.1f} KB (-{pct:.1f}%)",
            file=sys.stderr,
        )
    return 0


def _attach_scan_outcome(
    result: dict[str, Any],
    *,
    self_diff: bool,
    fail_on: str | None,
    preset_detail: str,
) -> tuple[str, str]:
    outcome, detail = classify_scan_outcome(
        result, self_diff=self_diff, fail_on=fail_on, preset_detail=preset_detail,
    )
    result["outcome"] = outcome
    result["outcome_detail"] = detail
    result["self_diff"] = self_diff
    return outcome, detail


def cmd_scan(args: argparse.Namespace) -> int:
    repo = _require_repo(args.repo)
    fail_on = normalize_fail_on(args.fail_on)
    only_files: list[str] | None = None
    self_diff = False
    preset_detail = ""
    if args.files:
        only_files = args.files
    elif args.changed_only or args.staged:
        scope = resolve_git_changed_files(
            repo, args.base, args.head, args.staged, include_untracked=args.include_untracked,
        )
        if scope.warning:
            print(scope.warning, file=sys.stderr)
        only_files = scope.files
        self_diff = scope.self_diff
        preset_detail = scope.inconclusive_detail

    result = run_static_scan(
        repo,
        only_files=only_files,
        exclude_tests=args.exclude_tests,
        ignore_rules=set(_parse_csv_arg(args.ignore_rules)),
        only_rules=set(_parse_csv_arg(args.only_rules)),
    )
    outcome, detail = _attach_scan_outcome(
        result, self_diff=self_diff, fail_on=fail_on, preset_detail=preset_detail,
    )
    label = _verdict_label(outcome, fail_on, bool(result["findings"]))
    if args.format == "sarif":
        payload = json.dumps(findings_to_sarif(result), indent=2) + "\n"
    elif args.format == "json":
        payload = json.dumps(result, indent=2) + "\n"
    elif args.format == "markdown":
        payload = format_scan_markdown(result, fail_on=fail_on) + "\n"
    else:
        lines = [
            f"sequrity scan: {result['target_name']} | files={result['files_scanned']} | "
            f"findings={result['total_findings']} (P0={result['by_severity']['P0']}, "
            f"P1={result['by_severity']['P1']}, P2={result['by_severity']['P2']}) | outcome={label}"
        ]
        if outcome == "inconclusive" and detail:
            lines.append(detail)
        for finding in result["findings"]:
            lines.append(
                f"  [{finding['severity']}] {finding['file']}:{finding['line']}  {finding['rule_id']} "
                f"(§{finding['module']} / {finding['cwe']}) {finding['title']} :: {finding['snippet']}"
            )
        payload = "\n".join(lines) + "\n"

    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(payload, encoding="utf-8")
    else:
        sys.stdout.write(payload)

    if outcome == "finding":
        return EXIT_FINDING
    if outcome == "inconclusive" and not args.allow_inconclusive:
        return EXIT_INCONCLUSIVE
    return EXIT_PASS


def cmd_explain(args: argparse.Namespace) -> int:
    catalog = get_all_rule_catalog()
    if args.list or not args.rule_id:
        print(f"=== sequrity Static Pre-Scanner Rules ({len(catalog)}) ===")
        for rid, meta in sorted(catalog.items(), key=lambda kv: (SEV_RANK.get(kv[1]["severity"], 9), kv[0])):
            print(f"  {rid:<15} [{meta['severity']}] §{meta['module']:<5} {meta['cwe']:<9} {meta['title']}")
        return 0

    rid = args.rule_id.strip().upper()
    if rid not in catalog:
        print(f"ERROR: unknown rule ID '{args.rule_id}'. Run `sequrity_cli.py explain --list`.", file=sys.stderr)
        return EXIT_USAGE
    meta = catalog[rid]
    print(f"Rule:        {rid} [{meta['severity']}]")
    print(f"Title:       {meta['title']}")
    print(f"CWE:         {meta['cwe']}")
    print(f"Playbook:    sequrity.md §{meta['module']}")
    print(f"Controls:    {meta['controls']}")
    print(f"Targets:     {meta['globs']}")
    print(f"Remediation: {meta['remediation']}")
    print(f"Suppress:    add `# sequrity-ignore: {rid}` (or `// sequrity-ignore: {rid}`) inline")

    if args.with_module:
        playbook = _require_playbook(args.playbook)
        _, modules = parse_playbook_sections(playbook)
        mod_body = modules.get(meta["module"])
        if mod_body:
            print("\n---\n")
            print(mod_body)
    return 0


def cmd_init(args: argparse.Namespace) -> int:
    repo = _require_repo(args.repo).resolve()
    profile = scan_repo(repo, org_tier=args.org_tier, jurisdictions=_parse_csv_arg(args.jurisdictions))

    ignore_path = repo / ".sequrityignore"
    starter_ignore = (
        "# Paths excluded from `sequrity_cli.py scan` and `profile`\n"
        "# Generated by sequrity_cli.py init\n"
        "*.min.js\n"
        "*.map\n"
        "fixtures/\n"
        "testdata/\n"
    )
    created_ignore = False
    if not ignore_path.exists() or args.force:
        ignore_path.write_text(starter_ignore, encoding="utf-8")
        created_ignore = True

    jur_line = f"          jurisdictions: {args.jurisdictions}\n" if args.jurisdictions else ""
    summary = (
        f"# sequrity init — {profile['target_name']} (org_tier={args.org_tier})\n"
        f"# Detected signals: {', '.join(profile['signals'].keys()) or 'baseline'}\n"
        f"# Routed modules ({len(profile['all_modules'])}): {', '.join(profile['all_modules'])}\n"
        f"# Compliance ({len(profile['compliance_candidates'])}): {', '.join(profile['compliance_candidates'])}\n"
        f"# .sequrityignore: {'wrote starter file' if created_ignore else 'preserved existing file (use --force to overwrite)'}\n\n"
        "## 1) Drop-in GitHub Actions PR Gate (.github/workflows/sequrity.yml)\n"
        "```yaml\n"
        "name: Sequrity PR Gate\n"
        "on:\n"
        "  pull_request:\n"
        "permissions: {}\n"
        "jobs:\n"
        "  sequrity:\n"
        "    runs-on: ubuntu-latest\n"
        "    permissions:\n"
        "      contents: read\n"
        "      security-events: write\n"
        "    steps:\n"
        "      - uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11 # v4.1.1\n"
        "        with:\n"
        "          fetch-depth: 0\n"
        "          persist-credentials: false\n"
        f"      - uses: smolboon/sequrity@{RELEASE_PIN_SHA} # {RELEASE_PIN_VERSION}\n"
        "        with:\n"
        "          mode: pr-gate\n"
        f"          org-tier: {args.org_tier}\n"
        f"{jur_line}"
        "          fail-on: P1\n"
        "          sarif-file: sequrity.sarif\n"
        "```\n\n"
        "## 2) Drop-in Local Pre-Commit Hook (.pre-commit-config.yaml)\n"
        "```yaml\n"
        "repos:\n"
        "  - repo: https://github.com/smolboon/sequrity\n"
        f"    rev: {RELEASE_PIN_VERSION}\n"
        "    hooks:\n"
        "      - id: sequrity-scan\n"
        "```\n"
    )
    sys.stdout.write(summary)
    return 0


def cmd_slice(args: argparse.Namespace) -> int:
    playbook = _require_playbook(args.playbook)
    parts, modules = parse_playbook_sections(playbook)
    catalog = get_all_rule_catalog()
    selected: list[str] = []
    missing: list[str] = []
    for raw_id in args.ids:
        cid = raw_id.strip().lstrip("§").replace("Part ", "")
        upper_id = cid.upper()
        if upper_id in catalog:
            meta = catalog[upper_id]
            header = f"> Rule `{upper_id}` [{meta['severity']}] ({meta['cwe']}) -> `sequrity.md §{meta['module']}`: {meta['remediation']}"
            mod_body = modules.get(meta["module"], "")
            selected.append(f"{header}\n\n{mod_body}".strip())
        elif cid in modules:
            selected.append(modules[cid])
        elif cid in parts:
            selected.append(parts[cid])
        else:
            missing.append(raw_id)
    if missing:
        print(f"ERROR: unknown Part/module/rule ID(s): {', '.join(missing)}", file=sys.stderr)
        return EXIT_USAGE
    out = "\n\n---\n\n".join(selected) + "\n"
    sys.stdout.write(out)
    b = len(out.encode("utf-8"))
    print(f"[sequrity_cli] sliced {len(selected)} section(s): {b/1024:.1f} KB (~{b//4:,} tok)", file=sys.stderr)
    return 0


def cmd_list(args: argparse.Namespace) -> int:
    playbook = _require_playbook(args.playbook)
    parts, modules = parse_playbook_sections(playbook)
    if args.kind in ("all", "parts"):
        print(f"=== Parts ({len(parts)}) ===")
        for pid, body in parts.items():
            title = body.splitlines()[0].lstrip("# ").strip()
            b = len(body.encode("utf-8"))
            print(f"  {pid:<4}  {b/1024:5.1f} KB (~{b//4:6,} tok)  {title}")
    if args.kind in ("all", "modules"):
        print(f"=== Modules ({len(modules)}) ===")
        for mid, body in modules.items():
            title = body.splitlines()[0].lstrip("# ").strip()
            b = len(body.encode("utf-8"))
            print(f"  {mid:<5} {b/1024:5.1f} KB (~{b//4:6,} tok)  {title}")
    return 0


def cmd_diff(args: argparse.Namespace) -> int:
    repo = _require_repo(args.repo).resolve()
    snap_dir = Path(args.snapshot_dir) if args.snapshot_dir else (repo / ".security-snapshots")
    snap_file = snap_dir / "manifest.json"
    current = scan_repo(repo, org_tier=args.org_tier)
    report: dict[str, Any] = {"baseline_exists": snap_file.is_file(), "deltas": {}}

    if snap_file.is_file():
        prev = json.loads(snap_file.read_text(encoding="utf-8"))
        for key in ("manifests", "workflows", "all_modules", "compliance_candidates"):
            old_s, new_s = set(prev.get(key, [])), set(current.get(key, []))
            added, removed = sorted(new_s - old_s), sorted(old_s - new_s)
            if added or removed:
                report["deltas"][key] = {"added": added, "removed": removed}
    else:
        report["deltas"]["initial_surface"] = {
            "manifests": current["manifests"],
            "workflows": current["workflows"],
            "modules": current["all_modules"],
        }

    if args.save:
        snap_dir.mkdir(parents=True, exist_ok=True)
        tmp = snap_file.with_suffix(".json.tmp")
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(current, fh, indent=2)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, snap_file)
        report["saved_snapshot"] = str(snap_file)

    print(json.dumps(report, indent=2))
    return 0


def _add_routing_flags(sp: argparse.ArgumentParser) -> None:
    sp.add_argument("--org-tier", choices=["startup", "enterprise", "regulated"], default="startup")
    sp.add_argument("--jurisdictions", help="Comma-separated geo codes (EU,UK,US-CA,US-FED,US-DOD,IN,BR,VN,SA,AE,AU,NZ)")
    sp.add_argument("--include-modules", help="Comma-separated extra §X.Y security module IDs (e.g., 7.14,8.3)")
    sp.add_argument("--frameworks", help="Comma-separated extra 9X.Y GRC framework IDs (e.g., 9B.1,9C.4)")
    sp.add_argument("--playbook", default=argparse.SUPPRESS, help="Path to sequrity.md")


def build_parser() -> argparse.ArgumentParser:
    p = SequrityArgumentParser(
        prog="sequrity_cli.py",
        description="Zero-dependency profiler, slicer, SARIF pre-scanner & bundle builder for sequrity.md",
    )
    p.add_argument("--playbook", default=str(DEFAULT_PLAYBOOK), help="Path to sequrity.md")
    sub = p.add_subparsers(dest="command", required=True, parser_class=SequrityArgumentParser)

    sp_prof = sub.add_parser("profile", help="Profile a repository and output its Repo Profile Card")
    sp_prof.add_argument("repo", nargs="?", default=".")
    sp_prof.add_argument("--json", action="store_true")
    _add_routing_flags(sp_prof)
    sp_prof.set_defaults(func=cmd_profile)

    sp_bun = sub.add_parser("bundle", help="Generate a repo-tailored custom .md playbook with ONLY matched modules")
    sp_bun.add_argument("repo", nargs="?", default=".")
    sp_bun.add_argument("--pass-mode", choices=["1", "all"], default="all", help="Include Pass-1 (<=8 modules) or all matched")
    sp_bun.add_argument("--lite", action="store_true", default=True, help="Use compact §2.1/2.3-2.5 Micro-Core (default)")
    sp_bun.add_argument("--full-core", dest="lite", action="store_false", help="Include full Parts 0 & 2 instead of Micro-Core")
    sp_bun.add_argument("--prompt", choices=["A", "B", "C", "D", "E", "F", "G"], default="A")
    sp_bun.add_argument("--include-scan", action="store_true", help="Embed redacted deterministic pre-scan leads in the bundle")
    sp_bun.add_argument("--out", "-o", help="Output file path (defaults to stdout)")
    _add_routing_flags(sp_bun)
    sp_bun.set_defaults(func=cmd_bundle)

    sp_pr = sub.add_parser("pr-bundle", help="Generate a surgical git-diff-scoped PR Gate bundle (~90-97%% context reduction)")
    sp_pr.add_argument("repo", nargs="?", default=".")
    sp_pr.add_argument(
        "--base",
        help="Git base ref for the diff. On main/master with no --base, falls back to HEAD~1 and prints a warning",
    )
    sp_pr.add_argument("--head", default="HEAD", help="Git head ref for diff (default: HEAD)")
    sp_pr.add_argument("--staged", action="store_true", help="Use staged git changes (`git diff --cached`)")
    sp_pr.add_argument(
        "--include-untracked",
        action=argparse.BooleanOptionalAction,
        default=False,
        help="Also include untracked, non-ignored files in the diff scope (default: false)",
    )
    sp_pr.add_argument("--files", nargs="+", help="Explicit relative file paths (bypass git diff)")
    sp_pr.add_argument("--include-scan", action="store_true", help="Embed redacted pre-scan leads for changed files")
    sp_pr.add_argument("--out", "-o", help="Output file path (defaults to stdout)")
    _add_routing_flags(sp_pr)
    sp_pr.set_defaults(func=cmd_pr_bundle)

    sp_sc = sub.add_parser(
        "scan",
        help="Run fast deterministic local security pre-scan (text/JSON/Markdown/SARIF 2.1.0)",
        description="Exit 0 pass, 1 finding at or above --fail-on, 2 inconclusive, 3 usage or infrastructure error.",
    )
    sp_sc.add_argument("repo", nargs="?", default=".")
    sp_sc.add_argument("--format", choices=["text", "json", "markdown", "sarif"], default="text")
    sp_sc.add_argument(
        "--fail-on",
        help="Exit 1 if any finding is at or above this severity (P0, P1, P2, P3, or none; case-insensitive). Unknown values exit 3",
    )
    sp_sc.add_argument("--exclude-tests", action="store_true", help="Skip standard test and fixture paths")
    sp_sc.add_argument("--ignore-rules", help="Comma-separated rule IDs to skip (e.g., SEQ-CI-004,SEQ-IAC-002)")
    sp_sc.add_argument("--only-rules", help="Comma-separated rule IDs to run exclusively")
    sp_sc.add_argument(
        "--changed-only",
        action="store_true",
        help="Scan only git-changed files vs --base. On main/master with no --base, compare HEAD~1 and warn. 0 files is inconclusive",
    )
    sp_sc.add_argument("--staged", action="store_true", help="Scan only staged git files")
    sp_sc.add_argument(
        "--base",
        help="Git base ref when --changed-only is set. A base that resolves to the same commit as --head is inconclusive",
    )
    sp_sc.add_argument("--head", default="HEAD", help="Git head ref when --changed-only is set")
    sp_sc.add_argument(
        "--include-untracked",
        action=argparse.BooleanOptionalAction,
        default=False,
        help="With --changed-only/--staged, also scan untracked non-ignored files (default: false)",
    )
    sp_sc.add_argument(
        "--allow-inconclusive",
        action="store_true",
        help="Exit 0 when the scan is inconclusive. The report still says INCONCLUSIVE, never PASS",
    )
    sp_sc.add_argument("--files", nargs="+", help="Scan only explicit relative file paths")
    sp_sc.add_argument("--out", "-o", help="Write report to file instead of stdout")
    sp_sc.set_defaults(func=cmd_scan)

    sp_ex = sub.add_parser("explain", help="Explain a SEQ-* rule ID (or --list all rules) and link its sequrity.md section")
    sp_ex.add_argument("rule_id", nargs="?", help="Rule ID such as SEQ-BAAS-001 or SEQ-AI-001")
    sp_ex.add_argument("--list", action="store_true", help="List all deterministic pre-scanner rules")
    sp_ex.add_argument("--with-module", action="store_true", help="Also print the mapped sequrity.md §X.Y section")
    sp_ex.add_argument("--playbook", default=argparse.SUPPRESS, help="Path to sequrity.md")
    sp_ex.set_defaults(func=cmd_explain)

    sp_in = sub.add_parser("init", help="Scaffold .sequrityignore and print tailored CI and pre-commit starter configs")
    sp_in.add_argument("repo", nargs="?", default=".")
    sp_in.add_argument("--org-tier", choices=["startup", "enterprise", "regulated"], default="startup")
    sp_in.add_argument("--jurisdictions", help="Comma-separated geo codes (EU,UK,US-CA,IN,...)")
    sp_in.add_argument("--force", action="store_true", help="Overwrite an existing .sequrityignore")
    sp_in.set_defaults(func=cmd_init)

    sp_sl = sub.add_parser("slice", help="Slice exact Part(s), module(s), or SEQ-* rule remediation section(s)")
    sp_sl.add_argument("ids", nargs="+")
    sp_sl.add_argument("--playbook", default=argparse.SUPPRESS, help="Path to sequrity.md")
    sp_sl.set_defaults(func=cmd_slice)

    sp_ls = sub.add_parser("list", help="List available Part and module IDs with sizes")
    sp_ls.add_argument("--kind", choices=["all", "parts", "modules"], default="all")
    sp_ls.add_argument("--playbook", default=argparse.SUPPRESS, help="Path to sequrity.md")
    sp_ls.set_defaults(func=cmd_list)

    sp_df = sub.add_parser("diff", help="Snapshot and diff a repository's security-relevant surface")
    sp_df.add_argument("repo", nargs="?", default=".")
    sp_df.add_argument("--org-tier", choices=["startup", "enterprise", "regulated"], default="startup")
    sp_df.add_argument("--snapshot-dir", help="Custom snapshot directory (default: <repo>/.security-snapshots)")
    sp_df.add_argument("--save", action="store_true", help="Atomically update baseline manifest.json")
    sp_df.add_argument("--playbook", default=argparse.SUPPRESS, help="Path to sequrity.md")
    sp_df.set_defaults(func=cmd_diff)

    return p


def _quiet_broken_pipe() -> None:
    """Point real stdout at devnull after EPIPE.

    Python 3.13+ turns an ignored ``BrokenPipeError`` while flushing stdout at
    shutdown into exit status 120. Dup2 first so that flush writes to devnull.
    Do not close the text stream here: close() flushes back into the dead pipe.
    Skip the dup when stdout is not fd 1 (unit tests replace it with a wrapper).
    """
    try:
        if sys.stdout.fileno() != 1:
            return
    except (AttributeError, OSError, ValueError):
        return
    try:
        devnull = os.open(os.devnull, os.O_WRONLY)
        try:
            os.dup2(devnull, 1)
        finally:
            os.close(devnull)
    except OSError:
        pass


def main(argv: list[str] | None = None) -> int:
    try:
        parser = build_parser()
        args = parser.parse_args(argv)
        rc = int(args.func(args))
        # Flush here, not at interpreter shutdown. A consumer that already
        # exited (`bundle | head`) raises BrokenPipeError on this flush.
        try:
            sys.stdout.flush()
        except BrokenPipeError:
            _quiet_broken_pipe()
            return EXIT_PASS
        return rc
    except BrokenPipeError:
        _quiet_broken_pipe()
        return EXIT_PASS


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except BrokenPipeError:
        _quiet_broken_pipe()
        raise SystemExit(EXIT_PASS)
