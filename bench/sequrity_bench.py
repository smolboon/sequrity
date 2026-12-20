#!/usr/bin/env python3
"""Offline empirical precision, recall, routing, adversarial & scale benchmark for sequrity.

Python 3.10+ stdlib only. Zero network calls. Zero external dependencies.

Suites:
  A. Static Pre-Scanner Precision & Recall (56 realistic production-shaped cases
     on the 40-rule catalog, plus optional guarded cases for v1.5.0 rules).
  B. Adaptive Router, Context Reduction & Monorepo Signal Hygiene (8 realistic repos).
  C. Mechanical Findings Validator Adversarial Gate (12 valid + adversarial payloads).
  D. Enterprise Scale & Latency Stress Test (500-file polyglot monorepo benchmarking
     scan, profile, bundle, pr-bundle, doctor, and harden --dry-run).

Usage:
  python3 bench/sequrity_bench.py
  python3 bench/sequrity_bench.py --json
  python3 bench/sequrity_bench.py --markdown
  python3 bench/sequrity_bench.py --strict
"""
from __future__ import annotations

import argparse
import contextlib
import io
import json
import os
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
PLAYBOOK = ROOT / "sequrity.md"
sys.path.insert(0, str(ROOT / "scripts"))

import sequrity_cli as cli  # noqa: E402


def _write(base: Path, rel: str, content: str) -> Path:
    p = base / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content, encoding="utf-8")
    return p


def _scanner_cases() -> list[dict[str, Any]]:
    """56 realistic production-shaped benchmark cases (28 vulnerable, 28 clean)."""
    fake_aws = "AKIA" + "BENCHMARK0123456"
    return [
        # --- 28 VULNERABLE CASES (TRUE POSITIVES) ---
        {
            "id": "vuln-tf-rds-5432",
            "stack": "terraform",
            "expected_rules": ["SEQ-IAC-002"],
            "files": {
                "infra/rds.tf": (
                    'resource "aws_security_group" "rds" {\n'
                    '  name = "prod-db"\n'
                    "  ingress {\n"
                    "    from_port   = 5432\n"
                    "    to_port     = 5432\n"
                    '    protocol    = "tcp"\n'
                    '    cidr_blocks = ["0.0.0.0/0"]\n'
                    "  }\n"
                    "}\n"
                )
            },
        },
        {
            "id": "vuln-tf-v5-ssh-22",
            "stack": "terraform",
            "expected_rules": ["SEQ-IAC-002"],
            "files": {
                "infra/bastion.tf": (
                    'resource "aws_vpc_security_group_ingress_rule" "ssh" {\n'
                    '  security_group_id = aws_security_group.bastion.id\n'
                    "  from_port         = 22\n"
                    "  to_port           = 22\n"
                    '  ip_protocol       = "tcp"\n'
                    '  cidr_ipv4         = "0.0.0.0/0"\n'
                    "}\n"
                )
            },
        },
        {
            "id": "vuln-tf-wide-port-range",
            "stack": "terraform",
            "expected_rules": ["SEQ-IAC-002"],
            "files": {
                "infra/app_sg.tf": (
                    'resource "aws_security_group" "app" {\n'
                    "  ingress {\n"
                    "    from_port   = 80\n"
                    "    to_port     = 8080\n"
                    '    protocol    = "tcp"\n'
                    '    cidr_blocks = ["0.0.0.0/0"]\n'
                    "  }\n"
                    "}\n"
                )
            },
        },
        {
            "id": "vuln-tf-imdsv1-public-db",
            "stack": "terraform",
            "expected_rules": ["SEQ-IAC-001"],
            "files": {
                "infra/compute.tf": (
                    'resource "aws_launch_template" "web" {\n'
                    "  metadata_options {\n"
                    '    http_tokens = "optional"\n'
                    "  }\n"
                    "}\n"
                )
            },
        },
        {
            "id": "vuln-react-unsanitized-html",
            "stack": "nextjs-react",
            "expected_rules": ["SEQ-JS-001"],
            "files": {
                "components/Bio.tsx": (
                    "export function Bio({ bioHtml }: { bioHtml: string }) {\n"
                    "  return <div dangerouslySetInnerHTML={{ __html: bioHtml }} />;\n"
                    "}\n"
                )
            },
        },
        {
            "id": "vuln-react-partial-sanitize",
            "stack": "nextjs-react",
            "expected_rules": ["SEQ-JS-001"],
            "files": {
                "components/Banner.tsx": (
                    "import DOMPurify from 'dompurify';\n"
                    "export function Banner({ raw, safe }: { raw: string; safe: string }) {\n"
                    "  return <div dangerouslySetInnerHTML={{ __html: raw + DOMPurify.sanitize(safe) }} />;\n"
                    "}\n"
                )
            },
        },
        {
            "id": "vuln-dom-comment-bypass",
            "stack": "web-js",
            "expected_rules": ["SEQ-JS-001"],
            "files": {
                "src/render.ts": (
                    "export function render(el: HTMLElement, input: string) {\n"
                    "  el.innerHTML = input; // TODO: wrap with DOMPurify.sanitize(input)\n"
                    "}\n"
                )
            },
        },
        {
            "id": "vuln-spring-stateful-csrf-off",
            "stack": "spring-java",
            "expected_rules": ["SEQ-AUTH-001"],
            "files": {
                "src/main/java/com/acme/SecurityConfig.java": (
                    "public class SecurityConfig {\n"
                    "  SecurityFilterChain chain(HttpSecurity http) throws Exception {\n"
                    "    return http\n"
                    "      .csrf(AbstractHttpConfigurer::disable)\n"
                    "      .formLogin(Customizer.withDefaults())\n"
                    "      .build();\n"
                    "  }\n"
                    "}\n"
                )
            },
        },
        {
            "id": "vuln-spring-stateless-with-oauth2login",
            "stack": "spring-java",
            "expected_rules": ["SEQ-AUTH-001"],
            "files": {
                "src/main/java/com/acme/HybridSecurityConfig.java": (
                    "public class HybridSecurityConfig {\n"
                    "  SecurityFilterChain chain(HttpSecurity http) throws Exception {\n"
                    "    return http\n"
                    "      .csrf(c -> c.disable())\n"
                    "      .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))\n"
                    "      .oauth2Login(Customizer.withDefaults())\n"
                    "      .build();\n"
                    "  }\n"
                    "}\n"
                )
            },
        },
        {
            "id": "vuln-spring-commented-stateless",
            "stack": "spring-java",
            "expected_rules": ["SEQ-AUTH-001"],
            "files": {
                "src/main/java/com/acme/CommentedConfig.java": (
                    "public class CommentedConfig {\n"
                    "  SecurityFilterChain chain(HttpSecurity http) throws Exception {\n"
                    "    // .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))\n"
                    "    return http.csrf().disable().build();\n"
                    "  }\n"
                    "}\n"
                )
            },
        },
        {
            "id": "vuln-rails-marshal-cookies",
            "stack": "rails",
            "expected_rules": ["SEQ-AUTH-001"],
            "files": {
                "config/initializers/cookies_serializer.rb": (
                    "Rails.application.config.action_dispatch.cookies_serializer = :marshal\n"
                )
            },
        },
        {
            "id": "vuln-gha-pwn-request",
            "stack": "github-actions",
            "expected_rules": ["SEQ-CI-001", "SEQ-CI-002", "SEQ-CI-004"],
            "files": {
                ".github/workflows/pr.yml": (
                    "name: pr\n"
                    "on: pull_request_target\n"
                    "jobs:\n"
                    "  build:\n"
                    "    runs-on: ubuntu-latest\n"
                    "    steps:\n"
                    "      - uses: actions/checkout@v4\n"
                    "        with:\n"
                    "          ref: ${{ github.event.pull_request.head.sha }}\n"
                )
            },
        },
        {
            "id": "vuln-gha-shell-and-env-injection",
            "stack": "github-actions",
            "expected_rules": ["SEQ-CI-003", "SEQ-CI-005"],
            "files": {
                ".github/workflows/triage.yml": (
                    "name: triage\n"
                    "on: pull_request\n"
                    "permissions: {}\n"
                    "jobs:\n"
                    "  triage:\n"
                    "    runs-on: ubuntu-latest\n"
                    "    steps:\n"
                    "      - run: echo \"${{ github.event.pull_request.title }}\"\n"
                    "      - env:\n"
                    "          PR_BODY: ${{ github.event.pull_request.body }}\n"
                    "        run: echo \"BODY=$PR_BODY\" >> \"$GITHUB_ENV\"\n"
                )
            },
        },
        {
            "id": "vuln-cf-worker-failopen-and-wrangler-secret",
            "stack": "cloudflare",
            "expected_rules": ["SEQ-CF-001", "SEQ-CF-002"],
            "files": {
                "src/worker.ts": "export default { fetch(req, env, ctx) { ctx.passThroughOnException(); return new Response('ok'); } };\n",
                "wrangler.toml": 'name = "edge"\n[vars]\nAPI_TOKEN = "plaintext-leak"\n',
            },
        },
        {
            "id": "vuln-cf-pages-open-redirect",
            "stack": "cloudflare",
            "expected_rules": ["SEQ-CF-002"],
            "files": {
                "public/_redirects": "/jump/* :splat 302\n",
            },
        },
        {
            "id": "vuln-nginx-alias-and-crlf",
            "stack": "nginx",
            "expected_rules": ["SEQ-PROXY-001", "SEQ-PROXY-002"],
            "files": {
                "deploy/edge.nginx": (
                    "server {\n"
                    "  location /files {\n"
                    "    alias /srv/public/files/;\n"
                    "  }\n"
                    "  location /old/ {\n"
                    "    return 301 https://$host$uri;\n"
                    "  }\n"
                    "}\n"
                )
            },
        },
        {
            "id": "vuln-envoy-failopen",
            "stack": "envoy",
            "expected_rules": ["SEQ-PROXY-001"],
            "files": {
                "deploy/envoy.yaml": (
                    "http_filters:\n"
                    "  - name: envoy.filters.http.ext_authz\n"
                    "    typed_config:\n"
                    "      failure_mode_allow: true\n"
                )
            },
        },
        {
            "id": "vuln-caddy-exposed-admin",
            "stack": "caddy",
            "expected_rules": ["SEQ-PROXY-002"],
            "files": {
                "Caddyfile": "{\n  admin 0.0.0.0:2019\n}\n",
            },
        },
        {
            "id": "vuln-superset-default-secret",
            "stack": "python-superset",
            "expected_rules": ["SEQ-FRAME-001"],
            "files": {
                "superset_config.py": 'GUEST_TOKEN_JWT_SECRET = "test-guest-secret-change-me"\n',
            },
        },
        {
            "id": "vuln-express-trust-proxy-and-cors",
            "stack": "nodejs-express",
            "expected_rules": ["SEQ-EXP-001", "SEQ-CORS-001"],
            "files": {
                "src/server.ts": (
                    "app.set('trust proxy', true);\n"
                    "app.use(cors({\n"
                    "  origin: '*',\n"
                    "  credentials: true,\n"
                    "}));\n"
                )
            },
        },
        {
            "id": "vuln-python-deser-and-shell",
            "stack": "python",
            "expected_rules": ["SEQ-PY-001", "SEQ-PY-002", "SEQ-PY-004"],
            "files": {
                "app/tasks.py": (
                    "SESSION_SERIALIZER = 'django.contrib.sessions.serializers.PickleSerializer'\n"
                    "cfg = yaml.load(raw_yaml)\n"
                    "subprocess.run(cmd, shell=True)\n"
                )
            },
        },
        {
            "id": "vuln-native-c-rust",
            "stack": "c-rust",
            "expected_rules": ["SEQ-MEM-001"],
            "files": {
                "native/codec.c": 'void copy_hdr(char *dst, const char *src) { sprintf(dst, "%s", src); }\n',
                "native/ffi.rs": "pub unsafe fn cast(x: u64) -> *const u8 { std::mem::transmute::<u64, *const u8>(x) }\n",
            },
        },
        {
            "id": "vuln-dockerfile-root-pipe",
            "stack": "docker",
            "expected_rules": ["SEQ-DOCKER-001"],
            "files": {
                "Dockerfile": (
                    "FROM python:3.12-slim\n"
                    "RUN curl -fsSL https://example.com/install.sh | sh\n"
                    'CMD ["python3", "server.py"]\n'
                )
            },
        },
        {
            "id": "vuln-baas-sql-secret-web3",
            "stack": "fullstack-web3",
            "expected_rules": ["SEQ-SEC-001", "SEQ-BAAS-001", "SEQ-SQL-001", "SEQ-WEB3-001"],
            "files": {
                ".env.local": f"NEXT_PUBLIC_SUPABASE_SERVICE_ROLE=svc\nAWS_KEY={fake_aws}\n",
                "src/repo.ts": "export const q = (id: string) => prisma.$queryRawUnsafe(`SELECT * FROM t WHERE id=${id}`);\n",
                "contracts/Treasury.sol": "pragma solidity ^0.8.24;\ncontract Treasury { function sweep() external { require(tx.origin == msg.sender); } }\n",
            },
        },
        {
            "id": "vuln-tls-disabled-node-python",
            "stack": "tls-node-python",
            "expected_rules": ["SEQ-TLS-001"],
            "files": {
                "src/http.ts": "const agent = new https.Agent({ rejectUnauthorized: false });\n",
                "src/fetch.py": "r = requests.get('https://internal.example.com', verify=False)\n",
            },
        },
        {
            "id": "vuln-weak-jwt-and-django-insecure-secret",
            "stack": "auth-secrets",
            "expected_rules": ["SEQ-AUTH-002"],
            "files": {
                "app/settings.py": 'SECRET_KEY = "django-insecure-bench1234567890"\n',
                "app/auth.ts": 'const token = jwt.sign({ sub: user.id }, "changeme");\n',
            },
        },
        {
            "id": "vuln-k8s-hostnetwork-and-sysadmin-cap",
            "stack": "kubernetes",
            "expected_rules": ["SEQ-K8S-002"],
            "files": {
                "k8s/pod.yaml": (
                    "apiVersion: v1\nkind: Pod\nspec:\n  hostNetwork: true\n  containers:\n"
                    "    - name: app\n      securityContext:\n        capabilities:\n          add:\n            - SYS_ADMIN\n"
                )
            },
        },
        {
            "id": "vuln-nextjs-svg-without-csp",
            "stack": "nextjs-react",
            "expected_rules": ["SEQ-NEXT-001"],
            "files": {
                "next.config.mjs": "export default {\n  images: {\n    dangerouslyAllowSVG: true,\n  },\n};\n",
            },
        },
        # --- 28 CLEAN PRODUCTION CASES (TRUE NEGATIVES -> MUST BE 0 FP) ---
        {
            "id": "clean-tf-alb-443-80-and-egress",
            "stack": "terraform",
            "expected_rules": [],
            "files": {
                "infra/alb.tf": (
                    'resource "aws_security_group" "alb" {\n'
                    '  name = "public-alb"\n'
                    "  ingress {\n"
                    "    from_port   = 443\n"
                    "    to_port     = 443\n"
                    '    protocol    = "tcp"\n'
                    '    cidr_blocks = ["0.0.0.0/0"]\n'
                    "  }\n"
                    "  ingress {\n"
                    "    from_port   = 80\n"
                    "    to_port     = 80\n"
                    '    protocol    = "tcp"\n'
                    '    cidr_blocks = ["0.0.0.0/0"]\n'
                    "  }\n"
                    "  egress {\n"
                    "    from_port   = 0\n"
                    "    to_port     = 0\n"
                    '    protocol    = "-1"\n'
                    '    cidr_blocks = ["0.0.0.0/0"]\n'
                    "  }\n"
                    "}\n"
                )
            },
        },
        {
            "id": "clean-tf-v5-https-and-egress-rule",
            "stack": "terraform",
            "expected_rules": [],
            "files": {
                "infra/vpc_rules.tf": (
                    'resource "aws_vpc_security_group_ingress_rule" "https" {\n'
                    "  security_group_id = aws_security_group.alb.id\n"
                    "  from_port         = 443\n"
                    "  to_port           = 443\n"
                    '  ip_protocol       = "tcp"\n'
                    '  cidr_ipv4         = "0.0.0.0/0"\n'
                    "}\n"
                    'resource "aws_vpc_security_group_egress_rule" "all" {\n'
                    "  security_group_id = aws_security_group.alb.id\n"
                    '  ip_protocol       = "-1"\n'
                    '  cidr_ipv4         = "0.0.0.0/0"\n'
                    "}\n"
                )
            },
        },
        {
            "id": "clean-tf-sg-rule-egress-and-imdsv2",
            "stack": "terraform",
            "expected_rules": [],
            "files": {
                "infra/net.tf": (
                    'resource "aws_security_group_rule" "out" {\n'
                    '  type              = "egress"\n'
                    "  from_port         = 0\n"
                    "  to_port           = 0\n"
                    '  protocol          = "-1"\n'
                    '  cidr_blocks       = ["0.0.0.0/0"]\n'
                    "  security_group_id = aws_security_group.app.id\n"
                    "}\n"
                    'resource "aws_launch_template" "web" {\n'
                    "  metadata_options {\n"
                    '    http_tokens = "required"\n'
                    "  }\n"
                    "}\n"
                )
            },
        },
        {
            "id": "clean-react-dompurify-inline",
            "stack": "nextjs-react",
            "expected_rules": [],
            "files": {
                "components/Article.tsx": (
                    "import DOMPurify from 'isomorphic-dompurify';\n"
                    "export function Article({ html }: { html: string }) {\n"
                    "  return <article dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(html) }} />;\n"
                    "}\n"
                )
            },
        },
        {
            "id": "clean-react-multiline-sanitizehtml",
            "stack": "nextjs-react",
            "expected_rules": [],
            "files": {
                "components/Notes.tsx": (
                    "import sanitizeHtml from 'sanitize-html';\n"
                    "export function Notes({ body }: { body: string }) {\n"
                    "  return (\n"
                    "    <div\n"
                    "      dangerouslySetInnerHTML={{\n"
                    "        __html: sanitizeHtml(body, { allowedTags: ['p', 'b'] }),\n"
                    "      }}\n"
                    "    />\n"
                    "  );\n"
                    "}\n"
                )
            },
        },
        {
            "id": "clean-dom-clear-and-dompurify",
            "stack": "web-js",
            "expected_rules": [],
            "files": {
                "src/ui.ts": (
                    "import DOMPurify from 'dompurify';\n"
                    "export function resetAndRender(el: HTMLElement, raw: string) {\n"
                    "  el.innerHTML = '';\n"
                    "  el.innerHTML = DOMPurify.sanitize(raw);\n"
                    "}\n"
                )
            },
        },
        {
            "id": "clean-spring-stateless-jwt-api",
            "stack": "spring-java",
            "expected_rules": [],
            "files": {
                "src/main/java/com/acme/ApiSecurityConfig.java": (
                    "public class ApiSecurityConfig {\n"
                    "  SecurityFilterChain apiChain(HttpSecurity http) throws Exception {\n"
                    "    return http\n"
                    "      .csrf(AbstractHttpConfigurer::disable)\n"
                    "      .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))\n"
                    "      .oauth2ResourceServer(o -> o.jwt(Customizer.withDefaults()))\n"
                    "      .build();\n"
                    "  }\n"
                    "}\n"
                )
            },
        },
        {
            "id": "clean-spring-stateful-csrf-enabled",
            "stack": "spring-java",
            "expected_rules": [],
            "files": {
                "src/main/java/com/acme/WebSecurityConfig.java": (
                    "public class WebSecurityConfig {\n"
                    "  SecurityFilterChain webChain(HttpSecurity http) throws Exception {\n"
                    "    return http\n"
                    "      .csrf(Customizer.withDefaults())\n"
                    "      .formLogin(Customizer.withDefaults())\n"
                    "      .build();\n"
                    "  }\n"
                    "}\n"
                )
            },
        },
        {
            "id": "clean-rails-json-cookies",
            "stack": "rails",
            "expected_rules": [],
            "files": {
                "config/initializers/cookies_serializer.rb": (
                    "Rails.application.config.action_dispatch.cookies_serializer = :json\n"
                )
            },
        },
        {
            "id": "clean-gha-hardened",
            "stack": "github-actions",
            "expected_rules": [],
            "files": {
                ".github/workflows/ci.yml": (
                    "name: ci\n"
                    "on: pull_request\n"
                    "permissions: {}\n"
                    "jobs:\n"
                    "  test:\n"
                    "    runs-on: ubuntu-latest\n"
                    "    permissions:\n"
                    "      contents: read\n"
                    "    steps:\n"
                    "      - uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11 # v4.1.1\n"
                    "        with:\n"
                    "          persist-credentials: false\n"
                    "      - env:\n"
                    "          TITLE: ${{ github.event.pull_request.title }}\n"
                    "        run: printf '%s\\n' \"$TITLE\"\n"
                    "      - run: echo \"status=ok\" >> \"$GITHUB_OUTPUT\"\n"
                )
            },
        },
        {
            "id": "clean-cf-worker-wrangler-redirects",
            "stack": "cloudflare",
            "expected_rules": [],
            "files": {
                "src/worker.ts": "export default { fetch() { return new Response('ok'); } };\n",
                "wrangler.toml": 'name = "edge"\n[vars]\nENVIRONMENT = "production"\n',
                "public/_redirects": "/docs /documentation 301\n",
            },
        },
        {
            "id": "clean-nginx-matched-slashes-and-request-uri",
            "stack": "nginx",
            "expected_rules": [],
            "files": {
                "deploy/edge.nginx": (
                    "server {\n"
                    "  location /files/ {\n"
                    "    alias /srv/public/files/;\n"
                    "  }\n"
                    "  location /old/ {\n"
                    "    return 301 https://$host$request_uri;\n"
                    "  }\n"
                    "}\n"
                )
            },
        },
        {
            "id": "clean-envoy-failclosed",
            "stack": "envoy",
            "expected_rules": [],
            "files": {
                "deploy/envoy.yaml": (
                    "http_filters:\n"
                    "  - name: envoy.filters.http.ext_authz\n"
                    "    typed_config:\n"
                    "      failure_mode_allow: false\n"
                )
            },
        },
        {
            "id": "clean-caddy-loopback-admin",
            "stack": "caddy",
            "expected_rules": [],
            "files": {
                "Caddyfile": "{\n  admin localhost:2019\n}\nexample.com {\n  respond \"ok\"\n}\n",
            },
        },
        {
            "id": "clean-superset-env-secret",
            "stack": "python-superset",
            "expected_rules": [],
            "files": {
                "superset_config.py": (
                    "import os\n"
                    "GUEST_TOKEN_JWT_SECRET = os.environ['GUEST_TOKEN_JWT_SECRET']\n"
                    "ENABLE_TEMPLATE_PROCESSING = False\n"
                )
            },
        },
        {
            "id": "clean-express-hops-and-allowlist-cors",
            "stack": "nodejs-express",
            "expected_rules": [],
            "files": {
                "src/server.ts": (
                    "app.set('trust proxy', 1);\n"
                    "app.use(cors({\n"
                    "  origin: ['https://app.example.com'],\n"
                    "  credentials: true,\n"
                    "}));\n"
                )
            },
        },
        {
            "id": "clean-python-safe-loaders",
            "stack": "python",
            "expected_rules": [],
            "files": {
                "app/tasks.py": (
                    "SESSION_SERIALIZER = 'django.contrib.sessions.serializers.JSONSerializer'\n"
                    "cfg = yaml.load(raw_yaml, Loader=yaml.SafeLoader)\n"
                    "weights = torch.load(path, weights_only=True)\n"
                    "subprocess.run(['ls', '-la'], shell=False, check=True)\n"
                )
            },
        },
        {
            "id": "clean-native-c-rust-and-comment",
            "stack": "c-rust",
            "expected_rules": [],
            "files": {
                "native/codec.c": (
                    "// Never call strcpy(dst, src) or sprintf(dst, fmt) on untrusted buffers.\n"
                    'void copy_hdr(char *dst, size_t n, const char *src) { snprintf(dst, n, "%s", src); }\n'
                ),
                "native/ffi.rs": "pub fn decode(b: [u8; 4]) -> u32 { u32::from_le_bytes(b) }\n",
            },
        },
        {
            "id": "clean-dockerfile-multistage-nonroot",
            "stack": "docker",
            "expected_rules": [],
            "files": {
                "Dockerfile": (
                    "FROM python:3.12-slim AS builder\n"
                    "COPY . /app\n"
                    "FROM gcr.io/distroless/python3-debian12\n"
                    "USER 65532:65532\n"
                    "COPY --from=builder /app /app\n"
                    'ENTRYPOINT ["python3", "/app/server.py"]\n'
                )
            },
        },
        {
            "id": "clean-baas-prisma-solidity",
            "stack": "fullstack-web3",
            "expected_rules": [],
            "files": {
                ".env.example": "SUPABASE_SERVICE_ROLE=set-in-secret-manager\n",
                "src/repo.ts": "export const q = (id: string) => prisma.$queryRaw`SELECT * FROM t WHERE id = ${id}`;\n",
                "contracts/Treasury.sol": "pragma solidity ^0.8.24;\ncontract Treasury { address owner; function sweep() external { require(msg.sender == owner); } }\n",
            },
        },
        {
            "id": "clean-electron-and-go-tls",
            "stack": "electron-go",
            "expected_rules": [],
            "files": {
                "desktop/window.ts": "new BrowserWindow({ webPreferences: { nodeIntegration: false, contextIsolation: true, sandbox: true } });\n",
                "net/client.go": "cfg := &tls.Config{MinVersion: tls.VersionTLS13, InsecureSkipVerify: false}\n",
            },
        },
        {
            "id": "clean-android-immutable",
            "stack": "mobile-android",
            "expected_rules": [],
            "files": {
                "AndroidManifest.xml": '<application android:allowBackup="false" />\n',
                "App.kt": "val flags = PendingIntent.FLAG_IMMUTABLE\n",
            },
        },
        {
            "id": "clean-k8s-restricted",
            "stack": "kubernetes",
            "expected_rules": [],
            "files": {
                "k8s/deploy.yaml": (
                    "apiVersion: apps/v1\nkind: Deployment\nspec:\n  template:\n    spec:\n"
                    "      containers:\n        - name: app\n          securityContext:\n"
                    "            privileged: false\n            runAsNonRoot: true\n"
                )
            },
        },
        {
            "id": "clean-inline-suppressed",
            "stack": "python",
            "expected_rules": [],
            "files": {
                "scripts/tool.py": "subprocess.run('make build', shell=True)  # sequrity-ignore: SEQ-PY-001\n",
            },
        },
        {
            "id": "clean-tls-verified-node-python",
            "stack": "tls-node-python",
            "expected_rules": [],
            "files": {
                "src/http.ts": "// Never set rejectUnauthorized: false in prod\nconst agent = new https.Agent({ rejectUnauthorized: true });\n",
                "src/fetch.py": "r = requests.get('https://api.example.com', verify=True)\n",
            },
        },
        {
            "id": "clean-env-loaded-signing-secret",
            "stack": "auth-secrets",
            "expected_rules": [],
            "files": {
                "app/settings.py": "SECRET_KEY = os.environ['SECRET_KEY']\n",
                "app/auth.ts": "const token = jwt.sign({ sub: user.id }, process.env.JWT_SECRET!);\n",
            },
        },
        {
            "id": "clean-k8s-drop-all-capabilities",
            "stack": "kubernetes",
            "expected_rules": [],
            "files": {
                "k8s/pod.yaml": (
                    "apiVersion: v1\nkind: Pod\nspec:\n  hostNetwork: false\n  containers:\n"
                    "    - name: app\n      securityContext:\n        allowPrivilegeEscalation: false\n"
                    "        capabilities:\n          drop:\n            - ALL\n"
                )
            },
        },
        {
            "id": "clean-nextjs-svg-with-sandbox-csp",
            "stack": "nextjs-react",
            "expected_rules": [],
            "files": {
                "next.config.mjs": (
                    "export default {\n"
                    "  images: {\n"
                    "    dangerouslyAllowSVG: true,\n"
                    "    contentDispositionType: 'attachment',\n"
                    "    contentSecurityPolicy: \"default-src 'self'; script-src 'none'; sandbox;\",\n"
                    "  },\n"
                    "};\n"
                )
            },
        },
        *_optional_v150_scanner_cases(),
    ]


def _optional_v150_scanner_cases() -> list[dict[str, Any]]:
    """Guarded TP/TN pairs for v1.5.0 rules; auto-enabled once present in rule catalog."""
    catalog = cli.get_all_rule_catalog()
    candidates: list[tuple[str, list[dict[str, Any]]]] = [
        (
            "SEQ-PY-005",
            [
                {
                    "id": "vuln-py-dynamic-eval",
                    "stack": "python",
                    "expected_rules": ["SEQ-PY-005"],
                    "files": {"app/calc.py": "def run_expr(user_expr: str):\n    return eval(user_expr)\n"},
                },
                {
                    "id": "clean-py-literal-eval",
                    "stack": "python",
                    "expected_rules": [],
                    "files": {"app/calc.py": "import ast\ndef parse_expr(raw: str):\n    return ast.literal_eval(raw)\n"},
                },
            ],
        ),
        (
            "SEQ-JS-002",
            [
                {
                    "id": "vuln-js-new-function",
                    "stack": "web-js",
                    "expected_rules": ["SEQ-JS-002"],
                    "files": {"src/calc.ts": 'export function run(code: string) {\n  return new Function("x", code);\n}\n'},
                },
                {
                    "id": "clean-js-execfile",
                    "stack": "web-js",
                    "expected_rules": [],
                    "files": {
                        "src/calc.ts": (
                            'import { execFile } from "node:child_process";\n'
                            'export function listDir(dir: string) {\n'
                            '  return execFile("/bin/ls", [dir]);\n'
                            "}\n"
                        )
                    },
                },
            ],
        ),
        (
            "SEQ-GRAPHQL-001",
            [
                {
                    "id": "vuln-graphql-introspection-forced",
                    "stack": "graphql",
                    "expected_rules": ["SEQ-GRAPHQL-001"],
                    "files": {
                        "src/gql.ts": (
                            "const server = new ApolloServer({\n"
                            "  typeDefs,\n"
                            "  resolvers,\n"
                            "  introspection: true,\n"
                            "});\n"
                        )
                    },
                },
                {
                    "id": "clean-graphql-introspection-env-gated",
                    "stack": "graphql",
                    "expected_rules": [],
                    "files": {
                        "src/gql.ts": (
                            "const server = new ApolloServer({\n"
                            "  typeDefs,\n"
                            "  resolvers,\n"
                            '  introspection: process.env.NODE_ENV !== "production",\n'
                            "});\n"
                        )
                    },
                },
            ],
        ),
        (
            "SEQ-IAC-003",
            [
                {
                    "id": "vuln-tf-unencrypted-rds",
                    "stack": "terraform",
                    "expected_rules": ["SEQ-IAC-003"],
                    "files": {
                        "infra/db.tf": (
                            'resource "aws_db_instance" "main" {\n'
                            '  engine = "postgres"\n'
                            "  storage_encrypted = false\n"
                            "}\n"
                        )
                    },
                },
                {
                    "id": "clean-tf-encrypted-rds",
                    "stack": "terraform",
                    "expected_rules": [],
                    "files": {
                        "infra/db.tf": (
                            'resource "aws_db_instance" "main" {\n'
                            '  engine = "postgres"\n'
                            "  storage_encrypted = true\n"
                            "}\n"
                        )
                    },
                },
            ],
        ),
        (
            "SEQ-OAUTH-001",
            [
                {
                    "id": "vuln-oauth-insecure-session-cookie",
                    "stack": "python",
                    "expected_rules": ["SEQ-OAUTH-001"],
                    "files": {"app/settings.py": "SESSION_COOKIE_HTTPONLY = False\nSESSION_COOKIE_SECURE = False\n"},
                },
                {
                    "id": "clean-oauth-secure-session-cookie",
                    "stack": "python",
                    "expected_rules": [],
                    "files": {"app/settings.py": "SESSION_COOKIE_HTTPONLY = True\nSESSION_COOKIE_SECURE = True\n"},
                },
            ],
        ),
        (
            "SEQ-MCP-001",
            [
                {
                    "id": "vuln-mcp-bind-all-interfaces",
                    "stack": "ai-mcp",
                    "expected_rules": ["SEQ-MCP-001"],
                    "files": {"src/mcp_server.py": 'def start(app):\n    uvicorn.run(app, host="0.0.0.0", port=8000)\n'},
                },
                {
                    "id": "clean-mcp-bind-loopback",
                    "stack": "ai-mcp",
                    "expected_rules": [],
                    "files": {"src/mcp_server.py": 'def start(app):\n    uvicorn.run(app, host="127.0.0.1", port=8000)\n'},
                },
            ],
        ),
        (
            "SEQ-SUPPLY-001",
            [
                {
                    "id": "vuln-supply-extra-index-url",
                    "stack": "python",
                    "expected_rules": ["SEQ-SUPPLY-001"],
                    "files": {
                        "requirements.txt": "--extra-index-url https://internal.example.com/simple\nrequests==2.32.3\n"
                    },
                },
                {
                    "id": "clean-supply-primary-index",
                    "stack": "python",
                    "expected_rules": [],
                    "files": {
                        "requirements.txt": "--index-url https://pypi.org/simple\nrequests==2.32.3\n"
                    },
                },
            ],
        ),
        (
            "SEQ-SQL-002",
            [
                {
                    "id": "vuln-sql-python-fstring",
                    "stack": "python",
                    "expected_rules": ["SEQ-SQL-002"],
                    "files": {
                        "app/repo.py": 'def get_user(cur, uid: str):\n    return cur.execute(f"SELECT id FROM users WHERE id = {uid}")\n'
                    },
                },
                {
                    "id": "clean-sql-python-parameterized",
                    "stack": "python",
                    "expected_rules": [],
                    "files": {
                        "app/repo.py": 'def get_user(cur, uid: str):\n    return cur.execute("SELECT id FROM users WHERE id = %s", (uid,))\n'
                    },
                },
            ],
        ),
        (
            "SEQ-XML-001",
            [
                {
                    "id": "vuln-xml-resolve-entities",
                    "stack": "python",
                    "expected_rules": ["SEQ-XML-001"],
                    "files": {
                        "app/xml_parse.py": "from lxml import etree\nparser = etree.XMLParser(resolve_entities=True)\n"
                    },
                },
                {
                    "id": "clean-xml-entities-disabled",
                    "stack": "python",
                    "expected_rules": [],
                    "files": {
                        "app/xml_parse.py": "from lxml import etree\nparser = etree.XMLParser(resolve_entities=False, no_network=True)\n"
                    },
                },
            ],
        ),
        (
            "SEQ-WEB3-002",
            [
                {
                    "id": "vuln-solidity-unprotected-initialize",
                    "stack": "solidity",
                    "expected_rules": ["SEQ-WEB3-002"],
                    "files": {
                        "contracts/Vault.sol": (
                            "pragma solidity ^0.8.24;\n"
                            "contract Vault {\n"
                            "    address public owner;\n"
                            "    function initialize(address _owner) external {\n"
                            "        owner = _owner;\n"
                            "    }\n"
                            "}\n"
                        )
                    },
                },
                {
                    "id": "clean-solidity-protected-initialize",
                    "stack": "solidity",
                    "expected_rules": [],
                    "files": {
                        "contracts/Vault.sol": (
                            "pragma solidity ^0.8.24;\n"
                            "contract Vault {\n"
                            "    address public owner;\n"
                            "    function initialize(address _owner) external initializer {\n"
                            "        owner = _owner;\n"
                            "    }\n"
                            "}\n"
                        )
                    },
                },
            ],
        ),
    ]
    extra: list[dict[str, Any]] = []
    for rule_id, pair in candidates:
        if rule_id in catalog:
            extra.extend(pair)
    return extra


def run_suite_a() -> dict[str, Any]:
    cases = _scanner_cases()
    tp = fp = fn = tn = 0
    failures: list[dict[str, Any]] = []
    t0 = time.perf_counter()

    for case in cases:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            for rel, body in case["files"].items():
                _write(repo, rel, body)
            res = cli.run_static_scan(repo)
            got_rules = sorted({f["rule_id"] for f in res["findings"]})
            exp_rules = sorted(case["expected_rules"])
            exp_set, got_set = set(exp_rules), set(got_rules)

            if not exp_set:
                if not got_set:
                    tn += 1
                else:
                    fp += len(got_set)
                    failures.append({"id": case["id"], "kind": "false_positive", "expected": exp_rules, "got": got_rules})
            else:
                case_tp = len(exp_set & got_set)
                case_fn = len(exp_set - got_set)
                case_fp = len(got_set - exp_set)
                tp += case_tp
                fn += case_fn
                fp += case_fp
                if case_fn or case_fp:
                    failures.append({"id": case["id"], "kind": "mismatch", "expected": exp_rules, "got": got_rules})

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    precision = (tp / (tp + fp) * 100.0) if (tp + fp) else 100.0
    recall = (tp / (tp + fn) * 100.0) if (tp + fn) else 100.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    return {
        "cases": len(cases),
        "vuln_cases": sum(1 for c in cases if c["expected_rules"]),
        "clean_cases": sum(1 for c in cases if not c["expected_rules"]),
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "precision_pct": round(precision, 2),
        "recall_pct": round(recall, 2),
        "f1_pct": round(f1, 2),
        "elapsed_ms": elapsed_ms,
        "failures": failures,
        "passed": len(failures) == 0,
    }


def run_suite_b() -> dict[str, Any]:
    parts, modules = cli.parse_playbook_sections(PLAYBOOK)
    full_bytes = PLAYBOOK.stat().st_size

    scenarios: list[dict[str, Any]] = [
        {
            "id": "nextjs-stripe-gha-saas",
            "org_tier": "startup",
            "files": {
                "package.json": '{"dependencies":{"next":"15.1.0","stripe":"16.0.0"}}',
                "app/checkout/actions.ts": "'use server'\nexport async function createCheckoutSession(idempotencyKey: string) { return idempotencyKey; }\n",
                "components/Modal.tsx": 'export const Close = () => <button aria-label="Close">x</button>;\n',
                ".github/workflows/ci.yml": "name: ci\non: push\npermissions: {}\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11\n",
            },
            "must_have_mods": ["7.4", "6.7", "6.8", "3.6"],
            "must_not_mods": ["8.3", "7.10", "7.16"],
            "must_have_grc": ["9C.4", "9B.10"],
            "must_not_grc": ["9C.5", "9C.6", "9B.11", "9B.12"],
            "min_reduction_pct": 60.0,
        },
        {
            "id": "ios-swiftui-gha-clean-prose",
            "org_tier": "startup",
            "files": {
                "App/Info.plist": "<plist><dict><key>NSAppTransportSecurity</key><dict/></dict></plist>\n",
                "App/ContentView.swift": 'import SwiftUI\n// Please select an option from the menu and upload icon preview.\nstruct ContentView: View { var body: some View { Text("Hello Swift") } }\n',
                ".github/workflows/ios.yml": "name: ios\non: push\npermissions: {}\njobs:\n  b:\n    runs-on: macos-14\n    steps:\n      - uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11\n",
            },
            "must_have_mods": ["7.10", "3.6"],
            "must_not_mods": ["5.1", "6.7", "6.8", "7.2", "7.4", "8.3"],
            "must_have_grc": [],
            "must_not_grc": ["9C.4", "9C.5", "9C.6"],
            "min_reduction_pct": 80.0,
        },
        {
            "id": "fastapi-pgvector-hipaa-k8s",
            "org_tier": "regulated",
            "files": {
                "pyproject.toml": '[project]\ndependencies = ["fastapi", "uvicorn", "pgvector", "sqlalchemy"]\n',
                "app/patients.py": "from fastapi import FastAPI\n# HIPAA FHIR patient_id service\nSQL = 'SELECT id FROM patients'\n",
                "k8s/deploy.yaml": "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: api\n",
            },
            "must_have_mods": ["7.11", "5.1", "8.2", "8.6"],
            "must_not_mods": ["7.4", "8.3", "7.9"],
            "must_have_grc": ["9B.9", "9A.4"],
            "must_not_grc": ["9C.4", "9C.6"],
            "min_reduction_pct": 55.0,
        },
        {
            "id": "cloudflare-workers-do-terraform",
            "org_tier": "startup",
            "files": {
                "wrangler.toml": 'name = "edge-api"\ncompatibility_date = "2026-01-01"\n',
                "src/index.ts": 'import { DurableObject } from "cloudflare:workers";\nexport class Counter extends DurableObject {}\n',
                "infra/cf.tf": 'resource "cloudflare_zero_trust_access_application" "app" { name = "internal" }\n',
            },
            "must_have_mods": ["7.14", "8.4", "8.5"],
            "must_not_mods": ["8.3", "7.7", "7.10"],
            "must_have_grc": [],
            "must_not_grc": ["9C.4", "9B.9"],
            "min_reduction_pct": 70.0,
            "expect_fw_defaults": True,
        },
        {
            "id": "native-c-ipc-nginx-proxy",
            "stack": "native-proxy",
            "org_tier": "startup",
            "files": {
                "CMakeLists.txt": "cmake_minimum_required(VERSION 3.20)\nproject(daemon)\n",
                "src/daemon.c": "// Authenticates peer via SO_PEERCRED and opens files with O_NOFOLLOW\n",
                "deploy/edge.nginx": "location /api/ {\n  proxy_pass http://127.0.0.1:8080;\n}\n",
            },
            "must_have_mods": ["7.16", "7.18", "5.9"],
            "must_not_mods": ["7.4", "8.3", "7.11"],
            "must_have_grc": [],
            "must_not_grc": ["9C.4", "9B.9"],
            "min_reduction_pct": 70.0,
            "expect_fw_defaults": True,
        },
        {
            "id": "solidity-foundry-defi",
            "org_tier": "startup",
            "files": {
                "foundry.toml": "[profile.default]\nsrc = 'src'\n",
                "src/Pool.sol": "pragma solidity ^0.8.24;\ncontract Pool { function quote() external view returns (uint256) { return 1; } }\n",
            },
            "must_have_mods": ["8.3", "8.9"],
            "must_not_mods": ["7.4", "7.11", "5.9"],
            "must_have_grc": [],
            "must_not_grc": ["9C.4", "9B.9"],
            "min_reduction_pct": 80.0,
        },
        {
            "id": "superset-kafka-multitenant",
            "org_tier": "enterprise",
            "files": {
                "superset_config.py": "TALISMAN_ENABLED = True\n",
                "consumers/events.ts": "import { Kafka } from 'kafkajs'; // dead_letter handler\n",
                "models/tenant.py": "# soft_delete tombstone deleted_at cleanup\n",
            },
            "must_have_mods": ["7.11", "7.17", "4.11"],
            "must_not_mods": ["8.3", "7.10"],
            "must_have_grc": ["9A.1", "9A.2"],
            "must_not_grc": ["9C.4", "9C.6"],
            "min_reduction_pct": 60.0,
            "expect_fw_defaults": True,
        },
        {
            "id": "enterprise-monorepo-go-pr-diff",
            "org_tier": "enterprise",
            "files": {
                "go.mod": "module example.com/platform\ngo 1.23\n",
                "cmd/api/main.go": 'package main\nimport "net/http"\nfunc main() { _ = http.ListenAndServe(":8080", nil) }\n',
                "services/auth/jwt.go": "// jwtVerify jwks verification\npackage auth\n",
                "docs/guide.md": "Please select a deployment target from the list. Use git checkout main before uploading assets.\n",
                ".github/workflows/build.yml": "name: build\non: push\npermissions: {}\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11\n",
                **{f"web/components/Item{i}.tsx": f'export const Item{i} = () => <button aria-label="Item {i}">Go</button>;\n' for i in range(25)},
            },
            "must_have_mods": ["7.12", "4.4", "3.6"],
            "must_not_mods": ["6.7", "6.8", "8.3", "5.1"],
            "must_have_grc": ["9A.1", "9B.10"],
            "must_not_grc": ["9C.4", "9C.5", "9C.6", "9B.11", "9B.12"],
            "min_reduction_pct": 60.0,
            "pr_files": ["services/auth/jwt.go"],
            "min_pr_reduction_pct": 85.0,
        },
    ]

    results: list[dict[str, Any]] = []
    failures: list[dict[str, Any]] = []
    for sc in scenarios:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            for rel, body in sc["files"].items():
                _write(repo, rel, body)
            prof = cli.scan_repo(repo, org_tier=sc["org_tier"])
            fw = cli.detect_framework_defaults(repo)
            bundle = cli.build_bundle(
                prof,
                parts,
                modules,
                include_all_passes=True,
                lite_core=True,
                framework_defaults_md=fw["markdown"] or None,
            )
            b_bytes = len(bundle.encode("utf-8"))
            red_pct = round((1.0 - b_bytes / full_bytes) * 100.0, 1)

            errs: list[str] = []
            for m in sc["must_have_mods"]:
                if m not in prof["all_modules"]:
                    errs.append(f"missing required module {m}")
            for m in sc["must_not_mods"]:
                if m in prof["all_modules"]:
                    errs.append(f"unexpected noisy module {m}")
            for g in sc["must_have_grc"]:
                if g not in prof["compliance_candidates"]:
                    errs.append(f"missing required GRC {g}")
            for g in sc["must_not_grc"]:
                if g in prof["compliance_candidates"]:
                    errs.append(f"unexpected noisy GRC {g}")
            if len(prof["pass1_modules"]) > 8:
                errs.append(f"pass1_modules exceeded cap 8: {len(prof['pass1_modules'])}")
            if red_pct < sc["min_reduction_pct"]:
                errs.append(f"reduction {red_pct}% < {sc['min_reduction_pct']}%")
            if sc.get("expect_fw_defaults") and not fw["chosen"]:
                errs.append("expected FRAMEWORK_DEFAULTS match but got none")

            pr_red_pct = None
            if sc.get("pr_files"):
                pr_prof = cli.scan_repo(
                    repo,
                    org_tier=sc["org_tier"],
                    only_files=sc["pr_files"],
                    include_tier_baseline=False,
                )
                pr_bundle = cli.build_bundle(
                    pr_prof, parts, modules, include_all_passes=True, lite_core=True, prompt_letter="B", pr_mode=True
                )
                pr_red_pct = round((1.0 - len(pr_bundle.encode("utf-8")) / full_bytes) * 100.0, 1)
                if pr_red_pct < sc["min_pr_reduction_pct"]:
                    errs.append(f"PR reduction {pr_red_pct}% < {sc['min_pr_reduction_pct']}%")

            row = {
                "id": sc["id"],
                "modules": len(prof["all_modules"]),
                "grc": len(prof["compliance_candidates"]),
                "fw_defaults": [c["name"] for c in fw["chosen"]],
                "bundle_kb": round(b_bytes / 1024.0, 1),
                "reduction_pct": red_pct,
                "pr_reduction_pct": pr_red_pct,
                "passed": len(errs) == 0,
            }
            results.append(row)
            if errs:
                failures.append({"id": sc["id"], "errors": errs})

    avg_reduction = round(sum(r["reduction_pct"] for r in results) / len(results), 1)
    return {
        "scenarios": len(results),
        "avg_reduction_pct": avg_reduction,
        "results": results,
        "failures": failures,
        "passed": len(failures) == 0,
    }


def run_suite_c() -> dict[str, Any]:
    with tempfile.TemporaryDirectory() as td:
        base = Path(td)
        repo = base / "repo"
        repo.mkdir()
        _write(repo, "src/auth.py", "def verify(tok):\n    return True\n")
        outside = base / "outside.txt"
        outside.write_text("secret\n", encoding="utf-8")
        os.symlink(outside, repo / "src/link.py")

        valid_finding = {
            "fingerprint": "src/auth.py::verify::bypass",
            "title": "Auth verify always returns True",
            "verdict": "confirmed",
            "trace": [
                {"kind": "entrypoint", "file": "src/auth.py", "line": 1},
                {"kind": "sink", "file": "src/auth.py", "line": 2},
            ],
            "severity": {
                "overall_severity": "critical",
                "impact": {"score": "critical"},
            },
            "execution": {
                "observed_result": "verify('forged') returned True in offline unit reproduction.",
            },
            "remediation": {
                "strategy": "Verify JWT signature against pinned JWKS keys and check iss/aud/exp.",
                "code_changes": [{"file_name": "src/auth.py"}],
            },
        }
        valid_nv = {
            "fingerprint": "src/auth.py::verify::timing",
            "verdict": "needs_validation",
            "trace": [{"kind": "entrypoint", "file": "src/auth.py", "line": 1}],
            "validation_plan": {"local": "Run interleaved Welch t-test timing harness offline."},
        }
        valid_ledger = {
            "confirmed": [valid_finding],
            "needs_validation": [valid_nv],
            "primitives": [{"fingerprint": "src/auth.py::prim", "file": "src/auth.py", "line": 1}],
            "rejected": [{"fingerprint": "src/auth.py::rej", "reason": "Protected upstream."}],
        }

        cases: list[tuple[str, Any, bool]] = [
            ("valid-confirmed-array", [valid_finding, valid_nv], True),
            ("valid-security-ledger", valid_ledger, True),
            ("reject-needs-validation-with-severity", [{**valid_nv, "severity": {"overall_severity": "high", "impact": {"score": "high"}}}], False),
            ("reject-inflated-overall-severity", [{**valid_finding, "severity": {"overall_severity": "high", "impact": {"score": "low"}}}], False),
            ("reject-path-traversal", [{**valid_finding, "trace": [{"kind": "entrypoint", "file": "../etc/passwd", "line": 1}, {"kind": "sink", "file": "src/auth.py", "line": 2}]}], False),
            ("reject-symlink-file", [{**valid_finding, "trace": [{"kind": "entrypoint", "file": "src/link.py", "line": 1}, {"kind": "sink", "file": "src/auth.py", "line": 2}]}], False),
            ("reject-line-past-eof", [{**valid_finding, "trace": [{"kind": "entrypoint", "file": "src/auth.py", "line": 1}, {"kind": "sink", "file": "src/auth.py", "line": 999}]}], False),
            ("reject-unsorted-fingerprints", [{**valid_finding, "fingerprint": "z::1"}, {**valid_finding, "fingerprint": "a::1"}], False),
            ("reject-duplicate-fingerprints", [valid_finding, dict(valid_finding)], False),
            ("reject-bidi-control-char", [{**valid_finding, "execution": {"observed_result": "Spoof\u202eresult"}}], False),
            ("reject-unknown-verdict", [{**valid_finding, "verdict": "probably_bad"}], False),
            ("reject-out-of-order-trace-kinds", [{**valid_finding, "trace": [{"kind": "sink", "file": "src/auth.py", "line": 2}, {"kind": "entrypoint", "file": "src/auth.py", "line": 1}]}], False),
        ]

        failures: list[dict[str, Any]] = []
        caught = 0
        total_adv = sum(1 for _, _, exp_ok in cases if not exp_ok)
        for cid, payload, expect_valid in cases:
            errs = cli.validate_findings_document(payload, repo_root=repo)
            is_valid = len(errs) == 0
            if not expect_valid and not is_valid:
                caught += 1
            if is_valid != expect_valid:
                failures.append({"id": cid, "expect_valid": expect_valid, "errors": errs[:3]})

    return {
        "cases": len(cases),
        "adversarial_caught": caught,
        "adversarial_total": total_adv,
        "catch_rate_pct": round((caught / total_adv) * 100.0, 2) if total_adv else 100.0,
        "failures": failures,
        "passed": len(failures) == 0,
    }


def _populate_enterprise_monorepo(repo: Path) -> dict[str, int]:
    """Generate a realistic clean 500-file polyglot monorepo across 8 stacks."""
    counts = {
        "python": 0,
        "ts_react": 0,
        "go": 0,
        "rust": 0,
        "terraform": 0,
        "k8s": 0,
        "nginx": 0,
        "github_actions": 0,
    }

    # 1. Python (100 files)
    _write(
        repo,
        "pyproject.toml",
        '[project]\nname = "acme-platform"\nversion = "1.0.0"\ndependencies = ["uvicorn"]\n',
    )
    counts["python"] += 1
    for i in range(99):
        _write(
            repo,
            f"services/py/worker_{i:03d}.py",
            f'"""Clean domain service module {i}."""\n'
            "from __future__ import annotations\n"
            "import json\n"
            "import os\n\n"
            f"SERVICE_ENV_{i} = os.environ.get('APP_ENV', 'production')\n\n"
            f"def compute_digest_{i}(records: list[dict[str, int]]) -> str:\n"
            f'    total = sum(int(item.get("amount", 0)) for item in records)\n'
            f'    return json.dumps({{"worker": {i}, "total": total, "env": SERVICE_ENV_{i}}})\n',
        )
        counts["python"] += 1

    # 2. TypeScript / React (120 files)
    _write(
        repo,
        "web/package.json",
        '{"name":"acme-web","private":true,"dependencies":{"react":"19.0.0","react-dom":"19.0.0"}}\n',
    )
    counts["ts_react"] += 1
    for i in range(119):
        if i % 4 == 0:
            _write(
                repo,
                f"web/src/components/Article{i:03d}.tsx",
                "import React from 'react';\n"
                "import DOMPurify from 'dompurify';\n"
                f"export function Article{i:03d}({{ html }}: {{ html: string }}) {{\n"
                "  return <article dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(html) }} />;\n"
                "}\n",
            )
        else:
            _write(
                repo,
                f"web/src/components/Panel{i:03d}.tsx",
                "import React from 'react';\n"
                f"export function Panel{i:03d}({{ title, count }}: {{ title: string; count: number }}) {{\n"
                '  return <section className="panel"><h3>{title}</h3><span>{count}</span></section>;\n'
                "}\n",
            )
        counts["ts_react"] += 1

    # 3. Go (80 files)
    _write(repo, "services/go/go.mod", "module example.com/acme/services\ngo 1.23\n")
    counts["go"] += 1
    for i in range(79):
        _write(
            repo,
            f"services/go/pkg/svc{i:03d}/tls_client.go",
            f"package svc{i:03d}\n\n"
            'import "crypto/tls"\n\n'
            "func HardenedTLSConfig() *tls.Config {\n"
            "    return &tls.Config{\n"
            "        MinVersion:         tls.VersionTLS13,\n"
            "        InsecureSkipVerify: false,\n"
            "    }\n"
            "}\n",
        )
        counts["go"] += 1

    # 4. Rust (60 files)
    _write(
        repo,
        "crates/core/Cargo.toml",
        '[package]\nname = "acme-core"\nversion = "0.1.0"\nedition = "2021"\n',
    )
    counts["rust"] += 1
    for i in range(59):
        _write(
            repo,
            f"crates/core/src/mod_{i:03d}.rs",
            f"pub fn decode_frame_{i}(bytes: [u8; 4]) -> u32 {{\n"
            "    u32::from_be_bytes(bytes)\n"
            "}\n",
        )
        counts["rust"] += 1

    # 5. Terraform (45 files)
    for i in range(45):
        _write(
            repo,
            f"infra/terraform/mod_{i:03d}/main.tf",
            f'resource "aws_security_group" "alb_{i}" {{\n'
            f'  name = "public-alb-{i}"\n'
            "  ingress {\n"
            "    from_port   = 443\n"
            "    to_port     = 443\n"
            '    protocol    = "tcp"\n'
            '    cidr_blocks = ["0.0.0.0/0"]\n'
            "  }\n"
            "  egress {\n"
            "    from_port   = 0\n"
            "    to_port     = 0\n"
            '    protocol    = "-1"\n'
            '    cidr_blocks = ["0.0.0.0/0"]\n'
            "  }\n"
            "}\n"
            f'resource "aws_launch_template" "web_{i}" {{\n'
            "  metadata_options {\n"
            '    http_tokens = "required"\n'
            "  }\n"
            "}\n"
            f'resource "aws_db_instance" "db_{i}" {{\n'
            '  engine            = "postgres"\n'
            "  storage_encrypted = true\n"
            "}\n",
        )
        counts["terraform"] += 1

    # 6. Kubernetes (45 files)
    for i in range(45):
        _write(
            repo,
            f"k8s/services/deploy_{i:03d}.yaml",
            "apiVersion: apps/v1\n"
            "kind: Deployment\n"
            "metadata:\n"
            f"  name: svc-{i:03d}\n"
            "spec:\n"
            "  template:\n"
            "    spec:\n"
            "      hostNetwork: false\n"
            "      containers:\n"
            "        - name: app\n"
            "          securityContext:\n"
            "            privileged: false\n"
            "            runAsNonRoot: true\n"
            "            allowPrivilegeEscalation: false\n"
            "            capabilities:\n"
            "              drop:\n"
            "                - ALL\n",
        )
        counts["k8s"] += 1

    # 7. Nginx (30 files)
    for i in range(30):
        _write(
            repo,
            f"deploy/nginx/site_{i:03d}.nginx",
            "server {\n"
            f"  location /assets-{i:03d}/ {{\n"
            f"    alias /srv/public/assets-{i:03d}/;\n"
            "  }\n"
            f"  location /legacy-{i:03d}/ {{\n"
            "    return 301 https://$host$request_uri;\n"
            "  }\n"
            f"  location /api-{i:03d}/ {{\n"
            "    proxy_pass http://127.0.0.1:8080;\n"
            "  }\n"
            "}\n",
        )
        counts["nginx"] += 1

    # 8. GitHub Actions (20 files)
    for i in range(20):
        _write(
            repo,
            f".github/workflows/ci_{i:03d}.yml",
            f"name: ci-{i:03d}\n"
            "on: pull_request\n"
            "permissions: {}\n"
            "jobs:\n"
            "  verify:\n"
            "    runs-on: ubuntu-latest\n"
            "    permissions:\n"
            "      contents: read\n"
            "    steps:\n"
            "      - uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11 # v4.1.1\n"
            "        with:\n"
            "          persist-credentials: false\n"
            '      - run: echo "ok"\n',
        )
        counts["github_actions"] += 1

    return counts


def run_suite_d() -> dict[str, Any]:
    """Suite D: Enterprise Scale & Latency Stress Test (500-file polyglot monorepo)."""
    parts, modules = cli.parse_playbook_sections(PLAYBOOK)
    full_bytes = PLAYBOOK.stat().st_size
    max_scan_ms = 2500.0
    min_full_reduction_pct = 65.0
    min_pr_reduction_pct = 85.0

    with tempfile.TemporaryDirectory() as td:
        repo = Path(td)
        stack_counts = _populate_enterprise_monorepo(repo)
        total_files = sum(stack_counts.values())

        # 1. scan
        t0 = time.perf_counter()
        scan_res = cli.run_static_scan(repo)
        scan_ms = round((time.perf_counter() - t0) * 1000.0, 2)

        # 2. profile
        t0 = time.perf_counter()
        prof = cli.scan_repo(repo, org_tier="enterprise")
        profile_ms = round((time.perf_counter() - t0) * 1000.0, 2)

        # 3. bundle
        t0 = time.perf_counter()
        fw = cli.detect_framework_defaults(repo)
        bundle = cli.build_bundle(
            prof,
            parts,
            modules,
            include_all_passes=True,
            lite_core=True,
            framework_defaults_md=fw["markdown"] or None,
        )
        bundle_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        bundle_bytes = len(bundle.encode("utf-8"))
        full_reduction_pct = round((1.0 - bundle_bytes / full_bytes) * 100.0, 1)

        # 4. pr-bundle (2-file PR slice)
        pr_files = ["services/py/worker_000.py", "deploy/nginx/site_000.nginx"]
        t0 = time.perf_counter()
        pr_prof = cli.scan_repo(
            repo,
            org_tier="enterprise",
            only_files=pr_files,
            include_tier_baseline=False,
        )
        pr_fw = cli.detect_framework_defaults(repo, only_files=pr_files, target="PR change")
        pr_bundle = cli.build_bundle(
            pr_prof,
            parts,
            modules,
            include_all_passes=True,
            lite_core=True,
            prompt_letter="B",
            pr_mode=True,
            framework_defaults_md=pr_fw["markdown"] or None,
        )
        pr_bundle_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        pr_bundle_bytes = len(pr_bundle.encode("utf-8"))
        pr_reduction_pct = round((1.0 - pr_bundle_bytes / full_bytes) * 100.0, 1)

        # 5. doctor
        t0 = time.perf_counter()
        doctor_res = cli.doctor_repo(repo, org_tier="enterprise")
        doctor_ms = round((time.perf_counter() - t0) * 1000.0, 2)

        # 6. harden --dry-run
        out_buf, err_buf = io.StringIO(), io.StringIO()
        t0 = time.perf_counter()
        with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
            rc_harden = cli.main(["harden", str(repo), "--playbook", str(PLAYBOOK), "--dry-run", "--json"])
        harden_dry_run_ms = round((time.perf_counter() - t0) * 1000.0, 2)

        harden_data: dict[str, Any] = {}
        harden_parse_err = ""
        try:
            harden_data = json.loads(out_buf.getvalue())
        except Exception as exc:
            harden_parse_err = str(exc)

        dry_run_wrote_bundle = (repo / "sequrity-bundle.md").exists()

    failures: list[dict[str, Any]] = []
    if total_files != 500:
        failures.append({"check": "file_count", "expected": 500, "got": total_files})
    if scan_res["files_scanned"] != total_files:
        failures.append({"check": "files_scanned", "expected": total_files, "got": scan_res["files_scanned"]})
    if scan_res["total_findings"] != 0:
        failures.append({
            "check": "false_positives",
            "expected": 0,
            "got": scan_res["total_findings"],
            "sample": scan_res["findings"][:5],
        })
    if scan_ms >= max_scan_ms:
        failures.append({"check": "scan_latency_ms", "max": max_scan_ms, "got": scan_ms})
    if full_reduction_pct <= min_full_reduction_pct:
        failures.append({"check": "full_reduction_pct", "min": min_full_reduction_pct, "got": full_reduction_pct})
    if pr_reduction_pct <= min_pr_reduction_pct:
        failures.append({"check": "pr_reduction_pct", "min": min_pr_reduction_pct, "got": pr_reduction_pct})
    if doctor_res["static_findings"]["total"] != 0:
        failures.append({"check": "doctor_false_positives", "expected": 0, "got": doctor_res["static_findings"]["total"]})
    if rc_harden != 0 or harden_parse_err or not harden_data.get("dry_run") or dry_run_wrote_bundle:
        failures.append({
            "check": "harden_dry_run",
            "rc": rc_harden,
            "parse_err": harden_parse_err,
            "wrote_bundle": dry_run_wrote_bundle,
            "stderr": err_buf.getvalue()[:200],
        })

    return {
        "files": total_files,
        "files_scanned": scan_res["files_scanned"],
        "stacks": stack_counts,
        "false_positives": scan_res["total_findings"],
        "timings_ms": {
            "scan": scan_ms,
            "profile": profile_ms,
            "bundle": bundle_ms,
            "pr_bundle": pr_bundle_ms,
            "doctor": doctor_ms,
            "harden_dry_run": harden_dry_run_ms,
        },
        "thresholds": {
            "max_scan_ms": max_scan_ms,
            "min_full_reduction_pct": min_full_reduction_pct,
            "min_pr_reduction_pct": min_pr_reduction_pct,
            "max_false_positives": 0,
        },
        "modules_routed": len(prof["all_modules"]),
        "bundle_kb": round(bundle_bytes / 1024.0, 1),
        "full_reduction_pct": full_reduction_pct,
        "pr_bundle_kb": round(pr_bundle_bytes / 1024.0, 1),
        "pr_reduction_pct": pr_reduction_pct,
        "harden_bundle_kb": harden_data.get("bundle_kb"),
        "harden_reduction_pct": harden_data.get("context_reduction_pct"),
        "failures": failures,
        "passed": len(failures) == 0,
    }


def format_markdown(report: dict[str, Any]) -> str:
    a, b, c, d = (
        report["suite_a_scanner"],
        report["suite_b_router"],
        report["suite_c_validator"],
        report["suite_d_scale"],
    )
    dt = d["timings_ms"]
    lines = [
        "# `sequrity` Offline Empirical Benchmark Report",
        "",
        "## Summary",
        "",
        "| Suite | Scope | Key Metric | Status |",
        "|---|---|---|---|",
        f"| **A. Static Scanner** | {a['cases']} realistic cases ({a['vuln_cases']} vuln + {a['clean_cases']} clean) | Precision **{a['precision_pct']}%** · Recall **{a['recall_pct']}%** · FP={a['fp']} · FN={a['fn']} ({a['elapsed_ms']}ms) | {'PASS' if a['passed'] else 'FAIL'} |",
        f"| **B. Adaptive Router** | {b['scenarios']} multi-file repos & monorepo PR diff | Avg context reduction **-{b['avg_reduction_pct']}%** · 0 noisy-stack leaks | {'PASS' if b['passed'] else 'FAIL'} |",
        f"| **C. Findings Gate** | {c['cases']} valid + adversarial payloads | Adversarial catch rate **{c['catch_rate_pct']}%** ({c['adversarial_caught']}/{c['adversarial_total']}) | {'PASS' if c['passed'] else 'FAIL'} |",
        f"| **D. Enterprise Scale** | {d['files']}-file 8-stack polyglot monorepo | `scan` **{dt['scan']}ms** (<2500ms) · Full **-{d['full_reduction_pct']}%** · PR **-{d['pr_reduction_pct']}%** · FP={d['false_positives']} | {'PASS' if d['passed'] else 'FAIL'} |",
        "",
        "## Suite B — Per-Repo Context Reduction & Routing",
        "",
        "| Archetype | Modules | GRC | Bundle Size | Context Reduction | PR-Diff Reduction | Matched Framework Defaults |",
        "|---|---:|---:|---:|---:|---:|---|",
    ]
    for r in b["results"]:
        pr_col = f"-{r['pr_reduction_pct']}%" if r["pr_reduction_pct"] is not None else "—"
        fw_col = ", ".join(r["fw_defaults"]) if r["fw_defaults"] else "—"
        lines.append(
            f"| `{r['id']}` | {r['modules']} | {r['grc']} | {r['bundle_kb']} KB | -{r['reduction_pct']}% | {pr_col} | {fw_col} |"
        )
    lines.extend([
        "",
        "## Suite D — Enterprise 500-File Polyglot Monorepo Latency & Context Savings",
        "",
        "| Command | Wall-Clock (ms) | Key Output / Gate |",
        "|---|---:|---|",
        f"| `scan` | {dt['scan']} | {d['files_scanned']}/{d['files']} files, {d['false_positives']} FP (gate: `< 2500ms`, `0 FP`) |",
        f"| `profile` | {dt['profile']} | {d['modules_routed']} routed modules across 8 stacks |",
        f"| `bundle` | {dt['bundle']} | {d['bundle_kb']} KB (`-{d['full_reduction_pct']}%`, gate: `> 65%`) |",
        f"| `pr-bundle` | {dt['pr_bundle']} | {d['pr_bundle_kb']} KB (`-{d['pr_reduction_pct']}%`, gate: `> 85%`) |",
        f"| `doctor` | {dt['doctor']} | Read-only health check, 0 static leads |",
        f"| `harden --dry-run` | {dt['harden_dry_run']} | {d['harden_bundle_kb']} KB (`-{d['harden_reduction_pct']}%`), 0 files written |",
    ])
    return "\n".join(lines) + "\n"


def format_text(report: dict[str, Any]) -> str:
    a, b, c, d = (
        report["suite_a_scanner"],
        report["suite_b_router"],
        report["suite_c_validator"],
        report["suite_d_scale"],
    )
    dt = d["timings_ms"]
    lines = [
        "=== sequrity Offline Empirical Benchmark ===",
        f"Suite A (Static Scanner):   {a['cases']} cases | TP={a['tp']} FP={a['fp']} FN={a['fn']} TN={a['tn']} | "
        f"Precision={a['precision_pct']}% Recall={a['recall_pct']}% F1={a['f1_pct']}% ({a['elapsed_ms']}ms) | "
        f"{'PASS' if a['passed'] else 'FAIL'}",
        f"Suite B (Adaptive Router):  {b['scenarios']} repos | Avg context reduction=-{b['avg_reduction_pct']}% | "
        f"{'PASS' if b['passed'] else 'FAIL'}",
        f"Suite C (Findings Gate):    {c['cases']} payloads | Adversarial catch={c['adversarial_caught']}/{c['adversarial_total']} "
        f"({c['catch_rate_pct']}%) | {'PASS' if c['passed'] else 'FAIL'}",
        f"Suite D (Enterprise Scale): {d['files']} files (8 stacks) | scan={dt['scan']}ms profile={dt['profile']}ms "
        f"bundle={dt['bundle']}ms pr-bundle={dt['pr_bundle']}ms doctor={dt['doctor']}ms harden-dry={dt['harden_dry_run']}ms | "
        f"full=-{d['full_reduction_pct']}% pr=-{d['pr_reduction_pct']}% FP={d['false_positives']} | "
        f"{'PASS' if d['passed'] else 'FAIL'}",
    ]
    for r in b["results"]:
        pr_s = f" | PR=-{r['pr_reduction_pct']}%" if r["pr_reduction_pct"] is not None else ""
        lines.append(
            f"  - {r['id']:<32} mods={r['modules']:<2} grc={r['grc']:<2} bundle={r['bundle_kb']:>5.1f}KB (-{r['reduction_pct']}%{pr_s})"
        )
    for name, sec in (("A", a), ("B", b), ("C", c), ("D", d)):
        for fail in sec["failures"]:
            lines.append(f"  FAIL [Suite {name}]: {fail}")
    lines.append(f"OVERALL: {'PASS' if report['passed'] else 'FAIL'}")
    return "\n".join(lines) + "\n"


def run_all() -> dict[str, Any]:
    a = run_suite_a()
    b = run_suite_b()
    c = run_suite_c()
    d = run_suite_d()
    return {
        "cli_version": cli.CLI_VERSION,
        "suite_a_scanner": a,
        "suite_b_router": b,
        "suite_c_validator": c,
        "suite_d_scale": d,
        "passed": a["passed"] and b["passed"] and c["passed"] and d["passed"],
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Offline precision, recall, routing & adversarial benchmark for sequrity")
    ap.add_argument("--json", action="store_true", help="Emit structured JSON report")
    ap.add_argument("--markdown", action="store_true", help="Emit Markdown summary table")
    ap.add_argument("--strict", action="store_true", help="Exit 1 if any benchmark check fails (default: also exits 1 on fail)")
    args = ap.parse_args(argv)
    report = run_all()
    if args.json:
        print(json.dumps(report, indent=2))
    elif args.markdown:
        sys.stdout.write(format_markdown(report))
    else:
        sys.stdout.write(format_text(report))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
