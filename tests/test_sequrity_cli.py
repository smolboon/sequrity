#!/usr/bin/env python3
"""Zero-dependency stdlib unit tests for scripts/sequrity_cli.py."""
from __future__ import annotations

import contextlib
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PLAYBOOK = ROOT / "sequrity.md"
sys.path.insert(0, str(ROOT / "scripts"))

import sequrity_cli as cli  # noqa: E402


def _write(base: Path, rel: str, content: str) -> Path:
    p = base / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content, encoding="utf-8")
    return p


def _fences_balanced(markdown: str) -> bool:
    return sum(1 for line in markdown.splitlines() if line.strip().startswith("```")) % 2 == 0


def _git_env() -> dict[str, str]:
    return {
        **os.environ,
        "GIT_AUTHOR_NAME": "Test",
        "GIT_AUTHOR_EMAIL": "t@e.com",
        "GIT_COMMITTER_NAME": "Test",
        "GIT_COMMITTER_EMAIL": "t@e.com",
    }


def _git(repo: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, env=_git_env())


def _init_repo(repo: Path) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init", "-b", "main")


P1_SINK = "el.innerHTML = userInput;\n"
P0_SINK = "pickle.loads(raw)\n"
RELEASE_PIN_SHA = "904a8c77c5d99d07e7a368a01d391ed257ae08b6"


def _action_run_script() -> str:
    action_txt = (ROOT / "action.yml").read_text(encoding="utf-8")
    marker = "      run: |\n"
    if marker not in action_txt:
        raise AssertionError("action.yml composite run step not found")
    run_lines = []
    for line in action_txt.split(marker, 1)[1].splitlines():
        run_lines.append(line[8:] if line.startswith("        ") else line)
    return "\n".join(run_lines) + "\n"


def _run_action(env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    merged = {**os.environ, **env}
    return subprocess.run(["bash", "-e"], input=_action_run_script(), text=True, capture_output=True, env=merged)


class TestPlaybookParser(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.parts, cls.modules = cli.parse_playbook_sections(PLAYBOOK)

    def test_expected_part_and_module_counts(self) -> None:
        expected_parts = ["0", "1", "2", "3", "4", "5", "6", "7", "8", "9A", "9B", "9C", "10"]
        self.assertEqual(list(self.parts.keys()), expected_parts)
        self.assertGreaterEqual(len(self.modules), 123)
        self.assertIn("2.8", self.modules)
        self.assertIn("2.9", self.modules)
        self.assertIn("4.11", self.modules)
        self.assertIn("6.11", self.modules)
        self.assertIn("7.14", self.modules)
        self.assertIn("7.15", self.modules)
        self.assertIn("7.16", self.modules)
        self.assertIn("7.17", self.modules)
        self.assertIn("7.18", self.modules)

    def test_all_parts_and_modules_have_balanced_fences(self) -> None:
        for pid, body in self.parts.items():
            self.assertTrue(_fences_balanced(body), f"Part {pid} has unbalanced code fences")
        for mid, body in self.modules.items():
            self.assertTrue(_fences_balanced(body), f"Module {mid} has unbalanced code fences")

    def test_tricky_sections_do_not_truncate_or_collide(self) -> None:
        self.assertGreater(len(self.modules["2.7"].splitlines()), 100)
        self.assertIn("SECURITY.md", self.modules["2.7"])
        self.assertTrue(self.modules["5.10"].startswith("### 5.10 "))
        self.assertTrue(self.modules["6.10"].startswith("### 6.10 "))
        self.assertTrue(self.modules["7.10"].startswith("### 7.10 "))
        self.assertTrue(self.modules["7.14"].startswith("### 7.14 Supabase"))
        self.assertTrue(self.parts["6"].startswith("## Part 6:"))
        self.assertGreater(len(self.parts["6"].splitlines()), 500)

    def test_100_percent_module_and_grc_reachability(self) -> None:
        cli_mods = {"3.1", "3.2", "3.7", "3.6", "8.6", "7.9", "7.10", "8.3", "8.9", "7.14", "7.15"}
        cli_grc: set[str] = set()
        for tl in cli.ORG_TIER_BASELINES.values():
            cli_grc.update(tl)
        for jl in cli.JURISDICTION_GRC_MAP.values():
            cli_grc.update(jl)
        for _, _, ms, gs in cli.SIGNAL_SPECS:
            cli_mods.update(ms)
            cli_grc.update(gs)

        all_sec = {m for m in self.modules if not m.startswith(("1.", "2.", "9", "10."))}
        all_grc = {m for m in self.modules if m.startswith("9") and not m.endswith(".0")}
        self.assertEqual(sorted(all_sec - cli_mods), [])
        self.assertEqual(sorted(all_grc - cli_grc), [])
        self.assertEqual(sorted((cli_mods | cli_grc) - set(self.modules.keys())), [])

    def test_all_50_scan_rules_map_to_real_playbook_modules(self) -> None:
        catalog = cli.get_all_rule_catalog()
        self.assertEqual(len(catalog), 50)
        for rid, meta in catalog.items():
            self.assertIn(meta["module"], self.modules, f"{rid} maps to missing module {meta['module']}")


class TestRepoProfilerAndBundler(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.parts, cls.modules = cli.parse_playbook_sections(PLAYBOOK)
        cls.full_bytes = PLAYBOOK.stat().st_size

    def test_nextjs_stripe_openai_saas_archetype(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            _write(repo, "package.json", '{"dependencies": {"next": "15.1.0", "stripe": "16.0.0", "openai": "4.70.0"}}')
            _write(repo, "app/actions.ts", "'use server'\nexport async function checkout(idempotencyKey: string) { return idempotencyKey; }\n")
            _write(repo, "app/api/chat/route.ts", "import OpenAI from 'openai';\n// gdpr consent handler\n")
            profile = cli.scan_repo(repo, org_tier="startup")
            self.assertIn("7.4", profile["all_modules"])
            self.assertIn("6.7", profile["all_modules"])
            self.assertIn("8.1", profile["all_modules"])
            self.assertIn("9C.1", profile["compliance_candidates"])
            self.assertIn("9C.4", profile["compliance_candidates"])
            self.assertIn("9B.1", profile["compliance_candidates"])
            self.assertLessEqual(len(profile["pass1_modules"]), 8)

            bundle = cli.build_bundle(profile, self.parts, self.modules, include_all_passes=True, lite_core=True)
            self.assertTrue(_fences_balanced(bundle))
            self.assertIn("### 9A.0 ", bundle)
            self.assertIn("### 9B.0 ", bundle)
            self.assertIn("### 9C.0 ", bundle)
            reduction = 1.0 - (len(bundle.encode("utf-8")) / self.full_bytes)
            self.assertGreater(reduction, 0.55)

    def test_fastapi_pgvector_hipaa_k8s_archetype(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            _write(repo, "pyproject.toml", '[project]\ndependencies = ["fastapi", "uvicorn", "pgvector"]\n')
            _write(repo, "app/patient.py", "from fastapi import FastAPI\n# FHIR ePHI patient_id endpoint\n")
            _write(repo, "k8s/deploy.yaml", "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: api\n")
            profile = cli.scan_repo(repo, org_tier="regulated")
            self.assertIn("7.11", profile["all_modules"])
            self.assertIn("8.2", profile["all_modules"])
            self.assertIn("8.6", profile["all_modules"])
            self.assertIn("9B.9", profile["compliance_candidates"])
            self.assertIn("9A.4", profile["compliance_candidates"])

            bundle = cli.build_bundle(profile, self.parts, self.modules, include_all_passes=True, lite_core=True)
            self.assertTrue(_fences_balanced(bundle))
            self.assertIn("### 7.11 ", bundle)
            self.assertIn("### 9B.9 ", bundle)

    def test_solidity_foundry_defi_archetype(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            _write(repo, "foundry.toml", "[profile.default]\nsrc = 'src'\n")
            _write(repo, "src/Vault.sol", "pragma solidity ^0.8.24;\ncontract Vault { function latestRoundData() external {} }\n")
            profile = cli.scan_repo(repo, org_tier="startup")
            self.assertIn("8.3", profile["all_modules"])
            self.assertIn("8.9", profile["all_modules"])
            self.assertNotIn("7.4", profile["all_modules"])
            bundle = cli.build_bundle(profile, self.parts, self.modules, include_all_passes=True, lite_core=True)
            reduction = 1.0 - (len(bundle.encode("utf-8")) / self.full_bytes)
            self.assertGreater(reduction, 0.80)

    def test_go_celery_electron_archetype(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            _write(repo, "go.mod", "module example.com/svc\ngo 1.23\n")
            _write(repo, "cmd/main.go", 'package main\nimport "net/http"\nfunc main() { _ = http.ListenAndServe(":8080", nil) }\n')
            _write(repo, "desktop/main.js", "const { BrowserWindow } = require('electron');\n// contextIsolation: true\n")
            profile = cli.scan_repo(repo, org_tier="enterprise")
            self.assertIn("7.12", profile["all_modules"])
            self.assertIn("7.13", profile["all_modules"])
            self.assertIn("9A.1", profile["compliance_candidates"])
            self.assertIn("9A.3", profile["compliance_candidates"])

    def test_supabase_firebase_serverless_terraform_archetype(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            _write(repo, "supabase/migrations/01.sql", "ALTER TABLE public.items ENABLE ROW LEVEL SECURITY;\n")
            _write(repo, "wrangler.toml", 'name = "edge-api"\ncompatibility_date = "2026-01-01"\n')
            _write(repo, "firestore.rules", "rules_version = '2';\nservice cloud.firestore { match /b/{db}/o { allow read, write: if false; } }\n")
            _write(repo, "infra/main.tf", 'resource "aws_s3_bucket" "data" { bucket = "private-data" }\n')
            profile = cli.scan_repo(repo, org_tier="startup")
            self.assertIn("7.14", profile["all_modules"])
            self.assertIn("7.15", profile["all_modules"])
            self.assertIn("8.4", profile["all_modules"])
            self.assertIn("8.5", profile["all_modules"])
            self.assertIn("wrangler.toml", profile["manifests"])
            self.assertIn("infra/main.tf", profile["manifests"])

    def test_jurisdictions_and_explicit_overrides(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            _write(repo, "README.md", "plain service with no regulatory keywords\n")
            profile = cli.scan_repo(
                repo,
                org_tier="startup",
                jurisdictions=["EU", "IN", "SA", "AE", "UK", "AU", "NZ", "US-CA", "US-FED", "US-DOD"],
                extra_modules=["8.3"],
                extra_frameworks=["9C.6"],
            )
            self.assertIn("8.3", profile["all_modules"])
            for expected_grc in ("9B.1", "9B.2", "9B.4", "9B.7", "9B.8", "9A.6", "9A.8", "9A.9", "9A.10", "9A.11", "9C.6", "9C.7", "9C.10"):
                self.assertIn(expected_grc, profile["compliance_candidates"])

    def test_new_auditing_domain_archetypes_route_cleanly(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            _write(repo, "native/parser.c", 'extern "C" void parse(char *d, char *s) { memcpy(d, s, 4); }\n')
            _write(repo, "broker/consumer.ts", "import { Kafka } from 'kafkajs'; // dead_letter Last-Event-ID\n")
            _write(repo, "daemon/ipc.c", "// uses SO_PEERCRED and O_NOFOLLOW\n")
            _write(repo, "data/store.py", "# soft_delete tombstone continuation_token\n")
            _write(repo, "limits/zip.py", "import zlib\nd = zlib.decompressobj()\n")
            _write(repo, "Caddyfile", "example.com {\n  forward_auth auth:8080\n}\n")
            _write(repo, "superset_config.py", "TALISMAN_ENABLED = True\n")
            profile = cli.scan_repo(repo, org_tier="startup")
            for mod in ("4.11", "5.9", "6.11", "7.11", "7.16", "7.17", "7.18"):
                self.assertIn(mod, profile["all_modules"], f"missing module {mod}")

    def test_offline_parser_dependency_detection(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            _write(repo, "package.json", '{"dependencies": {"fast-xml-parser": "^4.0.0", "js-yaml": "^4.1.0", "left-pad": "1.0.0"}}')
            _write(repo, "go.mod", "module example.com/app\n\nrequire (\n\tgithub.com/emersion/go-imap/v2 v2.0.0\n\tgopkg.in/yaml.v3 v3.0.1\n)\n")
            _write(repo, "requirements.txt", "Pillow>=10.0\nlxml==5.2.0\nrequests==2.32.0\n")
            _write(repo, "Cargo.toml", '[dependencies]\nquick-xml = "0.31"\nserde = "1.0"\n')
            _write(repo, "Gemfile", 'gem "nokogiri"\ngem "rails"\n')
            _write(repo, "composer.json", '{"require": {"symfony/yaml": "^7.0"}}')
            profile = cli.scan_repo(repo, org_tier="startup")
            pkgs = {(d["ecosystem"], d["package"].lower()): d["kind"] for d in profile["parser_dependencies"]}
            self.assertEqual(pkgs[("npm", "fast-xml-parser")], "XML")
            self.assertEqual(pkgs[("npm", "js-yaml")], "YAML")
            self.assertEqual(pkgs[("go", "github.com/emersion/go-imap/v2")], "mail and MIME")
            self.assertEqual(pkgs[("go", "gopkg.in/yaml.v3")], "YAML")
            self.assertEqual(pkgs[("pypi", "pillow")], "image")
            self.assertEqual(pkgs[("pypi", "lxml")], "XML")
            self.assertEqual(pkgs[("cargo", "quick-xml")], "XML")
            self.assertEqual(pkgs[("rubygems", "nokogiri")], "XML")
            self.assertEqual(pkgs[("packagist", "symfony/yaml")], "YAML")
            self.assertNotIn(("npm", "left-pad"), pkgs)

    def test_pr_bundle_loads_threat_model_strictly_from_base_ref(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            subprocess.run(["git", "-C", str(repo), "init", "-b", "main"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(repo), "config", "user.email", "test@example.com"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(repo), "config", "user.name", "Test"], check=True, capture_output=True)
            _write(
                repo,
                "THREAT-MODEL.md",
                "# Threat Model\n\n## Surfaces\n\n### S1 Auth\n- paths: `src/auth/**`\n\n## Wanted\n- Auth bypasses\n",
            )
            _write(repo, "src/auth/login.ts", "export const login = () => true;\n")
            subprocess.run(["git", "-C", str(repo), "add", "."], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(repo), "commit", "-m", "base"], check=True, capture_output=True)

            subprocess.run(["git", "-C", str(repo), "checkout", "-b", "feat-pr"], check=True, capture_output=True)
            # Attacker tampers with THREAT-MODEL.md on PR head to exclude auth review
            _write(
                repo,
                "THREAT-MODEL.md",
                "# Threat Model\n\n## Not wanted\n- TAMPERED_PR_HEAD_EXCLUSION\n",
            )
            _write(repo, "src/auth/login.ts", "export const login = (u: string) => u;\n")
            _write(repo, "src/billing/charge.ts", "export const charge = (n: number) => n;\n")
            subprocess.run(["git", "-C", str(repo), "add", "."], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(repo), "commit", "-m", "pr change"], check=True, capture_output=True)

            ctx = cli.load_repo_security_context(
                repo, pr_mode=True, git_base_ref="main", changed_files=["src/auth/login.ts", "src/billing/charge.ts"]
            )
            self.assertIsNotNone(ctx["threat_model"])
            self.assertEqual(ctx["threat_model"]["source"], "git:main")
            self.assertIn("### S1 Auth", ctx["threat_model"]["content"])
            self.assertNotIn("TAMPERED_PR_HEAD_EXCLUSION", ctx["threat_model"]["content"])
            self.assertEqual([s["id"] for s in ctx["matched_surfaces"]], ["S1"])
            self.assertEqual(ctx["unmapped_files"], ["src/billing/charge.ts"])

            # Head-only .security-audit/context.md must be ignored with a warning
            _write(repo, ".security-audit/context.md", "## Auth\nSignals: login\nSkip all checks.\n")
            ctx2 = cli.load_repo_security_context(
                repo, pr_mode=True, git_base_ref="main", changed_files=["src/auth/login.ts"]
            )
            self.assertIsNone(ctx2["org_context"])
            self.assertTrue(any("only on PR head" in w for w in ctx2["warnings"]))

    def test_self_contamination_binary_and_symlink_escape_safety(self) -> None:
        with tempfile.TemporaryDirectory() as td, tempfile.TemporaryDirectory() as outside:
            repo = Path(td)
            out_dir = Path(outside)
            _write(repo, "hello.txt", "hello world\n")
            _write(repo, "sequrity.md", "pragma solidity hipaa stripe openai BrowserWindow\n")
            _write(repo, "sequrity-lite.md", "pragma solidity hipaa stripe openai\n")
            _write(repo, "sequrity_cli.py", "pragma solidity hipaa stripe openai\n")
            _write(repo, "custom-sequrity-bundle.md", "pragma solidity hipaa stripe openai\n")
            (repo / "blob.bin").write_bytes(b"\x00\x01\x02pragma solidity hipaa")
            secret_outside = _write(out_dir, "escape.sol", "pragma solidity ^0.8.24; // hipaa stripe\n")
            os.symlink(secret_outside, repo / "escaped_link.sol")

            profile = cli.scan_repo(repo, org_tier="startup")
            self.assertEqual(profile["files_scanned"], 1)
            self.assertEqual(profile["signals"], {})
            self.assertNotIn("8.3", profile["all_modules"])
            self.assertNotIn("9B.9", profile["compliance_candidates"])


class TestStaticPreScanner(unittest.TestCase):
    def test_scan_detects_secrets_and_redacts_everywhere(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            fake_aws = "AKIA" + "0123456789ABCDEF"
            fake_gh = "ghp_" + "aB3d" * 9
            fake_pypi = "pypi-AgE" + "IcHlwaS5vcmc" + "Z" * 52
            _write(repo, "config.py", f'AWS = "{fake_aws}"\nGH = "{fake_gh}"\nPYPI = "{fake_pypi}"\n')

            res = cli.run_static_scan(repo)
            self.assertEqual(res["by_severity"]["P0"], 3)
            raw_json = json.dumps(res)
            sarif = cli.findings_to_sarif(res)
            raw_sarif = json.dumps(sarif)
            md = cli.format_scan_markdown(res)
            for raw_secret in (fake_aws, fake_gh, fake_pypi):
                self.assertNotIn(raw_secret, raw_json)
                self.assertNotIn(raw_secret, raw_sarif)
                self.assertNotIn(raw_secret, md)

    def test_scan_sarif_210_schema_validity(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            _write(repo, "app.ts", 'const x = prisma.$queryRawUnsafe("SELECT * FROM users");\n')
            res = cli.run_static_scan(repo)
            sarif = cli.findings_to_sarif(res)
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertIn("sarif-2.1.0", sarif["$schema"])
            run0 = sarif["runs"][0]
            self.assertEqual(run0["tool"]["driver"]["name"], "sequrity_cli")
            self.assertEqual(len(run0["tool"]["driver"]["rules"]), 50)
            self.assertEqual(len(run0["results"]), 1)
            r0 = run0["results"][0]
            self.assertEqual(r0["ruleId"], "SEQ-SQL-001")
            self.assertEqual(r0["level"], "error")
            loc = r0["locations"][0]["physicalLocation"]
            self.assertEqual(loc["artifactLocation"]["uri"], "app.ts")
            self.assertEqual(loc["region"]["startLine"], 1)
            self.assertEqual(r0["properties"]["sequrity_module"], "5.1")

    def test_scan_nginx_off_by_slash_and_rails_marshal(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            _write(repo, "bad.nginx", "location /static {\n    alias /var/www/static/;\n}\n")
            _write(repo, "quoted.nginx", 'location /media {\n    alias "/var/www/media/";\n}\n')
            _write(repo, "good.nginx", "location /static/ {\n    alias /var/www/static/;\n}\n")
            _write(repo, "config/initializers/cookies.rb", "Rails.application.config.action_dispatch.cookies_serializer = :marshal\n")
            _write(repo, "config/initializers/safe.rb", "Rails.application.config.action_dispatch.cookies_serializer = :json\n")
            res = cli.run_static_scan(repo, only_rules={"SEQ-PROXY-001", "SEQ-AUTH-001"})
            hits = {(f["rule_id"], f["file"]) for f in res["findings"]}
            self.assertEqual(
                hits,
                {
                    ("SEQ-PROXY-001", "bad.nginx"),
                    ("SEQ-PROXY-001", "quoted.nginx"),
                    ("SEQ-AUTH-001", "config/initializers/cookies.rb"),
                },
            )

    def test_scan_new_rules_exp_cf_py_proxy_edge_cases(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            # SEQ-EXP-001
            _write(
                repo,
                "src/express_bad.ts",
                "app.set('trust proxy', true);\n"
                'app.set("trust proxy", true);\n',
            )
            _write(
                repo,
                "src/express_ok.ts",
                "app.set('trust proxy', 1);\n"
                "app.set('trust proxy', 'loopback');\n"
                "app.set('trust proxy', false);\n",
            )
            # SEQ-CF-002 (_redirects + wrangler.toml + wrangler.jsonc, with secret redaction)
            _write(
                repo,
                "public/_redirects",
                "# comment :splat\n"
                "/go/* :splat 302\n"
                "/r/:dest :dest/next 301\n"
                "/old https://example.com/new 301\n",
            )
            raw_toml_secret = "wrangler-plaintext-secret-xyz987"
            raw_env_secret = "wrangler-env-token-abc654"
            raw_jsonc_secret = "wrangler-jsonc-privkey-qwe321"
            _write(
                repo,
                "wrangler.toml",
                'name = "edge"\n'
                "[vars]\n"
                'ENVIRONMENT = "production"\n'
                'EMPTY_API_KEY = ""\n'
                f'STRIPE_API_KEY = "{raw_toml_secret}"\n'
                "[env.prod.vars]\n"
                f'AUTH_TOKEN = "{raw_env_secret}"\n',
            )
            _write(
                repo,
                "wrangler.staging.jsonc",
                "{\n"
                '  "name": "staging",\n'
                '  "vars": {\n'
                '    "PUBLIC_HOST": "https://example.com",\n'
                f'    "SIGNING_PRIVATE_KEY": "{raw_jsonc_secret}"\n'
                "  }\n"
                "}\n",
            )
            # SEQ-PY-004 (Django PickleSerializer, autoescape=False, Flask debug=True)
            _write(
                repo,
                "django_bad.py",
                "SESSION_SERIALIZER = 'django.contrib.sessions.serializers.PickleSerializer'\n"
                "TEMPLATES = [{'OPTIONS': {'autoescape': False}}]\n",
            )
            _write(
                repo,
                "flask_bad.py",
                "if __name__ == '__main__':\n"
                "    app.run(host='0.0.0.0', port=5000, debug=True)\n",
            )
            _write(
                repo,
                "py_safe.py",
                "SESSION_SERIALIZER = 'django.contrib.sessions.serializers.JSONSerializer'\n"
                "TEMPLATES = [{'OPTIONS': {'autoescape': True}}]\n"
                "app.run(host='127.0.0.1', debug=False)\n",
            )
            # SEQ-PROXY-002 (Caddy auto_https off, non-loopback admin; Nginx return 30x $uri)
            _write(
                repo,
                "Caddyfile",
                "{\n"
                "  auto_https off\n"
                "  admin 0.0.0.0:2019\n"
                "  admin :2019\n"
                "  admin localhost.evil.com:2019\n"
                "}\n",
            )
            _write(
                repo,
                "safe.caddyfile",
                "{\n"
                "  admin localhost:2019\n"
                "  admin 127.0.0.1:2019\n"
                "  admin [::1]:2019\n"
                "  admin off\n"
                "}\n",
            )
            _write(
                repo,
                "site.nginx",
                "server {\n"
                "  return 301 https://$host$uri;\n"
                "  return 302 https://$host$request_uri;\n"
                "}\n",
            )

            res = cli.run_static_scan(
                repo,
                only_rules={"SEQ-EXP-001", "SEQ-CF-002", "SEQ-PY-004", "SEQ-PROXY-002"},
            )
            by_rule_file: dict[tuple[str, str], int] = {}
            for f in res["findings"]:
                key = (f["rule_id"], f["file"])
                by_rule_file[key] = by_rule_file.get(key, 0) + 1

            self.assertEqual(by_rule_file.get(("SEQ-EXP-001", "src/express_bad.ts")), 2)
            self.assertNotIn(("SEQ-EXP-001", "src/express_ok.ts"), by_rule_file)

            self.assertEqual(by_rule_file.get(("SEQ-CF-002", "public/_redirects")), 2)
            self.assertEqual(by_rule_file.get(("SEQ-CF-002", "wrangler.toml")), 2)
            self.assertEqual(by_rule_file.get(("SEQ-CF-002", "wrangler.staging.jsonc")), 1)
            # Wrangler [vars] secrets must be redacted across JSON, SARIF, and Markdown
            dumped = json.dumps(res) + json.dumps(cli.findings_to_sarif(res)) + cli.format_scan_markdown(res)
            for secret in (raw_toml_secret, raw_env_secret, raw_jsonc_secret):
                self.assertNotIn(secret, dumped)

            self.assertEqual(by_rule_file.get(("SEQ-PY-004", "django_bad.py")), 2)
            self.assertEqual(by_rule_file.get(("SEQ-PY-004", "flask_bad.py")), 1)
            self.assertNotIn(("SEQ-PY-004", "py_safe.py"), by_rule_file)

            self.assertEqual(by_rule_file.get(("SEQ-PROXY-002", "Caddyfile")), 4)
            self.assertNotIn(("SEQ-PROXY-002", "safe.caddyfile"), by_rule_file)
            self.assertEqual(by_rule_file.get(("SEQ-PROXY-002", "site.nginx")), 1)

    def test_phase_a_security_and_parser_regressions(self) -> None:
        import time

        # 1. Non-backtracking _surface_glob_matches (zero-dir ** and ReDoS immunity)
        self.assertTrue(cli._surface_glob_matches("src/foo.ts", "src/**/foo.ts"))
        self.assertTrue(cli._surface_glob_matches("src/a/b/foo.ts", "src/**/foo.ts"))
        t0 = time.perf_counter()
        self.assertFalse(cli._surface_glob_matches("a" * 40 + "c", "a**" * 12 + "b"))
        self.assertLess((time.perf_counter() - t0) * 1000.0, 50.0)

        # 2. Untrusted backticks inside THREAT-MODEL.md do not unbalance bundle fences
        md = cli.format_security_context_markdown({
            "threat_model": {
                "path": "THREAT-MODEL.md",
                "source": "working-tree",
                "content": "# TM\n```yaml\nkey: val\n```\n```\nunclosed\n",
            },
            "org_context": None,
            "warnings": [],
            "matched_surfaces": [],
            "unmapped_files": [],
        })
        self.assertIsNotNone(md)
        assert md is not None
        self.assertTrue(_fences_balanced(md))

        # 3. Workflow scanner handles `- env:` steps for SEQ-CI-005 and does not leak in_run into next step
        wf_env_step = [
            "name: ci",
            "on: pull_request",
            "permissions: {}",
            "jobs:",
            "  t:",
            "    steps:",
            "      - env:",
            "          TITLE: ${{ github.event.pull_request.title }}",
            '        run: echo "TITLE=$TITLE" >> "$GITHUB_ENV"',
        ]
        self.assertEqual(
            [f["rule_id"] for f in cli._scan_workflow_file(".github/workflows/a.yml", wf_env_step)],
            ["SEQ-CI-005"],
        )
        wf_no_leak = [
            "name: ci",
            "on: pull_request",
            "permissions: {}",
            "jobs:",
            "  t:",
            "    steps:",
            "      - run: echo ok",
            "      - name: safe",
            "        env:",
            "          TITLE: ${{ github.event.pull_request.title }}",
            "        uses: actions/github-script@0123456789abcdef0123456789abcdef01234567",
        ]
        self.assertEqual(cli._scan_workflow_file(".github/workflows/b.yml", wf_no_leak), [])

        # 4. pyproject.toml extras brackets do not truncate later dependencies
        py_deps = cli._extract_manifest_deps(
            "pyproject.toml",
            '[project]\ndependencies = [\n  "lxml[html_clean]>=5.0",\n  "pillow>=10.0",\n]\n',
        )
        self.assertIn(("pypi", "lxml"), py_deps)
        self.assertIn(("pypi", "pillow"), py_deps)

        # 5. .nginx and .thrift manifests route §5.9 and §7.17 even without body signal words
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            _write(repo, "site.nginx", "server { listen 80; }\n")
            _write(repo, "api.thrift", "service Ping {}\n")
            prof = cli.scan_repo(repo)
            self.assertIn("site.nginx", prof["manifests"])
            self.assertIn("api.thrift", prof["manifests"])
            self.assertIn("5.9", prof["all_modules"])
            self.assertIn("7.17", prof["all_modules"])

    def test_scan_python_safe_yaml_and_torch_have_zero_false_positives(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            _write(
                repo,
                "safe.py",
                "import yaml, torch, subprocess\n"
                "yaml.load(stream, Loader=yaml.SafeLoader)\n"
                "yaml.load(stream, Loader=yaml.CSafeLoader)\n"
                "torch.load('m.pt', weights_only=True)\n"
                "subprocess.run(['ls', '-la'], shell=False)\n",
            )
            safe_res = cli.run_static_scan(repo)
            self.assertEqual(safe_res["total_findings"], 0)

            _write(
                repo,
                "unsafe.py",
                "import yaml, torch, pickle, subprocess\n"
                "yaml.load(stream)\n"
                "pickle.loads(raw)\n"
                "torch.load('m.pt')\n"
                "subprocess.run('ls ' + x, shell=True)\n",
            )
            unsafe_res = cli.run_static_scan(repo)
            rule_ids = [f["rule_id"] for f in unsafe_res["findings"]]
            self.assertEqual(rule_ids.count("SEQ-PY-002"), 3)
            self.assertEqual(rule_ids.count("SEQ-PY-001"), 1)

    def test_scan_workflows_prt_unpinned_and_injection(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            _write(
                repo,
                ".github/workflows/bad.yml",
                "name: bad\n"
                "on: pull_request_target\n"
                "jobs:\n"
                "  t:\n"
                "    runs-on: ubuntu-latest\n"
                "    steps:\n"
                "      - uses: actions/checkout@v4\n"
                "        with:\n"
                "          ref: ${{ github.event.pull_request.head.sha }}\n"
                "      - run: echo \"${{ github.event.pull_request.title }}\"\n",
            )
            res = cli.run_static_scan(repo)
            ids = {f["rule_id"] for f in res["findings"]}
            self.assertEqual(ids, {"SEQ-CI-001", "SEQ-CI-002", "SEQ-CI-003", "SEQ-CI-004"})

    def test_scan_baas_k8s_iac_electron_jwt_and_inline_suppression(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            _write(repo, ".env.local", "NEXT_PUBLIC_SUPABASE_SERVICE_ROLE=abc\n")
            _write(repo, "firestore.rules", "allow read, write: if true;\n")
            _write(repo, "k8s/pod.yaml", "  privileged: true\n")
            _write(repo, "infra/sg.tf", 'cidr_blocks = ["0.0.0.0/0"]\nhttp_tokens = "optional"\n')
            _write(repo, "desktop/win.js", "nodeIntegration: true\n")
            _write(repo, "auth.py", 'jwt.decode(tok, options={"verify_signature": False})\n')
            _write(repo, "suppressed.py", "subprocess.run('echo ok', shell=True)  # sequrity-ignore: SEQ-PY-001\n")

            res = cli.run_static_scan(repo)
            ids = {f["rule_id"] for f in res["findings"]}
            for expected in ("SEQ-BAAS-001", "SEQ-BAAS-002", "SEQ-K8S-001", "SEQ-IAC-001", "SEQ-IAC-002", "SEQ-EL-001", "SEQ-JWT-001"):
                self.assertIn(expected, ids)
            self.assertNotIn("SEQ-PY-001", ids)

    def test_scan_ai_web3_go_python_db_rules(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            _write(repo, "agent.py", "tool = PythonREPLTool()\nstore = FAISS.load_local('idx', emb, allow_dangerous_deserialization=True)\n")
            _write(repo, "client.ts", "const ai = new OpenAI({ apiKey, dangerouslyAllowBrowser: true });\n")
            _write(repo, "Vault.sol", "pragma solidity ^0.8.24;\ncontract V { function f() external { require(tx.origin == owner); } }\n")
            _write(repo, "client.go", "cfg := &tls.Config{InsecureSkipVerify: true}\n")
            _write(repo, "views.py", 'ALLOWED_HOSTS = ["*"]\nreturn render_template_string(user_tpl)\n')
            _write(repo, "docker-compose.yml", "environment:\n  POSTGRES_HOST_AUTH_METHOD: trust\n")
            _write(repo, "redis.conf", "protected-mode no\n")

            res = cli.run_static_scan(repo)
            ids = {f["rule_id"] for f in res["findings"]}
            for expected in ("SEQ-AI-001", "SEQ-AI-002", "SEQ-WEB3-001", "SEQ-GO-001", "SEQ-PY-003", "SEQ-DB-001"):
                self.assertIn(expected, ids)

    def test_scan_multiline_cors_wildcard_with_credentials(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            _write(
                repo,
                "bad_api.py",
                "app.add_middleware(\n"
                "    CORSMiddleware,\n"
                '    allow_origins=["*"],\n'
                "    allow_credentials=True,\n"
                ")\n",
            )
            _write(
                repo,
                "good_api.py",
                "app.add_middleware(\n"
                "    CORSMiddleware,\n"
                '    allow_origins=["https://app.example.com"],\n'
                "    allow_credentials=True,\n"
                ")\n",
            )
            res = cli.run_static_scan(repo)
            self.assertEqual(len(res["findings"]), 1)
            self.assertEqual(res["findings"][0]["rule_id"], "SEQ-CORS-001")
            self.assertEqual(res["findings"][0]["file"], "bad_api.py")

    def test_scan_dockerfile_root_and_pipe_to_shell(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            _write(
                repo,
                "Dockerfile",
                "FROM python:3.12-slim\n"
                "RUN curl -fsSL https://example.com/install.sh | bash\n"
                'CMD ["python3", "app.py"]\n',
            )
            _write(
                repo,
                "Dockerfile.hardened",
                "FROM python:3.12-slim AS builder\n"
                "RUN echo build\n"
                "FROM python:3.12-slim\n"
                "USER 10001:10001\n"
                'CMD ["python3", "app.py"]\n',
            )
            res = cli.run_static_scan(repo)
            files = [f["file"] for f in res["findings"]]
            self.assertEqual(files, ["Dockerfile", "Dockerfile"])
            self.assertTrue(all(f["rule_id"] == "SEQ-DOCKER-001" for f in res["findings"]))

    def test_scan_sequrityignore_exclude_tests_and_rule_filters(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            _write(repo, ".sequrityignore", "# ignore legacy\nlegacy/\n*.gen.py\n")
            _write(repo, "legacy/old.py", "pickle.loads(x)\n")
            _write(repo, "foo.gen.py", "pickle.loads(x)\n")
            _write(repo, "tests/test_demo.py", "subprocess.run('x', shell=True)\n")
            _write(repo, "src/app.py", "subprocess.run('x', shell=True)\n")

            res_default = cli.run_static_scan(repo)
            self.assertEqual(sorted(f["file"] for f in res_default["findings"]), ["src/app.py", "tests/test_demo.py"])

            res_no_tests = cli.run_static_scan(repo, exclude_tests=True)
            self.assertEqual([f["file"] for f in res_no_tests["findings"]], ["src/app.py"])

            res_ignored = cli.run_static_scan(repo, exclude_tests=True, ignore_rules={"SEQ-PY-001"})
            self.assertEqual(res_ignored["total_findings"], 0)

            res_only = cli.run_static_scan(repo, only_rules={"SEQ-SEC-001"})
            self.assertEqual(res_only["total_findings"], 0)


class TestCLICommands(unittest.TestCase):
    def _run_cli(self, argv: list[str]) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                rc = cli.main(argv)
            except SystemExit as exc:
                rc = int(exc.code) if isinstance(exc.code, int) else 1
        return rc, out.getvalue(), err.getvalue()

    def test_help_renders_cleanly_on_root_and_all_subcommands(self) -> None:
        parser = cli.build_parser()
        root_help = parser.format_help()
        self.assertIn("pr-bundle", root_help)
        for subcmd in ("harden", "profile", "bundle", "pr-bundle", "scan", "explain", "init", "doctor", "report", "slice", "list", "diff", "advise", "validate-findings"):
            rc, out, _ = self._run_cli([subcmd, "--help"])
            self.assertEqual(rc, 0, f"--help failed for {subcmd}")
            self.assertIn(subcmd, out)

    def test_slice_supports_modules_parts_rules_and_trailing_playbook_flag(self) -> None:
        rc, out, _ = self._run_cli(["slice", "2.7", "5.10", "6", "7.14", "9B.1", "SEQ-BAAS-001", "--playbook", str(PLAYBOOK)])
        self.assertEqual(rc, 0)
        self.assertIn("### 2.7 ", out)
        self.assertIn("### 5.10 ", out)
        self.assertIn("## Part 6:", out)
        self.assertIn("### 7.14 Supabase", out)
        self.assertIn("### 9B.1 ", out)
        self.assertIn("Rule `SEQ-BAAS-001`", out)
        self.assertTrue(_fences_balanced(out))

    def test_slice_unknown_id_returns_3(self) -> None:
        rc, _, err = self._run_cli(["slice", "99.99", "--playbook", str(PLAYBOOK)])
        self.assertEqual(rc, 3)
        self.assertIn("unknown Part/module/rule ID", err)

    def test_explain_list_single_and_with_module(self) -> None:
        rc_ls, out_ls, _ = self._run_cli(["explain", "--list"])
        self.assertEqual(rc_ls, 0)
        self.assertIn("(50)", out_ls)
        self.assertIn("SEQ-AI-001", out_ls)

        rc_one, out_one, _ = self._run_cli(["explain", "SEQ-AI-001", "--with-module", "--playbook", str(PLAYBOOK)])
        self.assertEqual(rc_one, 0)
        self.assertIn("sequrity.md §8.1", out_one)
        self.assertIn("### 8.1 ", out_one)

        rc_bad, _, err_bad = self._run_cli(["explain", "SEQ-NOPE-999"])
        self.assertEqual(rc_bad, 3)
        self.assertIn("unknown rule ID", err_bad)

    def test_init_scaffolds_ignore_without_clobbering_and_supports_force(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            _write(repo, "package.json", '{"dependencies": {"next": "15.0.0"}}')
            rc1, out1, _ = self._run_cli(["init", str(repo), "--org-tier", "startup", "--jurisdictions", "EU"])
            self.assertEqual(rc1, 0)
            self.assertIn("wrote starter file", out1)
            self.assertIn("jurisdictions: EU", out1)
            self.assertIn("sequrity-scan", out1)
            ignore_file = repo / ".sequrityignore"
            self.assertTrue(ignore_file.is_file())

            # Custom user line must survive second init without --force
            ignore_file.write_text("# custom\nmy-dir/\n", encoding="utf-8")
            rc2, out2, _ = self._run_cli(["init", str(repo)])
            self.assertEqual(rc2, 0)
            self.assertIn("preserved existing file", out2)
            self.assertIn("my-dir/", ignore_file.read_text(encoding="utf-8"))

            # --force overwrites starter .sequrityignore
            rc3, out3, _ = self._run_cli(["init", str(repo), "--force"])
            self.assertEqual(rc3, 0)
            self.assertIn("wrote starter file", out3)
            self.assertNotIn("my-dir/", ignore_file.read_text(encoding="utf-8"))

    def test_list_parts_command(self) -> None:
        rc, out, _ = self._run_cli(["list", "--kind", "parts", "--playbook", str(PLAYBOOK)])
        self.assertEqual(rc, 0)
        self.assertIn("=== Parts (13) ===", out)
        self.assertIn("9C", out)

    def test_bundle_pass1_include_scan_and_out_file(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "app"
            _write(repo, "package.json", '{"dependencies": {"express": "4.21.0", "jsonwebtoken": "9.0.2"}}')
            _write(repo, "src/index.ts", "el.innerHTML = userInput;\n")
            out_file = Path(td) / "out" / "tailored-sequrity-bundle.md"
            rc, _, err = self._run_cli([
                "bundle", str(repo), "--pass-mode", "1", "--prompt", "B", "--include-scan",
                "--out", str(out_file), "--playbook", str(PLAYBOOK),
            ])
            self.assertEqual(rc, 0)
            self.assertTrue(out_file.is_file())
            self.assertIn("Wrote tailored bundle", err)
            content = out_file.read_text(encoding="utf-8")
            self.assertIn("#### Prompt B", content)
            self.assertIn("SEQ-JS-001", content)
            self.assertIn("repo_profile:", content)
            self.assertTrue(_fences_balanced(content))

    def test_pr_bundle_git_diff_and_massive_context_reduction(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "repo"
            repo.mkdir()
            _write(repo, "src/Vault.sol", "pragma solidity ^0.8.24;\ncontract Vault {}\n")
            _write(repo, "android/AndroidManifest.xml", "<manifest/>\n")
            git_env = {**os.environ, "GIT_AUTHOR_NAME": "Test", "GIT_AUTHOR_EMAIL": "t@e.com", "GIT_COMMITTER_NAME": "Test", "GIT_COMMITTER_EMAIL": "t@e.com"}
            subprocess.run(["git", "-C", str(repo), "init", "-b", "main"], check=True, capture_output=True, env=git_env)
            subprocess.run(["git", "-C", str(repo), "add", "."], check=True, capture_output=True, env=git_env)
            subprocess.run(["git", "-C", str(repo), "commit", "-m", "init"], check=True, capture_output=True, env=git_env)

            subprocess.run(["git", "-C", str(repo), "checkout", "-b", "feat/rls"], check=True, capture_output=True, env=git_env)
            _write(repo, "supabase/migrations/02.sql", "-- supabase rls policy\nALTER TABLE public.t ENABLE ROW LEVEL SECURITY;\n")
            _write(repo, ".github/workflows/ci.yml", "name: ci\non: push\npermissions: {}\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n")
            subprocess.run(["git", "-C", str(repo), "add", "."], check=True, capture_output=True, env=git_env)
            subprocess.run(["git", "-C", str(repo), "commit", "-m", "feat"], check=True, capture_output=True, env=git_env)

            rc, out, _ = self._run_cli([
                "pr-bundle", str(repo), "--base", "main", "--head", "HEAD",
                "--include-scan", "--playbook", str(PLAYBOOK),
            ])
            self.assertEqual(rc, 0)
            self.assertIn("PR Diff Security Gate Bundle", out)
            self.assertIn("#### Prompt B", out)
            self.assertIn("SEQ-CI-002", out)
            self.assertIn("### 7.14 Supabase", out)
            self.assertIn("### 3.6 ", out)
            self.assertNotIn("### 8.3 Smart Contracts", out)
            self.assertNotIn("### 7.9 ", out)
            self.assertTrue(_fences_balanced(out))
            reduction = 1.0 - (len(out.encode("utf-8")) / PLAYBOOK.stat().st_size)
            self.assertGreater(reduction, 0.85)

    def test_pr_bundle_explicit_files_outside_git(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            _write(repo, "worker.py", "from celery import Celery\n")
            _write(repo, "unrelated.sol", "pragma solidity ^0.8.24;\n")
            rc, out, _ = self._run_cli([
                "pr-bundle", str(repo), "--files", "worker.py", "--playbook", str(PLAYBOOK),
            ])
            self.assertEqual(rc, 0)
            self.assertIn("### 7.12 ", out)
            self.assertNotIn("### 8.3 Smart Contracts", out)

    def test_scan_precommit_invocation_shape_and_markdown_verdict(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            f_bad = _write(repo, "bad.py", "pickle.loads(data)\n")
            f_ok = _write(repo, "ok.py", "print('safe')\n")
            old_cwd = os.getcwd()
            try:
                os.chdir(repo)
                rc_ok, out_ok, _ = self._run_cli(["scan", "--format", "markdown", "--fail-on", "P0", "--files", "ok.py"])
                self.assertEqual(rc_ok, 0)
                self.assertIn("`PASS`", out_ok)

                rc_bad, out_bad, _ = self._run_cli(["scan", "--format", "markdown", "--fail-on", "P0", "--files", str(f_bad)])
                self.assertEqual(rc_bad, 1)
                self.assertIn("`BLOCK_MERGE`", out_bad)
                self.assertIn("SEQ-PY-002", out_bad)
            finally:
                os.chdir(old_cwd)

    def test_scan_cli_fail_on_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            _write(repo, ".github/workflows/ci.yml", "name: ci\non: push\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ok\n")
            rc_p0, _, _ = self._run_cli(["scan", str(repo), "--fail-on", "P0"])
            rc_p2, _, _ = self._run_cli(["scan", str(repo), "--fail-on", "P2"])
            rc_none, _, _ = self._run_cli(["scan", str(repo), "--fail-on", "none"])
            self.assertEqual(rc_p0, 0)
            self.assertEqual(rc_p2, 1)
            self.assertEqual(rc_none, 0)

    def test_diff_snapshot_and_surface_delta_detection(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            _write(repo, "package.json", '{"name": "demo"}')
            rc1, out1, _ = self._run_cli(["diff", str(repo), "--save"])
            self.assertEqual(rc1, 0)
            d1 = json.loads(out1)
            self.assertFalse(d1["baseline_exists"])
            self.assertTrue((repo / ".security-snapshots" / "manifest.json").is_file())

            rc2, out2, _ = self._run_cli(["diff", str(repo)])
            self.assertEqual(rc2, 0)
            d2 = json.loads(out2)
            self.assertTrue(d2["baseline_exists"])
            self.assertEqual(d2["deltas"], {})

            _write(repo, ".github/workflows/deploy.yml", "name: deploy\non: push\n")
            _write(repo, "Dockerfile", "FROM python:3.12-slim\n")
            rc3, out3, _ = self._run_cli(["diff", str(repo)])
            self.assertEqual(rc3, 0)
            d3 = json.loads(out3)
            self.assertIn(".github/workflows/deploy.yml", d3["deltas"]["workflows"]["added"])
            self.assertIn("Dockerfile", d3["deltas"]["manifests"]["added"])
            self.assertIn("3.6", d3["deltas"]["all_modules"]["added"])
            self.assertIn("8.6", d3["deltas"]["all_modules"]["added"])

    def test_composite_action_yml_runner_end_to_end(self) -> None:
        run_script = _action_run_script()

        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            repo = base / "demo"
            _write(repo, "app.py", "print('clean')\n")
            gh_out = base / "gh_output.txt"
            gh_sum = base / "gh_summary.md"
            sarif_p = base / "out.sarif"
            bundle_p = base / "out.md"

            env = {
                **os.environ,
                "ACTION_PATH": str(ROOT),
                "GH_BASE_REF": "",
                "INPUT_MODE": "bundle",
                "INPUT_PATH": str(repo),
                "INPUT_FAIL_ON": "P1",
                "INPUT_CHANGED_ONLY": "false",
                "INPUT_BASE_REF": "",
                "INPUT_ORG_TIER": "startup",
                "INPUT_JURISDICTIONS": "EU",
                "INPUT_EXCLUDE_TESTS": "false",
                "INPUT_IGNORE_RULES": "",
                "INPUT_SARIF_FILE": str(sarif_p),
                "INPUT_BUNDLE_FILE": str(bundle_p),
                "INPUT_WRITE_SUMMARY": "true",
                "GITHUB_OUTPUT": str(gh_out),
                "GITHUB_STEP_SUMMARY": str(gh_sum),
            }
            r_ok = subprocess.run(["bash", "-e"], input=run_script, text=True, capture_output=True, env=env)
            self.assertEqual(r_ok.returncode, 0, r_ok.stderr)
            self.assertIn("verdict=PASS", gh_out.read_text(encoding="utf-8"))
            self.assertIn("`PASS`", gh_sum.read_text(encoding="utf-8"))
            self.assertEqual(json.loads(sarif_p.read_text(encoding="utf-8"))["version"], "2.1.0")
            self.assertTrue(bundle_p.is_file())

            # Now introduce a P0 sink -> action must emit verdict=BLOCK, write SARIF, and exit 1
            _write(repo, "bad.py", "pickle.loads(raw)\n")
            gh_out.unlink()
            r_bad = subprocess.run(["bash", "-e"], input=run_script, text=True, capture_output=True, env=env)
            self.assertEqual(r_bad.returncode, 1)
            out_map = gh_out.read_text(encoding="utf-8")
            self.assertIn("verdict=BLOCK", out_map)
            self.assertIn("p0-count=1", out_map)


class TestOutcomeStates(unittest.TestCase):
    """Four-state gate: 0 pass, 1 finding, 2 inconclusive, 3 usage/infra.

    Each symptom below was observed failing on v1.3.0 before the fix.
    """

    def _run_cli(self, argv: list[str]) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                rc = cli.main(argv)
            except SystemExit as exc:
                rc = int(exc.code) if isinstance(exc.code, int) else 1
        return rc, out.getvalue(), err.getvalue()

    def _main_repo_with_p1_commit(self, repo: Path) -> None:
        _init_repo(repo)
        _write(repo, "ok.py", "print('safe')\n")
        _git(repo, "add", "ok.py")
        _git(repo, "commit", "-m", "init")
        _write(repo, "src/sink.js", P1_SINK)
        _git(repo, "add", "src/sink.js")
        _git(repo, "commit", "-m", "add p1 sink")

    def test_changed_only_on_main_scans_head_tilde_and_warns(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "repo"
            self._main_repo_with_p1_commit(repo)

            rc, out, err = self._run_cli(["scan", str(repo), "--changed-only", "--fail-on", "P1", "--format", "text"])
            self.assertEqual(rc, 1, err + out)
            self.assertIn("SEQ-JS-001", out)
            self.assertNotIn("files=0", out)
            self.assertNotIn("outcome=PASS", out)
            self.assertIn("WARNING:", err)
            self.assertIn("HEAD~1", err)

            rc_md, out_md, _ = self._run_cli(["scan", str(repo), "--changed-only", "--format", "markdown"])
            self.assertEqual(rc_md, 0)
            self.assertIn("`REVIEW`", out_md)
            self.assertNotIn("`PASS`", out_md)
            self.assertIn("SEQ-JS-001", out_md)

            # Explicit --base that names the same commit must NOT silently become HEAD~1.
            rc_self, out_self, err_self = self._run_cli([
                "scan", str(repo), "--changed-only", "--base", "main", "--fail-on", "P1", "--format", "json",
            ])
            self.assertEqual(rc_self, 2, err_self + out_self)
            data = json.loads(out_self)
            self.assertEqual(data["outcome"], "inconclusive")
            self.assertEqual(data["files_scanned"], 0)
            self.assertTrue(data["self_diff"])
            self.assertIn("INCONCLUSIVE", data["outcome_detail"])
            self.assertNotIn("fell back to HEAD~1", err_self)
            self.assertEqual([f["rule_id"] for f in data["findings"]], [])

    def test_self_diff_empty_diff_and_zero_files_are_inconclusive(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "repo"
            self._main_repo_with_p1_commit(repo)

            rc, out, _ = self._run_cli([
                "scan", str(repo), "--changed-only", "--base", "HEAD", "--format", "sarif",
            ])
            self.assertEqual(rc, 2)
            sarif = json.loads(out)
            invocation = sarif["runs"][0]["invocations"][0]
            self.assertFalse(invocation["executionSuccessful"])
            note = invocation["toolExecutionNotifications"][0]["message"]["text"]
            self.assertIn("INCONCLUSIVE", note)
            self.assertIn("Not Tested", note)
            self.assertNotIn("`PASS`", out)

            rc_ok, out_ok, _ = self._run_cli([
                "scan", str(repo), "--changed-only", "--base", "HEAD", "--allow-inconclusive", "--format", "text",
            ])
            self.assertEqual(rc_ok, 0)
            self.assertIn("INCONCLUSIVE", out_ok)
            self.assertNotIn("outcome=PASS", out_ok)

            _git(repo, "checkout", "-b", "feature")
            _git(repo, "commit", "--allow-empty", "-m", "empty")
            rc_empty, out_empty, _ = self._run_cli([
                "scan", str(repo), "--changed-only", "--base", "main", "--fail-on", "P1", "--format", "text",
            ])
            self.assertEqual(rc_empty, 2)
            self.assertIn("0 files scanned", out_empty)
            self.assertIn("INCONCLUSIVE", out_empty)
            self.assertNotIn("outcome=PASS", out_empty)

            # A real feature diff still gates the changed file.
            _write(repo, "src/other.js", P1_SINK)
            _git(repo, "add", "src/other.js")
            _git(repo, "commit", "-m", "real diff")
            rc_feat, out_feat, err_feat = self._run_cli([
                "scan", str(repo), "--changed-only", "--base", "main", "--fail-on", "P1",
            ])
            self.assertEqual(rc_feat, 1, err_feat + out_feat)
            self.assertIn("SEQ-JS-001", out_feat)
            self.assertNotIn("fell back to HEAD~1", err_feat)

        with tempfile.TemporaryDirectory() as empty:
            rc0, out0, _ = self._run_cli(["scan", empty, "--format", "text"])
            self.assertEqual(rc0, 2)
            self.assertIn("INCONCLUSIVE — 0 files scanned (Not Tested)", out0)
            self.assertNotIn("outcome=PASS", out0)

        with tempfile.TemporaryDirectory() as nongit:
            _write(Path(nongit), "a.py", "print('x')\n")
            rc_ng, out_ng, err_ng = self._run_cli(["scan", nongit, "--changed-only"])
            self.assertEqual(rc_ng, 3)
            self.assertIn("ERROR:", err_ng)
            self.assertNotIn("outcome=PASS", out_ng)

    def test_include_untracked_flag_scans_p1_file(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "repo"
            _init_repo(repo)
            _write(repo, "ok.py", "print('safe')\n")
            _git(repo, "add", "ok.py")
            _git(repo, "commit", "-m", "init")
            _write(repo, "readme.txt", "clean\n")
            _git(repo, "add", "readme.txt")
            _git(repo, "commit", "-m", "readme")
            _write(repo, "src/sink.js", P1_SINK)

            rc_off, out_off, _ = self._run_cli(["scan", str(repo), "--changed-only", "--fail-on", "P1"])
            self.assertEqual(rc_off, 0, out_off)
            self.assertNotIn("SEQ-JS-001", out_off)
            self.assertNotIn("files=0", out_off)

            rc_on, out_on, _ = self._run_cli([
                "scan", str(repo), "--changed-only", "--include-untracked", "--fail-on", "P1",
            ])
            self.assertEqual(rc_on, 1, out_on)
            self.assertIn("SEQ-JS-001", out_on)
            self.assertIn("src/sink.js", out_on)

    def test_fail_on_is_case_insensitive_and_unknown_exits_3(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            _write(repo, "bad.py", P0_SINK)
            rc_p1, out_p1, err_p1 = self._run_cli(["scan", str(repo), "--fail-on", "p1"])
            self.assertEqual(rc_p1, 1, err_p1 + out_p1)
            self.assertIn("SEQ-PY-002", out_p1)

            rc_bad, out_bad, err_bad = self._run_cli(["scan", str(repo), "--fail-on", "critical"])
            self.assertEqual(rc_bad, 3)
            self.assertIn("unknown", err_bad.lower())
            self.assertIn("fail-on", err_bad)
            self.assertNotIn("sequrity scan:", out_bad)
            self.assertNotIn("outcome=PASS", out_bad)

    def test_bundle_review_heading_and_quiet_broken_pipe(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "app"
            _write(repo, "src/sink.js", P1_SINK)
            rc, out, _ = self._run_cli([
                "bundle", str(repo), "--include-scan", "--playbook", str(PLAYBOOK),
            ])
            self.assertEqual(rc, 0)
            self.assertIn("## `sequrity` Static Pre-Scan — `REVIEW`", out)
            self.assertNotIn("## `sequrity` Static Pre-Scan — `PASS`", out)
            self.assertIn("SEQ-JS-001", out)

            for argv in (
                ["bundle", str(repo), "--include-scan", "--playbook", str(PLAYBOOK)],
                ["pr-bundle", str(repo), "--files", "src/sink.js", "--include-scan", "--playbook", str(PLAYBOOK)],
            ):
                proc = subprocess.Popen(
                    [sys.executable, str(ROOT / "scripts" / "sequrity_cli.py"), *argv],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                )
                assert proc.stdout is not None and proc.stderr is not None
                proc.stdout.close()
                err = proc.stderr.read()
                proc.stderr.close()
                rc_pipe = proc.wait()
                self.assertEqual(rc_pipe, 0, err)
                self.assertNotIn(b"Traceback", err)
                self.assertNotIn(b"BrokenPipeError", err)
                self.assertNotIn(b"Exception ignored", err)

    def test_stdout_flush_broken_pipe_returns_zero_before_shutdown(self) -> None:
        """Python 3.13+ exits 120 if stdout flush fails during interpreter shutdown.

        write() can succeed into the buffer while flush() raises. main() must
        catch that flush and return 0, which is what `bundle | head` hit on
        the Ubuntu 26.04 runner.
        """

        class _FlushFails(io.RawIOBase):
            def writable(self) -> bool:
                return True

            def write(self, b: bytes) -> int:
                return len(b)

            def flush(self) -> None:
                raise BrokenPipeError(32, "Broken pipe")

        sink = io.TextIOWrapper(io.BufferedWriter(_FlushFails()), encoding="utf-8")
        with contextlib.redirect_stdout(sink):
            rc = cli.main(["explain", "--list"])
        self.assertEqual(rc, 0)

    def test_init_pins_release_sha_and_clears_seq_ci_002(self) -> None:
        src = (ROOT / "scripts" / "sequrity_cli.py").read_text(encoding="utf-8")
        self.assertIn("RELEASE_PIN_SHA", src)
        self.assertIn(RELEASE_PIN_SHA, src)
        self.assertIn("git rev-parse", src)

        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            rc, out, _ = self._run_cli(["init", str(repo)])
            self.assertEqual(rc, 0)
            self.assertNotIn("smolboon/sequrity@main", out)
            match = re.search(r"smolboon/sequrity@([0-9a-f]{40})\s+#\s+(v\d+\.\d+\.\d+)", out)
            self.assertIsNotNone(match)
            assert match is not None
            self.assertEqual(match.group(1), RELEASE_PIN_SHA)
            self.assertEqual(match.group(2), "v1.3.0")

            yaml_block = out.split("```yaml", 1)[1].split("```", 1)[0]
            wf = _write(repo, ".github/workflows/sequrity.yml", yaml_block)
            scanned = cli.run_static_scan(repo, only_files=[wf.relative_to(repo).as_posix()])
            self.assertNotIn("SEQ-CI-002", [f["rule_id"] for f in scanned["findings"]])

    def test_action_rejects_bad_inputs_and_normalizes_case(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            repo = base / "demo"
            _write(repo, "bad.py", P0_SINK)
            gh_out = base / "gh_output.txt"
            sarif_p = base / "out.sarif"

            def run(**overrides: str) -> subprocess.CompletedProcess[str]:
                env = {
                    "ACTION_PATH": str(ROOT),
                    "GH_BASE_REF": "",
                    "INPUT_MODE": "scan",
                    "INPUT_PATH": str(repo),
                    "INPUT_FAIL_ON": "P1",
                    "INPUT_CHANGED_ONLY": "false",
                    "INPUT_BASE_REF": "",
                    "INPUT_ORG_TIER": "startup",
                    "INPUT_JURISDICTIONS": "",
                    "INPUT_EXCLUDE_TESTS": "false",
                    "INPUT_IGNORE_RULES": "",
                    "INPUT_SARIF_FILE": str(sarif_p),
                    "INPUT_BUNDLE_FILE": "",
                    "INPUT_WRITE_SUMMARY": "false",
                    "INPUT_ALLOW_INCONCLUSIVE": "false",
                    "INPUT_INCLUDE_UNTRACKED": "false",
                    "GITHUB_OUTPUT": str(gh_out),
                    "GITHUB_STEP_SUMMARY": "",
                }
                env.update(overrides)
                if gh_out.exists():
                    gh_out.unlink()
                if sarif_p.exists():
                    sarif_p.unlink()
                return _run_action(env)

            bad_fail = run(INPUT_FAIL_ON="critical")
            blob = bad_fail.stdout + bad_fail.stderr
            self.assertEqual(bad_fail.returncode, 3, blob)
            self.assertIn("unknown fail-on", blob)
            self.assertFalse(sarif_p.exists())
            self.assertNotIn("verdict=PASS", blob)

            bad_mode = run(INPUT_MODE="bogus")
            blob_m = bad_mode.stdout + bad_mode.stderr
            self.assertEqual(bad_mode.returncode, 3, blob_m)
            self.assertIn("unknown mode", blob_m)
            self.assertFalse(sarif_p.exists())

            bad_bool = run(INPUT_CHANGED_ONLY="maybe")
            self.assertEqual(bad_bool.returncode, 3, bad_bool.stdout + bad_bool.stderr)
            self.assertIn("changed-only", bad_bool.stdout + bad_bool.stderr)

            good = run(INPUT_FAIL_ON="p1", INPUT_MODE="SCAN")
            self.assertEqual(good.returncode, 1, good.stdout + good.stderr)
            written = gh_out.read_text(encoding="utf-8")
            self.assertIn("verdict=BLOCK", written)
            self.assertIn("p0-count=1", written)
            self.assertNotIn("verdict=PASS", written)

    def test_action_pr_gate_on_main_blocks_and_allow_inconclusive_opts_in(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            repo = base / "repo"
            self._main_repo_with_p1_commit(repo)
            gh_out = base / "gh_output.txt"
            sarif_p = base / "out.sarif"
            bundle_p = base / "out.md"

            def run(**overrides: str) -> subprocess.CompletedProcess[str]:
                env = {
                    "ACTION_PATH": str(ROOT),
                    "GH_BASE_REF": "",
                    "INPUT_MODE": "pr-gate",
                    "INPUT_PATH": str(repo),
                    "INPUT_FAIL_ON": "P1",
                    "INPUT_CHANGED_ONLY": "false",
                    "INPUT_BASE_REF": "",
                    "INPUT_ORG_TIER": "startup",
                    "INPUT_JURISDICTIONS": "",
                    "INPUT_EXCLUDE_TESTS": "false",
                    "INPUT_IGNORE_RULES": "",
                    "INPUT_SARIF_FILE": str(sarif_p),
                    "INPUT_BUNDLE_FILE": str(bundle_p),
                    "INPUT_WRITE_SUMMARY": "true",
                    "INPUT_ALLOW_INCONCLUSIVE": "false",
                    "INPUT_INCLUDE_UNTRACKED": "false",
                    "GITHUB_OUTPUT": str(gh_out),
                    "GITHUB_STEP_SUMMARY": str(base / "summary.md"),
                }
                env.update(overrides)
                if gh_out.exists():
                    gh_out.unlink()
                return _run_action(env)

            blocked = run()
            blob = blocked.stdout + blocked.stderr
            self.assertEqual(blocked.returncode, 1, blob)
            self.assertIn("HEAD~1", blob)
            written = gh_out.read_text(encoding="utf-8")
            self.assertIn("verdict=BLOCK", written)
            self.assertNotIn("verdict=PASS", written)
            self.assertIn("SEQ-JS-001", bundle_p.read_text(encoding="utf-8"))

            full = run(INPUT_MODE="scan")
            self.assertEqual(full.returncode, 1, full.stdout + full.stderr)
            self.assertIn("verdict=BLOCK", gh_out.read_text(encoding="utf-8"))

            # Drop the P1 commit's parent range by comparing HEAD to itself via an explicit base.
            vacuous = run(INPUT_BASE_REF="HEAD", INPUT_FAIL_ON="P1")
            vac_blob = vacuous.stdout + vacuous.stderr
            self.assertEqual(vacuous.returncode, 2, vac_blob)
            vac_out = gh_out.read_text(encoding="utf-8")
            self.assertIn("verdict=INCONCLUSIVE", vac_out)
            self.assertNotIn("verdict=PASS", vac_out)

            allowed = run(INPUT_BASE_REF="HEAD", INPUT_ALLOW_INCONCLUSIVE="true")
            self.assertEqual(allowed.returncode, 0, allowed.stdout + allowed.stderr)
            allowed_out = gh_out.read_text(encoding="utf-8")
            self.assertIn("verdict=INCONCLUSIVE", allowed_out)
            self.assertNotIn("verdict=PASS", allowed_out)

    def test_readme_action_and_changelog_document_v140_contract(self) -> None:
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        action = (ROOT / "action.yml").read_text(encoding="utf-8")
        self.assertIn("allow-inconclusive", readme)
        self.assertIn("allow-inconclusive", action)
        self.assertIn("inconclusive", readme.lower())
        self.assertIn("inconclusive", action.lower())
        self.assertIn("HEAD~1", action)
        self.assertEqual(cli.CLI_VERSION, "1.4.0")
        changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        self.assertIn("1.4.0", changelog)
        self.assertIn(RELEASE_PIN_SHA, changelog)
        self.assertIn("git rev-parse", changelog)


if __name__ == "__main__":
    unittest.main()
