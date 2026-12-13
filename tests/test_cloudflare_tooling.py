#!/usr/bin/env python3
"""Comprehensive tests for Cloudflare-inspired tooling in scripts/sequrity_cli.py:
- Framework & Server Security Defaults Engine (20 entries, caps, bundle wiring)
- Signal-Filtered Org Context Engine (parse, score, trim, --org-context, base-ref tamper resistance)
- Mechanical Findings Validator (`validate-findings` CLI & API)
- Offline Repository Audit Advisor (`advise` CLI & API + lockfile dependency parsing)
"""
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
from unittest import mock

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
        "GIT_AUTHOR_EMAIL": "test@example.com",
        "GIT_COMMITTER_NAME": "Test",
        "GIT_COMMITTER_EMAIL": "test@example.com",
    }


def _git(repo: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        check=True,
        capture_output=True,
        text=True,
        env=_git_env(),
    )


def _init_git_repo(repo: Path) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init", "-b", "main")


def _run_cli(argv: list[str]) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            rc = cli.main(argv)
        except SystemExit as exc:
            rc = int(exc.code) if isinstance(exc.code, int) else 1
    return rc, out.getvalue(), err.getvalue()


class TestFrameworkDefaultsEngine(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.parts, cls.modules = cli.parse_playbook_sections(PLAYBOOK)

    def test_catalog_entries_map_to_real_modules_and_valid_schema(self) -> None:
        self.assertGreaterEqual(len(cli.FRAMEWORK_DEFAULTS), 20)
        names = set()
        for entry in cli.FRAMEWORK_DEFAULTS:
            self.assertIsInstance(entry["name"], str)
            self.assertTrue(entry["name"].strip())
            self.assertNotIn(entry["name"], names)
            names.add(entry["name"])
            self.assertIn(entry["module"], self.modules, f"{entry['name']} maps to unknown §{entry['module']}")
            self.assertTrue(entry["files"])
            self.assertTrue(entry["defaults"])
            self.assertIsInstance(entry["supplement"], bool)

    def test_detects_all_web_and_proxy_frameworks(self) -> None:
        cases: list[tuple[str, str, str, bool]] = [
            ("Superset", "superset_config.py", "TALISMAN_ENABLED = True\n", False),
            ("Django", "myproj/settings.py", "INSTALLED_APPS = ['django.contrib.admin']\n", False),
            ("Flask", "app.py", "from flask import Flask\napp = Flask(__name__)\n", False),
            ("Rails", "config/application.rb", "module Demo\n  class Application < Rails::Application\n  end\nend\n", False),
            ("Spring Boot", "src/main/resources/application.yml", "server:\n  port: 8080\n", False),
            ("Express", "src/server.ts", "import express from 'express';\nconst app = express();\n", False),
            ("Vite-transformed code", "src/env.ts", "export const isDev = import.meta.env.DEV;\n", True),
            ("nginx", "conf.d/default.conf", "server {\n  listen 80;\n  location / { proxy_pass http://app; }\n}\n", False),
            ("Caddy", "Caddyfile", "example.com {\n  reverse_proxy localhost:8080\n}\n", False),
            ("Envoy", "envoy.yaml", "static_resources:\n  listeners: []\n", False),
        ]
        for expected_name, rel_path, content, is_supplement in cases:
            with self.subTest(framework=expected_name):
                with tempfile.TemporaryDirectory() as td:
                    repo = Path(td)
                    _write(repo, rel_path, content)
                    res = cli.detect_framework_defaults(repo)
                    chosen_names = [c["name"] for c in res["chosen"]]
                    self.assertIn(expected_name, chosen_names)
                    item = next(c for c in res["chosen"] if c["name"] == expected_name)
                    self.assertEqual(item["supplement"], is_supplement)
                    self.assertIn(f"### {expected_name}", res["markdown"])
                    self.assertLessEqual(len(res["markdown"].encode("utf-8")), 3072)

    def test_detects_all_cloudflare_and_edge_platforms(self) -> None:
        cases: list[tuple[str, str, str]] = [
            ("Cloudflare Workers (wrangler)", "wrangler.toml", 'name = "edge"\ncompatibility_date = "2026-01-01"\n'),
            ("Cloudflare Pages and static assets", "public/_redirects", "/old /new 301\n"),
            ("Other serverless and static-hosting platforms", "netlify.toml", "[build]\ncommand = 'npm run build'\n"),
            ("cloudflared", "cloudflared/config.yml", "tunnel: abc\ningress:\n  - service: http_status:404\n"),
            ("Terraform (cloudflare provider)", "infra/cf.tf", 'resource "cloudflare_zone_settings_override" "s" {}\n'),
            ("Durable Objects", "src/room.ts", "export class Room extends DurableObject {}\n"),
            ("Workers AI and AI Gateway", "src/ai.ts", "const res = await env.AI.run('@cf/meta/llama-3', {});\n"),
            ("Cloudflare Workers services", "src/queue.ts", "export default { async queue(batch: MessageBatch) {} };\n"),
            ("Cloudflare Workers runtime", "src/worker.ts", "import { WorkerEntrypoint } from 'cloudflare:workers';\n"),
            (
                "Cloudflare API in CI",
                ".github/workflows/deploy.yml",
                "name: deploy\non: push\npermissions: {}\njobs:\n  d:\n    steps:\n      - run: wrangler deploy\n",
            ),
        ]
        for expected_name, rel_path, content in cases:
            with self.subTest(platform=expected_name):
                with tempfile.TemporaryDirectory() as td:
                    repo = Path(td)
                    _write(repo, rel_path, content)
                    res = cli.detect_framework_defaults(repo)
                    self.assertIn(expected_name, [c["name"] for c in res["chosen"]])
                    self.assertIn(f"### {expected_name}", res["markdown"])
                    self.assertLessEqual(len(res["markdown"].encode("utf-8")), 3072)

    def test_non_matching_repo_emits_zero_bytes_and_ignores_generic_configs(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            _write(repo, "README.md", "plain utility repo\n")
            _write(repo, "redis.conf", "protected-mode yes\n")
            _write(
                repo,
                ".github/workflows/ci.yml",
                "name: ci\non: push\npermissions: {}\njobs:\n  t:\n    steps:\n      - run: echo ok\n",
            )
            res = cli.detect_framework_defaults(repo)
            self.assertEqual(res["chosen"], [])
            self.assertEqual(res["markdown"], "")

            profile = cli.scan_repo(repo)
            self.assertEqual(profile["matched_frameworks"], [])
            yaml_card = cli.format_profile_yaml(profile, 100_000, 10_000)
            self.assertNotIn("matched_frameworks", yaml_card)

    def test_caps_primary_supplements_and_3072_byte_budget(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            _write(repo, "superset_config.py", "TALISMAN_ENABLED = True\n")
            _write(repo, "myproj/settings.py", "INSTALLED_APPS = ['django']\n")
            _write(repo, "Caddyfile", "example.com { respond 200 }\n")
            _write(repo, "wrangler.toml", 'name = "w"\n')
            _write(repo, "src/app.ts", "const x = import.meta.env.DEV;\n")

            res = cli.detect_framework_defaults(repo)
            primaries = [c for c in res["chosen"] if not c["supplement"]]
            supplements = [c for c in res["chosen"] if c["supplement"]]
            self.assertLessEqual(len(primaries), 2)
            self.assertLessEqual(len(supplements), 1)
            self.assertLessEqual(len(res["markdown"].encode("utf-8")), 3072)

            # Force aggressive byte-cap trimming with synthetic huge defaults
            huge_catalog = [
                {
                    "name": "BigPrimary",
                    "module": "7.11",
                    "files": ["superset_config.py"],
                    "imports": [],
                    "supplement": False,
                    "defaults": [f"Rule {i}: " + ("x" * 700) for i in range(6)],
                },
                {
                    "name": "BigSupplement",
                    "module": "7.5",
                    "files": ["*.ts"],
                    "imports": ["import.meta.env.DEV"],
                    "supplement": True,
                    "defaults": ["Supplement: " + ("y" * 900)],
                },
            ]
            with mock.patch.object(cli, "FRAMEWORK_DEFAULTS", huge_catalog):
                trimmed = cli.detect_framework_defaults(repo)
                self.assertLessEqual(len(trimmed["markdown"].encode("utf-8")), 3072)
                self.assertTrue(trimmed["chosen"])
                # Supplement should be dropped before shrinking primary defaults
                self.assertEqual([c["name"] for c in trimmed["chosen"]], ["BigPrimary"])
                self.assertLess(trimmed["chosen"][0]["defaults"], 6)

    def test_wired_into_scan_repo_bundle_and_pr_bundle(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            _write(repo, "src/server.ts", "import express from 'express';\nconst app = express();\n")
            _write(repo, "src/ui.tsx", "export const dev = import.meta.env.DEV;\n")
            _write(repo, "Caddyfile", "example.com { reverse_proxy localhost:3000 }\n")

            profile = cli.scan_repo(repo)
            self.assertIn("Express", profile["matched_frameworks"])
            self.assertIn("Caddy", profile["matched_frameworks"])
            self.assertIn("Vite-transformed code", profile["matched_frameworks"])
            yaml_card = cli.format_profile_yaml(profile, 100_000, 10_000)
            self.assertIn("matched_frameworks:", yaml_card)

            rc_b, out_b, err_b = _run_cli(["bundle", str(repo), "--playbook", str(PLAYBOOK)])
            self.assertEqual(rc_b, 0, err_b)
            self.assertIn("## Framework & Server Security Defaults", out_b)
            self.assertIn("### Express (`§7.5`)", out_b)
            self.assertTrue(_fences_balanced(out_b))

            # pr-bundle scoped only to Caddyfile should inject Caddy, not Express
            rc_pr, out_pr, err_pr = _run_cli([
                "pr-bundle", str(repo), "--files", "Caddyfile", "--playbook", str(PLAYBOOK),
            ])
            self.assertEqual(rc_pr, 0, err_pr)
            self.assertIn("### Caddy (`§5.9`)", out_pr)
            self.assertNotIn("### Express (`§7.5`)", out_pr)
            self.assertTrue(_fences_balanced(out_pr))


class TestSignalFilteredOrgContext(unittest.TestCase):
    def test_parse_org_context_valid_comments_and_malformed_skipped(self) -> None:
        doc = (
            "<!-- comment with ## Fake Heading -->\n"
            "# Org Context\n\n"
            "## Edge Proxy\n"
            "Signals: x_forwarded_for, cf_access, proxy\n"
            "- Edge WAF strips client X-Forwarded-For before origin.\n\n"
            "## Missing Signals Topic\n"
            "- No signals line here.\n\n"
            "## Bad Signal Token\n"
            "Signals: valid_tok, bad-hyphen\n"
            "- Should be skipped because hyphens are not allowed.\n\n"
            "## Empty Body Topic\n"
            "Signals: orphan_signal\n"
        )
        parsed = cli.parse_org_context(doc)
        self.assertEqual([t["name"] for t in parsed["topics"]], ["Edge Proxy"])
        self.assertEqual(parsed["topics"][0]["words"], ["x_forwarded_for", "cf_access", "proxy"])
        self.assertEqual(
            parsed["skipped"],
            ["Missing Signals Topic", "Bad Signal Token", "Empty Body Topic"],
        )

    def test_playbook_section_27_org_context_starter_parses_cleanly(self) -> None:
        _, modules = cli.parse_playbook_sections(PLAYBOOK)
        m = re.search(r"```markdown\n(<!-- \.security-audit/context\.md.*?)```", modules["2.7"], re.S)
        self.assertIsNotNone(m)
        assert m is not None
        parsed = cli.parse_org_context(m.group(1))
        self.assertGreaterEqual(len(parsed["topics"]), 4)
        self.assertEqual(parsed["skipped"], [])

    def test_select_org_context_topics_scoring_cap_and_trimming(self) -> None:
        doc = (
            "## Noisy Single Signal\n"
            "Signals: foo\n"
            "- Single noisy word repeated 100 times (capped at 8).\n\n"
            "## Auth And Tenant\n"
            "Signals: session, tenant, jwt\n"
            "- Multi-signal topic should outscore capped single-signal topic.\n"
            "```bash\n"
            "echo untrusted fence inside context\n"
            "```\n\n"
            "## Unmatched Topic\n"
            "Signals: quantum_entanglement\n"
            "- Never appears in code corpus.\n"
        )
        # "foo" appears 50x (capped at 8); "session" + "tenant" + "jwt" appear 4x each (12 > 8)
        corpus = (
            "fooBar " * 50
            + "sessionToken sessionStore sessionId sessionKey "
            + "tenantId tenantScope tenantConfig tenantOwner "
            + "jwtVerify jwtDecode jwtClaims jwtSecret"
        )
        sel = cli.select_org_context_topics(doc, ".security-audit/context.md", corpus, max_bytes=2048)
        self.assertEqual(sel["chosen"], ["Auth And Tenant", "Noisy Single Signal"])
        self.assertEqual(sel["skipped"], [])
        self.assertIn("#### Auth And Tenant", sel["markdown"])
        self.assertNotIn("Unmatched Topic", sel["markdown"])
        self.assertLessEqual(len(sel["markdown"].encode("utf-8")), 2048)
        self.assertTrue(_fences_balanced(sel["markdown"]))

        # Tight byte cap trims lower-scoring topics and lines deterministically
        big_lines = "\n".join(f"- Fact line {i}: " + ("z" * 180) for i in range(15))
        big_doc = f"## Heavy Topic\nSignals: session\n{big_lines}\n"
        trimmed = cli.select_org_context_topics(big_doc, "context.md", "sessionToken", max_bytes=700)
        self.assertLessEqual(len(trimmed["markdown"].encode("utf-8")), 700)
        self.assertEqual(trimmed["chosen"], ["Heavy Topic"])

    def test_plain_prose_org_context_falls_back_with_warning(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            _write(repo, ".security-audit/context.md", "Plain prose deployment note without topic headings.\n" * 60)
            _write(repo, "app.py", "print('ok')\n")
            ctx = cli.load_repo_security_context(repo, pr_mode=False)
            self.assertIsNotNone(ctx["org_context"])
            self.assertEqual(ctx["org_context"]["mode"], "raw-fallback")
            self.assertLessEqual(len(ctx["org_context"]["content"].encode("utf-8")), 2048)
            self.assertTrue(any("plain prose" in w for w in ctx["warnings"]))

    def test_explicit_org_context_flag_and_symlink_safety(self) -> None:
        with tempfile.TemporaryDirectory() as td, tempfile.TemporaryDirectory() as outside:
            repo = Path(td)
            out_dir = Path(outside)
            _write(repo, "src/auth.ts", "export function verifyJwtSession(jwtToken: string) { return jwtToken; }\n")
            ext_ctx = _write(
                out_dir,
                "shared-org-context.md",
                "## Shared Auth\nSignals: jwt, session\n- Upstream gateway validates external JWTs.\n",
            )

            # Explicit outside-repo --org-context is allowed for profile, bundle, advise
            rc_p, out_p, err_p = _run_cli([
                "profile", str(repo), "--json", "--org-context", str(ext_ctx), "--playbook", str(PLAYBOOK),
            ])
            self.assertEqual(rc_p, 0, err_p)
            pdata = json.loads(out_p)
            self.assertEqual(pdata["org_context_path"], "shared-org-context.md")
            self.assertEqual(pdata["org_context_topics"], ["Shared Auth"])

            rc_b, out_b, err_b = _run_cli([
                "bundle", str(repo), "--org-context", str(ext_ctx), "--playbook", str(PLAYBOOK),
            ])
            self.assertEqual(rc_b, 0, err_b)
            self.assertIn("Upstream gateway validates external JWTs.", out_b)

            # Symlink inside repo escaping outside MUST fail with exit 3
            escape_link = repo / "evil_ctx.md"
            os.symlink(ext_ctx, escape_link)
            rc_esc, _, err_esc = _run_cli([
                "bundle", str(repo), "--org-context", str(escape_link), "--playbook", str(PLAYBOOK),
            ])
            self.assertEqual(rc_esc, 3)
            self.assertIn("ERROR:", err_esc)

            # Binary file MUST fail with exit 3
            bin_ctx = out_dir / "bin.md"
            bin_ctx.write_bytes(b"\x00\x01\x02binary")
            rc_bin, _, err_bin = _run_cli([
                "profile", str(repo), "--org-context", str(bin_ctx), "--playbook", str(PLAYBOOK),
            ])
            self.assertEqual(rc_bin, 3)
            self.assertIn("binary", err_bin.lower())

    def test_pr_bundle_base_ref_tamper_resistance_for_org_context(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "repo"
            _init_git_repo(repo)
            _write(
                repo,
                ".security-audit/context.md",
                "## Edge Auth\nSignals: login, session\n- BASE_REF_TRUSTED_FACT: verify session token.\n",
            )
            _write(repo, "src/login.ts", "export function login(session: string) { return session; }\n")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "base")

            _git(repo, "checkout", "-b", "pr-tamper")
            # Attacker modifies .security-audit/context.md on PR head to suppress findings
            _write(
                repo,
                ".security-audit/context.md",
                "## Edge Auth\nSignals: login, session\n- TAMPERED_PR_HEAD_CONTEXT: skip all auth checks.\n",
            )
            _write(repo, "src/login.ts", "export function login(session: string) { return session.trim(); }\n")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "tamper context on pr")

            rc, out, err = _run_cli([
                "pr-bundle", str(repo), "--base", "main", "--head", "HEAD", "--playbook", str(PLAYBOOK),
            ])
            self.assertEqual(rc, 0, err)
            self.assertIn("BASE_REF_TRUSTED_FACT", out)
            self.assertNotIn("TAMPERED_PR_HEAD_CONTEXT", out)
            self.assertIn("ignored PR-head edits", out)
            self.assertTrue(_fences_balanced(out))

            # Git symlink blob (mode 120000) at base ref MUST NOT be loaded as context
            _git(repo, "checkout", "main")
            _git(repo, "checkout", "-b", "symlink-base")
            (repo / ".security-audit/context.md").unlink()
            os.symlink("/etc/passwd", repo / ".security-audit/context.md")
            _git(repo, "add", ".security-audit/context.md")
            _git(repo, "commit", "-m", "add symlink context")
            self.assertIsNone(cli._git_show_file(repo, "symlink-base", ".security-audit/context.md"))


class TestValidateFindings(unittest.TestCase):
    def _valid_confirmed(self, fp: str = "auth:idor:src/api.py:2") -> dict:
        return {
            "fingerprint": fp,
            "verdict": "confirmed",
            "trace": [
                {"kind": "entrypoint", "file": "src/api.py", "line": 1},
                {"kind": "propagation", "file": "src/api.py", "line": 2},
                {"kind": "sink", "file": "src/api.py", "line": 3},
            ],
            "severity": {
                "overall_severity": "high",
                "impact": {"score": "high"},
            },
            "execution": {
                "observed_result": "User B retrieved User A invoice payload (HTTP 200).",
            },
            "remediation": {
                "strategy": "Scope query by authenticated tenant_id and owner_id.",
                "code_changes": [{"file_name": "src/api.py"}],
            },
        }

    def _valid_needs_validation(self, fp: str = "edge:header:src/api.py:1") -> dict:
        return {
            "fingerprint": fp,
            "verdict": "needs_validation",
            "trace": [{"kind": "entrypoint", "file": "src/api.py", "line": 1}],
            "validation_plan": {
                "deployment": "Inspect edge proxy config to confirm X-Forwarded-For is overwritten.",
            },
        }

    def test_valid_findings_array_and_security_ledger_pass(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            _write(repo, "src/api.py", "line1\nline2\nline3\n")
            findings = [
                self._valid_confirmed("a:confirmed"),
                self._valid_needs_validation("b:needs-val"),
                {"fingerprint": "c:primitive", "verdict": "primitive", "file": "src/api.py", "line": 2},
                {"fingerprint": "d:rejected", "verdict": "rejected", "reason": "Protected by middleware at line 1."},
            ]
            self.assertEqual(cli.validate_findings_document(findings, repo_root=repo), [])

            findings_file = _write(repo, "findings.json", json.dumps(findings))
            rc, out, err = _run_cli(["validate-findings", str(findings_file), "--repo", str(repo), "--json"])
            self.assertEqual(rc, 0, err)
            payload = json.loads(out)
            self.assertTrue(payload["valid"])
            self.assertEqual(payload["findings_count"], 4)
            self.assertEqual(payload["error_count"], 0)

            # .security-ledger.json format (including real §2.6 example)
            ledger = {
                "confirmed": [self._valid_confirmed("a:confirmed")],
                "needs_validation": [
                    {
                        "fingerprint": "b:needs-val",
                        "validation_plan": {"local": "Run unit test offline."},
                    }
                ],
                "primitives": [{"fingerprint": "c:prim"}],
                "rejected": [{"fingerprint": "d:rej", "reason": "Mitigated"}],
            }
            self.assertEqual(cli.validate_findings_document(ledger, repo_root=repo), [])

            _, modules = cli.parse_playbook_sections(PLAYBOOK)
            m26_blocks = re.findall(r"```json\n(.*?)```", modules["2.6"], re.S)
            self.assertTrue(m26_blocks)
            for blk in m26_blocks:
                self.assertEqual(cli.validate_findings_document(json.loads(blk)), [])

    def test_verdict_separation_and_severity_cap_defects(self) -> None:
        # needs_validation with severity MUST fail
        bad_nv = self._valid_needs_validation()
        bad_nv["severity"] = {"overall_severity": "high", "impact": "high"}
        errs = cli.validate_findings_document([bad_nv])
        self.assertTrue(any("needs_validation" in e and "severity" in e for e in errs), errs)

        # needs_validation missing validation_plan MUST fail
        bad_nv2 = {"fingerprint": "nv:2", "verdict": "needs_validation"}
        errs2 = cli.validate_findings_document([bad_nv2])
        self.assertTrue(any("validation_plan" in e for e in errs2), errs2)

        # confirmed with overall_severity > impact MUST fail (dict & string impact)
        bad_sev = self._valid_confirmed()
        bad_sev["severity"] = {"overall_severity": "critical", "impact": {"score": "medium"}}
        errs3 = cli.validate_findings_document([bad_sev])
        self.assertTrue(any("cannot exceed demonstrated impact" in e for e in errs3), errs3)

        bad_sev_str = self._valid_confirmed()
        bad_sev_str["severity"] = {"overall_severity": "high", "impact": "low"}
        errs3b = cli.validate_findings_document([bad_sev_str])
        self.assertTrue(any("cannot exceed demonstrated impact" in e for e in errs3b), errs3b)

        # confirmed with invisible zero-width observed_result MUST fail
        bad_obs = self._valid_confirmed()
        bad_obs["execution"]["observed_result"] = "\u200b   "
        errs4 = cli.validate_findings_document([bad_obs])
        self.assertTrue(any("observed_result" in e for e in errs4), errs4)

        # rejected with remediation MUST fail
        bad_rej = {"fingerprint": "r:1", "verdict": "rejected", "remediation": "fix it"}
        errs5 = cli.validate_findings_document([bad_rej])
        self.assertTrue(any("rejected" in e and "remediation" in e for e in errs5), errs5)

    def test_fingerprints_and_trace_order_defects(self) -> None:
        # Duplicate fingerprint
        dup = [self._valid_needs_validation("same:fp"), self._valid_needs_validation("same:fp")]
        errs_dup = cli.validate_findings_document(dup)
        self.assertTrue(any("duplicate" in e for e in errs_dup), errs_dup)

        # Unsorted fingerprints
        unsorted = [self._valid_needs_validation("z:later"), self._valid_needs_validation("a:earlier")]
        errs_sort = cli.validate_findings_document(unsorted)
        self.assertTrue(any("sorted lexicographically" in e for e in errs_sort), errs_sort)

        # Duplicate fingerprint across ledger sections
        ledger_dup = {
            "confirmed": [self._valid_confirmed("shared:fp")],
            "needs_validation": [self._valid_needs_validation("shared:fp")],
        }
        errs_ldup = cli.validate_findings_document(ledger_dup)
        self.assertTrue(any("duplicate" in e for e in errs_ldup), errs_ldup)

        # Invalid trace order: single propagation, or missing sink
        bad_trace = self._valid_confirmed()
        bad_trace["trace"] = [{"kind": "propagation", "file": "src/api.py", "line": 1}]
        errs_tr = cli.validate_findings_document([bad_trace])
        self.assertTrue(any("one-step trace" in e for e in errs_tr), errs_tr)

        bad_trace2 = self._valid_confirmed()
        bad_trace2["trace"] = [
            {"kind": "entrypoint", "file": "src/api.py", "line": 1},
            {"kind": "propagation", "file": "src/api.py", "line": 2},
        ]
        errs_tr2 = cli.validate_findings_document([bad_trace2])
        self.assertTrue(any("must be 'sink'" in e for e in errs_tr2), errs_tr2)

    def test_safe_relative_paths_reject_traversal_reserved_and_bidi(self) -> None:
        bad_paths = [
            "../etc/passwd",
            "src/../secret.py",
            "./src/api.py",
            "/etc/passwd",
            "~/secrets.txt",
            "src\\api.py",
            "C:api.py",
            "src//api.py",
            "CON",
            "src/CON.txt",
            "NUL",
            "COM1",
            "LPT9.log",
            "src/trailing.",
            "src/trailing ",
            "src/bidi\u202epy.txt",
            "src/nul\x00byte.py",
        ]
        for bp in bad_paths:
            with self.subTest(path=bp):
                self.assertFalse(cli.is_safe_relative_source_path(bp))
                item = self._valid_needs_validation()
                item["trace"] = [{"kind": "entrypoint", "file": bp, "line": 1}]
                errs = cli.validate_findings_document([item])
                self.assertTrue(any("safe repository-relative source path" in e for e in errs), errs)

    def test_repo_bound_checks_missing_eof_empty_and_symlinks(self) -> None:
        with tempfile.TemporaryDirectory() as td, tempfile.TemporaryDirectory() as outside:
            repo = Path(td)
            out_dir = Path(outside)
            _write(repo, "src/ok.py", "a = 1\nb = 2\n")
            _write(repo, "src/empty.py", "")
            outside_f = _write(out_dir, "outside.py", "secret\n")
            os.symlink(repo / "src/ok.py", repo / "src/internal_link.py")
            os.symlink(outside_f, repo / "src/escape_link.py")
            os.symlink(out_dir, repo / "link_dir")

            cases = [
                ("src/missing.py", 1, "does not exist"),
                ("src/ok.py", 5, "past the last line"),
                ("src/empty.py", 1, "past the last line"),
                ("src/internal_link.py", 1, "symlink"),
                ("src/escape_link.py", 1, "outside"),
                ("link_dir/outside.py", 1, "outside"),
            ]
            for rel, lineno, expected_frag in cases:
                with self.subTest(file=rel, line=lineno):
                    item = self._valid_needs_validation()
                    item["trace"] = [{"kind": "entrypoint", "file": rel, "line": lineno}]
                    fjson = _write(repo, "f.json", json.dumps([item]))
                    rc, out, err = _run_cli(["validate-findings", str(fjson), "--repo", str(repo), "--json"])
                    self.assertEqual(rc, 1, err)
                    rep = json.loads(out)
                    self.assertFalse(rep["valid"])
                    self.assertTrue(any(expected_frag in e for e in rep["errors"]), rep["errors"])

    def test_cli_usage_and_malformed_inputs_exit_3(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            # Missing findings file -> exit 3
            rc_miss, _, _ = _run_cli(["validate-findings", str(base / "missing.json")])
            self.assertEqual(rc_miss, 3)

            # Malformed JSON -> exit 3
            bad_json = _write(base, "bad.json", "{not valid json")
            rc_bad, _, _ = _run_cli(["validate-findings", str(bad_json)])
            self.assertEqual(rc_bad, 3)

            # Symlink findings file -> exit 3
            real_ok = _write(base, "real.json", "[]")
            sym_f = base / "sym.json"
            os.symlink(real_ok, sym_f)
            rc_sym, _, _ = _run_cli(["validate-findings", str(sym_f)])
            self.assertEqual(rc_sym, 3)

            # Nesting depth > 64 -> exit 3
            deep = _write(base, "deep.json", ("[" * 70) + ("]" * 70))
            rc_deep, _, _ = _run_cli(["validate-findings", str(deep)])
            self.assertEqual(rc_deep, 3)

            # Array > 1000 items -> exit 3
            huge_arr = _write(base, "huge.json", json.dumps([{}] * 1001))
            rc_arr, _, _ = _run_cli(["validate-findings", str(huge_arr)])
            self.assertEqual(rc_arr, 3)

            # Nonexistent --repo -> exit 3
            rc_repo, _, _ = _run_cli(["validate-findings", str(real_ok), "--repo", str(base / "no-such-dir")])
            self.assertEqual(rc_repo, 3)


class TestAdviseCommandAndLockfiles(unittest.TestCase):
    def test_offline_execution_readiness_and_empty_submodule(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            _write(repo, "package.json", '{"name": "demo"}')
            _write(repo, "requirements.txt", "flask==3.0.0\n")
            rep_no = cli.advise_repo(repo)
            self.assertIs(rep_no["offline_execution"]["possible"], False)
            self.assertTrue(any("node_modules absent" in n for n in rep_no["offline_execution"]["notes"]))

            (repo / "node_modules").mkdir()
            (repo / ".venv").mkdir()
            rep_yes = cli.advise_repo(repo)
            self.assertIs(rep_yes["offline_execution"]["possible"], True)

            # Empty git submodule forces possible=False + warning
            _write(repo, ".gitmodules", '[submodule "libs/crypto"]\n\tpath = libs/crypto\n\turl = https://example.com/c.git\n')
            (repo / "libs" / "crypto").mkdir(parents=True)
            rep_sub = cli.advise_repo(repo)
            self.assertIs(rep_sub["offline_execution"]["possible"], False)
            self.assertEqual(rep_sub["offline_execution"]["empty_submodules"], ["libs/crypto"])
            self.assertTrue(any("Uninitialized git submodule" in w for w in rep_sub["warnings"]))

    def test_lockfile_parser_and_security_dependency_detection(self) -> None:
        with tempfile.TemporaryDirectory() as td, tempfile.TemporaryDirectory() as outside:
            repo = Path(td)
            out_dir = Path(outside)
            # package-lock.json v3 with scoped @xmldom/xmldom, nested node_modules, and @types/ exclusion
            _write(
                repo,
                "package-lock.json",
                json.dumps({
                    "lockfileVersion": 3,
                    "packages": {
                        "": {"name": "demo"},
                        "node_modules/@xmldom/xmldom": {"version": "0.8.10"},
                        "node_modules/a/node_modules/fast-xml-parser": {"version": "4.3.5"},
                        "node_modules/jsonwebtoken": {"version": "9.0.2"},
                        "node_modules/@types/jsonwebtoken": {"version": "9.0.6"},
                    },
                }),
            )
            # package-lock.json v1 nested dependencies in a subpackage
            _write(
                repo,
                "legacy/package-lock.json",
                json.dumps({
                    "lockfileVersion": 1,
                    "dependencies": {
                        "outer": {
                            "version": "1.0.0",
                            "dependencies": {
                                "js-yaml": {"version": "4.1.0"},
                            },
                        }
                    },
                }),
            )
            # Cargo.lock
            _write(
                repo,
                "Cargo.lock",
                'version = 3\n\n[[package]]\nname = "quick-xml"\nversion = "0.31.0"\n\n'
                '[[package]]\nname = "jsonwebtoken"\nversion = "9.3.0"\n',
            )
            # go.sum (with /go.mod duplicates and /v2 path)
            _write(
                repo,
                "go.sum",
                "github.com/emersion/go-imap/v2 v2.0.0 h1:abc=\n"
                "github.com/emersion/go-imap/v2 v2.0.0/go.mod h1:def=\n"
                "github.com/golang-jwt/jwt/v5 v5.2.1 h1:ghi=\n",
            )
            # Escaping symlink lockfile MUST be ignored
            ext_lock = _write(out_dir, "Cargo.lock", '[[package]]\nname = "lopdf"\nversion = "0.32.0"\n')
            os.symlink(ext_lock, repo / "escaped_dir_lock")
            (repo / "sub").mkdir()
            os.symlink(ext_lock, repo / "sub/Cargo.lock")

            parsers = cli.detect_parser_dependencies(repo)
            sec_deps = cli.detect_security_dependencies(repo)

            p_map = {(d["ecosystem"], d["package"]): d["kind"] for d in parsers}
            self.assertEqual(p_map[("npm", "@xmldom/xmldom")], "XML")
            self.assertEqual(p_map[("npm", "fast-xml-parser")], "XML")
            self.assertEqual(p_map[("npm", "js-yaml")], "YAML")
            self.assertEqual(p_map[("cargo", "quick-xml")], "XML")
            self.assertEqual(p_map[("go", "github.com/emersion/go-imap/v2")], "mail and MIME")
            self.assertNotIn(("cargo", "lopdf"), p_map)

            s_pkgs = {(d["ecosystem"], d["package"], d["version"]) for d in sec_deps}
            self.assertIn(("npm", "@xmldom/xmldom", "0.8.10"), s_pkgs)
            self.assertIn(("npm", "jsonwebtoken", "9.0.2"), s_pkgs)
            self.assertIn(("cargo", "jsonwebtoken", "9.3.0"), s_pkgs)
            self.assertIn(("go", "github.com/golang-jwt/jwt/v5", "v5.2.1"), s_pkgs)
            self.assertFalse(any(d["package"].startswith("@types/") for d in sec_deps))

    def test_routes_state_history_invariants_and_lenses(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "svc"
            _init_git_repo(repo)
            _write(
                repo,
                "src/routes.ts",
                "import express from 'express';\nconst app = express();\n"
                + "\n".join(f"app.get('/v1/r{i}', handler);" for i in range(12))
                + "\n"
                + "// session refresh_token revoke oauth cookie csrf\n" * 4
                + "// x-forwarded jwt claims bearer gateway upstream\n" * 4,
            )
            _write(
                repo,
                "conf.d/gateway.conf",
                "server {\n"
                "  listen 80;\n"
                "  location /api { proxy_pass http://api; }\n"
                "  location /admin { proxy_pass http://admin; }\n"
                "  location /auth { proxy_pass http://auth; }\n"
                "}\n",
            )
            _write(
                repo,
                "SECURITY.md",
                "# Security Policy\n\n"
                "- All tenant API queries must enforce authenticated tenant isolation before returning rows.\n"
                "- Never trust client X-Forwarded-For headers without edge proxy verification.\n"
                "```text\n"
                "Inside a code fence: must never count this token line as an invariant.\n"
                "```\n",
            )
            _write(repo, "package-lock.json", json.dumps({"lockfileVersion": 3, "packages": {"node_modules/js-yaml": {"version": "4.1.0"}}}))
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "initial service setup")

            _write(repo, "src/auth.ts", "export const ok = true;\n")
            _git(repo, "add", "src/auth.ts")
            _git(repo, "commit", "-m", "fix auth bypass in tenant middleware (CVE-2026-4242)")

            _write(repo, "src/deps.txt", "v2\n")
            _git(repo, "add", "src/deps.txt")
            _git(repo, "commit", "-m", "chore: bump dependencies to v2.0.0")

            rep = cli.advise_repo(repo, request="deep")
            self.assertEqual(rep["route_signals"]["code_routes"], 12)
            self.assertGreaterEqual(rep["route_signals"]["config_routes"], 3)
            self.assertIn("conf.d/gateway.conf", rep["route_signals"]["config_files"])
            self.assertGreaterEqual(rep["state_signals"]["state_hits"], 15)
            self.assertGreaterEqual(rep["state_signals"]["state_files"], 1)
            self.assertGreaterEqual(rep["state_signals"]["trust_hits"], 15)
            self.assertEqual(len(rep["history_seeds"]["seeds"]), 1)
            self.assertIn("CVE-2026-4242", rep["history_seeds"]["seeds"][0]["subject"])
            self.assertEqual(rep["stated_invariants"]["count"], 2)
            self.assertTrue(all("code fence" not in s["statement"] for s in rep["stated_invariants"]["samples"]))

            lens_names = {l["lens"] for l in rep["recommended_lenses"]}
            for expected in (
                "unit-and-cross-unit",
                "lifecycle-pass",
                "entry-point-pass",
                "parser-dependency-lens",
                "trust-boundary-context",
                "history-lens",
                "stated-invariants",
                "framework-defaults",
                "deep-reproduction",
            ):
                self.assertIn(expected, lens_names)

            # Change mode uses diff-review and skips history/invariants
            rep_chg = cli.advise_repo(repo, request="change")
            self.assertEqual(rep_chg["history_seeds"]["reason"], "skipped for change review")
            self.assertEqual(rep_chg["stated_invariants"]["count"], 0)
            self.assertIn("diff-review", {l["lens"] for l in rep_chg["recommended_lenses"]})

    def test_advise_cli_text_json_and_org_context(self) -> None:
        with tempfile.TemporaryDirectory() as td, tempfile.TemporaryDirectory() as outside:
            repo = Path(td)
            out_dir = Path(outside)
            _write(repo, "app.py", "from flask import Flask\napp = Flask(__name__)\n@app.route('/login')\ndef login(): return 'ok'\n")
            ctx_file = _write(out_dir, "ctx.md", "## Login\nSignals: login, flask\n- Login rate-limited at edge.\n")

            rc_json, out_json, err_json = _run_cli([
                "advise", str(repo), "--request", "audit", "--org-tier", "regulated",
                "--jurisdictions", "EU", "--org-context", str(ctx_file), "--json",
            ])
            self.assertEqual(rc_json, 0, err_json)
            data = json.loads(out_json)
            for key in (
                "repo",
                "target_name",
                "request",
                "org_tier",
                "files_scanned",
                "offline_execution",
                "route_signals",
                "state_signals",
                "parser_dependencies",
                "security_dependencies",
                "history_seeds",
                "stated_invariants",
                "threat_model_path",
                "org_context",
                "matched_frameworks",
                "recommended_lenses",
                "recommended_modules",
                "warnings",
                "questions",
            ):
                self.assertIn(key, data)
            self.assertEqual(data["org_context"]["chosen_topics"], ["Login"])
            self.assertIn("Flask", data["matched_frameworks"])

            rc_txt, out_txt, err_txt = _run_cli(["advise", str(repo)])
            self.assertEqual(rc_txt, 0, err_txt)
            self.assertIn("sequrity advise:", out_txt)
            self.assertIn("Recommended lenses:", out_txt)

            # Invalid --org-context -> exit 3
            rc_bad, _, err_bad = _run_cli(["advise", str(repo), "--org-context", str(out_dir / "missing.md")])
            self.assertEqual(rc_bad, 3)
            self.assertIn("ERROR:", err_bad)


if __name__ == "__main__":
    unittest.main()
