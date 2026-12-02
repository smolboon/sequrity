#!/usr/bin/env python3
"""Zero-dependency stdlib unit tests for scripts/sequrity_cli.py."""
from __future__ import annotations

import contextlib
import io
import json
import os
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


class TestPlaybookParser(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.parts, cls.modules = cli.parse_playbook_sections(PLAYBOOK)

    def test_expected_part_and_module_counts(self) -> None:
        expected_parts = ["0", "1", "2", "3", "4", "5", "6", "7", "8", "9A", "9B", "9C", "10"]
        self.assertEqual(list(self.parts.keys()), expected_parts)
        self.assertGreaterEqual(len(self.modules), 116)
        self.assertIn("7.14", self.modules)
        self.assertIn("7.15", self.modules)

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
            self.assertGreaterEqual(len(run0["tool"]["driver"]["rules"]), 15)
            self.assertEqual(len(run0["results"]), 1)
            r0 = run0["results"][0]
            self.assertEqual(r0["ruleId"], "SEQ-SQL-001")
            self.assertEqual(r0["level"], "error")
            loc = r0["locations"][0]["physicalLocation"]
            self.assertEqual(loc["artifactLocation"]["uri"], "app.ts")
            self.assertEqual(loc["region"]["startLine"], 1)
            self.assertEqual(r0["properties"]["sequrity_module"], "5.1")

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
        for subcmd in ("profile", "bundle", "pr-bundle", "scan", "slice", "list", "diff"):
            rc, out, _ = self._run_cli([subcmd, "--help"])
            self.assertEqual(rc, 0, f"--help failed for {subcmd}")
            self.assertIn(subcmd, out)

    def test_slice_supports_modules_parts_and_trailing_playbook_flag(self) -> None:
        rc, out, _ = self._run_cli(["slice", "2.7", "5.10", "6", "7.14", "9B.1", "--playbook", str(PLAYBOOK)])
        self.assertEqual(rc, 0)
        self.assertIn("### 2.7 ", out)
        self.assertIn("### 5.10 ", out)
        self.assertIn("## Part 6:", out)
        self.assertIn("### 7.14 Supabase", out)
        self.assertIn("### 9B.1 ", out)
        self.assertTrue(_fences_balanced(out))

    def test_slice_unknown_id_returns_2(self) -> None:
        rc, _, err = self._run_cli(["slice", "99.99", "--playbook", str(PLAYBOOK)])
        self.assertEqual(rc, 2)
        self.assertIn("unknown Part/module ID", err)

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

            # Feature branch touches ONLY a Supabase migration and a workflow (NOT Solidity/Android!)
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
            # Untouched Solidity & Android files must NOT bloat the PR bundle!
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

    def test_scan_cli_fail_on_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            _write(repo, ".github/workflows/ci.yml", "name: ci\non: push\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ok\n")
            # Only SEQ-CI-004 (P2) exists -> --fail-on P0 passes (0), --fail-on P2 fails (1)
            rc_p0, _, _ = self._run_cli(["scan", str(repo), "--fail-on", "P0"])
            rc_p2, _, _ = self._run_cli(["scan", str(repo), "--fail-on", "P2"])
            self.assertEqual(rc_p0, 0)
            self.assertEqual(rc_p2, 1)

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


if __name__ == "__main__":
    unittest.main()
