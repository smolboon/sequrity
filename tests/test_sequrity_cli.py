#!/usr/bin/env python3
"""Zero-dependency stdlib unit tests for scripts/sequrity_cli.py."""
from __future__ import annotations

import contextlib
import io
import json
import os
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
        self.assertGreaterEqual(len(self.modules), 115)

    def test_all_parts_and_modules_have_balanced_fences(self) -> None:
        for pid, body in self.parts.items():
            self.assertTrue(_fences_balanced(body), f"Part {pid} has unbalanced code fences")
        for mid, body in self.modules.items():
            self.assertTrue(_fences_balanced(body), f"Module {mid} has unbalanced code fences")

    def test_tricky_sections_do_not_truncate_or_collide(self) -> None:
        # 2.7 contains fenced markdown templates with ### headers inside
        self.assertGreater(len(self.modules["2.7"].splitlines()), 100)
        self.assertIn("SECURITY.md", self.modules["2.7"])
        # 5.10, 6.10, 7.10 must be distinct from 5.1, 6.1, 7.1
        self.assertTrue(self.modules["5.10"].startswith("### 5.10 "))
        self.assertTrue(self.modules["6.10"].startswith("### 6.10 "))
        self.assertTrue(self.modules["7.10"].startswith("### 7.10 "))
        # Part 6 must be Part 6, not Part 0's "### 6 Copy-Pasteable..."
        self.assertTrue(self.parts["6"].startswith("## Part 6:"))
        self.assertGreater(len(self.parts["6"].splitlines()), 500)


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
            # Must auto-prepend shared GRC preambles when track frameworks are selected
            self.assertIn("### 9A.0 ", bundle)
            self.assertIn("### 9B.0 ", bundle)
            self.assertIn("### 9C.0 ", bundle)
            # Must achieve substantial context reduction vs full sequrity.md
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

    def test_self_contamination_binary_and_symlink_escape_safety(self) -> None:
        with tempfile.TemporaryDirectory() as td, tempfile.TemporaryDirectory() as outside:
            repo = Path(td)
            out_dir = Path(outside)
            # Benign target file with zero special stack signals
            _write(repo, "hello.txt", "hello world\n")
            # Drop sequrity artifacts inside repo — must be skipped!
            _write(repo, "sequrity.md", "pragma solidity hipaa stripe openai BrowserWindow\n")
            _write(repo, "sequrity-lite.md", "pragma solidity hipaa stripe openai\n")
            _write(repo, "sequrity_cli.py", "pragma solidity hipaa stripe openai\n")
            _write(repo, "custom-sequrity-bundle.md", "pragma solidity hipaa stripe openai\n")
            # Binary file containing NUL bytes — must be skipped cleanly
            (repo / "blob.bin").write_bytes(b"\x00\x01\x02pragma solidity hipaa")
            # Symlink escaping repo root — must NOT be scanned
            secret_outside = _write(out_dir, "escape.sol", "pragma solidity ^0.8.24; // hipaa stripe\n")
            os.symlink(secret_outside, repo / "escaped_link.sol")

            profile = cli.scan_repo(repo, org_tier="startup")
            self.assertEqual(profile["files_scanned"], 1)
            self.assertEqual(profile["signals"], {})
            self.assertNotIn("8.3", profile["all_modules"])
            self.assertNotIn("9B.9", profile["compliance_candidates"])


class TestCLICommands(unittest.TestCase):
    def _run_cli(self, argv: list[str]) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                rc = cli.main(argv)
            except SystemExit as exc:
                rc = int(exc.code) if isinstance(exc.code, int) else 1
        return rc, out.getvalue(), err.getvalue()

    def test_slice_supports_modules_parts_and_trailing_playbook_flag(self) -> None:
        rc, out, _ = self._run_cli(["slice", "2.7", "5.10", "6", "9B.1", "--playbook", str(PLAYBOOK)])
        self.assertEqual(rc, 0)
        self.assertIn("### 2.7 ", out)
        self.assertIn("### 5.10 ", out)
        self.assertIn("## Part 6:", out)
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

    def test_bundle_pass1_and_out_file(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "app"
            _write(repo, "package.json", '{"dependencies": {"express": "4.21.0", "jsonwebtoken": "9.0.2"}}')
            out_file = Path(td) / "out" / "tailored-sequrity-bundle.md"
            rc, _, err = self._run_cli([
                "bundle", str(repo), "--pass-mode", "1", "--prompt", "B",
                "--out", str(out_file), "--playbook", str(PLAYBOOK),
            ])
            self.assertEqual(rc, 0)
            self.assertTrue(out_file.is_file())
            self.assertIn("Wrote tailored bundle", err)
            content = out_file.read_text(encoding="utf-8")
            self.assertIn("#### Prompt B", content)
            self.assertIn("repo_profile:", content)
            self.assertTrue(_fences_balanced(content))

    def test_diff_snapshot_and_surface_delta_detection(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            _write(repo, "package.json", '{"name": "demo"}')
            # First run: no baseline yet, save snapshot
            rc1, out1, _ = self._run_cli(["diff", str(repo), "--save"])
            self.assertEqual(rc1, 0)
            d1 = json.loads(out1)
            self.assertFalse(d1["baseline_exists"])
            self.assertTrue((repo / ".security-snapshots" / "manifest.json").is_file())

            # Second run with no changes: empty deltas
            rc2, out2, _ = self._run_cli(["diff", str(repo)])
            self.assertEqual(rc2, 0)
            d2 = json.loads(out2)
            self.assertTrue(d2["baseline_exists"])
            self.assertEqual(d2["deltas"], {})

            # Add CI workflow + Dockerfile -> must detect workflows + modules 3.6 & 8.6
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
