#!/usr/bin/env python3
"""Comprehensive tests for fingerprint-based legacy baselines and zero-dependency HTML security dashboard."""
from __future__ import annotations

import contextlib
import hashlib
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
sys.path.insert(0, str(ROOT / "scripts"))

import sequrity_cli as cli  # noqa: E402


def _write(base: Path, rel: str, content: str) -> Path:
    p = base / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content, encoding="utf-8")
    return p


def _run_cli(argv: list[str]) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            rc = cli.main(argv)
        except SystemExit as exc:
            rc = int(exc.code) if isinstance(exc.code, int) else 1
    return rc, out.getvalue(), err.getvalue()


def _git_env() -> dict[str, str]:
    return {
        **os.environ,
        "GIT_AUTHOR_NAME": "Sequrity Test",
        "GIT_AUTHOR_EMAIL": "test@sequrity.local",
        "GIT_COMMITTER_NAME": "Sequrity Test",
        "GIT_COMMITTER_EMAIL": "test@sequrity.local",
    }


def _git(repo: Path, *args: str) -> None:
    subprocess.run(
        ["git", "-C", str(repo), *args],
        check=True,
        capture_output=True,
        text=True,
        env=_git_env(),
    )


class TestLegacyBaselineAdoption(unittest.TestCase):
    def test_deterministic_fingerprint_and_line_shift_immunity(self) -> None:
        sample_finding = {
            "rule_id": "SEQ-PY-002",
            "file": "src/loader.py",
            "line": 4,
            "severity": "P0",
            "snippet": "   pickle.loads(  raw_bytes  )   ",
        }
        expected = hashlib.sha256(b"SEQ-PY-002|src/loader.py|pickle.loads( raw_bytes )").hexdigest()[:16]
        self.assertEqual(cli.compute_finding_fingerprint(sample_finding), expected)
        # Whitespace variations produce the exact same fingerprint
        shifted = {**sample_finding, "line": 42, "snippet": "pickle.loads(\traw_bytes\t)"}
        self.assertEqual(cli.compute_finding_fingerprint(shifted), expected)

        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            baseline_file = repo / ".sequrity-baseline.json"
            _write(repo, "app.py", "import pickle\npickle.loads(raw)\n")

            rc_save, out_save, err_save = _run_cli([
                "scan", str(repo), "--save-baseline", str(baseline_file), "--format", "json",
            ])
            self.assertEqual(rc_save, 0, err_save)
            self.assertTrue(baseline_file.is_file())
            self.assertIn("saved baseline (1 entries)", err_save)
            doc = json.loads(baseline_file.read_text(encoding="utf-8"))
            self.assertEqual(doc["schema_version"], 1)
            self.assertEqual(doc["tool"], "sequrity")
            self.assertEqual(len(doc["entries"]), 1)

            # Shift line numbers down by inserting 15 lines above the legacy finding
            filler = "\n".join(f"# comment line {i}" for i in range(15)) + "\n"
            _write(repo, "app.py", filler + "import pickle\npickle.loads(raw)\n")

            rc_scan, out_scan, err_scan = _run_cli([
                "scan", str(repo), "--baseline", str(baseline_file), "--fail-on", "P0", "--format", "json",
            ])
            self.assertEqual(rc_scan, 0, out_scan + err_scan)
            data = json.loads(out_scan)
            self.assertEqual(data["outcome"], "pass")
            self.assertEqual(data["baseline"]["new_count"], 0)
            self.assertEqual(data["baseline"]["baselined_count"], 1)
            self.assertEqual(data["baseline"]["resolved_count"], 0)
            self.assertEqual(data["baselined_findings"][0]["line"], 17)
            self.assertEqual(data["baselined_findings"][0]["baseline_state"], "unchanged")

    def test_baseline_sorting_redaction_and_symlink_refusal(self) -> None:
        raw_aws = "AKIA" + "0123456789ABCDEF"
        raw_ghp = "ghp_" + "aB3d" * 9
        raw_stripe = "sk_live_" + "0123456789abcdefABCDEF12"
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = root / "repo"
            repo.mkdir()
            _write(repo, "z_file.py", f'AWS = "{raw_aws}"\npickle.loads(raw)\n')
            _write(repo, "a_file.py", f'GHP = "{raw_ghp}"\nSTRIPE = "{raw_stripe}"\n')

            baseline_file = repo / ".sequrity-baseline.json"
            rc, _, err = _run_cli(["scan", str(repo), "--save-baseline", str(baseline_file), "--format", "text"])
            self.assertEqual(rc, 0, err)
            raw_json = baseline_file.read_text(encoding="utf-8")

            # Zero raw secrets ever written to baseline JSON
            self.assertNotIn(raw_aws, raw_json)
            self.assertNotIn(raw_ghp, raw_json)
            self.assertNotIn(raw_stripe, raw_json)

            doc = json.loads(raw_json)
            entries = doc["entries"]
            self.assertGreaterEqual(len(entries), 4)
            sort_keys = [(e["file"], e["rule_id"], e["fingerprint"]) for e in entries]
            self.assertEqual(sort_keys, sorted(sort_keys))

            # Symlink target must be refused on --save-baseline
            outside = root / "outside.txt"
            outside.write_text("precious\n", encoding="utf-8")
            sym_out = repo / "sym-save.json"
            os.symlink(outside, sym_out)
            rc_sym, _, err_sym = _run_cli(["scan", str(repo), "--save-baseline", str(sym_out)])
            self.assertEqual(rc_sym, 3)
            self.assertIn("symlink", err_sym.lower())
            self.assertEqual(outside.read_text(encoding="utf-8"), "precious\n")

            # Escaping symlink must be refused on --baseline read
            outside_base = root / "ext-baseline.json"
            outside_base.write_text(raw_json, encoding="utf-8")
            sym_in = repo / "sym-read.json"
            os.symlink(outside_base, sym_in)
            rc_read_sym, _, err_read_sym = _run_cli(["scan", str(repo), "--baseline", str(sym_in)])
            self.assertEqual(rc_read_sym, 3)
            self.assertIn("symlink", err_read_sym.lower())

            # Invalid baseline JSON exits 3
            bad_json = repo / "corrupt.json"
            bad_json.write_text('{"schema_version": 99, "entries": []}', encoding="utf-8")
            rc_bad, _, err_bad = _run_cli(["scan", str(repo), "--baseline", str(bad_json)])
            self.assertEqual(rc_bad, 3)
            self.assertIn("schema_version", err_bad)

    def test_gate_partitioning_resolved_tracking_and_all_four_formats(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            baseline_file = repo / ".sequrity-baseline.json"
            _write(repo, "a.py", "pickle.loads(raw_a)\n")
            _write(repo, "b.py", "pickle.loads(raw_b)\n")

            rc0, _, err0 = _run_cli(["scan", str(repo), "--save-baseline", str(baseline_file)])
            self.assertEqual(rc0, 0, err0)

            # Fix a.py, keep b.py unchanged, introduce a NEW P1 finding in c.py
            _write(repo, "a.py", "print('fixed')\n")
            _write(repo, "c.py", "import requests\nrequests.get(url, verify=False)\n")

            # Scoped scan on a.py only: a.py resolved (1), b.py NOT falsely resolved, 0 new -> PASS
            rc_scoped, out_scoped, err_scoped = _run_cli([
                "scan", str(repo), "--files", "a.py", "--baseline", str(baseline_file),
                "--fail-on", "P1", "--format", "json",
            ])
            self.assertEqual(rc_scoped, 0, out_scoped + err_scoped)
            d_scoped = json.loads(out_scoped)
            self.assertEqual(d_scoped["resolved_count"], 1)
            self.assertEqual(d_scoped["baseline"]["baselined_count"], 0)
            self.assertEqual(d_scoped["baseline"]["new_count"], 0)

            # Full scan with --fail-on P0: b.py is baselined P0 (doesn't block!), c.py is new P1 (below P0) -> PASS
            rc_p0, out_p0, _ = _run_cli([
                "scan", str(repo), "--baseline", str(baseline_file), "--fail-on", "P0", "--format", "json",
            ])
            self.assertEqual(rc_p0, 0, out_p0)
            d_full = json.loads(out_p0)
            self.assertEqual(d_full["baseline"]["new_count"], 1)
            self.assertEqual(d_full["baseline"]["baselined_count"], 1)
            self.assertEqual(d_full["baseline"]["resolved_count"], 1)

            # Full scan with --fail-on P1: new P1 in c.py BLOCKS merge (exit 1)!
            rc_txt, out_txt, _ = _run_cli([
                "scan", str(repo), "--baseline", str(baseline_file), "--fail-on", "P1", "--format", "text",
            ])
            self.assertEqual(rc_txt, 1, out_txt)
            self.assertIn("new=1, baselined=1, resolved=1", out_txt)
            self.assertIn("[NEW] [P1] c.py:", out_txt)
            self.assertIn("[BASELINED] [P0] b.py:", out_txt)
            self.assertIn("outcome=BLOCK_MERGE", out_txt)

            # Markdown format shows new/baselined/resolved + Status column
            rc_md, out_md, _ = _run_cli([
                "scan", str(repo), "--baseline", str(baseline_file), "--fail-on", "P1", "--format", "markdown",
            ])
            self.assertEqual(rc_md, 1)
            self.assertIn("**1** new, **1** baselined, **1** resolved", out_md)
            self.assertIn("| **NEW** |", out_md)
            self.assertIn("| baselined |", out_md)

            # SARIF 2.1.0 sets baselineState="new" vs "unchanged" and partialFingerprints
            rc_sarif, out_sarif, _ = _run_cli([
                "scan", str(repo), "--baseline", str(baseline_file), "--fail-on", "P1", "--format", "sarif",
            ])
            self.assertEqual(rc_sarif, 1)
            sarif = json.loads(out_sarif)
            self.assertEqual(sarif["version"], "2.1.0")
            results = sarif["runs"][0]["results"]
            by_file = {r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]: r for r in results}
            self.assertEqual(by_file["c.py"]["baselineState"], "new")
            self.assertEqual(by_file["b.py"]["baselineState"], "unchanged")
            self.assertIn("sequrity/v1", by_file["c.py"]["partialFingerprints"])
            self.assertEqual(sarif["runs"][0]["properties"]["baseline"]["resolved_count"], 1)

    def test_pr_mode_blocks_baseline_tampering_on_modified_and_head_only(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            _git(repo, "init", "-b", "main")
            _write(repo, "legacy.py", "pickle.loads(legacy_data)\n")
            _write(repo, "api.py", "print('clean')\n")
            baseline_file = repo / ".sequrity-baseline.json"
            rc_save, _, err_save = _run_cli(["scan", str(repo), "--save-baseline", str(baseline_file)])
            self.assertEqual(rc_save, 0, err_save)
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "base with legacy baseline")

            # Branch 1: Attacker adds new P0 in api.py AND tampers with .sequrity-baseline.json on PR head
            _git(repo, "checkout", "-b", "feat/tamper-existing")
            _write(repo, "api.py", "pickle.loads(attacker_payload)\n")
            # Re-save baseline on PR head to try to hide the newly introduced P0!
            rc_tamper_save, _, _ = _run_cli(["scan", str(repo), "--save-baseline", str(baseline_file)])
            self.assertEqual(rc_tamper_save, 0)
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "tamper baseline on PR head")

            rc_pr, out_pr, err_pr = _run_cli([
                "scan", str(repo), "--changed-only", "--base", "main",
                "--baseline", ".sequrity-baseline.json", "--fail-on", "P1", "--format", "json",
            ])
            self.assertEqual(rc_pr, 1, out_pr + err_pr)
            self.assertIn("modified on PR head", err_pr)
            pr_data = json.loads(out_pr)
            self.assertEqual(pr_data["baseline"]["source"], "git:main")
            self.assertEqual(pr_data["baseline"]["new_count"], 1)
            self.assertEqual(pr_data["new_findings"][0]["file"], "api.py")

            # Staged mode also enforces HEAD copy against staged baseline tampering
            _git(repo, "checkout", "main")
            _write(repo, "api.py", "pickle.loads(staged_payload)\n")
            _run_cli(["scan", str(repo), "--save-baseline", str(baseline_file)])
            _git(repo, "add", "api.py", ".sequrity-baseline.json")
            rc_stg, out_stg, err_stg = _run_cli([
                "scan", str(repo), "--staged",
                "--baseline", ".sequrity-baseline.json", "--fail-on", "P1", "--format", "json",
            ])
            self.assertEqual(rc_stg, 1, out_stg + err_stg)
            self.assertIn("modified on PR head", err_stg)
            self.assertEqual(json.loads(out_stg)["baseline"]["source"], "git:HEAD")

        # Branch 2: Baseline exists ONLY on PR head (not on base ref) -> ignored, new vuln blocks!
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            _git(repo, "init", "-b", "main")
            _write(repo, "api.py", "print('clean')\n")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "clean main without baseline")

            _git(repo, "checkout", "-b", "feat/head-only-baseline")
            _write(repo, "api.py", "pickle.loads(untrusted)\n")
            baseline_file = repo / ".sequrity-baseline.json"
            _run_cli(["scan", str(repo), "--save-baseline", str(baseline_file)])
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "add vuln + head-only baseline")

            rc_ho, out_ho, err_ho = _run_cli([
                "scan", str(repo), "--changed-only", "--base", "main",
                "--baseline", ".sequrity-baseline.json", "--fail-on", "P1", "--format", "json",
            ])
            self.assertEqual(rc_ho, 1, out_ho + err_ho)
            self.assertIn("exists only on PR head", err_ho)
            ho_data = json.loads(out_ho)
            self.assertEqual(ho_data["baseline"]["source"], "ignored:pr-head-only")
            self.assertEqual(ho_data["baseline"]["new_count"], 1)


class TestHtmlSecurityDashboardAndBadges(unittest.TestCase):
    def test_html_report_complete_offline_and_zero_secret_leaks(self) -> None:
        raw_aws = "AKIA" + "9876543210FEDCBA"
        raw_stripe = "sk_live_" + "abcdef0123456789ABCDEF01"
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            _write(
                repo,
                "package.json",
                json.dumps({
                    "name": "demo-app",
                    "dependencies": {
                        "express": "^4.19.0",
                        "xml2js": "^0.6.2",
                        "jsonwebtoken": "^9.0.2",
                    },
                }),
            )
            _write(
                repo,
                "server.js",
                "const express = require('express');\n"
                "const app = express();\n"
                "app.set('trust proxy', true);\n"
                f"const aws = '{raw_aws}';\n",
            )
            _write(repo, "payments.py", f'STRIPE = "{raw_stripe}"\npickle.loads(raw)\n')
            _write(repo, "nginx.conf", "location /static { alias /var/www/static/; }\n")
            _write(repo, "Dockerfile", 'FROM node:22-alpine\nUSER node\nCMD ["node", "server.js"]\n')

            # Save baseline first, then add one new finding so dashboard renders BOTH new & baselined
            base_file = repo / ".sequrity-baseline.json"
            _run_cli(["scan", str(repo), "--save-baseline", str(base_file)])
            _write(repo, "new_client.py", "import requests\nrequests.get(url, verify=False)\n")

            out_html = repo / "security-report.html"
            rc, _, err = _run_cli([
                "report", str(repo), "--baseline", str(base_file), "-o", str(out_html),
            ])
            self.assertEqual(rc, 0, err)
            self.assertTrue(out_html.is_file())
            doc = out_html.read_text(encoding="utf-8")

            # Valid offline HTML5 with dark/light mode, strict CSP, and ZERO external URLs
            self.assertTrue(doc.startswith("<!DOCTYPE html>"))
            self.assertIn("prefers-color-scheme: dark", doc)
            self.assertIn("Content-Security-Policy", doc)
            self.assertNotIn("http://", doc)
            self.assertNotIn("https://", doc)

            # All required dashboard sections present
            self.assertIn("P0 Critical", doc)
            self.assertIn("P1 High", doc)
            self.assertIn("P2 Medium", doc)
            self.assertIn("Baseline Delta", doc)
            self.assertIn("Doctor Health", doc)
            self.assertIn("Context Savings", doc)
            self.assertIn('data-filter-sev="P0"', doc)
            self.assertIn('data-filter-state="new"', doc)
            self.assertIn("SEQ-SEC-001", doc)
            self.assertIn("SEQ-TLS-001", doc)
            self.assertIn("CWE-798", doc)
            self.assertIn("Doctor Health Checks", doc)
            self.assertIn("Matched Framework &amp; Server Security Defaults", doc)
            self.assertIn("Express", doc)
            self.assertIn("Untrusted-Input Parsers", doc)
            self.assertIn("xml2js", doc)
            self.assertIn("jsonwebtoken", doc)
            self.assertIn("Routed Security Modules", doc)
            self.assertIn("Verified As Of: 2026-11", doc)
            self.assertIn("Copy-Paste Hardening Prompt", doc)
            self.assertIn('id="copy-prompt-btn"', doc)

            # Zero raw secret leakage anywhere in HTML or JSON report
            self.assertNotIn(raw_aws, doc)
            self.assertNotIn(raw_stripe, doc)

            rc_j, out_j, _ = _run_cli(["report", str(repo), "--format", "json"])
            self.assertEqual(rc_j, 0)
            self.assertNotIn(raw_aws, out_j)
            self.assertNotIn(raw_stripe, out_j)

            # Generated HTML inside the repo must NOT cause any false scan findings on itself
            rescan = cli.run_static_scan(repo, only_files=["security-report.html"])
            self.assertEqual(rescan["total_findings"], 0, rescan["findings"])

    def test_html_report_strict_xss_escaping_adversarial(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            # Malicious repo directory name, malicious filename, malicious snippet, and malicious --title
            evil_repo = Path(td) / 'repo"><svg onload=alert(1)>'
            evil_repo.mkdir()
            evil_fname = "evil/<script>alert(1)</script>.py"
            evil_snippet = 'pickle.loads(x)  # </script><script>alert("xss")</script><img src=x onerror=alert(2)>'
            _write(evil_repo, evil_fname, evil_snippet + "\n")
            _write(
                evil_repo,
                "package.json",
                json.dumps({"dependencies": {"jsonwebtoken": "9.0.0<script>alert(4)</script>"}}),
            )

            rc, html_out, err = _run_cli([
                "report", str(evil_repo),
                "--title", "</title><script>alert(3)</script>",
            ])
            self.assertEqual(rc, 0, err)

            # Exactly ONE <script> and ONE </script> tag in the entire document (our static UI script)
            self.assertEqual(len(re.findall(r"<script\b", html_out, re.I)), 1)
            self.assertEqual(len(re.findall(r"</script>", html_out, re.I)), 1)

            # Zero unescaped injection payloads
            self.assertNotIn("<script>alert(1)</script>", html_out)
            self.assertNotIn('<script>alert("xss")</script>', html_out)
            self.assertNotIn("<script>alert(3)</script>", html_out)
            self.assertNotIn("<script>alert(4)</script>", html_out)
            self.assertNotIn("<img src=x", html_out)
            self.assertNotIn("<svg onload=", html_out)
            self.assertNotIn("</title><script>", html_out)

            # Escaped forms ARE present, confirming inputs were rendered safely
            self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;.py", html_out)
            self.assertIn("&lt;/script&gt;&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;", html_out)
            self.assertIn("&lt;/title&gt;&lt;script&gt;alert(3)&lt;/script&gt;", html_out)
            self.assertIn("9.0.0&lt;script&gt;alert(4)&lt;/script&gt;", html_out)
            self.assertIn("&lt;svg onload=alert(1)&gt;", html_out)

    def test_badge_json_format_states_and_baseline_awareness(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            _write(repo, "clean.py", "print('ok')\n")

            # Clean repo -> brightgreen
            rc0, out0, err0 = _run_cli(["report", str(repo), "--format", "badge-json"])
            self.assertEqual(rc0, 0, err0)
            b0 = json.loads(out0)
            self.assertEqual(b0["schemaVersion"], 1)
            self.assertEqual(b0["label"], "sequrity")
            self.assertEqual(b0["color"], "brightgreen")
            self.assertIn("0", b0["message"])

            # P2 only -> yellow (e.g., workflow missing permissions -> SEQ-CI-004 P2)
            _write(
                repo,
                ".github/workflows/ci.yml",
                "name: ci\non: push\njobs:\n  b:\n    runs-on: ubuntu-latest\n"
                "    steps:\n      - uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11\n",
            )
            rc_p2, out_p2, _ = _run_cli(["report", str(repo), "--format", "badge-json"])
            self.assertEqual(rc_p2, 0)
            b_p2 = json.loads(out_p2)
            self.assertEqual(b_p2["color"], "yellow")
            self.assertIn("P2", b_p2["message"])

            # P1 -> orange
            _write(repo, "net.py", "requests.get(url, verify=False)\n")
            rc_p1, out_p1, _ = _run_cli(["report", str(repo), "--format", "badge-json"])
            self.assertEqual(rc_p1, 0)
            b_p1 = json.loads(out_p1)
            self.assertEqual(b_p1["color"], "orange")
            self.assertIn("P1", b_p1["message"])

            # P0 -> red
            _write(repo, "bad.py", "pickle.loads(raw)\n")
            rc_p0, out_p0, _ = _run_cli(["report", str(repo), "--format", "badge-json"])
            self.assertEqual(rc_p0, 0)
            b_p0 = json.loads(out_p0)
            self.assertEqual(b_p0["color"], "red")
            self.assertIn("P0", b_p0["message"])

            # Baseline all existing findings -> brightgreen with "0 new" & "baselined"
            base = repo / ".sequrity-baseline.json"
            _run_cli(["scan", str(repo), "--save-baseline", str(base)])
            rc_bl, out_bl, _ = _run_cli([
                "report", str(repo), "--baseline", str(base), "--format", "badge-json",
            ])
            self.assertEqual(rc_bl, 0)
            b_bl = json.loads(out_bl)
            self.assertEqual(b_bl["color"], "brightgreen")
            self.assertIn("0 new", b_bl["message"])
            self.assertIn("baselined", b_bl["message"])

    def test_harden_with_report_flag_dry_run_custom_path_and_symlink_refusal(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = root / "app"
            repo.mkdir()
            _write(repo, "app.py", "pickle.loads(raw)\n")

            # Dry-run with --report writes nothing
            rc_dry, out_dry, err_dry = _run_cli(["harden", str(repo), "--report", "--dry-run", "--json"])
            self.assertEqual(rc_dry, 0, err_dry)
            d_dry = json.loads(out_dry)
            self.assertEqual(d_dry["report_path"], "security-report.html")
            self.assertFalse((repo / "security-report.html").exists())

            # Default --report writes <repo>/security-report.html
            rc_def, out_def, err_def = _run_cli(["harden", str(repo), "--report", "--json"])
            self.assertEqual(rc_def, 0, err_def)
            d_def = json.loads(out_def)
            self.assertEqual(d_def["report_path"], "security-report.html")
            rep_file = repo / "security-report.html"
            self.assertTrue(rep_file.is_file())
            self.assertIn("SEQ-PY-002", rep_file.read_text(encoding="utf-8"))

            # Explicit path --report <custom>
            custom_html = root / "dash.html"
            rc_cus, out_cus, err_cus = _run_cli(["harden", str(repo), "--report", str(custom_html)])
            self.assertEqual(rc_cus, 0, err_cus)
            self.assertIn("HTML report written:", out_cus)
            self.assertTrue(custom_html.is_file())

            # Symlink target refused safely
            outside = root / "do_not_overwrite.html"
            outside.write_text("safe", encoding="utf-8")
            sym = repo / "sym-report.html"
            os.symlink(outside, sym)
            rc_sym, _, err_sym = _run_cli(["harden", str(repo), "--report", str(sym)])
            self.assertEqual(rc_sym, 3)
            self.assertIn("symlink", err_sym.lower())
            self.assertEqual(outside.read_text(encoding="utf-8"), "safe")

            # Symlinked parent directory escape inside repo also refused safely
            ext_dir = root / "ext_dir"
            ext_dir.mkdir()
            os.symlink(ext_dir, repo / "linked_dir")
            rc_dir_sym, _, err_dir_sym = _run_cli([
                "harden", str(repo), "--report", str(repo / "linked_dir" / "sub" / "escape.html"),
            ])
            self.assertEqual(rc_dir_sym, 3)
            self.assertIn("symlink", err_dir_sym.lower())
            self.assertFalse((ext_dir / "sub").exists())

    def test_phase_b_multiplicity_secret_redaction_pr_report_and_sha256_csp(self) -> None:
        # 1. Baseline multiplicity: adding a 2nd identical finding in same file must be flagged NEW
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            base_file = repo / ".sequrity-baseline.json"
            _write(
                repo,
                "k8s.yaml",
                "spec:\n  containers:\n    - name: a\n      securityContext:\n        privileged: true\n",
            )
            rc_s, _, err_s = _run_cli(["scan", str(repo), "--save-baseline", str(base_file)])
            self.assertEqual(rc_s, 0, err_s)

            # Add 2nd identical privileged: true container in the same file
            _write(
                repo,
                "k8s.yaml",
                "spec:\n  containers:\n    - name: a\n      securityContext:\n        privileged: true\n"
                "    - name: b\n      securityContext:\n        privileged: true\n",
            )
            rc_dup, out_dup, err_dup = _run_cli([
                "scan", str(repo), "--baseline", str(base_file), "--fail-on", "P1", "--format", "json",
            ])
            self.assertEqual(rc_dup, 1, out_dup + err_dup)
            d_dup = json.loads(out_dup)
            self.assertEqual(d_dup["baseline"]["new_count"], 1)
            self.assertEqual(d_dup["baseline"]["baselined_count"], 1)

        # 2. Truncated secret in non-redacted rule snippet + URL token in package.json redacted everywhere + SHA-256 CSP
        long_ant_key = "sk-ant-api03-" + ("A" * 85)
        gh_url_tok = "ghp_" + "Z9y8X7w6" * 4
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            _write(
                repo,
                "runner.py",
                f'import subprocess\nsubprocess.run("curl -H \'x-api-key: {long_ant_key}\'", shell=True)\n',
            )
            _write(
                repo,
                "package.json",
                json.dumps({"dependencies": {"jsonwebtoken": f"git+https://{gh_url_tok}@github.com/org/private.git"}}),
            )
            base_file = repo / ".sequrity-baseline.json"
            _run_cli(["scan", str(repo), "--save-baseline", str(base_file)])
            base_raw = base_file.read_text(encoding="utf-8")
            self.assertNotIn("A" * 20, base_raw)

            rc_r, html_doc, err_r = _run_cli(["report", str(repo)])
            self.assertEqual(rc_r, 0, err_r)
            self.assertNotIn("A" * 20, html_doc)
            self.assertNotIn(gh_url_tok, html_doc)
            # Strict SHA-256 CSP (no script-src 'unsafe-inline') + base-uri/form-action none
            self.assertIn("script-src 'sha256-", html_doc)
            self.assertNotIn("script-src 'unsafe-inline'", html_doc)
            self.assertIn("base-uri 'none'", html_doc)
            self.assertIn("form-action 'none'", html_doc)

        # 3. PR-mode report & harden --pr --report block PR-head baseline & .sequrityignore tampering
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            _git(repo, "init", "-b", "main")
            _write(repo, "app.py", "print('clean')\n")
            _write(repo, ".sequrity-baseline.json", json.dumps({"schema_version": 1, "entries": []}))
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "clean base")

            _git(repo, "checkout", "-b", "feat/pr-report-tamper")
            _write(repo, "app.py", "import pickle\npickle.loads(evil)\n")
            _run_cli(["scan", str(repo), "--save-baseline", str(repo / ".sequrity-baseline.json")])
            _write(repo, ".sequrityignore", "app.py\n")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "tamper baseline and ignore on PR head")

            rc_pr_rep, out_pr_rep, err_pr_rep = _run_cli([
                "report", str(repo), "--changed-only", "--base", "main",
                "--baseline", ".sequrity-baseline.json", "--format", "json",
            ])
            self.assertEqual(rc_pr_rep, 0, err_pr_rep)
            rep_d = json.loads(out_pr_rep)
            self.assertEqual(rep_d["verdict"], "BLOCK_MERGE")
            self.assertEqual(rep_d["baseline"]["new_count"], 1)
            self.assertEqual(rep_d["doctor"]["static_findings"]["total"], 1)

            rc_hd_rep, _, err_hd_rep = _run_cli([
                "harden", str(repo), "--pr", "--base", "main", "--report", str(repo / "pr-rep.html"),
            ])
            self.assertEqual(rc_hd_rep, 0, err_hd_rep)
            pr_html = (repo / "pr-rep.html").read_text(encoding="utf-8")
            self.assertIn("SEQ-PY-002", pr_html)
            self.assertNotIn("0 static pre-scan leads", pr_html)


if __name__ == "__main__":
    unittest.main()
