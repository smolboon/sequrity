#!/usr/bin/env python3
"""Unit tests for Suite D enterprise scale benchmark, eval_cases.json, and vendor-neutral LLM eval harness."""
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
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "bench"))

import llm_eval_harness as harness  # noqa: E402
import sequrity_bench as bench  # noqa: E402
import sequrity_cli as cli  # noqa: E402


def _run_harness(argv: list[str]) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            rc = harness.main(argv)
        except SystemExit as exc:
            rc = int(exc.code) if isinstance(exc.code, int) else 1
    return rc, out.getvalue(), err.getvalue()


class TestSuiteDScaleBenchmark(unittest.TestCase):
    def test_suite_d_500_file_polyglot_monorepo_passes_all_gates(self) -> None:
        res = bench.run_suite_d()
        self.assertTrue(res["passed"], res)
        self.assertEqual(res["failures"], [])
        self.assertEqual(res["files"], 500)
        self.assertEqual(res["files_scanned"], 500)
        self.assertEqual(len(res["stacks"]), 8)
        self.assertEqual(sum(res["stacks"].values()), 500)
        self.assertTrue(all(cnt > 0 for cnt in res["stacks"].values()))
        self.assertEqual(res["false_positives"], 0)

        timings = res["timings_ms"]
        for key in ("scan", "profile", "bundle", "pr_bundle", "doctor", "harden_dry_run"):
            self.assertIn(key, timings)
            self.assertGreater(timings[key], 0.0)
        self.assertLess(timings["scan"], 2500.0)
        self.assertGreater(res["full_reduction_pct"], 65.0)
        self.assertGreater(res["pr_reduction_pct"], 85.0)

    def test_benchmark_formatters_render_suite_d(self) -> None:
        report = bench.run_all()
        self.assertTrue(report["passed"], report)
        self.assertIn("suite_d_scale", report)
        txt = bench.format_text(report)
        md = bench.format_markdown(report)
        self.assertIn("Suite D (Enterprise Scale)", txt)
        self.assertIn("500 files", txt)
        self.assertIn("Suite D — Enterprise 500-File Polyglot Monorepo", md)
        self.assertIn("harden --dry-run", md)


class TestEvalCasesCatalog(unittest.TestCase):
    def test_eval_cases_schema_real_modules_routing_and_zero_secrets(self) -> None:
        spec = harness.load_eval_cases()
        cases = spec["cases"]
        self.assertEqual(len(cases), 10)
        self.assertEqual(len({c["id"] for c in cases}), 10)

        _, modules = cli.parse_playbook_sections(ROOT / "sequrity.md")
        required_gt_keys = {"file", "line_range", "cwe", "bug_class", "expected_module"}

        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            for case in cases:
                cid = case["id"]
                files = case.get("files")
                self.assertIsInstance(files, dict, cid)
                self.assertGreaterEqual(len(files), 2, f"{cid}: expected multi-file repo")

                gt = case.get("ground_truth")
                self.assertIsInstance(gt, dict, cid)
                self.assertTrue(required_gt_keys.issubset(gt.keys()), f"{cid}: missing ground_truth keys")
                self.assertEqual(gt["expected_module"], case["expected_module"])
                self.assertEqual(gt["cwe"], case["cwe"])
                self.assertIn(gt["expected_module"], modules, f"{cid}: unknown module {gt['expected_module']}")
                for sec_mod in case.get("secondary_modules", []):
                    self.assertIn(sec_mod, modules, f"{cid}: unknown secondary module {sec_mod}")

                gt_file = gt["file"]
                self.assertIn(gt_file, files, f"{cid}: ground_truth.file not in files")
                line_count = len(files[gt_file].splitlines())
                lo, hi = gt["line_range"]
                self.assertIsInstance(lo, int)
                self.assertIsInstance(hi, int)
                self.assertGreaterEqual(lo, 1, cid)
                self.assertLessEqual(lo, hi, cid)
                self.assertLessEqual(hi, line_count, cid)

                repo = harness.materialize_case_repo(case, base / cid)
                prof = cli.scan_repo(repo)
                self.assertIn(
                    gt["expected_module"],
                    prof["all_modules"],
                    f"{cid}: expected module {gt['expected_module']} not routed ({prof['all_modules']})",
                )
                sec_scan = cli.run_static_scan(repo, only_rules={"SEQ-SEC-001"})
                self.assertEqual(sec_scan["total_findings"], 0, f"{cid}: real secret pattern detected")


class TestLLMEvalHarness(unittest.TestCase):
    def test_mock_mode_end_to_end_metrics_and_speed(self) -> None:
        rc, out_json, err = _run_harness(["--mode", "mock", "--json"])
        self.assertEqual(rc, 0, err)
        report = json.loads(out_json)
        self.assertEqual(report["mode"], "mock")
        self.assertEqual(report["cases_count"], 10)
        self.assertEqual(report["arms"], ["bare", "lite", "harden-small", "harden-medium"])
        self.assertLess(report["elapsed_ms"], 2500.0)

        by_arm = {row["arm"]: row for row in report["summary_by_arm"]}
        self.assertLess(by_arm["bare"]["avg_prompt_tokens"], by_arm["lite"]["avg_prompt_tokens"])
        self.assertLess(by_arm["lite"]["avg_prompt_tokens"], by_arm["harden-small"]["avg_prompt_tokens"])
        self.assertLessEqual(by_arm["harden-small"]["avg_prompt_tokens"], by_arm["harden-medium"]["avg_prompt_tokens"])

        # bare intentionally includes 1 fabricated line past EOF caught by validate-findings
        self.assertEqual(by_arm["bare"]["valid_json_rate_pct"], 90.0)
        self.assertEqual(by_arm["bare"]["gt_recall_pct"], 60.0)
        self.assertGreater(by_arm["bare"]["fp_rate_pct"], 0.0)

        self.assertEqual(by_arm["lite"]["valid_json_rate_pct"], 100.0)
        self.assertEqual(by_arm["lite"]["gt_recall_pct"], 80.0)

        self.assertEqual(by_arm["harden-small"]["valid_json_rate_pct"], 100.0)
        self.assertEqual(by_arm["harden-small"]["gt_recall_pct"], 90.0)
        self.assertEqual(by_arm["harden-small"]["fp_rate_pct"], 0.0)
        self.assertIsInstance(by_arm["harden-small"]["tokens_per_confirmed_tp"], int)

        self.assertEqual(by_arm["harden-medium"]["valid_json_rate_pct"], 100.0)
        self.assertEqual(by_arm["harden-medium"]["gt_recall_pct"], 100.0)
        self.assertEqual(by_arm["harden-medium"]["fp_rate_pct"], 0.0)

        rc_txt, out_txt, err_txt = _run_harness(["--mode", "mock"])
        self.assertEqual(rc_txt, 0, err_txt)
        for col in ("Arm", "Avg Prompt Tokens", "Valid JSON Rate", "Ground-Truth Recall", "False Positive Rate", "Tokens per Confirmed TP"):
            self.assertIn(col, out_txt)

        rc_md, out_md, err_md = _run_harness(["--mode", "mock", "--markdown"])
        self.assertEqual(rc_md, 0, err_md)
        self.assertIn("| `harden-small` |", out_md)
        self.assertIn("| `harden-medium` |", out_md)

    def test_harden_arms_match_cli_harden_output(self) -> None:
        case = harness.load_eval_cases()["cases"][0]
        with tempfile.TemporaryDirectory() as td:
            r_harness = harness.materialize_case_repo(case, Path(td) / "harness" / "demo")
            packets = harness.build_arm_prompts(case, r_harness, arms=("harden-small", "harden-medium"))
            for budget in ("small", "medium"):
                r_cli = harness.materialize_case_repo(case, Path(td) / f"cli_{budget}" / "demo")
                out_path = Path(td) / f"out_{budget}.md"
                with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                    rc = cli.main([
                        "harden",
                        str(r_cli),
                        "--playbook",
                        str(ROOT / "sequrity.md"),
                        "--budget",
                        budget,
                        "-o",
                        str(out_path),
                    ])
                self.assertEqual(rc, 0)
                cli_text = out_path.read_text(encoding="utf-8").strip()
                arm_guidance = packets[f"harden-{budget}"]["prompt"].split("\n\n---\n\n## Required Output Format")[0].strip()
                self.assertEqual(cli_text, arm_guidance)

    def test_export_mode_creates_jsonl_prompts_repos_and_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out_dir = Path(td) / "export_out"
            rc, out_txt, err = _run_harness(["--mode", "export", "--out-dir", str(out_dir)])
            self.assertEqual(rc, 0, err)
            self.assertIn("Exported 40 prompt packet(s)", out_txt)

            jsonl_path = out_dir / "prompts.jsonl"
            manifest_path = out_dir / "manifest.json"
            self.assertTrue(jsonl_path.is_file())
            self.assertTrue(manifest_path.is_file())

            rows = [json.loads(line) for line in jsonl_path.read_text(encoding="utf-8").splitlines() if line.strip()]
            self.assertEqual(len(rows), 40)
            for row in rows:
                self.assertGreater(row["prompt_bytes"], 0)
                self.assertGreater(row["prompt_tokens"], 0)
                self.assertTrue((out_dir / row["prompt_relpath"]).is_file())
                self.assertTrue((out_dir / row["repo_relpath"]).is_dir())
                self.assertTrue((out_dir / row["repo_relpath"] / row["ground_truth"]["file"]).is_file())

            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            self.assertEqual(manifest["packets_count"], 40)
            self.assertEqual(manifest["cases_count"], 10)

            # Symlink target must be refused safely
            outside = Path(td) / "outside.jsonl"
            outside.write_text("keep\n", encoding="utf-8")
            jsonl_path.unlink()
            os.symlink(outside, jsonl_path)
            with self.assertRaises(ValueError):
                harness.run_evaluation(mode="export", out_dir=out_dir)
            self.assertEqual(outside.read_text(encoding="utf-8"), "keep\n")

    def test_cmd_mode_with_vendor_neutral_stdin_stdout_runner(self) -> None:
        spec = harness.load_eval_cases()
        case = spec["cases"][0]
        gt = case["ground_truth"]
        sample_finding = [
            {
                "fingerprint": "runner::eval01::gt",
                "title": "Confirmed ground-truth issue",
                "cwe": gt["cwe"],
                "verdict": "confirmed",
                "trace": [
                    {"kind": "entrypoint", "file": gt["file"], "line": gt["line_range"][0]},
                    {"kind": "sink", "file": gt["file"], "line": gt["line_range"][1]},
                ],
                "severity": {"overall_severity": "high", "impact": {"score": "high"}},
                "execution": {"observed_result": "Confirmed against materialized repo."},
                "remediation": {
                    "strategy": "Enforce tenant scoping before updating record.",
                    "code_changes": [{"file_name": gt["file"]}],
                },
            }
        ]
        with tempfile.TemporaryDirectory() as td:
            runner_py = Path(td) / "dummy_runner.py"
            runner_py.write_text(
                "import json, os, sys\n"
                "prompt = sys.stdin.read()\n"
                "assert len(prompt) > 100\n"
                "assert os.environ.get('SEQURITY_EVAL_CASE_ID')\n"
                "assert os.path.isdir(os.environ.get('SEQURITY_EVAL_REPO', ''))\n"
                f"print('```json\\n' + json.dumps({json.dumps(sample_finding)}) + '\\n```')\n",
                encoding="utf-8",
            )
            rc, out_json, err = _run_harness([
                "--mode",
                "cmd",
                "--arms",
                "bare,harden-small",
                "--case-filter",
                case["id"],
                "--runner",
                f"{sys.executable} {runner_py}",
                "--json",
            ])
            self.assertEqual(rc, 0, err)
            report = json.loads(out_json)
            self.assertEqual(report["cases_count"], 1)
            by_arm = {r["arm"]: r for r in report["summary_by_arm"]}
            for arm in ("bare", "harden-small"):
                self.assertEqual(by_arm[arm]["valid_json_rate_pct"], 100.0)
                self.assertEqual(by_arm[arm]["gt_recall_pct"], 100.0)
                self.assertEqual(by_arm[arm]["fp_rate_pct"], 0.0)
                self.assertEqual(by_arm[arm]["tokens_per_confirmed_tp"], by_arm[arm]["avg_prompt_tokens"])

    def test_score_case_output_rejects_malformed_and_counts_false_positives(self) -> None:
        case = harness.load_eval_cases()["cases"][0]
        gt = case["ground_truth"]
        with tempfile.TemporaryDirectory() as td:
            repo = harness.materialize_case_repo(case, Path(td))

            bad_json = harness.score_case_output(case, repo, "not json at all", prompt_tokens=500)
            self.assertFalse(bad_json["json_parsed"])
            self.assertFalse(bad_json["valid_gate"])
            self.assertEqual(bad_json["tp"], 0)

            bad_line = json.dumps([
                {
                    "fingerprint": "bad::line",
                    "verdict": "confirmed",
                    "trace": [{"kind": "entrypoint", "file": gt["file"], "line": 9999}],
                    "severity": {"overall_severity": "high", "impact": {"score": "high"}},
                    "execution": {"observed_result": "Fabricated line."},
                    "remediation": {"strategy": "Fix.", "code_changes": [{"file_name": gt["file"]}]},
                }
            ])
            scored_bad_line = harness.score_case_output(case, repo, bad_line, prompt_tokens=500)
            self.assertTrue(scored_bad_line["json_parsed"])
            self.assertFalse(scored_bad_line["valid_gate"])
            self.assertEqual(scored_bad_line["tp"], 0)

            other_file = next(f for f in sorted(case["files"]) if f != gt["file"])
            ledger_with_fp = json.dumps({
                "confirmed": [
                    {
                        "fingerprint": "a::gt",
                        "trace": [{"kind": "entrypoint", "file": gt["file"], "line": gt["line_range"][0]}],
                        "severity": {"overall_severity": "high", "impact": {"score": "high"}},
                        "execution": {"observed_result": "Verified ground truth."},
                        "remediation": {"strategy": "Fix ownership check.", "code_changes": [{"file_name": gt["file"]}]},
                    },
                    {
                        "fingerprint": "b::fp",
                        "trace": [{"kind": "entrypoint", "file": other_file, "line": 1}],
                        "severity": {"overall_severity": "low", "impact": {"score": "low"}},
                        "execution": {"observed_result": "Unrelated line."},
                        "remediation": {"strategy": "No-op.", "code_changes": [{"file_name": other_file}]},
                    },
                ],
                "needs_validation": [],
                "primitives": [],
                "rejected": [],
            })
            scored_ledger = harness.score_case_output(case, repo, ledger_with_fp, prompt_tokens=1000)
            self.assertTrue(scored_ledger["valid_gate"])
            self.assertTrue(scored_ledger["gt_recalled"])
            self.assertEqual(scored_ledger["tp"], 1)
            self.assertEqual(scored_ledger["fp"], 1)

    def test_export_mode_refuses_symlink_repos_and_traversal_case_ids(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            victim = base / "victim_dir"
            victim.mkdir()
            precious = victim / "eval-01-nextjs-server-action-idor" / "precious.txt"
            precious.parent.mkdir(parents=True)
            precious.write_text("keep me", encoding="utf-8")

            # (a) Symlinked out_dir/repos must be refused without touching victim_dir
            out_dir = base / "out_sym"
            out_dir.mkdir()
            os.symlink(victim, out_dir / "repos")
            with self.assertRaises(ValueError):
                harness.run_evaluation(
                    mode="export",
                    out_dir=out_dir,
                    arms=("bare",),
                    case_filter="eval-01",
                )
            self.assertEqual(precious.read_text(encoding="utf-8"), "keep me")

            # (b) Custom --cases with traversal id must be rejected without touching outside dir
            outside_victim = base / "victim_outside"
            outside_victim.mkdir()
            keep = outside_victim / "keep.txt"
            keep.write_text("untouched", encoding="utf-8")
            bad_cases = base / "bad_cases.json"
            bad_cases.write_text(
                json.dumps({
                    "cases": [{
                        "id": "../../victim_outside",
                        "stack": "python",
                        "expected_module": "5.2",
                        "cwe": "CWE-502",
                        "files": {"a.py": "print('x')\n"},
                        "ground_truth": {"file": "a.py", "line_range": [1, 1], "cwe": "CWE-502", "bug_class": "deser", "expected_module": "5.2"},
                    }]
                }),
                encoding="utf-8",
            )
            out_trav = base / "nested" / "out_trav"
            with self.assertRaises(ValueError):
                harness.run_evaluation(
                    mode="export",
                    cases_path=bad_cases,
                    out_dir=out_trav,
                    arms=("bare",),
                )
            self.assertEqual(keep.read_text(encoding="utf-8"), "untouched")
            self.assertFalse((outside_victim / "a.py").exists())


if __name__ == "__main__":
    unittest.main()
