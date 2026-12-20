#!/usr/bin/env python3
"""Tests for Check 22 packaging/version sync, .pre-commit-hooks.yaml, and action.yml CI inputs."""
from __future__ import annotations

import contextlib
import io
import json
import os
import shutil
import stat
import struct
import sys
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path
from subprocess import run as run_cmd

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

import _build_backend  # noqa: E402
import sequrity as sequrity_pkg  # noqa: E402
import validate_sequrity  # noqa: E402


def _copy_packaging_tree(dest: Path) -> None:
    for rel in ("pyproject.toml", "_build_backend.py", "scripts/sequrity_cli.py"):
        src = ROOT / rel
        target = dest / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, target)


def _replace_once(path: Path, old: str, new: str) -> None:
    text = path.read_text(encoding="utf-8")
    if old not in text:
        raise AssertionError(f"{old!r} not found in {path}")
    path.write_text(text.replace(old, new, 1), encoding="utf-8")


def _extract_action_run_script(action_path: Path) -> str:
    action_txt = action_path.read_text(encoding="utf-8")
    marker = "      run: |\n"
    if marker not in action_txt:
        raise AssertionError("action.yml composite run step not found")
    run_lines = []
    for line in action_txt.split(marker, 1)[1].splitlines():
        run_lines.append(line[8:] if line.startswith("        ") else line)
    return "\n".join(run_lines) + "\n"


def _parse_github_output(path: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k] = v
    return out


class TestCheck22PackagingAndVersionSync(unittest.TestCase):
    def test_clean_repo_passes_check_22_and_logs_pkg_sync_ok(self) -> None:
        errors: list[str] = []
        status = validate_sequrity.verify_packaging_and_version_sync(errors, ROOT)
        self.assertEqual(status, "ok", errors)
        self.assertEqual(errors, [])

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            all_errors = validate_sequrity.run_checks(ROOT, report=True)
        self.assertEqual(all_errors, [])
        self.assertIn("pkg_sync=ok", buf.getvalue())

    def test_temp_gate_tree_without_packaging_files_skips_cleanly(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tree = Path(td)
            cli_dst = tree / "scripts" / "sequrity_cli.py"
            cli_dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / "scripts" / "sequrity_cli.py", cli_dst)
            errors: list[str] = []
            status = validate_sequrity.verify_packaging_and_version_sync(errors, tree)
            self.assertEqual(status, "skipped")
            self.assertEqual(errors, [])

    def test_planted_pyproject_version_mismatch_is_caught(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tree = Path(td)
            _copy_packaging_tree(tree)
            _replace_once(tree / "pyproject.toml", 'version = "1.4.0"', 'version = "9.9.9"')
            errors: list[str] = []
            status = validate_sequrity.verify_packaging_and_version_sync(errors, tree)
            self.assertEqual(status, "fail")
            self.assertTrue(any("version mismatch between pyproject.toml" in e for e in errors), errors)

    def test_planted_backend_version_mismatch_is_caught(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tree = Path(td)
            _copy_packaging_tree(tree)
            _replace_once(tree / "_build_backend.py", 'VERSION = "1.4.0"', 'VERSION = "0.0.1"')
            errors: list[str] = []
            status = validate_sequrity.verify_packaging_and_version_sync(errors, tree)
            self.assertEqual(status, "fail")
            self.assertTrue(any("version mismatch between _build_backend.py" in e for e in errors), errors)

    def test_planted_cli_version_mismatch_is_caught(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tree = Path(td)
            _copy_packaging_tree(tree)
            _replace_once(tree / "scripts" / "sequrity_cli.py", 'CLI_VERSION = "1.4.0"', 'CLI_VERSION = "1.4.99"')
            errors: list[str] = []
            status = validate_sequrity.verify_packaging_and_version_sync(errors, tree)
            self.assertEqual(status, "fail")
            self.assertTrue(any("version mismatch" in e for e in errors), errors)

    def test_planted_nonempty_dependency_in_pyproject_is_caught(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tree = Path(td)
            _copy_packaging_tree(tree)
            _replace_once(tree / "pyproject.toml", "dependencies = []", 'dependencies = ["example-pkg>=1.0"]')
            errors: list[str] = []
            status = validate_sequrity.verify_packaging_and_version_sync(errors, tree)
            self.assertEqual(status, "fail")
            self.assertTrue(any("[project].dependencies must be empty" in e for e in errors), errors)

    def test_planted_nonempty_build_requires_is_caught(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tree = Path(td)
            _copy_packaging_tree(tree)
            _replace_once(tree / "pyproject.toml", "requires = []", 'requires = ["build-pkg>=1.0"]')
            errors: list[str] = []
            status = validate_sequrity.verify_packaging_and_version_sync(errors, tree)
            self.assertEqual(status, "fail")
            self.assertTrue(any("[build-system].requires must be empty" in e for e in errors), errors)

    def test_planted_wrong_console_script_is_caught(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tree = Path(td)
            _copy_packaging_tree(tree)
            _replace_once(
                tree / "pyproject.toml",
                'sequrity = "sequrity.__main__:main"',
                'sequrity = "sequrity.broken:entry"',
            )
            errors: list[str] = []
            status = validate_sequrity.verify_packaging_and_version_sync(errors, tree)
            self.assertEqual(status, "fail")
            self.assertTrue(any("[project.scripts].sequrity" in e for e in errors), errors)

    def test_planted_missing_pep517_hook_is_caught(self) -> None:
        for hook_name in ("build_wheel", "build_sdist", "build_editable"):
            with self.subTest(hook=hook_name), tempfile.TemporaryDirectory() as td:
                tree = Path(td)
                _copy_packaging_tree(tree)
                _replace_once(tree / "_build_backend.py", f"def {hook_name}(", f"def {hook_name}_removed(")
                errors: list[str] = []
                status = validate_sequrity.verify_packaging_and_version_sync(errors, tree)
                self.assertEqual(status, "fail")
                self.assertTrue(any(hook_name in e for e in errors), errors)

    def test_python310_fallback_toml_parser_handles_clean_and_multiline_deps(self) -> None:
        raw = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
        parsed, err = validate_sequrity._parse_pyproject_toml_fallback(raw)
        self.assertIsNone(err)
        self.assertIsInstance(parsed, dict)
        assert isinstance(parsed, dict)
        project = parsed["project"]
        assert isinstance(project, dict)
        self.assertEqual(project["version"], "1.4.0")
        self.assertEqual(project["dependencies"], [])
        self.assertEqual(project["scripts"], {"sequrity": "sequrity.__main__:main"})

        mutated = raw.replace(
            "dependencies = []",
            'dependencies = [\n    "example-pkg[extra]>=1.0",  # comment\n]',
            1,
        )
        parsed_bad, err_bad = validate_sequrity._parse_pyproject_toml_fallback(mutated)
        self.assertIsNone(err_bad)
        assert isinstance(parsed_bad, dict)
        proj_bad = parsed_bad["project"]
        assert isinstance(proj_bad, dict)
        self.assertEqual(proj_bad["dependencies"], ["example-pkg[extra]>=1.0"])


class TestPreCommitHooks(unittest.TestCase):
    def test_precommit_hooks_yaml_valid_with_manual_doctor_hook(self) -> None:
        hooks_path = ROOT / ".pre-commit-hooks.yaml"
        obj, err = validate_sequrity.load_yaml_obj(hooks_path.read_text(encoding="utf-8"))
        self.assertIsNone(err, err)
        self.assertIsInstance(obj, list)
        assert isinstance(obj, list)

        by_id = {hook["id"]: hook for hook in obj}
        self.assertIn("sequrity-scan", by_id)
        self.assertIn("sequrity-scan-strict", by_id)
        self.assertIn("sequrity-doctor", by_id)

        for hook in obj:
            self.assertEqual(hook.get("language"), "script")
            entry_bin = str(hook.get("entry", "")).split()[0]
            target = ROOT / entry_bin
            self.assertTrue(target.is_file(), f"missing hook entry {entry_bin}")
            self.assertTrue(os.access(target, os.X_OK), f"hook entry not executable: {entry_bin}")

        doctor_hook = by_id["sequrity-doctor"]
        self.assertEqual(doctor_hook.get("stages"), ["manual"])
        self.assertIs(doctor_hook.get("pass_filenames"), False)
        self.assertIs(doctor_hook.get("always_run"), True)
        self.assertIn("doctor", str(doctor_hook.get("entry", "")))

        check13_errors: list[str] = []
        checked = validate_sequrity.verify_action_and_precommit(check13_errors, ROOT)
        self.assertEqual(checked, 2)
        self.assertEqual(check13_errors, [])

    def test_sequrity_doctor_hook_entry_passes_on_repo_and_fails_on_unconfigured_temp_repo(self) -> None:
        obj, err = validate_sequrity.load_yaml_obj((ROOT / ".pre-commit-hooks.yaml").read_text(encoding="utf-8"))
        self.assertIsNone(err, err)
        assert isinstance(obj, list)
        doctor_hook = next(h for h in obj if h["id"] == "sequrity-doctor")
        entry_parts = str(doctor_hook["entry"]).split()
        cmd = [str(ROOT / entry_parts[0]), *entry_parts[1:]]

        res_ok = run_cmd(cmd, cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(res_ok.returncode, 0, res_ok.stdout + res_ok.stderr)
        self.assertIn("sequrity doctor:", res_ok.stdout)

        with tempfile.TemporaryDirectory() as td:
            empty_repo = Path(td)
            (empty_repo / "hello.py").write_text("print('hi')\n", encoding="utf-8")
            res_warn = run_cmd(cmd, cwd=empty_repo, capture_output=True, text=True)
            self.assertEqual(res_warn.returncode, 1, res_warn.stdout + res_warn.stderr)
            self.assertIn("[WARN]", res_warn.stdout)


class TestActionBaselineAndReportInputs(unittest.TestCase):
    def test_action_yml_declares_baseline_and_report_via_env_without_run_interpolation(self) -> None:
        action_path = ROOT / "action.yml"
        obj, err = validate_sequrity.load_yaml_obj(action_path.read_text(encoding="utf-8"))
        self.assertIsNone(err, err)
        self.assertIsInstance(obj, dict)
        assert isinstance(obj, dict)

        inputs = obj["inputs"]
        self.assertIn("baseline-file", inputs)
        self.assertIn("report-file", inputs)
        self.assertEqual(inputs["baseline-file"].get("default"), "")
        self.assertEqual(inputs["report-file"].get("default"), "")
        self.assertIs(inputs["baseline-file"].get("required"), False)
        self.assertIs(inputs["report-file"].get("required"), False)

        outputs = obj["outputs"]
        self.assertIn("report-file", outputs)

        step = obj["runs"]["steps"][0]
        env = step["env"]
        self.assertEqual(env.get("INPUT_BASELINE_FILE"), "${{ inputs.baseline-file }}")
        self.assertEqual(env.get("INPUT_REPORT_FILE"), "${{ inputs.report-file }}")

        run_body = step["run"]
        self.assertNotIn("${{", run_body)

        syntax = run_cmd(["bash", "-n"], input=run_body, text=True, capture_output=True)
        self.assertEqual(syntax.returncode, 0, syntax.stderr)

        check13_errors: list[str] = []
        validate_sequrity.verify_action_and_precommit(check13_errors, ROOT)
        self.assertEqual(check13_errors, [])

    def _write_stub_cli(self, action_root: Path, *, support_report: bool, new_p0: int = 0) -> Path:
        log_path = action_root / "invocations.jsonl"
        scripts_dir = action_root / "scripts"
        scripts_dir.mkdir(parents=True, exist_ok=True)
        (action_root / "sequrity.md").write_text("# stub\n", encoding="utf-8")
        stub = (
            "#!/usr/bin/env python3\n"
            "import json, sys\n"
            "from pathlib import Path\n"
            f"LOG = Path({str(log_path)!r})\n"
            f"SUPPORT_REPORT = {support_report!r}\n"
            f"NEW_P0 = {new_p0!r}\n"
            "argv = sys.argv[1:]\n"
            "with LOG.open('a', encoding='utf-8') as fh:\n"
            "    fh.write(json.dumps(argv) + '\\n')\n"
            "cmd = argv[0] if argv else ''\n"
            "if cmd == 'report':\n"
            "    if not SUPPORT_REPORT:\n"
            "        sys.stderr.write('invalid choice: report\\n')\n"
            "        raise SystemExit(2)\n"
            "    if '--help' in argv:\n"
            "        print('usage: report [repo] -o OUT [--baseline FILE] [--org-tier TIER] [--jurisdictions J]')\n"
            "        raise SystemExit(0)\n"
            "    out_idx = argv.index('-o') + 1\n"
            "    Path(argv[out_idx]).write_text('<!doctype html><title>ok</title>', encoding='utf-8')\n"
            "    raise SystemExit(0)\n"
            "if cmd == 'scan':\n"
            "    if '--format' in argv:\n"
            "        fmt = argv[argv.index('--format') + 1]\n"
            "    else:\n"
            "        fmt = 'text'\n"
            "    if '-o' in argv:\n"
            "        out_p = Path(argv[argv.index('-o') + 1])\n"
            "        out_p.write_text('{\"version\": \"2.1.0\", \"runs\": []}', encoding='utf-8')\n"
            "        raise SystemExit(1 if NEW_P0 else 0)\n"
            "    if fmt == 'json':\n"
            "        new_list = [{'rule_id': 'SEQ-TEST', 'severity': 'P0'}] if NEW_P0 else []\n"
            "        base_list = [{'rule_id': 'SEQ-OLD', 'severity': 'P0'}]\n"
            "        payload = {\n"
            "            'files_scanned': 3,\n"
            "            'total_findings': len(new_list) + len(base_list),\n"
            "            'by_severity': {'P0': len(new_list) + len(base_list), 'P1': 0, 'P2': 0, 'P3': 0},\n"
            "            'findings': new_list + base_list,\n"
            "            'new_findings': new_list,\n"
            "            'baselined_findings': base_list,\n"
            "            'outcome': 'fail' if NEW_P0 else 'pass',\n"
            "        }\n"
            "        print(json.dumps(payload))\n"
            "        raise SystemExit(1 if NEW_P0 else 0)\n"
            "    print('summary')\n"
            "    raise SystemExit(1 if NEW_P0 else 0)\n"
            "if cmd in ('pr-bundle', 'bundle'):\n"
            "    out_p = Path(argv[argv.index('-o') + 1])\n"
            "    out_p.write_text('# bundle\\n', encoding='utf-8')\n"
            "    raise SystemExit(0)\n"
            "raise SystemExit(3)\n"
        )
        cli_file = scripts_dir / "sequrity_cli.py"
        cli_file.write_text(stub, encoding="utf-8")
        return log_path

    def test_action_passes_baseline_and_invokes_report_in_scan_and_pr_gate(self) -> None:
        run_script = _extract_action_run_script(ROOT / "action.yml")
        for mode in ("scan", "pr-gate"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as td:
                base = Path(td)
                action_root = base / "action"
                log_path = self._write_stub_cli(action_root, support_report=True, new_p0=0)
                repo = base / "repo"
                repo.mkdir()
                gh_out = base / "gh_output.txt"
                baseline_p = base / "team baseline (legacy).json"
                report_p = base / "security report (1).html"

                env = {
                    **os.environ,
                    "ACTION_PATH": str(action_root),
                    "GH_BASE_REF": "main" if mode == "pr-gate" else "",
                    "INPUT_MODE": mode,
                    "INPUT_PATH": str(repo),
                    "INPUT_FAIL_ON": "P1",
                    "INPUT_CHANGED_ONLY": "false",
                    "INPUT_BASE_REF": "",
                    "INPUT_ALLOW_INCONCLUSIVE": "false",
                    "INPUT_INCLUDE_UNTRACKED": "false",
                    "INPUT_ORG_TIER": "startup",
                    "INPUT_JURISDICTIONS": "",
                    "INPUT_EXCLUDE_TESTS": "false",
                    "INPUT_IGNORE_RULES": "",
                    "INPUT_SARIF_FILE": "",
                    "INPUT_BUNDLE_FILE": str(base / "bundle.md") if mode == "pr-gate" else "",
                    "INPUT_BASELINE_FILE": str(baseline_p),
                    "INPUT_REPORT_FILE": str(report_p),
                    "INPUT_WRITE_SUMMARY": "false",
                    "GITHUB_OUTPUT": str(gh_out),
                    "GITHUB_STEP_SUMMARY": "",
                }
                res = run_cmd(["bash", "-e"], input=run_script, text=True, capture_output=True, env=env)
                self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
                self.assertTrue(report_p.is_file())
                outputs = _parse_github_output(gh_out)
                self.assertEqual(outputs["verdict"], "PASS")
                self.assertEqual(outputs["report-file"], str(report_p))

                invocations = [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines()]
                scan_calls = [args for args in invocations if args and args[0] == "scan"]
                self.assertTrue(scan_calls)
                for sc in scan_calls:
                    self.assertIn("--baseline", sc)
                    self.assertEqual(sc[sc.index("--baseline") + 1], str(baseline_p))
                report_calls = [args for args in invocations if args and args[0] == "report" and "-o" in args]
                self.assertEqual(len(report_calls), 1)
                rcall = report_calls[0]
                self.assertEqual(rcall[rcall.index("-o") + 1], str(report_p))
                self.assertIn("--baseline", rcall)
                self.assertEqual(rcall[rcall.index("--baseline") + 1], str(baseline_p))

    def test_action_blocks_on_new_finding_with_baseline_and_warns_when_report_unavailable(self) -> None:
        run_script = _extract_action_run_script(ROOT / "action.yml")
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            action_root = base / "action"
            self._write_stub_cli(action_root, support_report=False, new_p0=1)
            repo = base / "repo"
            repo.mkdir()
            gh_out = base / "gh_output.txt"
            report_p = base / "report.html"

            env = {
                **os.environ,
                "ACTION_PATH": str(action_root),
                "GH_BASE_REF": "",
                "INPUT_MODE": "scan",
                "INPUT_PATH": str(repo),
                "INPUT_FAIL_ON": "P1",
                "INPUT_CHANGED_ONLY": "false",
                "INPUT_BASE_REF": "",
                "INPUT_ALLOW_INCONCLUSIVE": "false",
                "INPUT_INCLUDE_UNTRACKED": "false",
                "INPUT_ORG_TIER": "startup",
                "INPUT_JURISDICTIONS": "",
                "INPUT_EXCLUDE_TESTS": "false",
                "INPUT_IGNORE_RULES": "",
                "INPUT_SARIF_FILE": "",
                "INPUT_BUNDLE_FILE": "",
                "INPUT_BASELINE_FILE": str(base / "baseline.json"),
                "INPUT_REPORT_FILE": str(report_p),
                "INPUT_WRITE_SUMMARY": "false",
                "GITHUB_OUTPUT": str(gh_out),
                "GITHUB_STEP_SUMMARY": "",
            }
            res = run_cmd(["bash", "-e"], input=run_script, text=True, capture_output=True, env=env)
            self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
            self.assertIn("::warning::", res.stdout)
            self.assertFalse(report_p.exists())
            outputs = _parse_github_output(gh_out)
            self.assertEqual(outputs["verdict"], "BLOCK")
            self.assertEqual(outputs["report-file"], "")


class TestBuildBackendAndPackageLoader(unittest.TestCase):
    def test_wheel_and_sdist_are_reproducible_normalized_and_preserve_metadata(self) -> None:
        old_epoch = os.environ.pop("SOURCE_DATE_EPOCH", None)
        try:
            with tempfile.TemporaryDirectory() as td:
                d1 = Path(td) / "build1"
                d2 = Path(td) / "build2"
                d1.mkdir()
                d2.mkdir()

                w1 = d1 / _build_backend.build_wheel(str(d1))
                w2 = d2 / _build_backend.build_wheel(str(d2))
                self.assertEqual(w1.read_bytes(), w2.read_bytes(), "wheel build must be byte-for-byte reproducible")

                with zipfile.ZipFile(w1) as zf:
                    for info in zf.infolist():
                        self.assertEqual(info.date_time, (1980, 1, 1, 0, 0, 0), info.filename)
                        self.assertEqual(stat.S_IMODE(info.external_attr >> 16), 0o644, info.filename)
                        self.assertTrue(stat.S_ISREG(info.external_attr >> 16), info.filename)
                    meta = zf.read(f"{_build_backend.DIST_INFO}/METADATA").decode("utf-8")
                    self.assertIn("Keywords: security,appsec,audit,sarif,compliance,grc,devsecops", meta)
                    self.assertIn("Classifier: Topic :: Security", meta)
                    self.assertIn("Classifier: Programming Language :: Python :: 3.13", meta)
                    self.assertIn("Project-URL: Homepage, https://github.com/smolboon/sequrity", meta)
                    self.assertIn("Project-URL: Repository, https://github.com/smolboon/sequrity", meta)

                s1 = d1 / _build_backend.build_sdist(str(d1))
                s2 = d2 / _build_backend.build_sdist(str(d2))
                raw_s1 = s1.read_bytes()
                self.assertEqual(raw_s1, s2.read_bytes(), "sdist build must be byte-for-byte reproducible")
                # Gzip header bytes 4..8 are little-endian uint32 MTIME
                gz_mtime = struct.unpack("<I", raw_s1[4:8])[0]
                self.assertEqual(gz_mtime, 0)

                with tarfile.open(s1, "r:gz") as tf:
                    members = tf.getmembers()
                    self.assertGreaterEqual(len(members), 10)
                    for m in members:
                        self.assertEqual(m.uid, 0, m.name)
                        self.assertEqual(m.gid, 0, m.name)
                        self.assertEqual(m.uname, "", m.name)
                        self.assertEqual(m.gname, "", m.name)
                        self.assertEqual(m.mtime, 0, m.name)
                        self.assertEqual(m.mode, 0o644, m.name)
        finally:
            if old_epoch is not None:
                os.environ["SOURCE_DATE_EPOCH"] = old_epoch

    def test_wheel_respects_source_date_epoch_and_sdist_fails_on_missing_required_file(self) -> None:
        old_epoch = os.environ.get("SOURCE_DATE_EPOCH")
        old_root = _build_backend.ROOT
        try:
            os.environ["SOURCE_DATE_EPOCH"] = "1700000000"
            with tempfile.TemporaryDirectory() as td:
                d1 = Path(td) / "out"
                d1.mkdir()
                w = d1 / _build_backend.build_wheel(str(d1))
                with zipfile.ZipFile(w) as zf:
                    for info in zf.infolist():
                        self.assertEqual(info.date_time, (2023, 11, 14, 22, 13, 20), info.filename)

            with tempfile.TemporaryDirectory() as td:
                incomplete_root = Path(td) / "missing_src"
                out_dir = Path(td) / "sdist_out"
                incomplete_root.mkdir()
                out_dir.mkdir()
                _build_backend.ROOT = incomplete_root
                with self.assertRaises(FileNotFoundError):
                    _build_backend.build_sdist(str(out_dir))
        finally:
            _build_backend.ROOT = old_root
            if old_epoch is None:
                os.environ.pop("SOURCE_DATE_EPOCH", None)
            else:
                os.environ["SOURCE_DATE_EPOCH"] = old_epoch

    def test_sequrity_load_cli_registers_sys_modules_entry(self) -> None:
        mod = sequrity_pkg.load_cli()
        self.assertIn("sequrity._loaded_cli", sys.modules)
        self.assertIs(sys.modules["sequrity._loaded_cli"], mod)


if __name__ == "__main__":
    unittest.main()
