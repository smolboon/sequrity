#!/usr/bin/env python3
"""§2.8 presence, evidence-rule guards, and a planted-defect check."""
from __future__ import annotations

import ast
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PLAYBOOK = ROOT / "sequrity.md"
sys.path.insert(0, str(ROOT / "scripts"))

import sequrity_cli as cli  # noqa: E402
import validate_sequrity as validate  # noqa: E402


def _module_28() -> str:
    _parts, modules = cli.parse_playbook_sections(PLAYBOOK)
    return modules["2.8"]


class TestSection28(unittest.TestCase):
    def test_section_28_present_sliceable_and_under_budget(self) -> None:
        body = _module_28()
        self.assertTrue(body.startswith("### 2.8 "))
        self.assertEqual(validate.section_28_errors(body), [])
        nbytes = len(body.encode("utf-8"))
        self.assertLessEqual(nbytes, 6 * 1024)
        self.assertLessEqual(nbytes // 4, 1500)
        self.assertIn("random.Random", body)
        self.assertIn("Hypothesis", body)
        self.assertIn("fast-check", body)
        self.assertIn("inconclusive", body)
        self.assertIn("seeded-local-test", body)
        self.assertNotIn("**Controls:**", body)
        code = body.split("```python\n", 1)[1].split("\n```", 1)[0]
        ast.parse(code)
        rc, out, err = _slice("2.8")
        self.assertEqual(rc, 0, err)
        self.assertTrue(out.startswith("### 2.8 "))
        self.assertNotIn("**Controls:**", out)

    def test_section_23_deterministic_replay_and_inconclusive_never_clean(self) -> None:
        _parts, modules = cli.parse_playbook_sections(PLAYBOOK)
        gate = modules["2.3"]
        self.assertIn("verification_mode: deterministic-replay", gate)
        self.assertIn("one", gate.lower())
        self.assertIn("P0/P1 still need a second, different technique", gate)
        self.assertIn("never seen to fail", gate)
        self.assertIn("inconclusive", gate)
        self.assertIn("never `clean`", gate)

    def test_planted_controls_line_is_seen_to_fail(self) -> None:
        """A Controls line planted in a scratch copy must fail the §2.8 check."""
        clean = _module_28()
        self.assertEqual(validate.section_28_errors(clean), [])
        heading, _, rest = clean.partition("\n")
        planted = heading + "\n> **Controls:** `[ISO27001:A.8.29]`\n" + rest
        errors = validate.section_28_errors(planted)
        self.assertTrue(errors, "planted Controls line was not detected")
        self.assertTrue(any("Controls" in msg for msg in errors), errors)
        # The planted copy is not the playbook. The clean module still passes.
        self.assertEqual(validate.section_28_errors(clean), [])

    def test_removed_heading_is_seen_to_fail(self) -> None:
        clean = _module_28()
        removed = clean.replace("### 2.8 ", "### 2.9 ", 1)
        errors = validate.section_28_errors(removed)
        self.assertTrue(any("missing" in msg for msg in errors), errors)


def _slice(section_id: str) -> tuple[int, str, str]:
    import contextlib
    import io

    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            rc = cli.main(["slice", section_id, "--playbook", str(PLAYBOOK)])
        except SystemExit as exc:
            rc = int(exc.code) if isinstance(exc.code, int) else 1
    return rc, out.getvalue(), err.getvalue()


if __name__ == "__main__":
    unittest.main()
