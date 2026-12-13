#!/usr/bin/env python3
"""§2.9 presence, methodology markers, budget, and planted-defect checks."""
from __future__ import annotations

import contextlib
import io
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PLAYBOOK = ROOT / "sequrity.md"
sys.path.insert(0, str(ROOT / "scripts"))

import sequrity_cli as cli  # noqa: E402
import validate_sequrity as validate  # noqa: E402


def _module_29() -> str:
    _parts, modules = cli.parse_playbook_sections(PLAYBOOK)
    return modules["2.9"]


def _slice(section_id: str) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            rc = cli.main(["slice", section_id, "--playbook", str(PLAYBOOK)])
        except SystemExit as exc:
            rc = int(exc.code) if isinstance(exc.code, int) else 1
    return rc, out.getvalue(), err.getvalue()


class TestSection29(unittest.TestCase):
    def test_section_29_present_sliceable_and_under_budget(self) -> None:
        body = _module_29()
        self.assertTrue(body.startswith("### 2.9 "))
        self.assertEqual(validate.section_29_errors(body), [])
        nbytes = len(body.encode("utf-8"))
        self.assertLessEqual(nbytes, 14 * 1024)
        self.assertLessEqual(nbytes // 4, 3500)
        for marker in (
            "THREAT-MODEL.md",
            ".security-audit/context.md",
            "needs_validation",
            "holds_if",
            "primitive",
            "input_controller",
            "reopened",
            "O_NOFOLLOW",
            "GOTOOLCHAIN=local",
        ):
            self.assertIn(marker, body)
        self.assertNotIn("**Controls:**", body)

        rc, out, err = _slice("2.9")
        self.assertEqual(rc, 0, err)
        self.assertTrue(out.startswith("### 2.9 "))
        self.assertNotIn("**Controls:**", out)

    def test_planted_controls_line_is_seen_to_fail(self) -> None:
        clean = _module_29()
        self.assertEqual(validate.section_29_errors(clean), [])
        heading, _, rest = clean.partition("\n")
        planted = heading + "\n> **Controls:** `[ISO27001:A.8.28]`\n" + rest
        errors = validate.section_29_errors(planted)
        self.assertTrue(any("Controls" in msg for msg in errors), errors)
        self.assertEqual(validate.section_29_errors(clean), [])

    def test_removed_heading_is_seen_to_fail(self) -> None:
        clean = _module_29()
        removed = clean.replace("### 2.9 ", "### 2.99 ", 1)
        errors = validate.section_29_errors(removed)
        self.assertTrue(any("missing" in msg for msg in errors), errors)

    def test_missing_marker_is_seen_to_fail(self) -> None:
        clean = _module_29()
        planted = clean.replace("needs_validation", "unverified_placeholder")
        errors = validate.section_29_errors(planted)
        self.assertTrue(any("needs_validation" in msg for msg in errors), errors)

    def test_planted_rg_command_is_seen_to_fail(self) -> None:
        clean = _module_29()
        planted = clean + "\nrg -n foo .\n"
        errors = validate.section_29_errors(planted)
        self.assertTrue(any("rg commands" in msg for msg in errors), errors)


if __name__ == "__main__":
    unittest.main()
