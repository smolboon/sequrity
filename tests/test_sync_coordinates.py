#!/usr/bin/env python3
"""Seen-to-fail tests for scripts/sync_coordinates.py."""
from __future__ import annotations

import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PLAYBOOK = ROOT / "sequrity.md"
SCRIPT = ROOT / "scripts" / "sync_coordinates.py"
sys.path.insert(0, str(ROOT / "scripts"))

import sync_coordinates as sync  # noqa: E402
import validate_sequrity as validate  # noqa: E402


def _range_token(text: str, anchor_prefix: str) -> tuple[int, int, str]:
    """Live Part slicing-table range. Line numbers move when earlier sections change."""
    for line in text.splitlines():
        if f"(#{anchor_prefix}" in line and " KB" in line:
            match = re.search(r"`L(\d+)\u2013L(\d+)`", line)
            if match is None:
                raise AssertionError(line)
            return int(match.group(1)), int(match.group(2)), match.group(0)
    raise AssertionError(f"missing slicing row {anchor_prefix}")


def _run(args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True)


def _slicing_range(text: str, anchor_prefix: str) -> tuple[int, int]:
    """Return the slicing-index ``Lstart–Lend`` for a Part anchor."""
    import re

    for line in text.splitlines():
        if f"(#{anchor_prefix}" in line and " KB" in line:
            match = re.search(r"`L(\d+)\u2013L(\d+)`", line)
            if match:
                return int(match.group(1)), int(match.group(2))
    raise AssertionError(f"missing slicing range for {anchor_prefix}")


class TestSyncCoordinates(unittest.TestCase):
    def test_head_playbook_matches_regenerated_coordinates(self) -> None:
        text = PLAYBOOK.read_text(encoding="utf-8")
        new, drifts, errors, count = sync.rewrite_text(text, PLAYBOOK)
        self.assertEqual(errors, [], errors)
        self.assertEqual(drifts, [], drifts[:5])
        self.assertEqual(new, text)
        self.assertGreaterEqual(count, 140)

    def test_check_on_head_exits_zero(self) -> None:
        result = _run(["--check", str(PLAYBOOK)])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("in sync", result.stdout)

    def test_write_on_synced_copy_is_idempotent(self) -> None:
        original = PLAYBOOK.read_bytes()
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sequrity.md"
            path.write_bytes(original)
            first = _run(["--write", str(path)])
            self.assertEqual(first.returncode, 0, first.stderr)
            self.assertEqual(path.read_bytes(), original)
            second = _run(["--write", str(path)])
            self.assertEqual(second.returncode, 0, second.stderr)
            self.assertEqual(path.read_bytes(), original)
            self.assertIn("already in sync", second.stdout)

    def test_end_only_drift_fails_sync_but_not_start_check(self) -> None:
        """Check #3 ignores a wrong end line. --check must still fail, and --write restores it."""
        text = PLAYBOOK.read_text(encoding="utf-8")
        start, end, old = _range_token(text, "part-0-")
        tampered = text.replace(old, f"`L{start}\u2013L{end + 1}`", 1)
        self.assertNotEqual(tampered, text)
        start_errors, _count = validate.stale_coordinate_errors(tampered.splitlines())
        self.assertEqual(start_errors, [])
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sequrity.md"
            path.write_text(tampered, encoding="utf-8")
            checked = _run(["--check", str(path)])
            self.assertEqual(checked.returncode, 1, checked.stderr)
            self.assertIn("drift", checked.stderr)
            written = _run(["--write", str(path)])
            self.assertEqual(written.returncode, 0, written.stderr)
            self.assertEqual(path.read_text(encoding="utf-8"), text)
            again = _run(["--check", str(path)])
            self.assertEqual(again.returncode, 0, again.stderr)

    def test_inserted_lines_fail_then_write_fixes_validator_coords(self) -> None:
        """Seen-to-fail: 40 inserted lines make --check fail; --write makes check #3 pass."""
        lines = PLAYBOOK.read_text(encoding="utf-8").splitlines()
        insert_at = next(i for i, line in enumerate(lines) if line.startswith("## Part 0:"))
        probe = ["<!-- coordinate drift probe -->"] * 40
        broken = "\n".join(lines[:insert_at] + probe + lines[insert_at:]) + "\n"
        before_errors, _count = validate.stale_coordinate_errors(broken.splitlines())
        self.assertTrue(before_errors)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sequrity.md"
            path.write_text(broken, encoding="utf-8")
            checked = _run(["--check", str(path)])
            self.assertEqual(checked.returncode, 1, checked.stderr)
            written = _run(["--write", str(path)])
            self.assertEqual(written.returncode, 0, written.stderr)
            fixed = path.read_text(encoding="utf-8")
            self.assertNotEqual(fixed, broken)
            after_errors, coord_count = validate.stale_coordinate_errors(fixed.splitlines())
            self.assertEqual(after_errors, [])
            self.assertGreaterEqual(coord_count, 140)
            second = _run(["--write", str(path)])
            self.assertEqual(second.returncode, 0, second.stderr)
            self.assertEqual(path.read_text(encoding="utf-8"), fixed)
            final = _run(["--check", str(path)])
            self.assertEqual(final.returncode, 0, final.stderr)

    def test_insert_inside_part_updates_size_and_later_ranges(self) -> None:
        lines = PLAYBOOK.read_text(encoding="utf-8").splitlines()
        insert_at = next(i for i, line in enumerate(lines) if line.startswith("## Part 0:")) + 1
        blob = ["size probe " + ("x" * 80)] * 40
        broken_lines = lines[:insert_at] + blob + lines[insert_at:]
        broken = "\n".join(broken_lines) + "\n"
        new, drifts, errors, _count = sync.rewrite_text(broken)
        self.assertEqual(errors, [])
        self.assertTrue(drifts)
        again, drifts2, errors2, _count2 = sync.rewrite_text(new)
        self.assertEqual(errors2, [])
        self.assertEqual(drifts2, [])
        self.assertEqual(again, new)

        def part_row(text: str, anchor_prefix: str) -> str:
            for line in text.splitlines():
                if f"(#{anchor_prefix}" in line and " KB" in line:
                    return line
            raise AssertionError(f"missing slicing row {anchor_prefix}")

        original = PLAYBOOK.read_text(encoding="utf-8")
        start, end, _token = _range_token(original, "part-0-")
        p1_start, _p1_end, _p1_token = _range_token(original, "part-1-")
        original_p0 = part_row(original, "part-0-")
        fixed_p0 = part_row(new, "part-0-")
        self.assertIn(f"`L{start}\u2013", fixed_p0)
        self.assertNotIn(f"`L{start}\u2013L{end}`", fixed_p0)
        self.assertNotEqual(
            validate_kb(original_p0),
            validate_kb(fixed_p0),
        )
        fixed_p1 = part_row(new, "part-1-")
        self.assertIn(f"`L{p1_start + 40}\u2013", fixed_p1)
        start_errors, _count = validate.stale_coordinate_errors(new.splitlines())
        self.assertEqual(start_errors, [])


def validate_kb(row: str) -> str:
    import re

    match = re.search(r"`(\d+\.\d KB)`", row)
    if not match:
        raise AssertionError(row)
    return match.group(1)


class TestRipgrep14Globs(unittest.TestCase):
    def test_nested_alternate_detector(self) -> None:
        nested = "rg -g '{.github/workflows/*.{yml,yaml},.gitlab-ci.yml,Jenkinsfile}' foo ."
        split = "rg -g '.github/workflows/*.{yml,yaml}' -g '.gitlab-ci.yml' -g 'Jenkinsfile' foo ."
        mustache = "rg -n --glob '!{node_modules,vendor}/**' '\\{\\{\\{' ."
        self.assertTrue(validate.rg_line_has_nested_alternate(nested))
        self.assertFalse(validate.rg_line_has_nested_alternate(split))
        self.assertFalse(validate.rg_line_has_nested_alternate(mustache))

    def test_playbook_rg_commands_have_no_nested_alternate_globs(self) -> None:
        in_code = False
        for i, line in enumerate(PLAYBOOK.read_text(encoding="utf-8").splitlines(), 1):
            if line.strip().startswith("```"):
                in_code = not in_code
                continue
            if in_code and line.strip().startswith("rg "):
                self.assertFalse(
                    validate.rg_line_has_nested_alternate(line),
                    f"L{i} nested rg glob: {line[:120]}",
                )


if __name__ == "__main__":
    unittest.main()
