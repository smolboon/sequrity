#!/usr/bin/env python3
"""Prompt G presence and a planted-defect check that it cites §2.8."""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PLAYBOOK = ROOT / "sequrity.md"
LITE = ROOT / "sequrity-lite.md"
sys.path.insert(0, str(ROOT / "scripts"))

import sequrity_cli as cli  # noqa: E402
import validate_sequrity as validate  # noqa: E402


class TestPromptG(unittest.TestCase):
    def test_prompt_g_cites_section_28_and_planted_removal_fails(self) -> None:
        parts, _modules = cli.parse_playbook_sections(PLAYBOOK)
        part0 = parts["0"]
        self.assertEqual(validate.prompt_g_errors(part0), [])
        planted = part0.replace("§2.8", "§9.9")
        self.assertNotIn("§2.8", planted)
        errors = validate.prompt_g_errors(planted)
        self.assertTrue(any("§2.8" in msg for msg in errors), errors)
        # The planted copy is not the playbook. The committed Part 0 still passes.
        self.assertEqual(validate.prompt_g_errors(part0), [])

    def test_prompt_g_offensive_word_is_seen_to_fail(self) -> None:
        parts, _modules = cli.parse_playbook_sections(PLAYBOOK)
        part0 = parts["0"]
        self.assertEqual(validate.prompt_g_errors(part0), [])
        planted = part0.replace(
            "#### Prompt G —",
            "#### Prompt G —\n```text\nattack the service\n```\n#### Prompt GX —",
            1,
        )
        errors = validate.prompt_g_errors(planted)
        self.assertTrue(any("disallowed wording" in msg for msg in errors), errors)
        self.assertEqual(validate.prompt_g_errors(part0), [])

    def test_removed_prompt_g_heading_is_seen_to_fail(self) -> None:
        parts, _modules = cli.parse_playbook_sections(PLAYBOOK)
        part0 = parts["0"]
        removed = part0.replace("#### Prompt G", "#### Prompt H", 1)
        errors = validate.prompt_g_errors(removed)
        self.assertTrue(any("missing" in msg for msg in errors), errors)

    def test_bundle_can_select_prompt_g(self) -> None:
        parts, _modules = cli.parse_playbook_sections(PLAYBOOK)
        text = cli.extract_prompt(parts, "G")
        self.assertIn("#### Prompt G", text)
        self.assertIn("§2.8", text)
        self.assertIn("§2.6", text)
        args = cli.build_parser().parse_args(["bundle", "--prompt", "G"])
        self.assertEqual(args.prompt, "G")

    def test_lite_prompt_and_evidence_bullets(self) -> None:
        lite = LITE.read_text(encoding="utf-8")
        self.assertEqual(validate.lite_prompt_g_errors(lite), [])
        self.assertEqual(validate.lite_evidence_bullet_errors(lite), [])
        for phrase in validate._LITE_EVIDENCE_BULLETS:
            self.assertIn(phrase, lite)
        planted = lite.replace("§2.8", "§9.9", 1)
        errors = validate.lite_prompt_g_errors(planted)
        self.assertTrue(any("§2.8" in msg for msg in errors), errors)
        dropped = lite.replace("replays identically twice", "replays once", 1)
        bullet_errors = validate.lite_evidence_bullet_errors(dropped)
        self.assertTrue(any("replays identically twice" in msg for msg in bullet_errors), bullet_errors)
        self.assertEqual(validate.lite_prompt_g_errors(lite), [])
        self.assertEqual(validate.lite_evidence_bullet_errors(lite), [])


if __name__ == "__main__":
    unittest.main()
