#!/usr/bin/env python3
"""Seen-to-fail checks: §2.2 and §2.3 reject offensive procedure phrases."""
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

# A marker word only. Not a procedure.
PLANTED_LINE = "phrase-guard-probe: bypass"


class TestDefensiveSectionPhrases(unittest.TestCase):
    def test_planted_line_is_rejected(self) -> None:
        """Seen-to-fail: a planted marker is reported; a clean control note is not."""
        clean = (
            "### 2.2 Defensive control check\n"
            "Use two independent techniques. Configure block mode.\n"
            "Send N requests to your own staging route and confirm 429.\n"
            "**Pass:** the log names the rule.\n"
            "**Fail:** the request is allowed.\n"
        )
        self.assertEqual(validate.offensive_phrase_hits(clean), [])
        hits = validate.offensive_phrase_hits(clean + PLANTED_LINE + "\n")
        self.assertTrue(hits)
        self.assertTrue(any("bypass" in hit for hit in hits))
        self.assertNotIn(PLANTED_LINE, "\n".join(hits))

    def test_planted_line_appended_to_live_section_is_rejected(self) -> None:
        _parts, modules = cli.parse_playbook_sections(PLAYBOOK)
        planted = modules["2.2"] + "\n" + PLANTED_LINE + "\n"
        hits = validate.offensive_phrase_hits(planted)
        self.assertTrue(any("bypass" in hit for hit in hits))

    def test_live_sections_2_2_and_2_3_stay_defensive(self) -> None:
        _parts, modules = cli.parse_playbook_sections(PLAYBOOK)
        for sid, markers in validate.DEFENSIVE_SECTION_MARKERS.items():
            body = modules[sid]
            hits = validate.offensive_phrase_hits(body)
            self.assertEqual(hits, [], hits)
            for marker in markers:
                self.assertIn(marker, body)

    def test_lite_control_subsection_stays_defensive(self) -> None:
        section = validate.lite_control_section(LITE.read_text(encoding="utf-8"))
        self.assertIsNotNone(section)
        assert section is not None
        self.assertEqual(validate.offensive_phrase_hits(section), [])
        self.assertIn("429", section)
        self.assertIn("**Pass:**", section)
        self.assertIn("**Fail:**", section)
