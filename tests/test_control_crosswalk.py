#!/usr/bin/env python3
"""Part 10.1 cross-walk coverage and scan-rule control-tag checks."""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import sequrity_cli as cli  # noqa: E402
import validate_sequrity as validate  # noqa: E402

PLAYBOOK = ROOT / "sequrity.md"

# IDs justified from the section body plus the playbook's own control glosses.
# See the PR for the sentence that supports each one. Anything not in these
# sets was left unmapped on purpose.
EXPECTED_4_10 = {
    ("CIS", "16.12"),
    ("ISO27001", "A.5.15"),
    ("ISO27001", "A.8.25"),
    ("ISO27001", "A.8.29"),
    ("ISO27001", "A.8.3"),
    ("ISO27001", "A.8.5"),
    ("NIST-CSF", "PR.PS-06"),
    ("PCI", "6.2.4"),
    ("SOC2", "CC6.1"),
    ("SOC2", "CC6.3"),
    ("SOC2", "CC8.1"),
}
EXPECTED_8_3 = {
    ("CIS", "16.12"),
    ("ISO27001", "A.8.25"),
    ("ISO27001", "A.8.28"),
    ("ISO27001", "A.8.29"),
    ("ISO27001", "A.8.3"),
    ("NIST-CSF", "PR.PS-06"),
    ("SOC2", "CC6.1"),
    ("SOC2", "CC6.3"),
    ("SOC2", "CC8.1"),
}


def _concrete(claims: dict[str, set[tuple[str, str]]], module: str) -> set[tuple[str, str]]:
    return {
        (framework, validate.canon_id(cid))
        for framework, cid in claims.get(module, set())
        if cid != "*"
    }


def _expect(pairs: set[tuple[str, str]]) -> set[tuple[str, str]]:
    return {(framework, validate.canon_id(cid)) for framework, cid in pairs}


class TestControlCrosswalk(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.text = PLAYBOOK.read_text(encoding="utf-8")
        cls.claims, cls.parse_errors = validate.parse_crosswalk(cls.text)
        cls.catalog = cli.get_all_rule_catalog()

    def test_crosswalk_parses(self) -> None:
        self.assertEqual(self.parse_errors, [])
        self.assertIn("4.10", self.claims)
        self.assertIn("8.3", self.claims)

    def test_section_4_10_claims_only_justified_ids(self) -> None:
        got = _concrete(self.claims, "4.10")
        self.assertEqual(got, _expect(EXPECTED_4_10))
        self.assertNotIn(("PCI", "6.3.2"), got)
        self.assertNotIn(("ISO27001", "a.8.28"), got)
        self.assertFalse(any(framework == "OWASP" for framework, _cid in got))

    def test_section_8_3_claims_only_justified_ids(self) -> None:
        got = _concrete(self.claims, "8.3")
        self.assertEqual(got, _expect(EXPECTED_8_3))
        self.assertFalse(any(framework in {"PCI", "OWASP", "NIST-SSDF"} or framework.startswith("SWC") for framework, _cid in got))

    def test_ranges_expand_and_siblings_do_not_match(self) -> None:
        """A written range expands. A nearby ID that the row does not name does not match."""
        self.assertIn(("ISO42001", "a.8"), _concrete(self.claims, "8.1"))
        self.assertIn(("ISO42001", "a.6"), _concrete(self.claims, "8.1"))
        self.assertIn(("EU-AI-Act", "art.15"), _concrete(self.claims, "8.1"))
        self.assertNotIn(("SOC2", "cc6.1"), _concrete(self.claims, "8.1"))
        self.assertIn(("PCI", "6.4.3"), _concrete(self.claims, "6.1"))
        self.assertNotIn(("PCI", "6.2.4"), _concrete(self.claims, "6.1"))
        self.assertIn(("PCI", "3.5"), _concrete(self.claims, "3.2"))
        self.assertNotIn(("PCI", "3.5.1"), _concrete(self.claims, "3.2"))
        self.assertIn(("ISO27001", "a.8.15"), _concrete(self.claims, "8.6"))
        self.assertIn(("ISO27001", "a.8.16"), _concrete(self.claims, "8.6"))
        self.assertIn(("SOC2", "cc7.3"), _concrete(self.claims, "8.4"))
        self.assertNotIn(("ISO27001", "a.8.20"), _concrete(self.claims, "8.4"))
        self.assertNotIn(("ISO27001", "a.8.3"), _concrete(self.claims, "7.14"))
        self.assertNotIn(("SOC2", "cc6.3"), _concrete(self.claims, "3.6"))

    def test_planted_mismatch_fails_then_shipped_catalog_passes(self) -> None:
        planted = {rule_id: dict(meta) for rule_id, meta in self.catalog.items()}
        planted["SEQ-SQL-001"] = dict(planted["SEQ-SQL-001"])
        planted["SEQ-SQL-001"]["controls"] = "SOC2:CC6.6 | PCI:9.9.9"
        planted_errors = validate.control_tag_mismatches(self.text, planted)
        self.assertTrue(planted_errors)
        self.assertTrue(any("SEQ-SQL-001" in err and "PCI:9.9.9" in err for err in planted_errors))

        self.assertEqual(validate.control_tag_mismatches(self.text, self.catalog), [])


if __name__ == "__main__":
    unittest.main()
