#!/usr/bin/env python3
"""Seeded property tests for ignore matching, diff, slice, and regex runtime.

Stdlib random only. A failure prints SEQURITY_PBT_SEED and SEQURITY_PBT_CASE.
Replay that single case with both variables set to the printed values.
Default master seed is 20261211. Override the case count with SEQURITY_PBT_CASES.
"""
from __future__ import annotations

import io
import json
import os
import random
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PLAYBOOK = ROOT / "sequrity.md"
sys.path.insert(0, str(ROOT / "scripts"))

import sequrity_cli as cli  # noqa: E402

DEFAULT_SEED = 20261211
DEFAULT_CASES = 200
_ALPHABET = "abcdefghijklmnopqrstuvwxyz"


def _case_count() -> int:
    raw = os.environ.get("SEQURITY_PBT_CASES", str(DEFAULT_CASES))
    return max(1, int(raw))


def _token(rng: random.Random, n: int | None = None) -> str:
    length = n if n is not None else rng.randint(1, 8)
    return "".join(rng.choice(_ALPHABET) for _ in range(length))


def shrink_text(text: str, fails) -> str:
    """Halve a failing string until a shorter prefix or suffix no longer fails."""
    current = text
    while len(current) > 1:
        mid = max(1, len(current) // 2)
        shorter = None
        for candidate in (current[:mid], current[mid:]):
            if candidate and len(candidate) < len(current) and fails(candidate):
                shorter = candidate
                break
        if shorter is None:
            break
        current = shorter
    return current


def _still_fails(check, candidate) -> bool:
    try:
        check(candidate)
    except AssertionError:
        return True
    return False


def run_pbt(name: str, n: int, build, check, shrink=None) -> None:
    """Run `n` cases from a master seed. Print a replay line if `check` fails."""
    master = int(os.environ.get("SEQURITY_PBT_SEED", str(DEFAULT_SEED)))
    only = os.environ.get("SEQURITY_PBT_CASE")
    stream = random.Random(master)
    seen = False
    for i in range(n):
        case_seed = stream.randrange(1, 2**31)
        if only is not None and str(i) != only:
            continue
        seen = True
        case_rng = random.Random(case_seed)
        value = build(case_rng)
        try:
            check(value)
        except AssertionError as exc:
            if shrink is None:
                shrunk = value
            else:
                shrunk = shrink(value, lambda candidate: _still_fails(check, candidate))
            replay = f"SEQURITY_PBT_SEED={master} SEQURITY_PBT_CASE={i}"
            message = (
                f"PBT {name} failed ({exc}). replay {replay} "
                f"case_seed={case_seed} shrunk={shrunk!r}"
            )
            print(message, file=sys.stderr)
            raise AssertionError(message) from exc
    if only is not None and not seen:
        raise AssertionError(f"PBT {name}: SEQURITY_PBT_CASE={only} is outside 0..{n - 1}")


def _run_cli(argv: list[str]) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        try:
            rc = cli.main(argv)
        except SystemExit as exc:
            rc = int(exc.code) if isinstance(exc.code, int) else 1
    return rc, out.getvalue(), err.getvalue()


class TestSeedPrinting(unittest.TestCase):
    def test_failure_prints_replayable_seed(self) -> None:
        def build(rng: random.Random) -> str:
            return _token(rng, 8)

        def check(value: str) -> None:
            raise AssertionError("planted failure")

        with redirect_stderr(io.StringIO()), self.assertRaises(AssertionError) as caught:
            run_pbt("seed-print", 1, build, check, shrink=lambda value, fails: shrink_text(value, fails))
        text = str(caught.exception)
        self.assertIn(f"SEQURITY_PBT_SEED={DEFAULT_SEED}", text)
        self.assertIn("SEQURITY_PBT_CASE=0", text)
        self.assertIn("case_seed=", text)

    def test_shrink_halves_to_a_short_failing_prefix(self) -> None:
        def fails(text: str) -> bool:
            return text.startswith("ab")

        self.assertEqual(shrink_text("ab" + ("z" * 16), fails), "ab")


class TestIgnoreProperties(unittest.TestCase):
    def test_sequrityignore_matching_is_stable(self) -> None:
        def build(rng: random.Random) -> tuple[str, str]:
            depth = rng.randint(1, 3)
            parts = [_token(rng) for _ in range(depth)]
            parts[-1] = parts[-1] + ".py"
            rel = "/".join(parts)
            kinds = ["exact", "basename", "comment", "unrelated"]
            if depth >= 2:
                kinds.append("parent")
            return rel, rng.choice(kinds)

        def check(case: tuple[str, str]) -> None:
            rel, kind = case
            marker = "pickle" + ".loads(blob)\n"
            with tempfile.TemporaryDirectory() as td:
                repo = Path(td)
                target = repo / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(marker, encoding="utf-8")
                if kind == "exact":
                    ignore = rel + "\n"
                    expect_hidden = True
                elif kind == "basename":
                    ignore = Path(rel).name + "\n"
                    expect_hidden = True
                elif kind == "parent":
                    ignore = Path(rel).parts[0] + "/\n"
                    expect_hidden = True
                elif kind == "comment":
                    ignore = "# " + rel + "\n\n"
                    expect_hidden = False
                else:
                    ignore = "nomatch" + rel.replace("/", "") + "\n"
                    expect_hidden = False
                (repo / ".sequrityignore").write_text(ignore, encoding="utf-8")
                loaded = cli.load_sequrityignore(repo)
                if kind == "comment":
                    self.assertEqual(loaded, [])
                else:
                    self.assertEqual(loaded, [ignore.strip().rstrip("/")])
                first = cli._path_matches_ignore(rel, loaded)
                second = cli._path_matches_ignore(rel, loaded)
                self.assertEqual(first, second)
                self.assertEqual(first, expect_hidden)
                scanned = cli.run_static_scan(repo, only_rules={"SEQ-PY-002"})
                hit = [f["file"] for f in scanned["findings"]]
                if expect_hidden:
                    self.assertEqual(hit, [])
                    # Adding a pattern never un-hides a path that already matched.
                    (repo / ".sequrityignore").write_text(ignore + "extra-pattern\n", encoding="utf-8")
                    again = cli.run_static_scan(repo, only_rules={"SEQ-PY-002"})
                    self.assertEqual(again["total_findings"], 0)
                else:
                    self.assertEqual(hit, [rel])

        run_pbt("sequrityignore", _case_count(), build, check)


_DIFF_MARKERS = {
    "docker": ("Dockerfile", "FROM scratch\n"),
    "workflow": (".github/workflows/ci.yml", "name: ci\non: push\n"),
    "foundry": ("foundry.toml", "[profile.default]\nsrc = 'src'\n"),
}


def _apply_markers(repo: Path, selected: frozenset[str]) -> None:
    for key, (rel, content) in _DIFF_MARKERS.items():
        path = repo / rel
        if key in selected:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")
        elif path.exists():
            path.unlink()


def _diff(repo: Path, save: bool) -> dict:
    argv = ["diff", str(repo)]
    if save:
        argv.append("--save")
    rc, out, err = _run_cli(argv)
    if rc != 0:
        raise AssertionError(f"diff exit {rc}: {err}")
    return json.loads(out)


def _added_removed(report: dict, key: str) -> tuple[set[str], set[str]]:
    delta = report["deltas"].get(key) or {}
    return set(delta.get("added", [])), set(delta.get("removed", []))


class TestDiffProperties(unittest.TestCase):
    def test_diff_identity_and_added_removed_symmetry(self) -> None:
        keys = tuple(_DIFF_MARKERS)

        def build(rng: random.Random) -> tuple[frozenset[str], frozenset[str]]:
            def pick() -> frozenset[str]:
                return frozenset(key for key in keys if rng.choice((True, False)))

            return pick(), pick()

        def check(case: tuple[frozenset[str], frozenset[str]]) -> None:
            left, right = case
            with tempfile.TemporaryDirectory() as td:
                repo = Path(td)
                _apply_markers(repo, left)
                initial = _diff(repo, save=True)
                self.assertFalse(initial["baseline_exists"])
                same = _diff(repo, save=False)
                self.assertTrue(same["baseline_exists"])
                self.assertEqual(same["deltas"], {})
                _apply_markers(repo, right)
                forward = _diff(repo, save=False)
                _diff(repo, save=True)
                _apply_markers(repo, left)
                backward = _diff(repo, save=False)
                for key in ("manifests", "workflows", "all_modules", "compliance_candidates"):
                    fwd_add, fwd_rem = _added_removed(forward, key)
                    back_add, back_rem = _added_removed(backward, key)
                    self.assertEqual(fwd_add, back_rem, key)
                    self.assertEqual(fwd_rem, back_add, key)

        run_pbt("diff", _case_count(), build, check)


class TestSliceProperties(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.parts, cls.modules = cli.parse_playbook_sections(PLAYBOOK)

    def test_slice_parse_round_trip(self) -> None:
        module_ids = list(self.modules)
        part_ids = list(self.parts)

        def build(rng: random.Random) -> list[str]:
            kind = rng.choice(("module", "part", "modules"))
            if kind == "module":
                return [rng.choice(module_ids)]
            if kind == "part":
                return [rng.choice(part_ids)]
            width = rng.randint(1, 3)
            return rng.sample(module_ids, width)

        def check(chosen: list[str]) -> None:
            rc, out, err = _run_cli(["slice", *chosen, "--playbook", str(PLAYBOOK)])
            if rc != 0:
                raise AssertionError(err)
            with tempfile.TemporaryDirectory() as td:
                playbook = Path(td) / "slice.md"
                playbook.write_text(out, encoding="utf-8")
                parts, modules = cli.parse_playbook_sections(playbook)
            for cid in dict.fromkeys(chosen):
                if cid in self.modules:
                    self.assertEqual(modules.get(cid), self.modules[cid], cid)
                else:
                    self.assertEqual(parts.get(cid), self.parts[cid], cid)

        run_pbt("slice", _case_count(), build, check)


class TestRegexRuntimeProperties(unittest.TestCase):
    def test_scan_rules_stay_under_backtracking_budget(self) -> None:
        rules = list(cli.SCAN_RULES)
        started = time.perf_counter()

        def build(rng: random.Random) -> str:
            pieces = []
            for _ in range(rng.randint(1, 30)):
                kind = rng.randrange(6)
                if kind == 0:
                    pieces.append("A" * rng.randint(1, 80))
                elif kind == 1:
                    pieces.append("(" * rng.randint(1, 40))
                elif kind == 2:
                    pieces.append(" " * rng.randint(1, 40))
                elif kind == 3:
                    pieces.append("yaml" + ".load(" + ("a" * rng.randint(0, 60)))
                elif kind == 4:
                    pieces.append("torch" + ".load(" + ("b" * rng.randint(0, 60)))
                else:
                    pieces.append("subprocess" + ".run(" + ("c" * rng.randint(0, 60)))
            return "".join(pieces)

        def check(text: str) -> None:
            for rule in rules:
                t0 = time.perf_counter()
                rule["regex"].search(text)
                elapsed = time.perf_counter() - t0
                if elapsed > 0.05:
                    raise AssertionError(f"{rule['id']} took {elapsed * 1000:.1f}ms")

        def shrink(value: str, prop) -> str:
            return shrink_text(value, prop)

        run_pbt("regex-runtime", _case_count(), build, check, shrink=shrink)
        elapsed = time.perf_counter() - started
        self.assertLess(elapsed, 5.0, f"regex property tests took {elapsed:.2f}s")


if __name__ == "__main__":
    unittest.main()
