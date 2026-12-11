#!/usr/bin/env python3
"""Regenerate sequrity.md TOC and slicing-index coordinates from headings.

The Context-Window Slicing Index and the Master TOC hand-keep one
``L###–L###`` range per Part and per ``###`` module (about 148 cells), plus
a ``KB`` / token cell and a ``sed -n`` extractor on Part rows. Inserting a
line shifts every later range. This script recomputes them.

  python3 scripts/sync_coordinates.py --check   # exit 1 on drift, 0 when in sync
  python3 scripts/sync_coordinates.py --write   # rewrite cells; second run is a no-op

Ranges use the same fence-aware heading slugs as ``validate_sequrity.py`` and
the same section slices as ``sequrity_cli.parse_playbook_sections``:

* start is the heading line
* end is the last content line before the next heading of the same or higher
  level, after dropping trailing blank lines and ``---`` separators
* size is UTF-8 bytes of that slice divided by 1024, one decimal
* tokens are ``round(character_count / 4)`` to the nearest 100 (Python
  half-even), written ``~800`` below 1000 and ``~5.9K`` at or above

No third-party dependencies.
"""
from __future__ import annotations

import argparse
import re
import sys
from dataclasses import dataclass
from pathlib import Path

import sequrity_cli as cli

DEFAULT_PLAYBOOK = Path(__file__).resolve().parent.parent / "sequrity.md"

_PART_RE = re.compile(r"^##\s+Part\s+(\d+[ABC]?):")
_MODULE_RE = re.compile(r"^###\s+(\d+\.\d+|9[ABC]\.\d+)\s+")
_RANGE_RE = re.compile(r"`L\d+\u2013L\d+`")
_KB_RE = re.compile(r"`\d+\.\d KB`")
_TOK_BT_RE = re.compile(r"`~[0-9]+(?:\.[0-9])?K?`")
_TOK_PAREN_RE = re.compile(r"\(~[0-9]+(?:\.[0-9])?K?\)")
_SED_RE = re.compile(r"sed -n '\d+,\d+p'")


@dataclass(frozen=True)
class Heading:
    level: int
    slug: str
    start: int
    end: int
    text: str
    part_id: str | None
    module_id: str | None

    @property
    def nbytes(self) -> int:
        return len(self.text.encode("utf-8"))

    @property
    def nchars(self) -> int:
        return len(self.text)


def format_kb(nbytes: int) -> str:
    return f"{nbytes / 1024:.1f} KB"


def format_token_estimate(char_count: int) -> str:
    """Nearest-100 token estimate. Matches the hand-kept TOC cells."""
    rounded = int(round((char_count / 4.0) / 100.0)) * 100
    if rounded >= 1000:
        return f"~{rounded / 1000:.1f}K"
    return f"~{rounded}"


def collect_headings(lines: list[str]) -> list[Heading]:
    """Fence-aware H1–H4 spans. ``end`` is the inclusive 1-indexed last line."""
    from validate_sequrity import github_slug

    found: list[tuple[int, str, int, str | None, str | None]] = []
    slug_counts: dict[str, int] = {}
    in_code = False
    for idx, line in enumerate(lines):
        if line.strip().startswith("```"):
            in_code = not in_code
            continue
        if in_code:
            continue
        m = re.match(r"^(#{1,4})\s+(.+?)\s*$", line)
        if not m:
            continue
        base = github_slug(m.group(2))
        if base in slug_counts:
            slug_counts[base] += 1
            slug = f"{base}-{slug_counts[base]}"
        else:
            slug_counts[base] = 0
            slug = base
        part_m = _PART_RE.match(line)
        mod_m = _MODULE_RE.match(line)
        found.append(
            (
                len(m.group(1)),
                slug,
                idx,
                part_m.group(1) if part_m else None,
                mod_m.group(1) if mod_m else None,
            )
        )

    headings: list[Heading] = []
    for n, (level, slug, idx, part_id, module_id) in enumerate(found):
        nxt: int | None = None
        for level2, _slug2, idx2, _part2, _mod2 in found[n + 1 :]:
            if level2 <= level:
                nxt = idx2
                break
        end_excl = nxt if nxt is not None else len(lines)
        while end_excl > idx and lines[end_excl - 1].strip() in ("", "---"):
            end_excl -= 1
        text = "\n".join(lines[idx:end_excl])
        headings.append(Heading(level, slug, idx + 1, end_excl, text, part_id, module_id))
    return headings


def parser_mismatches(path: Path, headings: list[Heading]) -> list[str]:
    """Section slices must stay identical to ``parse_playbook_sections``."""
    parts, modules = cli.parse_playbook_sections(path)
    problems: list[str] = []
    by_part = {h.part_id: h for h in headings if h.part_id}
    by_mod = {h.module_id: h for h in headings if h.module_id}
    if set(by_part) != set(parts):
        problems.append(
            "part ids disagree with parse_playbook_sections: "
            + " ".join(sorted(set(by_part) ^ set(parts)))
        )
    else:
        for pid, body in parts.items():
            if by_part[pid].text != body:
                problems.append(f"Part {pid} body disagrees with parse_playbook_sections")
    if set(by_mod) != set(modules):
        problems.append(
            "module ids disagree with parse_playbook_sections: "
            + " ".join(sorted(set(by_mod) ^ set(modules)))
        )
    else:
        for mid, body in modules.items():
            if by_mod[mid].text != body:
                problems.append(f"module {mid} body disagrees with parse_playbook_sections")
    return problems[:8]


def _render_line(line: str, heading: Heading) -> str | None:
    has_bt = _TOK_BT_RE.search(line) is not None
    has_paren = _TOK_PAREN_RE.search(line) is not None
    has_kb = _KB_RE.search(line) is not None
    has_sed = _SED_RE.search(line) is not None
    if _RANGE_RE.search(line) is None or (not has_bt and not has_paren) or has_kb != has_sed:
        return None
    tok = format_token_estimate(heading.nchars)
    new = _RANGE_RE.sub(f"`L{heading.start}\u2013L{heading.end}`", line, count=1)
    if has_kb:
        new = _KB_RE.sub(f"`{format_kb(heading.nbytes)}`", new, count=1)
    if has_bt:
        new = _TOK_BT_RE.sub(f"`{tok}`", new, count=1)
    if has_paren:
        new = _TOK_PAREN_RE.sub(f"({tok})", new, count=1)
    if has_sed:
        new = _SED_RE.sub(f"sed -n '{heading.start},{heading.end}p'", new, count=1)
    return new


def _drift_summary(before: str, after: str) -> str:
    bits: list[str] = []
    for rx in (_RANGE_RE, _KB_RE, _TOK_BT_RE, _TOK_PAREN_RE, _SED_RE):
        old = rx.search(before)
        new = rx.search(after)
        if old and new and old.group(0) != new.group(0):
            bits.append(f"{old.group(0)} -> {new.group(0)}")
    return "; ".join(bits) if bits else "line changed"


def rewrite_text(text: str, playbook_path: Path | None = None) -> tuple[str, list[str], list[str], int]:
    """Return ``(new_text, drift_messages, structural_errors, coord_count)``."""
    from validate_sequrity import COORD_LINE_RE, index_headings

    lines = text.splitlines()
    headings = collect_headings(lines)
    by_slug = {h.slug: h for h in headings}
    errors: list[str] = []
    indexed = index_headings(lines)
    if {h.slug: h.start for h in headings} != indexed:
        errors.append("heading slugs disagree with validate_sequrity.index_headings")
    if playbook_path is not None:
        errors.extend(parser_mismatches(playbook_path, headings))

    out_lines: list[str] = []
    drifts: list[str] = []
    coord_count = 0
    in_code = False
    for i, line in enumerate(lines, 1):
        if line.strip().startswith("```"):
            in_code = not in_code
            out_lines.append(line)
            continue
        matched = None if in_code else COORD_LINE_RE.search(line)
        if matched is None:
            out_lines.append(line)
            continue
        coord_count += 1
        slug = matched.group(1)
        heading = by_slug.get(slug)
        if heading is None:
            errors.append(f"L{i}: coordinate anchor #{slug} does not match a heading")
            out_lines.append(line)
            continue
        updated = _render_line(line, heading)
        if updated is None:
            errors.append(f"L{i}: unrecognized coordinate shape for #{slug}")
            out_lines.append(line)
            continue
        if updated != line:
            drifts.append(f"L{i}: {_drift_summary(line, updated)}")
        out_lines.append(updated)

    if coord_count == 0:
        errors.append("no L###–L### coordinates found outside code fences")

    new = "\n".join(out_lines)
    if text.endswith("\n"):
        new += "\n"
    return new, drifts, errors, coord_count


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--check", action="store_true", help="exit 1 if any range, size, or token cell drifts")
    parser.add_argument("--write", action="store_true", help="rewrite coordinate cells in place")
    parser.add_argument("path", nargs="?", default=str(DEFAULT_PLAYBOOK), help="playbook path (default: sequrity.md)")
    args = parser.parse_args(argv)
    if args.check == args.write:
        parser.error("choose exactly one of --check or --write")

    path = Path(args.path)
    if not path.is_file():
        print(f"ERROR: playbook not found: {path}", file=sys.stderr)
        return 2
    text = path.read_text(encoding="utf-8")
    new, drifts, errors, coord_count = rewrite_text(text, path)
    if errors:
        for msg in errors:
            print(f"ERROR: {msg}", file=sys.stderr)
        return 2
    if args.check:
        if drifts:
            print(
                f"coordinate drift: {len(drifts)} line(s). Run: python3 scripts/sync_coordinates.py --write",
                file=sys.stderr,
            )
            shown = drifts[:30]
            for msg in shown:
                print(f"  {msg}", file=sys.stderr)
            if len(drifts) > len(shown):
                print(f"  ... {len(drifts) - len(shown)} more", file=sys.stderr)
            return 1
        print(f"{path.name}: {coord_count} coordinates in sync")
        return 0
    if new != text:
        path.write_text(new, encoding="utf-8")
        print(f"{path.name}: updated {len(drifts)} coordinate line(s)")
    else:
        print(f"{path.name}: {coord_count} coordinates already in sync")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
