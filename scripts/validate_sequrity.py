#!/usr/bin/env python3
"""Self-contained CI quality gate for sequrity.md.

Verifies:
1. Balanced code fences and Markdown table column consistency
2. 100% valid internal GFM #anchor links (0 broken)
3. Exact convergence of H2 & H3 L###-L### slicing coordinates
4. Syntax validation of all bash, python, yaml, json, and xml fenced blocks
5. Live piped-stdin execution of all standalone `rg` commands (0 rc=2, 0 sequrity.md self-hits)
6. Live verification of the `sequrity_slice` helper on sample security & GRC modules
7. Zero unpinned `actions/*@vN` tags and zero LLM/vendor lock-in in the operational body
"""
import ast
import json
import re
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DOC = ROOT / "sequrity.md"


def github_slug(heading_text: str) -> str:
    s = heading_text.strip()
    s = re.sub(r"`([^`]*)`", r"\1", s)
    s = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", s)
    s = s.lower()
    return "".join(ch for ch in s if ch.isalnum() or ch in (" ", "-", "_")).replace(" ", "-")


def check_yaml(code: str) -> str | None:
    try:
        import yaml  # type: ignore

        list(yaml.safe_load_all(code))
        return None
    except ImportError:
        pass
    except Exception as e:
        return str(e)

    if shutil.which("ruby"):
        r = subprocess.run(
            ["ruby", "-ryaml", "-e", "YAML.load_stream($stdin.read)"],
            input=code,
            text=True,
            capture_output=True,
        )
        return None if r.returncode == 0 else r.stderr.strip()
    return "Neither PyYAML nor ruby available to validate YAML"


def main() -> int:
    errors: list[str] = []
    txt = DOC.read_text(encoding="utf-8")
    lines = txt.splitlines()

    # 1. Extract code blocks & headings
    blocks: list[tuple[str, int, int, str]] = []
    slug_to_line: dict[str, int] = {}
    slug_counts: dict[str, int] = {}
    in_code = False
    lang = ""
    start_l = 0
    buf: list[str] = []

    for i, line in enumerate(lines, 1):
        s = line.strip()
        if s.startswith("```"):
            if not in_code:
                in_code, lang, start_l, buf = True, s[3:].strip().lower(), i, []
            else:
                blocks.append((lang, start_l, i, "\n".join(buf)))
                in_code = False
            continue
        if in_code:
            buf.append(line)
            continue
        m = re.match(r"^(#{1,4})\s+(.+?)\s*$", line)
        if m:
            base = github_slug(m.group(2))
            if base in slug_counts:
                slug_counts[base] += 1
                slug = f"{base}-{slug_counts[base]}"
            else:
                slug_counts[base] = 0
                slug = base
            slug_to_line[slug] = i

    if in_code:
        errors.append("Unbalanced fenced code block (odd number of ``` delimiters)")

    # 2. Validate all internal #anchor links + verify documented start lines in TOC/Slicing Table
    in_code = False
    anchor_count = 0
    coord_count = 0
    for i, line in enumerate(lines, 1):
        if line.strip().startswith("```"):
            in_code = not in_code
            continue
        if in_code:
            continue
        for m in re.finditer(r"\[[^\]]+\]\(#([^)]+)\)", line):
            anchor_count += 1
            anchor = m.group(1)
            if anchor not in slug_to_line:
                errors.append(f"L{i}: broken internal anchor #{anchor}")
        # Verify exact L### start coordinates in Slicing Table & TOC entries
        m_coord = re.search(r"\]\(#([^)]+)\)\*{0,2}\s*(?:\|\s*[^|]+\|\s*|—\s*)`L(\d+)–L(\d+)`", line)
        if m_coord:
            coord_count += 1
            slug, doc_start, doc_end = m_coord.group(1), int(m_coord.group(2)), int(m_coord.group(3))
            actual_start = slug_to_line.get(slug)
            if actual_start != doc_start or doc_end < doc_start or doc_end > len(lines):
                errors.append(f"L{i}: stale line coordinate for #{slug}: documented L{doc_start}–L{doc_end}, actual start L{actual_start}")

    # 3. Validate Markdown table column counts
    in_code = False
    prev_cols: int | None = None
    for i, line in enumerate(lines, 1):
        if line.strip().startswith("```"):
            in_code = not in_code
            prev_cols = None
            continue
        if in_code:
            continue
        s = line.strip()
        if s.startswith("|") and s.endswith("|"):
            cols = len(re.findall(r"(?<!\\)\|", s)) - 1
            if prev_cols is not None and cols != prev_cols:
                errors.append(f"L{i}: Markdown table column mismatch ({cols} vs {prev_cols})")
            prev_cols = cols
        else:
            prev_cols = None

    # 4. Syntax-check bash, python, yaml, json, xml blocks
    counts = {"bash": 0, "python": 0, "yaml": 0, "json": 0, "xml": 0}
    for blang, sl, _el, code in blocks:
        if blang in ("bash", "sh"):
            r = subprocess.run(["bash", "-n"], input=code, text=True, capture_output=True)
            if r.returncode != 0:
                errors.append(f"bash syntax error at L{sl}: {r.stderr.strip()[:120]}")
            else:
                counts["bash"] += 1
        elif blang in ("python", "py"):
            try:
                ast.parse(code)
                counts["python"] += 1
            except SyntaxError as e:
                errors.append(f"python syntax error at L{sl}: {e}")
        elif blang in ("yaml", "yml"):
            err = check_yaml(code)
            if err:
                errors.append(f"yaml syntax error at L{sl}: {err[:120]}")
            else:
                counts["yaml"] += 1
        elif blang == "json":
            try:
                json.loads(code)
                counts["json"] += 1
            except Exception as e:
                errors.append(f"json syntax error at L{sl}: {e}")
        elif blang == "xml":
            try:
                ET.fromstring(code)
                counts["xml"] += 1
            except Exception as e:
                errors.append(f"xml syntax error at L{sl}: {e}")

    # 5. Live piped-stdin `rg` test (0 rc=2, 0 sequrity.md self-hits)
    rg_checked = 0
    if shutil.which("rg"):
        for blang, sl, _el, code in blocks:
            if blang not in ("bash", "sh") or "RG_EXCL=" in code:
                continue
            for offset, cl in enumerate(code.splitlines(), 1):
                s = cl.strip()
                if s.startswith("rg ") and not s.endswith("\\"):
                    rg_checked += 1
                    r = subprocess.run(
                        ["bash", "-c", s],
                        cwd=str(ROOT),
                        stdin=subprocess.DEVNULL,
                        capture_output=True,
                        text=True,
                    )
                    if r.returncode == 2:
                        errors.append(f"L{sl + offset}: rg exited rc=2: {r.stderr.strip()[:100]}")
                    elif any(
                        out_line.split(":", 1)[0].lstrip("./") == "sequrity.md"
                        for out_line in r.stdout.splitlines()
                    ):
                        errors.append(f"L{sl + offset}: rg self-hit on sequrity.md: {s[:80]}")

    # 6. Verify `sequrity_slice` helper extracts cleanly
    slice_cmd = (
        "sequrity_slice() { awk -v id=\"$1\" 'BEGIN{p=0} /^#{2,3} /{if(p) exit; if($2==id) p=1} p{print}' sequrity.md; }; "
        "sequrity_slice 7.12 | head -n 1 && sequrity_slice 9B.1 | head -n 1"
    )
    r_slice = subprocess.run(["bash", "-c", slice_cmd], cwd=str(ROOT), capture_output=True, text=True)
    if r_slice.returncode != 0 or "### 7.12" not in r_slice.stdout or "### 9B.1" not in r_slice.stdout:
        errors.append(f"sequrity_slice helper check failed: {r_slice.stdout!r} {r_slice.stderr!r}")

    # 7. Hygiene: zero unpinned actions/*@vN and zero LLM/vendor lock-in pre-10.3
    unpinned = re.findall(r"uses:\s*actions/[A-Za-z0-9_-]+@v\d+", txt)
    if unpinned:
        errors.append(f"Unpinned GitHub Actions tags found: {unpinned}")

    body_pre_attr = txt.split("### 10.3 Attribution")[0]
    vendor_pat = re.compile(
        r"\b(claude|antigravity|codex|opencode|hermes|copilot|opus|sonnet|gemini|chatgpt)\b|CLAUDE\.md",
        re.IGNORECASE,
    )
    for i, line in enumerate(body_pre_attr.splitlines(), 1):
        if vendor_pat.search(line):
            errors.append(f"L{i}: vendor/LLM lock-in term found outside Part 10.3: {line.strip()[:100]}")

    print(
        f"sequrity.md QA: {len(lines):,} lines | {len(blocks)} blocks | "
        f"{anchor_count} anchor links | {coord_count} exact L### coordinates | "
        f"syntax={counts} | rg_live={rg_checked} | errors={len(errors)}"
    )
    if errors:
        for e in errors:
            print(f"  ERROR: {e}", file=sys.stderr)
        return 1
    print("ALL CHECKS PASSED.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
