#!/usr/bin/env python3
"""Self-contained CI quality gate for sequrity.md, sequrity-lite.md, sequrity_cli.py, action.yml, hooks & workflows.

Verifies:
 1. Balanced code fences and Markdown table column consistency in sequrity.md
 2. 100% valid internal GFM #anchor links (0 broken)
 3. Exact convergence of H2 & H3 L###-L### slicing coordinates (scripts/sync_coordinates.py --check)
 4. Syntax validation of all bash, python, yaml, json, and xml fenced blocks
 5. Live piped-stdin execution of all standalone `rg` commands (0 rc=2, 0 sequrity.md self-hits; ripgrep 14 and 15)
 6. Exhaustive verification of the `sequrity_slice` 1-liner extracted from sequrity.md across ALL Parts & H3 modules
 7. §3.2 Secret Regex Suite: compilation, synthetic positive/negative matches, and 20 KB ReDoS latency check (<50ms)
 8. sequrity-lite.md validation (balanced fences, tables, <15K token budget, 0 vendor lock-in pre-Attribution)
 9. Strict self-audit of .github/workflows/*.yml (valid YAML, permissions: {}, 40-char SHA pins, persist-credentials: false)
10. Playbook hygiene: zero unpinned `actions/*@vN` tags and zero LLM/vendor lock-in in the operational body
11. Prose `§X.Y` cross-reference integrity across sequrity.md and sequrity-lite.md (0 dangling section IDs)
12. CLI 100% security + 36/36 GRC routing coverage & 0-finding repo self-scan dogfooding
13. Reusable action.yml & .pre-commit-hooks.yaml YAML, bash syntax, executable check, and zero input shell-interpolation audit
14. All 50 CLI static pre-scanner rules map to real sequrity.md modules and pass 20 KB ReDoS latency (<50ms)
15. §2.2 and §2.3 reject offensive procedure phrases and keep defensive control markers
16. §2.8 exists, stays inside 6 KB / 1,500 tokens, and contains no Controls line; §4.10 and §6.7–§6.9 reference §2.8
17. Prompt G references §2.8 and §2.6, names pass/finding/inconclusive/error, and stays defensive; lite carries the same prompt
18. Part 10.1 lists §4.10 and §8.3, and every scan-rule control tag is an ID that row actually names for the rule's module
19. §2.9 exists, stays inside 14 KB / 3,500 tokens, contains no Controls line or rg commands, and keeps required multi-pass/threat-model/verification markers
20. FRAMEWORK_DEFAULTS entries map to real sequrity.md modules with non-empty files/defaults, and validate_findings_document enforces the needs_validation severity guard
21. Part 9A.0/9B.0/9C.0 and sequrity-lite.md carry explicit `Verified As Of: YYYY-MM` regulatory freshness stamps
22. Packaging & version sync: CLI_VERSION == pyproject.toml version == _build_backend.py VERSION, zero dependencies, console script, and PEP 517 hooks
"""
from __future__ import annotations

import ast
import json
import os
import re
import shutil
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DOC = ROOT / "sequrity.md"
LITE_DOC = ROOT / "sequrity-lite.md"
WORKFLOWS_DIR = ROOT / ".github" / "workflows"
ACTION_YML = ROOT / "action.yml"
PRECOMMIT_YML = ROOT / ".pre-commit-hooks.yaml"

sys.path.insert(0, str(ROOT / "scripts"))
import sequrity_cli as cli  # noqa: E402

VENDOR_PAT = re.compile(
    r"\b(claude|antigravity|codex|opencode|hermes|copilot|opus|sonnet|gemini|chatgpt)\b|CLAUDE\.md",
    re.IGNORECASE,
)

# Case-insensitive substrings. §2.2 and §2.3 must not teach these.
# "evade" also matches "evasion".
OFFENSIVE_PHRASE_RES: tuple[re.Pattern[str], ...] = tuple(
    re.compile(p, re.IGNORECASE)
    for p in (r"bypass", r"evasion", r"evade", r"payload", r"obfuscat", r"ladder")
)
DEFENSIVE_SECTION_MARKERS: dict[str, tuple[str, ...]] = {
    "2.2": ("429", "block mode", "two independent techniques", "**Pass:**", "**Fail:**"),
    "2.3": ("≥2 independent",),
}
LITE_CONTROL_HEADING = "### Edge, Request-Rate & Canonicalization Controls"


def github_slug(heading_text: str) -> str:
    s = heading_text.strip()
    s = re.sub(r"`([^`]*)`", r"\1", s)
    s = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", s)
    s = s.lower()
    return "".join(ch for ch in s if ch.isalnum() or ch in (" ", "-", "_")).replace(" ", "-")


COORD_LINE_RE = re.compile(r"\]\(#([^)]+)\)\*{0,2}\s*(?:\|\s*[^|]+\|\s*|—\s*)`L(\d+)–L(\d+)`")
_GLOB_ARG_RE = re.compile(r"(?:--glob|-g)\s+'([^']*)'|(?:--glob|-g)\s+\"([^\"]*)\"|(?:--glob|-g)\s+(\S+)")
_NESTED_ALT_RE = re.compile(r"\{[^{}]*\{")


def index_headings(lines: list[str]) -> dict[str, int]:
    """Fence-aware GitHub slug -> 1-indexed heading line. Duplicate slugs get ``-N``."""
    slug_to_line: dict[str, int] = {}
    slug_counts: dict[str, int] = {}
    in_code = False
    for i, line in enumerate(lines, 1):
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
        slug_to_line[slug] = i
    return slug_to_line


def stale_coordinate_errors(lines: list[str], slug_to_line: dict[str, int] | None = None) -> tuple[list[str], int]:
    """Check #3: documented range start equals the heading line, and the end is in-file."""
    if slug_to_line is None:
        slug_to_line = index_headings(lines)
    errors: list[str] = []
    coord_count = 0
    in_code = False
    for i, line in enumerate(lines, 1):
        if line.strip().startswith("```"):
            in_code = not in_code
            continue
        if in_code:
            continue
        m_coord = COORD_LINE_RE.search(line)
        if not m_coord:
            continue
        coord_count += 1
        slug, doc_start, doc_end = m_coord.group(1), int(m_coord.group(2)), int(m_coord.group(3))
        actual_start = slug_to_line.get(slug)
        if actual_start != doc_start or doc_end < doc_start or doc_end > len(lines):
            errors.append(
                f"L{i}: stale line coordinate for #{slug}: documented L{doc_start}–L{doc_end}, actual start L{actual_start}"
            )
    return errors, coord_count


def rg_line_has_nested_alternate(line: str) -> bool:
    """True when an ``rg`` glob argument itself contains nested ``{...{...}...}``.

    Ripgrep 14 rejects nested alternate groups. Braces in the search pattern
    (for example ``\\{\\{\\{``) are not globs and are ignored.
    """
    if not line.strip().startswith("rg "):
        return False
    for match in _GLOB_ARG_RE.finditer(line):
        glob = next(group for group in match.groups() if group is not None)
        if _NESTED_ALT_RE.search(glob):
            return True
    return False


_CONTROLS_LINE_RE = re.compile(r"(?im)^[ \t]*(?:>[ \t]*)?\**[ \t]*Controls[ \t]*:")
_OFFENSIVE_28_RE = re.compile(r"\b(exploit|payload|attack)\b", re.IGNORECASE)


def section_28_errors(module_text: str | None) -> list[str]:
    """§2.8 must exist, stay inside its budget, and carry no Controls line.

    A Controls line would be a new compliance-coverage claim. Part 2 modules
    do not carry one, and §2.8 must not add one.
    """
    if not module_text or not module_text.lstrip().startswith("### 2.8 "):
        return ["§2.8 is missing (expected a '### 2.8 ' heading)"]
    errors: list[str] = []
    if _CONTROLS_LINE_RE.search(module_text):
        errors.append("§2.8 contains a Controls line; do not add a compliance-control claim")
    nbytes = len(module_text.encode("utf-8"))
    tokens = nbytes // 4
    if nbytes > 6 * 1024 or tokens > 1500:
        errors.append(f"§2.8 exceeds budget ({nbytes} B / ~{tokens} tok; cap 6144 B / 1500 tok)")
    hit = _OFFENSIVE_28_RE.search(module_text)
    if hit:
        errors.append(f"§2.8 contains disallowed wording {hit.group(0)!r}")
    if "random.Random" not in module_text:
        errors.append("§2.8 is missing the stdlib seeded-loop template (random.Random)")
    if any(line.strip().startswith("rg ") for line in module_text.splitlines()):
        errors.append("§2.8 must not contain rg commands")
    return errors


_SECTION_29_REQUIRED = (
    "THREAT-MODEL.md",
    "needs_validation",
    "holds_if",
    "primitive",
    "input_controller",
    "reopened",
    "O_NOFOLLOW",
    "GOTOOLCHAIN=local",
)


def section_29_errors(module_text: str | None) -> list[str]:
    """Check 19: §2.9 exists, stays compact, keeps methodology markers, and carries no Controls line."""
    if not module_text or not module_text.lstrip().startswith("### 2.9 "):
        return ["§2.9 is missing (expected a '### 2.9 ' heading)"]
    errors: list[str] = []
    if _CONTROLS_LINE_RE.search(module_text):
        errors.append("§2.9 contains a Controls line; do not add a compliance-control claim")
    nbytes = len(module_text.encode("utf-8"))
    tokens = nbytes // 4
    if nbytes > 14 * 1024 or tokens > 3500:
        errors.append(f"§2.9 exceeds budget ({nbytes} B / ~{tokens} tok; cap 14336 B / 3500 tok)")
    for marker in _SECTION_29_REQUIRED:
        if marker not in module_text:
            errors.append(f"§2.9 is missing required marker {marker!r}")
    if any(line.strip().startswith("rg ") for line in module_text.splitlines()):
        errors.append("§2.9 must not contain rg commands")
    return errors


# Playbook-test lock-ins that must point at §2.8 instead of a hopeful burst.
LOCKIN_SECTION_28_IDS = ("4.10", "6.7", "6.8", "6.9")


_PROMPT_G_RE = re.compile(r"#### Prompt G\b.*?```text\n(.*?)```", re.S)
_LITE_PROMPT_G_RE = re.compile(
    r"### State and Concurrency Invariant Hunt\n(.*?)(?=\n\*\*Operating Guardrails:\*\*)",
    re.S,
)
_PROMPT_G_REQUIRED = ("§2.8", "§2.6", "repro", "pass", "finding", "inconclusive", "error", "plant")
_OFFENSIVE_PROMPT_RE = re.compile(r"\b(exploit|payload|attack)\b", re.IGNORECASE)
_EFFICACY_PROMPT_RE = re.compile(
    r"(?i)(detection rate|%\s*of\b|finds your bugs|replaces formal)"
)


def _prompt_body_errors(label: str, body: str | None) -> list[str]:
    """A prompt body must cite §2.8, name honest outcomes, and stay defensive."""
    if body is None:
        return [f"{label} is missing"]
    errors: list[str] = []
    for token in _PROMPT_G_REQUIRED:
        if token not in body:
            errors.append(f"{label} does not reference {token!r}")
    hit = _OFFENSIVE_PROMPT_RE.search(body)
    if hit:
        errors.append(f"{label} contains disallowed wording {hit.group(0)!r}")
    if _EFFICACY_PROMPT_RE.search(body):
        errors.append(f"{label} contains an efficacy claim")
    if _CONTROLS_LINE_RE.search(body):
        errors.append(f"{label} contains a Controls line")
    return errors


def prompt_g_errors(part0_text: str | None) -> list[str]:
    """Prompt G must follow §2.8 and the Part 0 workflow row must name it.

    The check is textual. It does not score whether a test would catch a defect.
    """
    if not part0_text:
        return ["Part 0 is missing"]
    match = _PROMPT_G_RE.search(part0_text)
    errors = _prompt_body_errors("Prompt G", match.group(1) if match else None)
    if "workflow:invariants" not in part0_text:
        errors.append("Part 0 is missing the workflow:invariants row")
    return errors


def lite_prompt_g_errors(lite_text: str | None) -> list[str]:
    """The lite edition must carry the Prompt G summary, still under its own budget."""
    if not lite_text:
        return ["sequrity-lite.md is missing"]
    match = _LITE_PROMPT_G_RE.search(lite_text)
    return _prompt_body_errors("sequrity-lite.md Prompt G", match.group(1) if match else None)


_LITE_EVIDENCE_BULLETS = (
    "seen failing",
    "replays identically twice",
    "never pass",
)


def lite_evidence_bullet_errors(lite_text: str | None) -> list[str]:
    """Section 3 must keep the three seen-to-fail / replay / inconclusive rules."""
    if not lite_text:
        return ["sequrity-lite.md is missing"]
    errors: list[str] = []
    for phrase in _LITE_EVIDENCE_BULLETS:
        if phrase not in lite_text:
            errors.append(f"sequrity-lite.md is missing evidence bullet {phrase!r}")
    return errors


def lockin_section_28_ref_errors(module_id: str, module_text: str | None) -> list[str]:
    """§4.10 and §6.7–§6.9 must reference §2.8.

    The check is only that the cross-reference is present. It does not score
    whether an application's test would catch a defect.
    """
    if not module_text or not module_text.lstrip().startswith(f"### {module_id} "):
        return [f"§{module_id} is missing (expected a '### {module_id} ' heading)"]
    if "§2.8" not in module_text:
        return [f"§{module_id} does not reference §2.8"]
    return []


def ripgrep_version() -> str:
    rg = shutil.which("rg")
    if not rg:
        return "not-installed"
    result = subprocess.run([rg, "--version"], capture_output=True, text=True)
    line = (result.stdout or result.stderr or "").splitlines()
    return line[0].strip() if line else "unknown"


def load_yaml_obj(code: str) -> tuple[object | None, str | None]:
    try:
        import yaml  # type: ignore

        docs = list(yaml.safe_load_all(code))
        return (docs[0] if len(docs) == 1 else docs), None
    except ImportError:
        pass
    except Exception as e:
        return None, str(e)

    if shutil.which("ruby"):
        r = subprocess.run(
            ["ruby", "-ryaml", "-rjson", "-e", "docs = YAML.load_stream($stdin.read); puts JSON.generate(docs.length == 1 ? docs[0] : docs)"],
            input=code,
            text=True,
            capture_output=True,
        )
        if r.returncode != 0:
            return None, r.stderr.strip()
        try:
            return json.loads(r.stdout), None
        except Exception:
            return None, None
    return None, "Neither PyYAML nor ruby available to validate YAML"


def check_yaml(code: str) -> str | None:
    _, err = load_yaml_obj(code)
    return err


def validate_markdown_tables(lines: list[str], label: str, errors: list[str]) -> None:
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
                errors.append(f"{label} L{i}: Markdown table column mismatch ({cols} vs {prev_cols})")
            prev_cols = cols
        else:
            prev_cols = None


def verify_secret_regex_suite(mod_32: str, errors: list[str]) -> tuple[int, float]:
    """Dynamically extract §3.2 regexes, verify compilation, synthetic matches, and ReDoS latency."""
    patterns: list[str] = []

    m_rg = re.search(r"rg\s+[^\n]*?'([^']+)'\s+\.", mod_32)
    if not m_rg:
        errors.append("§3.2: failed to extract combined `rg` secret regex")
        return 0, 0.0
    patterns.append(m_rg.group(1))

    for line in mod_32.splitlines():
        s = line.strip()
        if s.startswith("| **") and s.endswith("|"):
            cols = [c.strip() for c in re.split(r"(?<!\\)\|", s)[1:-1]]
            if len(cols) >= 3:
                for raw_pat in re.findall(r"`([^`]+)`", cols[2]):
                    patterns.append(raw_pat.replace(r"\|", "|"))

    compiled: list[tuple[str, re.Pattern[str]]] = []
    for pat in patterns:
        try:
            compiled.append((pat, re.compile(pat)))
        except re.error as e:
            errors.append(f"§3.2 regex compile error ({pat[:60]}): {e}")

    if not compiled:
        return 0, 0.0

    rg_compiled = compiled[0][1]
    positives = {
        "aws_akia": "AKIA" + "0123456789ABCDEF",
        "aws_sts_v2": "FwoGZXIv" + "A1b2C3d4" * 6,
        "gh_classic": "ghp_" + "aB3d" * 9,
        "gh_fine_pat": "github_pat_" + "A1b2C3d4E5" * 8 + "Xy",
        "stripe_live": "sk_live_" + "0123456789abcdefABCDEF12",
        "anthropic": "sk-ant-api03-" + "aB12_-" * 14,
        "openai_proj": "sk-proj-" + "Ab12_-" * 8,
        "openai_legacy": "sk-" + "A" * 20 + "T3BlbkFJ" + "B" * 20,
        "slack_72c": "xoxb-" + "123456789012" + "-" + "1234567890123" + "-" + "A" * 45,
        "slack_refresh": "xoxe.xoxb-1-" + "AbCdEf0123456789",
        "pypi_prod": "pypi-AgE" + "IcHlwaS5vcmc" + "A" * 52 + "-",
        "pypi_test": "pypi-AgE" + "NdGVzdC5weXBpLm9yZw" + "B" * 52 + "-",
        "pem_key": "-----BEGIN " + "OPENSSH PRIVATE KEY-----",
    }
    for name, token in positives.items():
        if not rg_compiled.search(token):
            errors.append(f"§3.2 combined rg regex missed synthetic positive '{name}'")
        if not any(rx.search(token) for _, rx in compiled[1:]):
            errors.append(f"§3.2 table regex catalog missed synthetic positive '{name}'")

    negatives = {
        "short_string": "const apiKey = process.env.API_KEY;",
        "benign_url": "https://example.com/v1/users/profile?page=2",
        "stripe_test": "sk_test_" + "0123456789abcdefABCDEF12",
        "fake_short_gh": "ghp_tooshort",
        "plain_text": "normal english documentation paragraph with hyphens-and_underscores",
    }
    for name, sample in negatives.items():
        if rg_compiled.search(sample):
            errors.append(f"§3.2 combined rg regex false-matched benign sample '{name}'")

    adversarial = ("var a='" + "A" * 90 + "-'; " + "https://x:y" + "z" * 40 + "/") * 130
    max_ms = 0.0
    for pat, rx in compiled:
        t0 = time.perf_counter()
        rx.search(adversarial)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        if elapsed_ms > max_ms:
            max_ms = elapsed_ms
        if elapsed_ms > 50.0:
            errors.append(f"§3.2 ReDoS latency breach ({elapsed_ms:.1f}ms > 50ms) on pattern: {pat[:60]}")

    return len(compiled), max_ms


def verify_lite_edition(errors: list[str], lite_doc: Path | None = None) -> tuple[int, int]:
    doc = LITE_DOC if lite_doc is None else lite_doc
    if not doc.is_file():
        errors.append("sequrity-lite.md is missing")
        return 0, 0
    txt = doc.read_text(encoding="utf-8")
    lines = txt.splitlines()
    raw_bytes = len(txt.encode("utf-8"))
    est_tokens = raw_bytes // 4

    fences = sum(1 for l in lines if l.strip().startswith("```"))
    if fences % 2 != 0:
        errors.append(f"sequrity-lite.md has unbalanced code fences ({fences})")
    validate_markdown_tables(lines, "sequrity-lite.md", errors)

    if est_tokens > 15_000 or raw_bytes > 60_000:
        errors.append(f"sequrity-lite.md exceeds compact budget ({raw_bytes} B / ~{est_tokens} tok)")

    pre_attr = txt.split("## 6. Attribution")[0]
    for i, line in enumerate(pre_attr.splitlines(), 1):
        if VENDOR_PAT.search(line):
            errors.append(f"sequrity-lite.md L{i}: vendor/LLM lock-in term found: {line.strip()[:100]}")

    errors.extend(lite_prompt_g_errors(txt))
    errors.extend(lite_evidence_bullet_errors(txt))

    return len(lines), est_tokens


def verify_workflows(errors: list[str], workflows_dir: Path | None = None) -> int:
    wf_dir = WORKFLOWS_DIR if workflows_dir is None else workflows_dir
    wf_files = sorted(wf_dir.glob("*.y*ml")) if wf_dir.is_dir() else []
    if not wf_files:
        errors.append("No GitHub Actions workflows found in .github/workflows/")
        return 0
    for wf in wf_files:
        txt = wf.read_text(encoding="utf-8")
        err = check_yaml(txt)
        if err:
            errors.append(f"{wf.name}: YAML syntax error: {err[:120]}")
        if not re.search(r"^permissions:\s*\{\s*\}\s*$", txt, re.M):
            errors.append(f"{wf.name}: missing top-level `permissions: {{}}`")
        if "actions/checkout@" in txt and "persist-credentials: false" not in txt:
            errors.append(f"{wf.name}: actions/checkout missing `persist-credentials: false`")
        for m in re.finditer(r"^\s*-?\s*uses:\s*([^\s#]+)", txt, re.M):
            ref = m.group(1).strip("'\"")
            if ref.startswith("./"):
                continue
            if not re.search(r"@[0-9a-f]{40}$", ref):
                errors.append(f"{wf.name}: unpinned action reference (must be 40-char SHA): {ref}")
    return len(wf_files)


def verify_action_and_precommit(errors: list[str], root: Path | None = None) -> int:
    """Check 13: Audit reusable action.yml and .pre-commit-hooks.yaml for syntax & §3.6 security."""
    base = ROOT if root is None else root
    action_yml = base / "action.yml"
    precommit_yml = base / ".pre-commit-hooks.yaml"
    checked = 0
    if not action_yml.is_file():
        errors.append("action.yml is missing")
    else:
        checked += 1
        obj, err = load_yaml_obj(action_yml.read_text(encoding="utf-8"))
        if err:
            errors.append(f"action.yml YAML error: {err[:120]}")
        elif isinstance(obj, dict):
            runs = obj.get("runs", {})
            if runs.get("using") != "composite":
                errors.append("action.yml runs.using must be 'composite'")
            for step in runs.get("steps", []):
                run_body = step.get("run", "")
                if run_body:
                    if "${{" in run_body:
                        errors.append("action.yml: unsafe ${{ }} interpolation inside run: block (must pass via env:)")
                    r = subprocess.run(["bash", "-n"], input=run_body, text=True, capture_output=True)
                    if r.returncode != 0:
                        errors.append(f"action.yml run bash syntax error: {r.stderr.strip()[:120]}")
                    if not re.search(
                        r"""known_modes\s*=\s*\{\s*["']scan["']\s*,\s*["']pr-gate["']\s*,\s*["']bundle["']\s*\}""",
                        run_body,
                    ):
                        errors.append("action.yml: run step must contain a mode allowlist {scan, pr-gate, bundle}")
                    if "unknown mode" not in run_body:
                        errors.append("action.yml: run step must reject an unknown mode (exit 3)")
                    if "unknown fail-on" not in run_body:
                        errors.append("action.yml: run step must reject an unknown fail-on value (exit 3)")
                    if "allow-inconclusive" not in run_body:
                        errors.append("action.yml: run step must honor allow-inconclusive")

    if not precommit_yml.is_file():
        errors.append(".pre-commit-hooks.yaml is missing")
    else:
        checked += 1
        obj, err = load_yaml_obj(precommit_yml.read_text(encoding="utf-8"))
        if err:
            errors.append(f".pre-commit-hooks.yaml YAML error: {err[:120]}")
        elif not isinstance(obj, list) or not obj:
            errors.append(".pre-commit-hooks.yaml must define a non-empty list of hooks")
        else:
            for hook in obj:
                if hook.get("language") != "script":
                    errors.append(f".pre-commit-hooks.yaml hook '{hook.get('id')}' should use language: script")
                entry_bin = str(hook.get("entry", "")).split()[0]
                target = base / entry_bin
                if not target.is_file() or not os.access(target, os.X_OK):
                    errors.append(f".pre-commit-hooks.yaml entry '{entry_bin}' is missing or not executable")
    return checked


def offensive_phrase_hits(text: str) -> list[str]:
    """Line hits for offensive procedure phrases. The message names the phrase, not the line."""
    hits: list[str] = []
    for i, line in enumerate(text.splitlines(), 1):
        for pattern in OFFENSIVE_PHRASE_RES:
            if pattern.search(line):
                hits.append(f"L{i}: banned offensive phrase {pattern.pattern!r}")
    return hits


def lite_control_section(text: str) -> str | None:
    """Body of the lite control-verification subsection, or None when the heading is absent."""
    start = text.find(LITE_CONTROL_HEADING)
    if start < 0:
        return None
    rest = text[start + len(LITE_CONTROL_HEADING) :]
    nxt = len(rest)
    for marker in ("\n### ", "\n## "):
        at = rest.find(marker)
        if at != -1:
            nxt = min(nxt, at)
    return text[start : start + len(LITE_CONTROL_HEADING) + nxt]


def verify_defensive_section_phrases(
    modules: dict[str, str],
    errors: list[str],
    lite_doc: Path | None = None,
) -> int:
    """Check 15: §2.2/§2.3 and the matching lite subsection stay defensive."""
    checked = 0
    for sid, markers in DEFENSIVE_SECTION_MARKERS.items():
        body = modules.get(sid, "")
        checked += 1
        if not body:
            errors.append(f"§{sid}: section missing for defensive-phrase check")
            continue
        for hit in offensive_phrase_hits(body):
            errors.append(f"§{sid} {hit}")
        for marker in markers:
            if marker not in body:
                errors.append(f"§{sid}: missing defensive marker {marker!r}")
    lite = LITE_DOC if lite_doc is None else lite_doc
    if lite.is_file():
        checked += 1
        section = lite_control_section(lite.read_text(encoding="utf-8"))
        if section is None:
            errors.append("sequrity-lite.md: missing edge/request-rate control subsection")
        else:
            for hit in offensive_phrase_hits(section):
                errors.append(f"sequrity-lite.md control subsection {hit}")
            for marker in ("429", "block", "**Pass:**", "**Fail:**"):
                if marker not in section:
                    errors.append(f"sequrity-lite.md control subsection: missing defensive marker {marker!r}")
    return checked


def verify_prose_section_refs(
    valid_modules: set[str],
    errors: list[str],
    docs: tuple[Path, Path] | None = None,
) -> int:
    sec_pat = re.compile(r"§((?:[1-8]|10)\.\d+|9[ABC]\.\d+)")
    checked = 0
    for doc_path in ((DOC, LITE_DOC) if docs is None else docs):
        if not doc_path.is_file():
            continue
        in_code = False
        for i, line in enumerate(doc_path.read_text(encoding="utf-8").splitlines(), 1):
            if line.strip().startswith("```"):
                in_code = not in_code
                continue
            if in_code:
                continue
            for m in sec_pat.finditer(line):
                checked += 1
                ref = m.group(1)
                if ref not in valid_modules:
                    errors.append(f"{doc_path.name} L{i}: dangling §{ref} reference (not in playbook headings)")
    return checked


def verify_cli_routing_rules_and_self_scan(
    modules: dict[str, str],
    errors: list[str],
    root: Path | None = None,
) -> tuple[int, float]:
    cli_mods = {"3.1", "3.2", "3.7", "3.6", "8.6", "7.9", "7.10", "8.3", "8.9", "7.14", "7.15"}
    cli_grc: set[str] = set()
    for tl in cli.ORG_TIER_BASELINES.values():
        cli_grc.update(tl)
    for jl in cli.JURISDICTION_GRC_MAP.values():
        cli_grc.update(jl)
    for _, _, ms, gs in cli.SIGNAL_SPECS:
        cli_mods.update(ms)
        cli_grc.update(gs)

    all_sec = {m for m in modules if not m.startswith(("1.", "2.", "9", "10."))}
    all_grc = {m for m in modules if m.startswith("9") and not m.endswith(".0")}
    miss_sec = sorted(all_sec - cli_mods)
    miss_grc = sorted(all_grc - cli_grc)
    invalid_ids = sorted((cli_mods | cli_grc) - set(modules.keys()))
    if miss_sec:
        errors.append(f"sequrity_cli.py unreachable security module(s): {miss_sec}")
    if miss_grc:
        errors.append(f"sequrity_cli.py unreachable GRC framework(s): {miss_grc}")
    if invalid_ids:
        errors.append(f"sequrity_cli.py routes nonexistent section ID(s): {invalid_ids}")

    # Check 14: Verify every rule in the 40-rule catalog maps to a real sequrity.md module + ReDoS safety
    catalog = cli.get_all_rule_catalog()
    for rid, meta in catalog.items():
        if meta["module"] not in modules:
            errors.append(f"sequrity_cli.py rule {rid} maps to unknown module §{meta['module']}")

    adv = ("var a='" + "A" * 90 + "'; subprocess.run(x" + " " * 60 + "); yaml.load(f" + " " * 60 + "); torch.load(m" + " " * 60 + "); ") * 80
    max_scan_ms = 0.0
    for rule in cli.SCAN_RULES:
        t0 = time.perf_counter()
        rule["regex"].search(adv)
        ms = (time.perf_counter() - t0) * 1000.0
        max_scan_ms = max(max_scan_ms, ms)
        if ms > 50.0:
            errors.append(f"sequrity_cli.py SCAN_RULE {rule['id']} ReDoS breach ({ms:.1f}ms > 50ms)")

    # Dogfood static pre-scan against this repo itself (must produce 0 findings)
    self_scan = cli.run_static_scan(ROOT if root is None else root)
    if self_scan["total_findings"] > 0:
        errors.append(f"sequrity_cli.py self-scan reported {self_scan['total_findings']} finding(s) on repo: {self_scan['findings'][:3]}")

    return len(catalog), max_scan_ms


_FRESHNESS_STAMP_RE = re.compile(r"\*\*Verified As Of:\*\*\s*`(\d{4}-\d{2})`")


def verify_part9_freshness_stamps(
    modules: dict[str, str],
    errors: list[str],
    lite_doc: Path | None = None,
) -> int:
    """Check 21: Require explicit `Verified As Of: YYYY-MM` regulatory freshness stamps on 9A.0/9B.0/9C.0 and lite."""
    checked = 0
    for mid in ("9A.0", "9B.0", "9C.0"):
        checked += 1
        body = modules.get(mid, "")
        if not body:
            errors.append(f"Check 21: §{mid} missing for freshness stamp verification")
        elif not _FRESHNESS_STAMP_RE.search(body):
            errors.append(f"Check 21: §{mid} missing explicit `**Verified As Of:** \\`YYYY-MM\\`` regulatory freshness stamp")
    lite = LITE_DOC if lite_doc is None else lite_doc
    if lite.is_file():
        checked += 1
        if not _FRESHNESS_STAMP_RE.search(lite.read_text(encoding="utf-8")):
            errors.append("Check 21: sequrity-lite.md missing explicit `**Verified As Of:** `YYYY-MM`` regulatory freshness stamp")
    return checked


_REQUIRED_PEP517_HOOKS = ("build_wheel", "build_sdist", "build_editable")
_EXPECTED_CONSOLE_SCRIPT = "sequrity.__main__:main"


def _strip_toml_comment(line: str) -> str:
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_double:
            escaped = True
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "'" and not in_double:
            in_single = not in_single
        elif ch == "#" and not in_single and not in_double:
            return line[:idx]
    return line


def _bracket_balance(text: str) -> int:
    in_single = False
    in_double = False
    escaped = False
    delta = 0
    for ch in text:
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_double:
            escaped = True
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "'" and not in_double:
            in_single = not in_single
        elif not in_single and not in_double:
            if ch == "[":
                delta += 1
            elif ch == "]":
                delta -= 1
    return delta


def _parse_pyproject_toml_fallback(text: str) -> tuple[dict[str, object] | None, str | None]:
    """Python 3.10 stdlib fallback for pyproject.toml packaging fields."""
    data: dict[str, object] = {}
    section_path: tuple[str, ...] = ()
    lines = text.splitlines()
    idx = 0
    while idx < len(lines):
        raw = _strip_toml_comment(lines[idx]).strip()
        idx += 1
        if not raw:
            continue
        if raw.startswith("[") and raw.endswith("]") and not raw.startswith("[["):
            section_path = tuple(part.strip().strip('"').strip("'") for part in raw[1:-1].split("."))
            cursor = data
            for part in section_path:
                nxt = cursor.setdefault(part, {})
                if not isinstance(nxt, dict):
                    return None, f"TOML table conflict at {'.'.join(section_path)}"
                cursor = nxt
            continue
        if "=" not in raw:
            continue
        key_raw, val_raw = raw.split("=", 1)
        key = key_raw.strip().strip('"').strip("'")
        val = val_raw.strip()
        if val.startswith("["):
            buf = [val]
            depth = _bracket_balance(val)
            while depth > 0 and idx < len(lines):
                nxt_line = _strip_toml_comment(lines[idx]).strip()
                idx += 1
                if not nxt_line:
                    continue
                buf.append(nxt_line)
                depth += _bracket_balance(nxt_line)
            val = " ".join(buf)
        if section_path in (("project",), ("project", "scripts"), ("build-system",)) and key in (
            "version",
            "dependencies",
            "sequrity",
            "requires",
        ):
            try:
                parsed_val = ast.literal_eval(val)
            except (SyntaxError, ValueError) as exc:
                return None, f"invalid TOML literal for {'.'.join((*section_path, key))}: {exc}"
            cursor = data
            for part in section_path:
                nxt = cursor.setdefault(part, {})
                if not isinstance(nxt, dict):
                    return None, f"TOML table conflict at {'.'.join(section_path)}"
                cursor = nxt
            cursor[key] = parsed_val
    return data, None


def _load_pyproject_toml(text: str) -> tuple[dict[str, object] | None, str | None]:
    try:
        import tomllib  # Python 3.11+

        return dict(tomllib.loads(text)), None
    except ModuleNotFoundError:
        return _parse_pyproject_toml_fallback(text)
    except Exception as exc:
        return None, str(exc)


def _extract_top_level_str_const(tree: ast.Module, name: str) -> str | None:
    for node in tree.body:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id == name:
                    if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                        return node.value.value
        elif isinstance(node, ast.AnnAssign):
            if isinstance(node.target, ast.Name) and node.target.id == name:
                if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                    return node.value.value
    return None


def verify_packaging_and_version_sync(errors: list[str], root: Path | None = None) -> str:
    """Check 22: Verify CLI/pyproject/_build_backend version sync, zero deps, console script, and PEP 517 hooks."""
    base = ROOT if root is None else root
    pyproject_path = base / "pyproject.toml"
    backend_path = base / "_build_backend.py"
    cli_path = base / "scripts" / "sequrity_cli.py"

    # Temp gate copies (e.g. tests/test_seen_to_fail.py) omit packaging files; skip cleanly there.
    if root is not None and not pyproject_path.is_file() and not backend_path.is_file():
        return "skipped"

    start_errs = len(errors)

    cli_version: str | None = None
    if not cli_path.is_file():
        errors.append("Check 22: scripts/sequrity_cli.py is missing")
    else:
        try:
            cli_ast = ast.parse(cli_path.read_text(encoding="utf-8"), filename=str(cli_path))
        except SyntaxError as exc:
            errors.append(f"Check 22: scripts/sequrity_cli.py syntax error: {exc}")
        else:
            cli_version = _extract_top_level_str_const(cli_ast, "CLI_VERSION")
            if not cli_version:
                errors.append("Check 22: CLI_VERSION constant not found in scripts/sequrity_cli.py")

    pyproject_version: str | None = None
    if not pyproject_path.is_file():
        errors.append("Check 22: pyproject.toml is missing")
    else:
        pyproject_data, toml_err = _load_pyproject_toml(pyproject_path.read_text(encoding="utf-8"))
        if toml_err or not isinstance(pyproject_data, dict):
            errors.append(f"Check 22: pyproject.toml parse error: {toml_err or 'invalid TOML root'}")
        else:
            project = pyproject_data.get("project")
            if not isinstance(project, dict):
                errors.append("Check 22: pyproject.toml missing [project] table")
            else:
                ver = project.get("version")
                if not isinstance(ver, str) or not ver.strip():
                    errors.append("Check 22: pyproject.toml missing non-empty [project].version")
                else:
                    pyproject_version = ver.strip()

                if "dependencies" not in project:
                    errors.append("Check 22: pyproject.toml missing explicit `dependencies = []` (zero-dep invariant)")
                else:
                    deps = project.get("dependencies")
                    if not isinstance(deps, list) or len(deps) != 0:
                        errors.append(
                            f"Check 22: pyproject.toml [project].dependencies must be empty [] (zero-dep invariant), got {deps!r}"
                        )

                scripts_tbl = project.get("scripts")
                if not isinstance(scripts_tbl, dict):
                    errors.append("Check 22: pyproject.toml missing [project.scripts] table")
                else:
                    ep = scripts_tbl.get("sequrity")
                    if ep != _EXPECTED_CONSOLE_SCRIPT:
                        errors.append(
                            f"Check 22: pyproject.toml [project.scripts].sequrity must be {_EXPECTED_CONSOLE_SCRIPT!r}, got {ep!r}"
                        )

            build_sys = pyproject_data.get("build-system")
            if isinstance(build_sys, dict) and "requires" in build_sys:
                reqs = build_sys.get("requires")
                if not isinstance(reqs, list) or len(reqs) != 0:
                    errors.append(
                        f"Check 22: pyproject.toml [build-system].requires must be empty [] (zero-dep build), got {reqs!r}"
                    )

    backend_version: str | None = None
    if not backend_path.is_file():
        errors.append("Check 22: _build_backend.py is missing")
    else:
        try:
            backend_ast = ast.parse(backend_path.read_text(encoding="utf-8"), filename=str(backend_path))
        except SyntaxError as exc:
            errors.append(f"Check 22: _build_backend.py syntax error: {exc}")
        else:
            backend_version = _extract_top_level_str_const(backend_ast, "VERSION")
            if not backend_version:
                errors.append("Check 22: VERSION constant not found in _build_backend.py")
            top_funcs = {
                node.name
                for node in backend_ast.body
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
            }
            missing_hooks = [hook for hook in _REQUIRED_PEP517_HOOKS if hook not in top_funcs]
            if missing_hooks:
                errors.append(f"Check 22: _build_backend.py missing required PEP 517 hook(s): {missing_hooks}")

    if cli_version and pyproject_version and pyproject_version != cli_version:
        errors.append(
            f"Check 22: version mismatch between pyproject.toml ({pyproject_version!r}) and scripts/sequrity_cli.py CLI_VERSION ({cli_version!r})"
        )
    if cli_version and backend_version and backend_version != cli_version:
        errors.append(
            f"Check 22: version mismatch between _build_backend.py VERSION ({backend_version!r}) and scripts/sequrity_cli.py CLI_VERSION ({cli_version!r})"
        )

    return "ok" if len(errors) == start_errs else "fail"


def verify_framework_defaults_and_findings_validator(
    modules: dict[str, str],
    errors: list[str],
    *,
    framework_defaults: list[dict[str, object]] | None = None,
    findings_validator=None,
) -> int:
    """Check 20: Verify FRAMEWORK_DEFAULTS mapping/fields and validate_findings_document seen-to-fail guard."""
    entries = cli.FRAMEWORK_DEFAULTS if framework_defaults is None else framework_defaults
    validator = cli.validate_findings_document if findings_validator is None else findings_validator

    if not isinstance(entries, (list, tuple)) or not entries:
        errors.append("Check 20: cli.FRAMEWORK_DEFAULTS is missing or empty")
        return 0

    for idx, entry in enumerate(entries):
        if not isinstance(entry, dict):
            errors.append(f"Check 20: FRAMEWORK_DEFAULTS[{idx}] must be a dict")
            continue
        name = entry.get("name")
        if not isinstance(name, str) or not name.strip():
            errors.append(f"Check 20: FRAMEWORK_DEFAULTS[{idx}] is missing a non-empty 'name'")
            label = f"FRAMEWORK_DEFAULTS[{idx}]"
        else:
            label = f"FRAMEWORK_DEFAULTS[{idx}] ({name})"
        mod = entry.get("module")
        if not isinstance(mod, str) or mod not in modules:
            errors.append(f"Check 20: {label} maps to unknown sequrity.md module §{mod}")
        files = entry.get("files")
        if not isinstance(files, (list, tuple)) or not files or not all(isinstance(f, str) and f.strip() for f in files):
            errors.append(f"Check 20: {label} must have a non-empty 'files' list")
        defaults = entry.get("defaults")
        if (
            not isinstance(defaults, (list, tuple))
            or not defaults
            or not all(isinstance(d, str) and d.strip() for d in defaults)
        ):
            errors.append(f"Check 20: {label} must have a non-empty 'defaults' list")

    clean_needs_validation = [
        {
            "fingerprint": "auth:needs-val:proxy-header-check",
            "verdict": "needs_validation",
            "validation_plan": {"deployment": "Verify edge proxy strips and overwrites X-Forwarded-For"},
        }
    ]
    clean_errs = validator(clean_needs_validation)
    if clean_errs:
        errors.append(
            f"Check 20: validate_findings_document rejected clean minimal needs_validation item: {clean_errs[:3]}"
        )

    planted_needs_validation = [
        {
            "fingerprint": "auth:needs-val:proxy-header-check",
            "verdict": "needs_validation",
            "severity": {"overall_severity": "high"},
            "validation_plan": {"deployment": "Verify edge proxy strips and overwrites X-Forwarded-For"},
        }
    ]
    planted_errs = validator(planted_needs_validation)
    if not planted_errs or not any("severity" in err.lower() for err in planted_errs):
        errors.append(
            "Check 20: validate_findings_document failed to reject planted needs_validation item carrying severity"
        )

    return len(entries)


# Part 10.1 is the source of truth for which control IDs a module claims.
# A rule tag matches only when that exact ID (ranges expanded) appears in a
# cross-walk row whose section list includes the rule's module. A parent ID
# does not grant its children, and a child ID does not satisfy a parent.
_DASH = r"[\u2013\u2014-]"
_FW_RE = re.compile(
    r"NIST\s+SP\s+800-53|NIST\s+800-53|NIST\s+CSF|NIST\s+AI\s+RMF|"
    r"ISO/IEC\s*27001|ISO\s*27001|ISO\s*27701|ISO\s*42001|SOC\s*2|"
    r"FedRAMP|EU\s+AI\s+Act|EU\s+CRA|EU\s+CSRD|AU\s+ISM|VN\s+Decree(?:\s+356)?|"
    r"NZISM|UK\s+CE|HIPAA|GDPR|CCPA|DPDPA|LGPD|PCI|DORA|SWIFT|NIS2|ITAR|"
    r"\bEAR\b|TSA|TISAX|TPRM|CMMC|SOX|WCAG|\bCIS\b|SLSA|OWASP|\bCRA\b",
    re.IGNORECASE,
)
_FW_CANON = {
    "nist sp 800-53": "NIST-800-53",
    "nist 800-53": "NIST-800-53",
    "nist csf": "NIST-CSF",
    "nist ai rmf": "NIST-AI",
    "iso/iec 27001": "ISO27001",
    "iso 27001": "ISO27001",
    "iso 27701": "ISO27701",
    "iso 42001": "ISO42001",
    "soc 2": "SOC2",
    "soc2": "SOC2",
    "fedramp": "FedRAMP",
    "eu ai act": "EU-AI-Act",
    "eu cra": "CRA",
    "eu csrd": "CSRD",
    "au ism": "AU-ISM",
    "vn decree": "VN-PDPL",
    "vn decree 356": "VN-PDPL",
    "nzism": "NZISM",
    "uk ce": "UK-CE",
    "hipaa": "HIPAA",
    "gdpr": "GDPR",
    "ccpa": "CCPA",
    "dpdpa": "DPDPA",
    "lgpd": "LGPD",
    "pci": "PCI",
    "dora": "DORA",
    "swift": "SWIFT",
    "nis2": "NIS2",
    "itar": "ITAR",
    "ear": "EAR",
    "tsa": "TSA",
    "tisax": "TISAX",
    "tprm": "TPRM",
    "cmmc": "CMMC",
    "sox": "SOX",
    "wcag": "WCAG",
    "cis": "CIS",
    "slsa": "SLSA",
    "owasp": "OWASP",
    "cra": "CRA",
}
_RULE_FW = {
    "soc2": "SOC2",
    "iso27001": "ISO27001",
    "pci": "PCI",
    "owasp": "OWASP",
    "iso42001": "ISO42001",
    "cra": "CRA",
    "eu-ai-act": "EU-AI-Act",
    "nist-csf": "NIST-CSF",
    "nist-800-53": "NIST-800-53",
    "nist-ai": "NIST-AI",
    "cis": "CIS",
    "slsa": "SLSA",
    "gdpr": "GDPR",
    "swift": "SWIFT",
    "dora": "DORA",
    "hipaa": "HIPAA",
    "fedramp": "FedRAMP",
    "cmmc": "CMMC",
    "sox": "SOX",
    "nis2": "NIS2",
    "itar": "ITAR",
    "ear": "EAR",
    "au-ism": "AU-ISM",
}
_CROSSWALK_REQUIRED = ("4.10", "8.3")


def canon_id(value: str) -> str:
    text = value.strip().lower().replace("\u2013", "-").replace("\u2014", "-")
    return re.sub(r"\s+", "", text)


def _canon_fw_name(raw: str) -> str:
    key = re.sub(r"\s+", " ", raw.strip().lower())
    return _FW_CANON.get(key, raw.strip())


def _bounded_ints(start: int, end: int) -> list[int] | None:
    if end < start or end - start > 40:
        return None
    return list(range(start, end + 1))


def _split_top_slashes(token: str) -> list[str]:
    parts: list[str] = []
    buf: list[str] = []
    depth = 0
    for ch in token:
        if ch == "(":
            depth += 1
            buf.append(ch)
        elif ch == ")":
            depth = max(0, depth - 1)
            buf.append(ch)
        elif ch == "/" and depth == 0:
            parts.append("".join(buf).strip())
            buf = []
        else:
            buf.append(ch)
    tail = "".join(buf).strip()
    if tail:
        parts.append(tail)
    return parts


def _expand_piece(piece: str, art: bool, annex: str | None) -> tuple[list[str], bool, str | None]:
    token = piece.strip()
    if not token:
        return [], art, annex
    # Incident-clock parentheticals (`72h`, `14d`, `1mo`) are not control IDs.
    if re.fullmatch(r"\d+(?:\.\d+)?(?:h|d|mo|bd)", token, re.IGNORECASE):
        return [], art, annex
    if re.fullmatch(rf"\d+\s*{_DASH}\s*\d+d", token, re.IGNORECASE):
        return [], art, annex
    match = re.fullmatch(rf"A\.(\d+)\s*{_DASH}\s*A\.(\d+)", token, re.IGNORECASE)
    if match:
        nums = _bounded_ints(int(match.group(1)), int(match.group(2)))
        if nums:
            return [f"A.{n}" for n in nums], False, None
    match = re.fullmatch(rf"(A\.\d+)\.(\d+)\s*{_DASH}\s*(\d+)", token, re.IGNORECASE)
    if match:
        nums = _bounded_ints(int(match.group(2)), int(match.group(3)))
        if nums:
            return [f"{match.group(1)}.{n}" for n in nums], False, None
    match = re.fullmatch(rf"([A-Z]+)(\d+)\.(\d+)\s*{_DASH}\s*(\d+)\.(\d+)", token)
    if match and match.group(2) == match.group(4):
        nums = _bounded_ints(int(match.group(3)), int(match.group(5)))
        if nums:
            return [f"{match.group(1)}{match.group(2)}.{n}" for n in nums], False, None
    match = re.fullmatch(rf"([A-Za-z]+)-(\d+)\s*{_DASH}\s*(\d+)", token)
    if match:
        nums = _bounded_ints(int(match.group(2)), int(match.group(3)))
        if nums:
            return [f"{match.group(1)}-{n}" for n in nums], False, None
    match = re.fullmatch(rf"Art\.\s*(\d+)\s*{_DASH}\s*(\d+)", token, re.IGNORECASE)
    if match:
        nums = _bounded_ints(int(match.group(1)), int(match.group(2)))
        if nums:
            return [f"Art.{n}" for n in nums], True, None
    match = re.fullmatch(rf"(\d+)\s*{_DASH}\s*(\d+)", token)
    if match and art:
        nums = _bounded_ints(int(match.group(1)), int(match.group(2)))
        if nums:
            return [f"Art.{n}" for n in nums], True, annex
    match = re.fullmatch(r"(\d+)", token)
    if match and art:
        return [f"Art.{match.group(1)}"], True, annex
    match = re.fullmatch(r"\((\d+)\)", token)
    if match and annex:
        return [f"{annex}({match.group(1)})"], art, annex
    match = re.fullmatch(r"(Annex\s+I(?:\.[IVX]+)+)(\([^)]+\))?", token, re.IGNORECASE)
    if match:
        base = re.sub(r"\s+", " ", match.group(1))
        return [f"{base}{match.group(2) or ''}"], False, base
    match = re.fullmatch(r"Art\.\s*(\d+(?:\([^)]+\))*)", token, re.IGNORECASE)
    if match:
        return [f"Art.{match.group(1).replace(' ', '')}"], True, None
    return [re.sub(r"\s+", " ", token)], False, None


def _ids_in_span(span: str) -> list[str]:
    groups = re.findall(r"`([^`]+)`", span)
    if not groups:
        return []
    pieces: list[str] = []
    for group in groups:
        pieces.extend(_split_top_slashes(group))
    found: list[str] = []
    art = False
    annex: str | None = None
    for piece in pieces:
        ids, art, annex = _expand_piece(piece, art, annex)
        found.extend(ids)
    return found


def _claims_in_cell(cell: str) -> set[tuple[str, str]]:
    hits = list(_FW_RE.finditer(cell))
    claims: set[tuple[str, str]] = set()
    for index, hit in enumerate(hits):
        framework = _canon_fw_name(hit.group(0))
        end = hits[index + 1].start() if index + 1 < len(hits) else len(cell)
        ids = _ids_in_span(cell[hit.end() : end])
        if ids:
            claims.update((framework, cid) for cid in ids)
        else:
            claims.add((framework, "*"))
    return claims


def _modules_in_cell(cell: str) -> list[str]:
    found: list[str] = []
    pattern = re.compile(rf"§(\d+)\.(\d+)(?:\s*{_DASH}\s*(?:(\d+)\.)?(\d+))?")
    for match in pattern.finditer(cell):
        major = int(match.group(1))
        start = int(match.group(2))
        end_s = match.group(4)
        if end_s is None:
            found.append(f"{major}.{start}")
            continue
        end_major = match.group(3)
        if end_major is not None and int(end_major) != major:
            continue
        nums = _bounded_ints(start, int(end_s))
        if not nums:
            continue
        found.extend(f"{major}.{n}" for n in nums)
    return found


def _crosswalk_rows(text: str) -> list[list[str]]:
    lines = text.splitlines()
    start = next((i for i, line in enumerate(lines) if line.startswith("### 10.1 ")), None)
    if start is None:
        return []
    rows: list[list[str]] = []
    for line in lines[start + 1 :]:
        if line.startswith("| **"):
            rows.append([cell.strip() for cell in line.strip().strip("|").split("|")])
        elif rows:
            break
    return rows


def parse_crosswalk(text: str) -> tuple[dict[str, set[tuple[str, str]]], list[str]]:
    """Map each playbook module to the control IDs Part 10.1 names for it.

    ``(\"FRAMEWORK\", \"*\")`` means the row names that framework with no control ID.
    """
    rows = _crosswalk_rows(text)
    if not rows:
        return {}, ["Part 10.1 cross-walk table was not found"]
    errors: list[str] = []
    claims: dict[str, set[tuple[str, str]]] = {}
    for cells in rows:
        if len(cells) != 6:
            label = cells[0][:60] if cells else "(empty)"
            errors.append(f"Part 10.1 cross-walk row has {len(cells)} cells, expected 6: {label}")
            continue
        modules = _modules_in_cell(cells[1])
        if not modules:
            errors.append(f"Part 10.1 cross-walk row has no § sections: {cells[0][:60]}")
            continue
        cell_claims: set[tuple[str, str]] = set()
        for cell in cells[2:5]:
            cell_claims.update(_claims_in_cell(cell))
        for module in modules:
            claims.setdefault(module, set()).update(cell_claims)
    return claims, errors


def parse_rule_control_tags(controls: str) -> list[tuple[str, str]]:
    tags: list[tuple[str, str]] = []
    for part in re.split(r"\s*\|\s*", controls.strip()):
        if not part:
            continue
        if ":" in part:
            framework, cid = part.split(":", 1)
            key = framework.strip().lower()
            tags.append((_RULE_FW.get(key, framework.strip()), cid.strip()))
        else:
            key = part.strip().lower()
            tags.append((_RULE_FW.get(key, part.strip()), ""))
    return tags


def tag_is_claimed(framework: str, cid: str, claimed: set[tuple[str, str]]) -> bool:
    if cid == "":
        return any(got_fw == framework and got_id == "*" for got_fw, got_id in claimed)
    want = canon_id(cid)
    return any(got_fw == framework and got_id != "*" and canon_id(got_id) == want for got_fw, got_id in claimed)


def _format_tag(framework: str, cid: str) -> str:
    return framework if not cid else f"{framework}:{cid}"


def control_tag_mismatches(playbook_text: str, catalog: dict[str, dict[str, object]]) -> list[str]:
    """Fail when §4.10 or §8.3 is absent, or a rule tag is not in its module's cross-walk claims."""
    claims, errors = parse_crosswalk(playbook_text)
    if not claims and errors:
        return errors
    found = list(errors)
    for module in _CROSSWALK_REQUIRED:
        concrete = {item for item in claims.get(module, set()) if item[1] != "*"}
        if not concrete:
            found.append(f"Part 10.1 cross-walk does not cover §{module}")
    for rule_id in sorted(catalog):
        meta = catalog[rule_id]
        module = str(meta.get("module", ""))
        owned = claims.get(module)
        for framework, cid in parse_rule_control_tags(str(meta.get("controls", ""))):
            shown = _format_tag(framework, cid)
            if owned is None:
                found.append(
                    f"{rule_id} §{module} tag {shown} is not claimed by the Part 10.1 cross-walk (module not listed)"
                )
            elif not tag_is_claimed(framework, cid, owned):
                found.append(f"{rule_id} §{module} tag {shown} is not claimed by the Part 10.1 cross-walk")
    return found


def run_checks(root: Path | None = None, *, report: bool = False) -> list[str]:
    """Run every validator check. `root` defaults to this repository.

    Planted-defect tests pass a temp copy so each check can be seen to fail
    without mutating the real tree.
    """
    tree = ROOT if root is None else root.resolve()
    doc = tree / "sequrity.md"
    lite_doc = tree / "sequrity-lite.md"
    workflows_dir = tree / ".github" / "workflows"
    errors: list[str] = []
    txt = doc.read_text(encoding="utf-8")
    lines = txt.splitlines()

    # 1. Extract code blocks & headings
    blocks: list[tuple[str, int, int, str]] = []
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

    if in_code:
        errors.append("Unbalanced fenced code block (odd number of ``` delimiters)")

    slug_to_line = index_headings(lines)

    # 2. Validate all internal #anchor links + verify documented start lines in TOC/Slicing Table
    in_code = False
    anchor_count = 0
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
    coord_errors, coord_count = stale_coordinate_errors(lines, slug_to_line)
    errors.extend(coord_errors)

    import sync_coordinates

    _rewritten, coord_drifts, coord_struct, _coord_n = sync_coordinates.rewrite_text(txt, doc)
    if coord_struct:
        errors.extend(f"coordinate sync: {msg}" for msg in coord_struct)
    elif coord_drifts:
        errors.append(
            f"TOC/slicing coordinate drift ({len(coord_drifts)} line(s)); "
            "run: python3 scripts/sync_coordinates.py --write"
        )

    # 3. Validate Markdown table column counts
    validate_markdown_tables(lines, "sequrity.md", errors)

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
                if s.startswith("rg ") and rg_line_has_nested_alternate(s):
                    errors.append(
                        f"L{sl + offset}: rg glob uses a nested alternate group, which ripgrep 14 rejects: {s[:100]}"
                    )
                if s.startswith("rg ") and not s.endswith("\\"):
                    rg_checked += 1
                    r = subprocess.run(
                        ["bash", "-c", s],
                        cwd=str(tree),
                        stdin=subprocess.DEVNULL,
                        capture_output=True,
                        text=True,
                    )
                    if r.returncode == 2:
                        errors.append(f"L{sl + offset}: rg exited rc=2: {r.stderr.strip()[:100]}")
                    elif any(
                        out_line.split(":", 1)[0].removeprefix("./") == "sequrity.md"
                        for out_line in r.stdout.splitlines()
                    ):
                        errors.append(f"L{sl + offset}: rg self-hit on sequrity.md: {s[:80]}")

    # 6. Exhaustive `sequrity_slice` verification across ALL Parts & ALL H3 modules
    parts, modules = cli.parse_playbook_sections(doc)
    errors.extend(section_28_errors(modules.get("2.8")))
    errors.extend(section_29_errors(modules.get("2.9")))
    for module_id in LOCKIN_SECTION_28_IDS:
        errors.extend(lockin_section_28_ref_errors(module_id, modules.get(module_id)))
    errors.extend(prompt_g_errors(parts.get("0")))
    slice_defs = [l.strip() for l in lines if l.strip().startswith("sequrity_slice()")]
    slices_verified = 0
    if not slice_defs:
        errors.append("sequrity_slice() helper definition not found in sequrity.md")
    else:
        slice_def = slice_defs[0]
        for kind, mapping in (("Part", parts), ("Module", modules)):
            for cid, expected in mapping.items():
                r_sl = subprocess.run(
                    ["bash", "-c", f"{slice_def}\nsequrity_slice {cid}"],
                    cwd=str(tree),
                    capture_output=True,
                    text=True,
                )
                out_l = r_sl.stdout.splitlines()
                while out_l and out_l[-1].strip() in ("", "---"):
                    out_l.pop()
                exp_l = expected.splitlines()
                fences = sum(1 for l in out_l if l.strip().startswith("```"))
                if r_sl.returncode != 0 or out_l != exp_l or fences % 2 != 0:
                    errors.append(
                        f"sequrity_slice {kind} {cid} failed (rc={r_sl.returncode}, "
                        f"got {len(out_l)}L vs {len(exp_l)}L, fences={fences})"
                    )
                else:
                    slices_verified += 1

    # 7. Automated §3.2 Secret Regex Suite (compile + synthetic matches + ReDoS timing)
    regex_count, max_redos_ms = verify_secret_regex_suite(modules.get("3.2", ""), errors)

    # 8. Validate sequrity-lite.md
    lite_lines, lite_toks = verify_lite_edition(errors, lite_doc)

    # 9. Strict self-audit of .github/workflows/*.yml
    wf_count = verify_workflows(errors, workflows_dir)

    # 10. Hygiene: zero unpinned actions/*@vN and zero LLM/vendor lock-in pre-10.3
    unpinned = re.findall(r"uses:\s*actions/[A-Za-z0-9_-]+@v\d+", txt)
    if unpinned:
        errors.append(f"Unpinned GitHub Actions tags found: {unpinned}")

    body_pre_attr = txt.split("### 10.3 Attribution")[0]
    for i, line in enumerate(body_pre_attr.splitlines(), 1):
        if VENDOR_PAT.search(line):
            errors.append(f"L{i}: vendor/LLM lock-in term found outside Part 10.3: {line.strip()[:100]}")

    # 11. Prose §X.Y cross-reference integrity
    sec_refs_checked = verify_prose_section_refs(set(modules.keys()), errors, (doc, lite_doc))

    # 15. §2.2/§2.3 and the lite control subsection reject offensive procedure phrases
    defensive_sections_checked = verify_defensive_section_phrases(modules, errors, lite_doc)

    # 12 & 14. CLI 100% routing coverage, all 50 rules verified, ReDoS check & repo self-scan dogfooding
    scan_rules_count, max_scan_ms = verify_cli_routing_rules_and_self_scan(modules, errors, tree)

    # 16. §4.10 / §8.3 are in the Part 10.1 cross-walk, and rule tags are a subset of that module's claims
    errors.extend(control_tag_mismatches(txt, cli.get_all_rule_catalog()))

    # 13. Reusable action.yml & .pre-commit-hooks.yaml security & syntax audit
    integrations_checked = verify_action_and_precommit(errors, tree)

    # 20. FRAMEWORK_DEFAULTS module/fields check & validate_findings_document seen-to-fail guard
    fw_defaults_count = verify_framework_defaults_and_findings_validator(modules, errors)

    # 21. Part 9A.0/9B.0/9C.0 and lite regulatory freshness stamps
    freshness_checked = verify_part9_freshness_stamps(modules, errors, lite_doc)

    # 22. Packaging & version sync across scripts/sequrity_cli.py, pyproject.toml, and _build_backend.py
    pkg_sync_status = verify_packaging_and_version_sync(errors, root)

    if report:
        rg_ver = ripgrep_version()
        print(
            f"sequrity QA: {len(lines):,}L | {len(blocks)} blocks | {anchor_count} anchors | "
            f"{coord_count} coords | {sec_refs_checked} §refs | syntax={counts} | rg_live={rg_checked} | "
            f"rg={rg_ver!r} | "
            f"slices={slices_verified}/{len(parts) + len(modules)} | "
            f"regex={regex_count} ({max_redos_ms:.2f}ms) | scan_rules={scan_rules_count} ({max_scan_ms:.2f}ms) | "
            f"fw_defaults={fw_defaults_count} | grc_freshness={freshness_checked}/4 | "
            f"lite={lite_lines}L (~{lite_toks:,} tok) | workflows={wf_count} | integrations={integrations_checked} | "
            f"defensive_sections={defensive_sections_checked} | pkg_sync={pkg_sync_status} | errors={len(errors)}"
        )
        if errors:
            for e in errors:
                print(f"  ERROR: {e}", file=sys.stderr)
        else:
            print("ALL CHECKS PASSED.")
    return errors


def main() -> int:
    errors = run_checks(report=True)
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
