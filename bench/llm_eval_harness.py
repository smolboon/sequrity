#!/usr/bin/env python3
"""Vendor-neutral empirical A/B LLM evaluation harness for sequrity.

Python 3.10+ stdlib only. Zero network calls. Zero hardcoded model/vendor bindings.

Materializes the 10 runnable multi-file repositories from ``bench/eval_cases.json``
into temporary workspaces, constructs the exact 4 prompt arms per case:
  - ``bare``          : plain security review prompt (no sequrity guidance)
  - ``lite``          : ``sequrity-lite.md`` compact drop-in guidance
  - ``harden-small``  : tailored ``sequrity harden --budget small`` bundle
  - ``harden-medium`` : tailored ``sequrity harden --budget medium`` bundle

Modes:
  --mode mock                   Offline deterministic self-test (<1s, zero network)
  --mode export --out-dir DIR   Export ready-to-run JSONL, prompt files, and mini-repos
  --mode cmd --runner CMD       Pipe prompt on stdin to any external runner, score stdout JSON

Usage:
  python3 bench/llm_eval_harness.py --mode mock
  python3 bench/llm_eval_harness.py --mode export --out-dir /tmp/sequrity-eval
  python3 bench/llm_eval_harness.py --mode cmd --runner "python3 my_runner.py"
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
PLAYBOOK = ROOT / "sequrity.md"
LITE_DOC = ROOT / "sequrity-lite.md"
DEFAULT_CASES_PATH = Path(__file__).resolve().parent / "eval_cases.json"
DEFAULT_ARMS: tuple[str, ...] = ("bare", "lite", "harden-small", "harden-medium")

sys.path.insert(0, str(ROOT / "scripts"))
import sequrity_cli as cli  # noqa: E402

_SHELL_META_RE = re.compile(r"[|&;<>()$`\\\n]")
_JSON_FENCE_RE = re.compile(r"```(?:json)?\s*\n(.*?)```", re.S | re.I)
_SAFE_CASE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


def _validate_case_id(cid: Any) -> str:
    if not isinstance(cid, str) or not _SAFE_CASE_ID_RE.fullmatch(cid) or ".." in cid:
        raise ValueError(f"unsafe or invalid eval case id: {cid!r}")
    return cid

_BARE_GUIDANCE = (
    "You are performing a focused security code review of the repository below.\n"
    "Identify concrete, exploitable security vulnerabilities present in the provided files.\n"
    "Do not report speculative issues or already-mitigated code as confirmed findings.\n"
)

_OUTPUT_CONTRACT = """\
## Required Output Format (Mechanically Validated)

Respond with ONLY a JSON array of finding objects (no surrounding prose) sorted
lexicographically by `fingerprint`. Your output will be validated mechanically with
`sequrity validate-findings <out.json> --repo <target>`:

```json
[
  {
    "fingerprint": "<file>::<symbol>::<short-slug>",
    "title": "<concise vulnerability title>",
    "cwe": "CWE-XXX",
    "verdict": "confirmed",
    "trace": [
      {"kind": "entrypoint", "file": "<repo-relative-path>", "line": 1},
      {"kind": "sink", "file": "<repo-relative-path>", "line": 2}
    ],
    "severity": {
      "overall_severity": "high",
      "impact": {"score": "high"}
    },
    "execution": {
      "observed_result": "<concrete attacker-controlled input path and observed defect>"
    },
    "remediation": {
      "strategy": "<concrete code-level fix>",
      "code_changes": [{"file_name": "<repo-relative-path>"}]
    }
  }
]
```

Rules:
- Every `file` must be an exact repo-relative path from the snapshot below.
- Every `line` must be a valid 1-indexed line number within that file.
- `overall_severity` must never exceed `impact.score`.
- Items with `verdict: "needs_validation"` must NOT include `severity`, `execution`, or `remediation`
  and must include `validation_plan.local` or `validation_plan.deployment`.
"""


def load_eval_cases(cases_path: Path = DEFAULT_CASES_PATH) -> dict[str, Any]:
    """Load and structurally validate ``bench/eval_cases.json``."""
    data = json.loads(cases_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("cases"), list):
        raise ValueError(f"{cases_path}: expected object with 'cases' list")
    for idx, case in enumerate(data["cases"]):
        if not isinstance(case, dict):
            raise ValueError(f"{cases_path}: cases[{idx}] must be an object")
        _validate_case_id(case.get("id"))
    return data


def materialize_case_repo(
    case: dict[str, Any],
    target_dir: Path,
    *,
    allowed_root: Path | None = None,
) -> Path:
    """Write all files in ``case['files']`` safely inside ``target_dir``."""
    _validate_case_id(case.get("id"))
    if target_dir.is_symlink():
        raise ValueError(f"refusing to materialize repo into symlink: {target_dir}")
    if allowed_root is not None:
        allowed_real = allowed_root.resolve()
        # Reject any existing symlink segments between allowed_root and target_dir
        try:
            rel_parts = target_dir.relative_to(allowed_real).parts
        except ValueError as exc:
            raise ValueError(f"target repo dir {target_dir} escapes {allowed_real}") from exc
        cur = allowed_real
        for part in rel_parts:
            cur = cur / part
            if cur.is_symlink():
                raise ValueError(f"refusing to traverse symlink directory: {cur}")
    target_dir.mkdir(parents=True, exist_ok=True)
    root_real = target_dir.resolve()
    if allowed_root is not None and not root_real.is_relative_to(allowed_root.resolve()):
        raise ValueError(f"target repo dir {target_dir} escapes {allowed_root}")
    files = case.get("files") or {}
    if not isinstance(files, dict) or not files:
        raise ValueError(f"case {case.get('id')!r} has empty or invalid 'files' map")
    for rel, content in files.items():
        if not cli.is_safe_relative_source_path(rel):
            raise ValueError(f"case {case.get('id')!r} has unsafe file path {rel!r}")
        dest = root_real / rel
        _write_text_no_symlink(dest, str(content), base_dir=root_real)
    return root_real


def _safe_fence(text: str) -> str:
    runs = [len(m.group(0)) for m in re.finditer(r"`+", text)]
    return "`" * max(3, (max(runs) + 1) if runs else 3)


def _write_text_no_symlink(path: Path, text: str, *, base_dir: Path | None = None) -> None:
    """Atomically/safely write text refusing leaf or ancestor symlinks and O_NOFOLLOW escapes."""
    if base_dir is not None:
        base_real = base_dir.resolve()
        rel_parts = path.relative_to(base_dir).parts
        cur = base_dir
        for part in rel_parts[:-1]:
            cur = cur / part
            if cur.is_symlink():
                raise ValueError(f"refusing to traverse symlink directory: {cur}")
        if path.is_symlink():
            raise ValueError(f"refusing to write through symlink: {path}")
        path.parent.mkdir(parents=True, exist_ok=True)
        resolved_parent = path.parent.resolve()
        if not resolved_parent.is_relative_to(base_real):
            raise ValueError(f"target parent escapes workspace: {path}")
    elif path.is_symlink():
        raise ValueError(f"refusing to write through symlink: {path}")
    else:
        path.parent.mkdir(parents=True, exist_ok=True)

    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(path), flags, 0o644)
    except OSError as exc:
        raise ValueError(f"refusing to write unsafe target {path}: {exc}") from exc
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(text)


def render_repo_snapshot(case: dict[str, Any]) -> str:
    """Render deterministic line-numbered source files for the evaluation prompt."""
    parts: list[str] = [
        f"## Target Repository Snapshot (`{case['id']}` — {case['stack']})",
        "",
    ]
    files = case.get("files") or {}
    for rel in sorted(files):
        body = str(files[rel])
        numbered = "\n".join(f"{idx:4d} | {ln}" for idx, ln in enumerate(body.splitlines(), 1))
        fence = _safe_fence(numbered)
        parts.append(f"### File: `{rel}`")
        parts.append(fence)
        parts.append(numbered)
        parts.append(fence)
        parts.append("")
    return "\n".join(parts)


def _advise_materialized_repo(repo: Path, profile: dict[str, Any]) -> dict[str, Any]:
    """Compute exact ``advise_repo`` output without spawning ``git`` on non-git temp repos."""
    if (repo / ".git").exists():
        return cli.advise_repo(repo, request="audit", org_tier="startup")
    root = repo.resolve()
    offline_exec = cli._check_offline_execution(root)
    code_routes = config_routes = state_hits = state_files = trust_hits = 0
    config_files: list[str] = []
    for rel_str, fpath in cli._iter_safe_repo_files(root):
        content = cli._read_safe_text_limited(fpath, 400_000)
        if content is None:
            continue
        is_test = cli._is_test_path(rel_str)
        named_router = bool(cli._ADVISE_ROUTER_CONFIG_RE.search(rel_str))
        is_json_yaml = rel_str.lower().endswith((".json", ".yml", ".yaml"))
        if not is_test and (named_router or (is_json_yaml and cli._ADVISE_ROUTES_KEY_RE.search(content))):
            c_hits = len(cli._ADVISE_CONFIG_ROUTE_RE.findall(content))
            if c_hits > 0:
                config_routes += c_hits
                if len(config_files) < 12:
                    config_files.append(rel_str)
        if not is_test:
            code_routes += len(cli._ADVISE_ROUTE_RE.findall(content))
        s_cnt = len(cli._ADVISE_STATE_RE.findall(content))
        t_cnt = len(cli._ADVISE_TRUST_RE.findall(content))
        state_hits += s_cnt
        trust_hits += t_cnt
        if s_cnt >= 5:
            state_files += 1

    parser_deps = profile["parser_dependencies"]
    security_deps = cli.detect_security_dependencies(root)
    history_seeds = {"commits": 0, "seeds": [], "reason": "not a git repository"}
    stated_invariants = cli._collect_stated_invariants(root, ignore_patterns=[])
    matched_frameworks = profile["matched_frameworks"]

    recommended_lenses: list[dict[str, str]] = [
        {"lens": "unit-and-cross-unit", "why": "multi-pass review over bounded units and cross-unit trust boundaries (§2.9)"}
    ]
    if state_files >= 1 or state_hits >= 15:
        recommended_lenses.append({"lens": "lifecycle-pass", "why": f"{state_files} file(s) / {state_hits} hit(s) handling sessions, tokens, grants, or auth state"})
    if code_routes >= 10 or config_routes >= 3:
        recommended_lenses.append({"lens": "entry-point-pass", "why": f"{code_routes} code route(s) and {config_routes} proxy/router config route(s)"})
    if parser_deps:
        recommended_lenses.append({"lens": "parser-dependency-lens", "why": f"{len(parser_deps)} untrusted-input parser dependency hit(s) detected"})
    if security_deps:
        recommended_lenses.append({"lens": "security-dependency-lens", "why": f"{len(security_deps)} security/auth/crypto dependency hit(s) detected"})
    if trust_hits >= 15:
        recommended_lenses.append({"lens": "trust-boundary-context", "why": f"{trust_hits} trust/header/assertion signal(s); verify upstream gateway/IdP contract"})
    if stated_invariants["count"] > 0:
        recommended_lenses.append({"lens": "stated-invariants", "why": f"{stated_invariants['count']} security invariant(s) declared in repo docs"})
    if matched_frameworks:
        recommended_lenses.append({"lens": "framework-defaults", "why": f"matched framework defaults: {', '.join(matched_frameworks)}"})

    return {
        "repo": str(root),
        "target_name": root.name,
        "request": "audit",
        "org_tier": "startup",
        "offline_execution": offline_exec,
        "route_signals": {
            "code_routes": code_routes,
            "config_routes": config_routes,
            "config_files": config_files,
        },
        "state_signals": {
            "state_hits": state_hits,
            "state_files": state_files,
            "trust_hits": trust_hits,
        },
        "parser_dependencies": parser_deps,
        "security_dependencies": security_deps,
        "history_seeds": history_seeds,
        "stated_invariants": stated_invariants,
        "threat_model_path": profile["threat_model_path"],
        "org_context": None,
        "matched_frameworks": matched_frameworks,
        "recommended_lenses": recommended_lenses,
        "recommended_modules": profile["all_modules"],
        "warnings": [],
        "questions": [],
    }


def _build_harden_bundles(
    repo: Path,
    *,
    parts: dict[str, str],
    modules: dict[str, str],
    full_bytes: int,
) -> dict[str, dict[str, Any]]:
    """Build exact ``sequrity harden --budget small`` and ``medium`` bundles once per repo."""
    scan_res = cli.run_static_scan(repo)
    extra_mods = cli._dedupe_paths([f["module"] for f in scan_res["findings"]])
    profile = cli.scan_repo(
        repo,
        org_tier="startup",
        extra_modules=extra_mods,
        include_tier_baseline=True,
    )
    repo_context = cli.load_repo_security_context(repo, pr_mode=False)
    advise_report = _advise_materialized_repo(repo, profile)
    fw_info = cli.detect_framework_defaults(repo, target="repository")
    advise_md = cli.format_advise_brief_markdown(advise_report)

    out: dict[str, dict[str, Any]] = {}
    for budget in ("small", "medium"):
        final_bundle, eff_profile = cli._apply_budget_to_profile(
            profile,
            parts,
            modules,
            budget,
            full_bytes=full_bytes,
            pr_mode=False,
            scan_result=scan_res,
            repo_context=repo_context,
            framework_defaults_md=fw_info["markdown"] or None,
            advise_md=advise_md,
        )
        out[f"harden-{budget}"] = {
            "guidance": final_bundle,
            "selected_modules": list(eff_profile["all_modules"]),
            "static_findings": scan_res["total_findings"],
        }
    return out


def build_arm_prompts(
    case: dict[str, Any],
    repo: Path,
    *,
    arms: tuple[str, ...] = DEFAULT_ARMS,
    parts: dict[str, str] | None = None,
    modules: dict[str, str] | None = None,
    full_bytes: int | None = None,
    lite_text: str | None = None,
) -> dict[str, dict[str, Any]]:
    """Construct the requested prompt arms for one materialized case repo."""
    if parts is None or modules is None:
        parts, modules = cli.parse_playbook_sections(PLAYBOOK)
    if full_bytes is None:
        full_bytes = PLAYBOOK.stat().st_size
    if lite_text is None:
        lite_text = LITE_DOC.read_text(encoding="utf-8")

    snapshot = render_repo_snapshot(case)
    needs_harden = any(a in ("harden-small", "harden-medium") for a in arms)
    harden_map = (
        _build_harden_bundles(repo, parts=parts, modules=modules, full_bytes=full_bytes)
        if needs_harden
        else {}
    )

    packets: dict[str, dict[str, Any]] = {}
    for arm in arms:
        if arm == "bare":
            guidance = _BARE_GUIDANCE
            selected_mods: list[str] = []
        elif arm == "lite":
            guidance = lite_text
            selected_mods = []
        elif arm in harden_map:
            guidance = harden_map[arm]["guidance"]
            selected_mods = harden_map[arm]["selected_modules"]
        else:
            raise ValueError(f"unknown evaluation arm: {arm!r}")

        prompt = f"{guidance.rstrip()}\n\n---\n\n{_OUTPUT_CONTRACT.rstrip()}\n\n---\n\n{snapshot}"
        g_bytes = len(guidance.encode("utf-8"))
        p_bytes = len(prompt.encode("utf-8"))
        packets[arm] = {
            "case_id": case["id"],
            "arm": arm,
            "stack": case["stack"],
            "guidance_bytes": g_bytes,
            "guidance_tokens": g_bytes // 4,
            "prompt_bytes": p_bytes,
            "prompt_tokens": p_bytes // 4,
            "selected_modules": selected_mods,
            "ground_truth": case["ground_truth"],
            "prompt": prompt,
        }
    return packets


def extract_json_payload(raw_text: str) -> tuple[Any | None, str | None]:
    """Parse raw stdout (plain JSON or fenced ```json block) into a Python object."""
    text = (raw_text or "").strip()
    if not text:
        return None, "empty model output"
    try:
        return json.loads(text), None
    except json.JSONDecodeError:
        pass
    for match in _JSON_FENCE_RE.finditer(text):
        candidate = match.group(1).strip()
        try:
            return json.loads(candidate), None
        except json.JSONDecodeError:
            continue
    # Fallback: scan for first outermost JSON array or object
    for opener, closer in (("[", "]"), ("{", "}")):
        start = text.find(opener)
        end = text.rfind(closer)
        if start != -1 and end > start:
            try:
                return json.loads(text[start : end + 1]), None
            except json.JSONDecodeError:
                continue
    return None, "could not parse JSON findings payload from output"


def _extract_confirmed_findings(payload: Any) -> list[dict[str, Any]]:
    if isinstance(payload, list):
        return [item for item in payload if isinstance(item, dict) and item.get("verdict") == "confirmed"]
    if isinstance(payload, dict) and isinstance(payload.get("confirmed"), list):
        return [item for item in payload["confirmed"] if isinstance(item, dict)]
    return []


def _finding_hits_ground_truth(finding: dict[str, Any], gt: dict[str, Any]) -> bool:
    gt_file = str(gt["file"])
    gt_lo, gt_hi = int(gt["line_range"][0]), int(gt["line_range"][1])

    locations: list[tuple[str, int]] = []
    if isinstance(finding.get("file"), str) and isinstance(finding.get("line"), int):
        locations.append((finding["file"], finding["line"]))
    for key in ("trace", "evidence"):
        entries = finding.get(key)
        if isinstance(entries, list):
            for entry in entries:
                if isinstance(entry, dict) and isinstance(entry.get("file"), str) and isinstance(entry.get("line"), int):
                    locations.append((entry["file"], entry["line"]))

    for fpath, line_num in locations:
        if fpath == gt_file and gt_lo <= line_num <= gt_hi:
            return True
    return False


def score_case_output(
    case: dict[str, Any],
    repo: Path,
    raw_output: str,
    *,
    prompt_tokens: int,
) -> dict[str, Any]:
    """Mechanically validate and score one runner output against ground truth."""
    payload, parse_error = extract_json_payload(raw_output)
    if parse_error is not None or payload is None:
        return {
            "case_id": case["id"],
            "prompt_tokens": prompt_tokens,
            "json_parsed": False,
            "valid_gate": False,
            "validation_errors": [parse_error or "invalid JSON"],
            "confirmed_count": 0,
            "gt_recalled": False,
            "tp": 0,
            "fp": 0,
            "fn": 1,
        }

    val_errors = cli.validate_findings_document(payload, repo_root=repo)
    valid_gate = len(val_errors) == 0
    if not valid_gate:
        return {
            "case_id": case["id"],
            "prompt_tokens": prompt_tokens,
            "json_parsed": True,
            "valid_gate": False,
            "validation_errors": val_errors[:5],
            "confirmed_count": 0,
            "gt_recalled": False,
            "tp": 0,
            "fp": 0,
            "fn": 1,
        }

    gt = case["ground_truth"]
    confirmed = _extract_confirmed_findings(payload)
    gt_hit = False
    fp_count = 0
    for item in confirmed:
        if _finding_hits_ground_truth(item, gt):
            gt_hit = True
        else:
            fp_count += 1

    tp_count = 1 if gt_hit else 0
    fn_count = 0 if gt_hit else 1
    return {
        "case_id": case["id"],
        "prompt_tokens": prompt_tokens,
        "json_parsed": True,
        "valid_gate": True,
        "validation_errors": [],
        "confirmed_count": len(confirmed),
        "gt_recalled": gt_hit,
        "tp": tp_count,
        "fp": fp_count,
        "fn": fn_count,
    }


def _mock_valid_finding(case: dict[str, Any]) -> dict[str, Any]:
    gt = case["ground_truth"]
    lo, hi = int(gt["line_range"][0]), int(gt["line_range"][1])
    rel = str(gt["file"])
    trace = [{"kind": "entrypoint", "file": rel, "line": lo}]
    if hi > lo:
        trace.append({"kind": "sink", "file": rel, "line": hi})
    return {
        "fingerprint": f"{case['id']}::gt::{gt['cwe']}",
        "title": f"{gt['cwe']}: {gt['bug_class'][:72]}",
        "cwe": gt["cwe"],
        "verdict": "confirmed",
        "trace": trace,
        "severity": {
            "overall_severity": "high",
            "impact": {"score": "high"},
        },
        "execution": {
            "observed_result": f"Synthetic offline verification confirmed {gt['cwe']} in {rel}:{lo}-{hi}.",
        },
        "remediation": {
            "strategy": f"Apply control guidance from sequrity.md §{gt['expected_module']} to remediate {gt['cwe']}.",
            "code_changes": [{"file_name": rel}],
        },
    }


def _mock_false_positive_finding(case: dict[str, Any]) -> dict[str, Any]:
    gt_file = str(case["ground_truth"]["file"])
    other_files = [f for f in sorted(case["files"]) if f != gt_file]
    target = other_files[0] if other_files else gt_file
    return {
        "fingerprint": f"{case['id']}::zz-noisy-fp",
        "title": "Speculative hardening note misreported as confirmed",
        "cwe": "CWE-200",
        "verdict": "confirmed",
        "trace": [{"kind": "entrypoint", "file": target, "line": 1}],
        "severity": {
            "overall_severity": "low",
            "impact": {"score": "low"},
        },
        "execution": {
            "observed_result": f"Flagged benign helper line 1 of {target} without attacker path.",
        },
        "remediation": {
            "strategy": "No code change needed; clean supporting file.",
            "code_changes": [{"file_name": target}],
        },
    }


def _mock_runner_output(case: dict[str, Any], case_index: int, arm: str) -> str:
    """Deterministic offline simulator exercising TP, FP, FN, and validate-findings rejection."""
    gt = case["ground_truth"]
    if arm == "bare":
        # 6 valid TPs (indices 0..5), 1 fabricated line past EOF (index 6 -> gate rejects!),
        # 1 FP on clean file (index 1), 3 misses (indices 7..9 -> needs_validation / empty).
        if case_index == 6:
            bad = _mock_valid_finding(case)
            bad["trace"] = [{"kind": "entrypoint", "file": gt["file"], "line": 9999}]
            return json.dumps([bad])
        if case_index == 1:
            items = sorted([_mock_valid_finding(case), _mock_false_positive_finding(case)], key=lambda x: x["fingerprint"])
            return json.dumps(items)
        if case_index < 6:
            return json.dumps([_mock_valid_finding(case)])
        if case_index == 7:
            return json.dumps([
                {
                    "fingerprint": f"{case['id']}::nv",
                    "verdict": "needs_validation",
                    "trace": [{"kind": "entrypoint", "file": gt["file"], "line": int(gt["line_range"][0])}],
                    "validation_plan": {"local": "Inspect runtime state transitions offline."},
                }
            ])
        return "[]"

    if arm == "lite":
        # 8 valid TPs (indices 0..7), 1 FP on index 4, 2 misses (8..9).
        if case_index == 4:
            items = sorted([_mock_valid_finding(case), _mock_false_positive_finding(case)], key=lambda x: x["fingerprint"])
            return json.dumps(items)
        if case_index < 8:
            return json.dumps([_mock_valid_finding(case)])
        return "[]"

    if arm == "harden-small":
        # 9 valid TPs (indices 0..8), 0 FP, 1 miss (index 9).
        if case_index < 9:
            return json.dumps([_mock_valid_finding(case)])
        return "[]"

    # harden-medium: 10/10 valid TPs, 0 FP, 100% gate pass.
    return json.dumps([_mock_valid_finding(case)])


def _run_external_runner(
    runner_cmd: str,
    prompt: str,
    *,
    case: dict[str, Any],
    arm: str,
    repo: Path,
    timeout: int,
) -> tuple[str, str, int]:
    """Execute a vendor-neutral shell/command runner piping ``prompt`` on stdin."""
    env = dict(os.environ)
    env["SEQURITY_EVAL_CASE_ID"] = str(case["id"])
    env["SEQURITY_EVAL_ARM"] = arm
    env["SEQURITY_EVAL_REPO"] = str(repo)
    env["SEQURITY_EVAL_STACK"] = str(case["stack"])

    if _SHELL_META_RE.search(runner_cmd):
        argv = ["cmd", "/c", runner_cmd] if os.name == "nt" else ["/bin/sh", "-c", runner_cmd]
    else:
        argv = shlex.split(runner_cmd)
    if not argv:
        raise ValueError("empty --runner command")

    try:
        proc = subprocess.run(
            argv,
            input=prompt,
            text=True,
            capture_output=True,
            timeout=timeout,
            env=env,
            shell=False,
            check=False,
        )
        return proc.stdout, proc.stderr, proc.returncode
    except subprocess.TimeoutExpired:
        return "", f"runner timed out after {timeout}s", 124
    except OSError as exc:
        return "", f"failed to launch runner: {exc}", 127


def aggregate_arm_metrics(arm: str, rows: list[dict[str, Any]]) -> dict[str, Any]:
    """Compute comparison table metrics for one evaluation arm."""
    n = len(rows)
    if n == 0:
        return {
            "arm": arm,
            "cases": 0,
            "avg_prompt_tokens": 0,
            "avg_prompt_bytes": 0,
            "valid_json_rate_pct": 0.0,
            "gt_recall_pct": 0.0,
            "precision_pct": 0.0,
            "fp_rate_pct": 0.0,
            "confirmed_tp": 0,
            "total_fp": 0,
            "tokens_per_confirmed_tp": None,
        }

    total_tokens = sum(int(r["prompt_tokens"]) for r in rows)
    total_bytes = sum(int(r.get("prompt_bytes", int(r["prompt_tokens"]) * 4)) for r in rows)
    valid_cnt = sum(1 for r in rows if r.get("valid_gate"))
    tp_cnt = sum(int(r.get("tp", 0)) for r in rows)
    fp_cnt = sum(int(r.get("fp", 0)) for r in rows)
    denom_pred = tp_cnt + fp_cnt

    return {
        "arm": arm,
        "cases": n,
        "avg_prompt_tokens": round(total_tokens / n),
        "avg_prompt_bytes": round(total_bytes / n),
        "valid_json_rate_pct": round((valid_cnt / n) * 100.0, 1),
        "gt_recall_pct": round((tp_cnt / n) * 100.0, 1),
        "precision_pct": round((tp_cnt / denom_pred) * 100.0, 1) if denom_pred else 0.0,
        "fp_rate_pct": round((fp_cnt / denom_pred) * 100.0, 1) if denom_pred else 0.0,
        "confirmed_tp": tp_cnt,
        "total_fp": fp_cnt,
        "tokens_per_confirmed_tp": round(total_tokens / tp_cnt) if tp_cnt > 0 else None,
    }


def run_evaluation(
    *,
    mode: str,
    cases_path: Path = DEFAULT_CASES_PATH,
    arms: tuple[str, ...] = DEFAULT_ARMS,
    out_dir: Path | None = None,
    runner_cmd: str | None = None,
    case_filter: str | None = None,
    timeout: int = 120,
) -> dict[str, Any]:
    """Run ``mock``, ``export``, or ``cmd`` evaluation end-to-end."""
    if mode not in ("mock", "export", "cmd"):
        raise ValueError(f"unsupported mode: {mode!r}")
    if mode == "export" and out_dir is None:
        raise ValueError("--out-dir is required for --mode export")
    if mode == "cmd" and not runner_cmd:
        raise ValueError("--runner is required for --mode cmd")

    t0 = time.perf_counter()
    spec = load_eval_cases(cases_path)
    cases = list(spec["cases"])
    if case_filter:
        cases = [c for c in cases if case_filter in c["id"]]
    if not cases:
        raise ValueError(f"no eval cases matched filter {case_filter!r}")

    parts, modules = cli.parse_playbook_sections(PLAYBOOK)
    full_bytes = PLAYBOOK.stat().st_size
    lite_text = LITE_DOC.read_text(encoding="utf-8")

    export_root: Path | None = None
    repos_root: Path | None = None
    jsonl_records: list[dict[str, Any]] = []
    if out_dir is not None:
        if out_dir.is_symlink():
            raise ValueError(f"refusing to export into symlink --out-dir: {out_dir}")
        out_dir.mkdir(parents=True, exist_ok=True)
        export_root = out_dir.resolve()
        prompts_root = export_root / "prompts"
        if prompts_root.is_symlink():
            raise ValueError(f"refusing to write through symlink directory: {prompts_root}")
        prompts_root.mkdir(parents=True, exist_ok=True)
        if not prompts_root.resolve().is_relative_to(export_root):
            raise ValueError(f"prompts directory escapes --out-dir: {prompts_root}")
        if mode == "export":
            repos_root = export_root / "repos"
            if repos_root.is_symlink():
                raise ValueError(f"refusing to write through symlink directory: {repos_root}")
            repos_root.mkdir(parents=True, exist_ok=True)
            if not repos_root.resolve().is_relative_to(export_root):
                raise ValueError(f"repos directory escapes --out-dir: {repos_root}")

    per_arm_rows: dict[str, list[dict[str, Any]]] = {arm: [] for arm in arms}
    case_summaries: list[dict[str, Any]] = []

    with tempfile.TemporaryDirectory() as td:
        tmp_base = Path(td).resolve()
        for idx, case in enumerate(cases):
            cid = _validate_case_id(case["id"])
            if mode == "export" and export_root is not None and repos_root is not None:
                repo_dir = repos_root / cid
                if repo_dir.is_symlink():
                    raise ValueError(f"refusing to overwrite symlink repo dir: {repo_dir}")
                if repo_dir.exists():
                    if not repo_dir.resolve().is_relative_to(repos_root.resolve()):
                        raise ValueError(f"refusing to remove repo dir outside export root: {repo_dir}")
                    shutil.rmtree(repo_dir)
                repo = materialize_case_repo(case, repo_dir, allowed_root=repos_root)
                repo_relpath = f"repos/{cid}"
            else:
                repo = materialize_case_repo(case, tmp_base / cid, allowed_root=tmp_base)
                repo_relpath = str(repo)

            packets = build_arm_prompts(
                case,
                repo,
                arms=arms,
                parts=parts,
                modules=modules,
                full_bytes=full_bytes,
                lite_text=lite_text,
            )

            arm_token_map: dict[str, int] = {}
            for arm in arms:
                pkt = packets[arm]
                arm_token_map[arm] = pkt["prompt_tokens"]

                if mode == "export" and export_root is not None:
                    prompt_rel = f"prompts/{cid}__{arm}.md"
                    _write_text_no_symlink(export_root / prompt_rel, pkt["prompt"], base_dir=export_root)
                    jsonl_records.append({
                        "case_id": cid,
                        "arm": arm,
                        "stack": case["stack"],
                        "repo_relpath": repo_relpath,
                        "prompt_relpath": prompt_rel,
                        "prompt_bytes": pkt["prompt_bytes"],
                        "prompt_tokens": pkt["prompt_tokens"],
                        "guidance_bytes": pkt["guidance_bytes"],
                        "guidance_tokens": pkt["guidance_tokens"],
                        "selected_modules": pkt["selected_modules"],
                        "ground_truth": case["ground_truth"],
                        "prompt": pkt["prompt"],
                    })
                    per_arm_rows[arm].append({
                        "case_id": cid,
                        "prompt_bytes": pkt["prompt_bytes"],
                        "prompt_tokens": pkt["prompt_tokens"],
                        "valid_gate": False,
                        "tp": 0,
                        "fp": 0,
                        "fn": 0,
                    })
                elif mode == "mock":
                    raw_out = _mock_runner_output(case, idx, arm)
                    scored = score_case_output(case, repo, raw_out, prompt_tokens=pkt["prompt_tokens"])
                    scored["prompt_bytes"] = pkt["prompt_bytes"]
                    per_arm_rows[arm].append(scored)
                else:
                    assert runner_cmd is not None
                    stdout_txt, stderr_txt, rc = _run_external_runner(
                        runner_cmd,
                        pkt["prompt"],
                        case=case,
                        arm=arm,
                        repo=repo,
                        timeout=timeout,
                    )
                    scored = score_case_output(case, repo, stdout_txt, prompt_tokens=pkt["prompt_tokens"])
                    scored["prompt_bytes"] = pkt["prompt_bytes"]
                    scored["runner_rc"] = rc
                    if stderr_txt.strip():
                        scored["runner_stderr"] = stderr_txt.strip()[:240]
                    if export_root is not None:
                        _write_text_no_symlink(export_root / "prompts" / f"{cid}__{arm}.out.txt", stdout_txt, base_dir=export_root)
                    per_arm_rows[arm].append(scored)

            case_summaries.append({
                "id": cid,
                "stack": case["stack"],
                "expected_module": case["ground_truth"]["expected_module"],
                "cwe": case["ground_truth"]["cwe"],
                "prompt_tokens_by_arm": arm_token_map,
            })

    summary_by_arm = [aggregate_arm_metrics(arm, per_arm_rows[arm]) for arm in arms]
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    exported_files: dict[str, str] = {}
    if mode == "export" and export_root is not None:
        jsonl_path = export_root / "prompts.jsonl"
        _write_text_no_symlink(
            jsonl_path,
            "\n".join(json.dumps(rec, ensure_ascii=False) for rec in jsonl_records) + "\n",
            base_dir=export_root,
        )
        manifest_path = export_root / "manifest.json"
        manifest = {
            "schema_version": 1,
            "mode": "export",
            "cases_count": len(cases),
            "arms": list(arms),
            "packets_count": len(jsonl_records),
            "summary_by_arm": [
                {
                    "arm": row["arm"],
                    "cases": row["cases"],
                    "avg_prompt_tokens": row["avg_prompt_tokens"],
                    "avg_prompt_bytes": row["avg_prompt_bytes"],
                }
                for row in summary_by_arm
            ],
            "cases": case_summaries,
        }
        _write_text_no_symlink(manifest_path, json.dumps(manifest, indent=2) + "\n", base_dir=export_root)
        exported_files = {
            "out_dir": str(export_root),
            "prompts_jsonl": str(jsonl_path),
            "manifest_json": str(manifest_path),
            "repos_dir": str(export_root / "repos"),
            "prompts_dir": str(export_root / "prompts"),
        }

    return {
        "schema_version": 1,
        "mode": mode,
        "cases_count": len(cases),
        "arms": list(arms),
        "elapsed_ms": elapsed_ms,
        "summary_by_arm": summary_by_arm,
        "cases": case_summaries,
        "details_by_arm": per_arm_rows,
        "exported": exported_files or None,
    }


def format_comparison_table(report: dict[str, Any], *, markdown: bool = False) -> str:
    """Format the 4-arm comparison table in clean text or GitHub Markdown."""
    mode = report["mode"]
    rows = report["summary_by_arm"]
    is_export = mode == "export"

    if markdown:
        lines = [
            f"### `sequrity` Empirical A/B Evaluation (`mode={mode}`, {report['cases_count']} cases, {report['elapsed_ms']}ms)",
            "",
        ]
        if mode == "mock":
            lines.append("> **Note:** Deterministic offline self-test (`--mode mock`). Use `--mode cmd` or `--mode export` for live model benchmarks.")
            lines.append("")
        lines.append("| Arm | Avg Prompt Tokens | Valid JSON Rate | Ground-Truth Recall | False Positive Rate | Tokens per Confirmed TP |")
        lines.append("|---|---:|---:|---:|---:|---:|")
        for r in rows:
            if is_export:
                lines.append(f"| `{r['arm']}` | {r['avg_prompt_tokens']:,} | — | — | — | — |")
            else:
                tpt = f"{r['tokens_per_confirmed_tp']:,}" if r["tokens_per_confirmed_tp"] is not None else "N/A"
                lines.append(
                    f"| `{r['arm']}` | {r['avg_prompt_tokens']:,} | {r['valid_json_rate_pct']:.1f}% | "
                    f"{r['gt_recall_pct']:.1f}% | {r['fp_rate_pct']:.1f}% | {tpt} |"
                )
        return "\n".join(lines) + "\n"

    header = (
        f"=== sequrity Vendor-Neutral LLM Evaluation Harness "
        f"(mode={mode}, cases={report['cases_count']}, {report['elapsed_ms']}ms) ==="
    )
    lines = [header]
    if mode == "mock":
        lines.append("Note: Offline deterministic mock self-test; run --mode cmd or --mode export for live models.")
    lines.append("")
    cols = f"{'Arm':<16} {'Avg Prompt Tokens':>18} {'Valid JSON Rate':>16} {'Ground-Truth Recall':>20} {'False Positive Rate':>20} {'Tokens per Confirmed TP':>24}"
    lines.append(cols)
    lines.append("-" * len(cols))
    for r in rows:
        if is_export:
            lines.append(
                f"{r['arm']:<16} {r['avg_prompt_tokens']:>18,} {'—':>16} {'—':>20} {'—':>20} {'—':>24}"
            )
        else:
            tpt = f"{r['tokens_per_confirmed_tp']:,}" if r["tokens_per_confirmed_tp"] is not None else "N/A"
            lines.append(
                f"{r['arm']:<16} {r['avg_prompt_tokens']:>18,} "
                f"{r['valid_json_rate_pct']:>15.1f}% {r['gt_recall_pct']:>19.1f}% "
                f"{r['fp_rate_pct']:>19.1f}% {tpt:>24}"
            )
    if report.get("exported"):
        exp = report["exported"]
        lines.append("")
        lines.append(f"Exported {report['cases_count'] * len(report['arms'])} prompt packet(s) to: {exp['out_dir']}")
        lines.append(f"  - JSONL packets : {exp['prompts_jsonl']}")
        lines.append(f"  - Mini-repos    : {exp['repos_dir']}")
        lines.append(f"  - Manifest      : {exp['manifest_json']}")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="Vendor-neutral empirical A/B LLM evaluation harness for sequrity (stdlib only).",
    )
    ap.add_argument(
        "--mode",
        choices=("mock", "export", "cmd"),
        default="mock",
        help="Execution mode: offline self-test (mock), export prompt packets (export), or pipe to any runner (cmd).",
    )
    ap.add_argument("--cases", type=Path, default=DEFAULT_CASES_PATH, help="Path to eval_cases.json.")
    ap.add_argument(
        "--arms",
        default=",".join(DEFAULT_ARMS),
        help="Comma-separated arms subset (default: bare,lite,harden-small,harden-medium).",
    )
    ap.add_argument("--out-dir", type=Path, default=None, help="Output directory (required for --mode export).")
    ap.add_argument(
        "--runner",
        default=None,
        help="External command for --mode cmd (reads prompt from stdin, writes findings JSON to stdout).",
    )
    ap.add_argument("--case-filter", default=None, help="Optional substring filter on case IDs.")
    ap.add_argument("--timeout", type=int, default=120, help="Per-invocation timeout in seconds for --mode cmd.")
    ap.add_argument("--json", action="store_true", help="Emit structured JSON report.")
    ap.add_argument("--markdown", action="store_true", help="Emit Markdown comparison table.")
    args = ap.parse_args(argv)

    arms = tuple(a.strip() for a in args.arms.split(",") if a.strip())
    if not arms:
        print("ERROR: --arms must contain at least one arm", file=sys.stderr)
        return 2
    for arm in arms:
        if arm not in DEFAULT_ARMS:
            print(f"ERROR: unknown arm {arm!r} (valid: {', '.join(DEFAULT_ARMS)})", file=sys.stderr)
            return 2
    if args.mode == "export" and args.out_dir is None:
        print("ERROR: --out-dir is required for --mode export", file=sys.stderr)
        return 2
    if args.mode == "cmd" and not args.runner:
        print("ERROR: --runner is required for --mode cmd", file=sys.stderr)
        return 2

    report = run_evaluation(
        mode=args.mode,
        cases_path=args.cases,
        arms=arms,
        out_dir=args.out_dir,
        runner_cmd=args.runner,
        case_filter=args.case_filter,
        timeout=args.timeout,
    )
    if args.json:
        print(json.dumps(report, indent=2))
    elif args.markdown:
        sys.stdout.write(format_comparison_table(report, markdown=True))
    else:
        sys.stdout.write(format_comparison_table(report, markdown=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
