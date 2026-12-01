#!/usr/bin/env python3
"""Zero-dependency CLI companion for sequrity.md (Python 3.10+ stdlib only).

Subcommands:
  profile <repo>   Fingerprint a repo and emit its filled Repo Profile Card + token savings
  bundle  <repo>   Generate a custom repo-tailored .md playbook containing ONLY matched modules
  slice   <ids..>  Extract exact Part (e.g., 7, 9A) or module (e.g., 2.7, 7.12, 9B.1) slices
  list             List all available Part and module IDs with line/token sizes
  diff    <repo>   Snapshot and diff a repo's security-relevant surface manifest
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import sys
from pathlib import Path
from typing import Any

DEFAULT_PLAYBOOK = Path(__file__).resolve().parent.parent / "sequrity.md"

SKIP_DIRS = {
    ".git",
    "node_modules",
    "vendor",
    ".venv",
    "venv",
    "__pycache__",
    "dist",
    "build",
    ".next",
    "target",
    ".security-snapshots",
    ".terraform",
    "coverage",
}
SKIP_FILES = {
    "sequrity.md",
    "sequrity-lite.md",
    "sequrity-bundle.md",
    "sequrity_cli.py",
    "validate_sequrity.py",
    "test_sequrity_cli.py",
    ".security-ledger.json",
    "engagement_journal.jsonl",
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "Cargo.lock",
    "poetry.lock",
    "go.sum",
    "composer.lock",
}
MAX_SCAN_BYTES = 512_000

MANIFEST_PATTERNS = {
    "package.json",
    "next.config.js",
    "next.config.mjs",
    "next.config.ts",
    "vercel.json",
    "schema.prisma",
    "pyproject.toml",
    "requirements.txt",
    "go.mod",
    "Cargo.toml",
    "pom.xml",
    "build.gradle",
    "build.gradle.kts",
    "composer.json",
    "Gemfile",
    "foundry.toml",
    "hardhat.config.js",
    "hardhat.config.ts",
    "Anchor.toml",
    "AndroidManifest.xml",
    "Info.plist",
    "Dockerfile",
    "docker-compose.yml",
    "docker-compose.yaml",
    "Chart.yaml",
    "kustomization.yaml",
    "Jenkinsfile",
    ".gitlab-ci.yml",
    "SECURITY.md",
    "CHANGELOG.md",
}

# Signal regexes -> mapped security modules (exact §X.Y IDs) and compliance candidates (9X.Y)
SIGNAL_SPECS: list[tuple[str, re.Pattern[str], list[str], list[str]]] = [
    ("nextjs", re.compile(r'"next"|from\s+["\']next/|["\']use server["\']|__NEXT_DATA__|dangerouslySetInnerHTML', re.I), ["7.4", "6.1", "6.2", "6.3"], []),
    ("nodejs", re.compile(r'"express"|from\s+["\']express["\']|require\(["\']express["\']\)|express\(\)|fastify|nestjs|child_process', re.I), ["7.5", "7.1", "6.4"], []),
    ("python_web", re.compile(r'\b(django|flask|fastapi|starlette|uvicorn)\b', re.I), ["7.11", "5.3", "5.4"], []),
    ("go_rust_workers", re.compile(r'\bnet/http\b|gin\.Default|echo\.New|axum::|actix_web|\b(celery|bullmq|sidekiq)\b', re.I), ["7.12", "5.4"], []),
    ("electron_ext", re.compile(r'BrowserWindow|nodeIntegration|contextIsolation|manifest_version|host_permissions', re.I), ["7.13", "6.1", "6.2"], []),
    ("spring_java", re.compile(r'springframework|@RequestMapping|@SchemaMapping|actuator|ObjectInputStream', re.I), ["7.7", "5.4", "5.5"], []),
    ("laravel_php", re.compile(r'\blaravel\b|Illuminate\\|\$_GET|\$_POST|\bunserialize\(', re.I), ["7.6", "5.4"], []),
    ("dotnet_sp", re.compile(r'VIEWSTATE|machineKey|_vti_bin|System\.Web|ASP\.NET', re.I), ["7.8", "5.4"], []),
    ("mobile_android", re.compile(r'AndroidManifest\.xml|android:exported|WebViewClient|SharedPreferences', re.I), ["7.9"], []),
    ("mobile_ios", re.compile(r'NSAppTransportSecurity|kSecAttrAccessible|WKWebView|CFBundleURLTypes', re.I), ["7.10"], []),
    ("auth_jwt_session", re.compile(r'jsonwebtoken|jwtVerify|jwks|\b(passport|cookie-parser|express-session|totp|webauthn)\b', re.I), ["4.1", "4.2", "4.3", "4.4", "4.7", "4.8", "4.9"], []),
    ("oauth_saml", re.compile(r'\b(oauth|openid|openid-client|saml|passport-saml|onelogin|redirect_uri)\b', re.I), ["4.5", "4.6", "6.6"], []),
    ("graphql", re.compile(r'\bgraphql\b|ApolloServer|spring-boot-starter-graphql|type\s+Mutation\b', re.I), ["7.2", "4.2"], []),
    ("grpc_ws", re.compile(r'\bgrpc\b|socket\.io|\bWebSocket\b|grpc-gateway', re.I), ["7.3"], []),
    ("sql_nosql_mq", re.compile(r'SELECT\s+.+?\s+FROM|sequelize|\bprisma\b|sqlalchemy|mongoose|mongodb|\$where|\b(redis|rabbitmq|amqp|kafka)\b', re.I), ["5.1", "8.4"], []),
    ("exec_file_ssrf", re.compile(r'subprocess\.|execFile|child_process|multer|formidable|upload|webhook|fetch\(|axios\.|urllib|requests\.(get|post)', re.I), ["5.2", "5.6", "5.7", "5.8", "5.9"], []),
    ("xml_templates", re.compile(r'DocumentBuilderFactory|lxml|defusedxml|jinja2|render_template|twig|freemarker|handlebars', re.I), ["5.3", "5.5"], []),
    ("ai_llm_mcp", re.compile(r'\b(openai|anthropic|langchain|llamaindex|modelcontextprotocol|tool_choice|function_call)\b|\bmcp\b', re.I), ["8.1", "8.9"], ["9C.1", "9C.2", "9C.3"]),
    ("rag_vector", re.compile(r'\b(pinecone|qdrant|weaviate|chromadb|pymilvus|pgvector)\b', re.I), ["8.2", "8.9"], []),
    ("web3_solidity", re.compile(r'pragma\s+solidity|\b(delegatecall|ecrecover|latestRoundData|ERC4626|UUPSUpgradeable|anchor_lang|viem|wagmi)\b', re.I), ["8.3", "8.9"], []),
    ("cloud_iam", re.compile(r'@aws-sdk|aws-sdk|\bboto3\b|@google-cloud|@azure/|aws_s3_|aws_eks_|s3://|firebaseio', re.I), ["8.4", "8.5", "8.9"], []),
    ("k8s_docker", re.compile(r'kind:\s*(Deployment|Ingress|ClusterRole|NetworkPolicy)|docker-compose|cap_drop|automountServiceAccountToken', re.I), ["8.6", "8.9"], []),
    ("enterprise_idp", re.compile(r'\bentra\b|microsoftonline|\bokta\b|vcenter|fortigate|netscaler|globalprotect', re.I), ["8.7", "8.8"], []),
    ("payments_fintech", re.compile(r'\b(stripe|braintree|adyen|card_number|cvv|iban|swift|mt103|iso20022|ledger|idempotencyKey|checkout)\b', re.I), ["6.7", "6.8", "7.2"], ["9C.4", "9C.5", "9C.6"]),
    ("privacy_pii", re.compile(r'\b(ssn|social_sec|date_of_birth|gdpr|ccpa|sec-gpc|dpdpa|lgpd|pdpl|consent|data_subject|erasure)\b', re.I), [], ["9B.1", "9B.2", "9B.3"]),
    ("healthcare_hipaa", re.compile(r'\b(hipaa|ephi|fhir|hl7|patient_id|icd10)\b', re.I), ["4.2"], ["9B.9"]),
    ("a11y_ui", re.compile(r'aria-label|\bwcag\b|section.?508|axe-core', re.I), ["6.1", "6.5", "6.10"], ["9B.10", "9B.11"]),
    ("export_gov_ot", re.compile(r'\b(itar|usml|ear99|5d002|fedramp|cmmc|fips|modbus|scada|opcua|nis2|eu-cra|tisax|sox)\b', re.I), ["3.5", "4.4"], ["9A.8", "9A.9", "9C.7", "9C.8", "9C.10", "9C.11"]),
]

# Tier priority order (lower number = audited earlier in Pass 1)
MODULE_TIER: dict[str, int] = {
    "3.2": 1, "4.1": 1, "4.2": 1, "4.3": 1, "4.4": 1, "4.5": 1, "4.6": 1, "4.7": 1, "4.8": 1, "8.3": 1, "8.7": 1,
    "3.6": 2, "5.1": 2, "5.2": 2, "5.3": 2, "5.4": 2, "5.5": 2, "5.6": 2, "5.7": 2, "5.8": 2, "8.8": 2,
    "6.7": 3, "6.8": 3, "8.1": 3, "8.2": 3, "8.4": 3, "8.5": 3, "8.6": 3,
    "7.4": 4, "7.5": 4, "7.6": 4, "7.7": 4, "7.8": 4, "7.9": 4, "7.10": 4, "7.11": 4, "7.12": 4, "7.13": 4,
}

ORG_TIER_BASELINES: dict[str, list[str]] = {
    "startup": ["9A.5", "9A.2", "9A.7"],
    "enterprise": ["9A.1", "9A.2", "9A.3", "9A.5", "9A.7"],
    "regulated": ["9A.1", "9A.2", "9A.3", "9A.4", "9A.5", "9A.7"],
}


def parse_playbook_sections(playbook_path: Path) -> tuple[dict[str, str], dict[str, str]]:
    """Fence-aware parser returning ({part_id: markdown}, {module_id: markdown})."""
    lines = playbook_path.read_text(encoding="utf-8").splitlines()
    h2_starts: list[tuple[str, int]] = []
    h3_starts: list[tuple[str, int]] = []
    in_code = False

    for idx, line in enumerate(lines):
        if line.strip().startswith("```"):
            in_code = not in_code
            continue
        if in_code:
            continue
        m2 = re.match(r"^##\s+Part\s+(\d+[ABC]?):", line)
        if m2:
            h2_starts.append((m2.group(1), idx))
            continue
        m3 = re.match(r"^###\s+(\d+\.\d+|9[ABC]\.\d+)\s+", line)
        if m3:
            h3_starts.append((m3.group(1), idx))

    parts: dict[str, str] = {}
    for i, (pid, start) in enumerate(h2_starts):
        end = h2_starts[i + 1][1] if i + 1 < len(h2_starts) else len(lines)
        while end > start and lines[end - 1].strip() in ("", "---"):
            end -= 1
        parts[pid] = "\n".join(lines[start:end])

    # Build combined boundary list for H3 end lines
    all_boundaries = sorted([pos for _, pos in h2_starts] + [pos for _, pos in h3_starts])
    modules: dict[str, str] = {}
    for mid, start in h3_starts:
        next_boundaries = [b for b in all_boundaries if b > start]
        end = next_boundaries[0] if next_boundaries else len(lines)
        while end > start and lines[end - 1].strip() in ("", "---"):
            end -= 1
        modules[mid] = "\n".join(lines[start:end])

    return parts, modules


def extract_prompt(parts: dict[str, str], prompt_letter: str) -> str:
    """Extract Prompt A–F from Part 0."""
    p0 = parts.get("0", "")
    pat = re.compile(rf"(#### Prompt {re.escape(prompt_letter.upper())}\b.*?```.*?```)", re.S)
    m = pat.search(p0)
    return m.group(1).strip() if m else ""


def scan_repo(repo_path: Path, org_tier: str = "startup") -> dict[str, Any]:
    """Safely profile a repository without following escaping symlinks or scanning sequrity.md."""
    root = repo_path.resolve()
    manifests: list[str] = []
    workflows: list[str] = []
    signal_hits: dict[str, int] = {name: 0 for name, _, _, _ in SIGNAL_SPECS}
    files_scanned = 0

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        rel_dir = Path(dirpath).relative_to(root)
        for fname in sorted(filenames):
            if fname in SKIP_FILES or fname.endswith("-sequrity-bundle.md"):
                continue
            fpath = Path(dirpath) / fname
            try:
                resolved = fpath.resolve()
                resolved.relative_to(root)
            except Exception:
                continue
            if not fpath.is_file():
                continue

            rel_str = str(rel_dir / fname) if str(rel_dir) != "." else fname
            if fname in MANIFEST_PATTERNS or fname.endswith((".tf", ".graphql", ".graphqls", ".proto", ".csproj", ".sln")):
                manifests.append(rel_str)
            if rel_str.startswith(".github/workflows/") or fname in (".gitlab-ci.yml", "Jenkinsfile"):
                workflows.append(rel_str)

            try:
                if fpath.stat().st_size > MAX_SCAN_BYTES:
                    continue
                raw = fpath.read_bytes()
                if b"\x00" in raw[:4096]:  # skip binary files
                    continue
                content = raw.decode("utf-8", errors="ignore")
            except OSError:
                continue

            files_scanned += 1
            for name, regex, _, _ in SIGNAL_SPECS:
                if regex.search(content):
                    signal_hits[name] += 1

    active_mods: set[str] = {"3.1", "3.2", "3.7"}  # baseline surface, secrets, supply chain
    if workflows:
        active_mods.add("3.6")
    if any(m.endswith(("Dockerfile", "docker-compose.yml", "docker-compose.yaml")) for m in manifests):
        active_mods.add("8.6")
    if any(m.endswith("AndroidManifest.xml") for m in manifests):
        active_mods.add("7.9")
    if any(m.endswith("Info.plist") for m in manifests):
        active_mods.add("7.10")
    if any(m.endswith(("foundry.toml", "hardhat.config.js", "hardhat.config.ts", "Anchor.toml")) for m in manifests):
        active_mods.update(["8.3", "8.9"])

    compliance: set[str] = set(ORG_TIER_BASELINES.get(org_tier, ORG_TIER_BASELINES["startup"]))
    active_signals = {}
    for name, _, mods, grc in SIGNAL_SPECS:
        if signal_hits[name] > 0:
            active_signals[name] = signal_hits[name]
            active_mods.update(mods)
            compliance.update(grc)

    # Sort security modules by Tier (1 -> 5) then numeric order
    def mod_sort_key(mid: str) -> tuple[int, int, int]:
        a, b = mid.split(".")
        return (MODULE_TIER.get(mid, 5), int(a), int(b))

    ordered_mods = sorted(active_mods, key=mod_sort_key)
    ordered_grc = sorted(compliance, key=lambda x: (x[:2], int(x.split(".")[1])))

    return {
        "target_name": root.name,
        "date_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d"),
        "org_tier": org_tier,
        "files_scanned": files_scanned,
        "manifests": sorted(set(manifests)),
        "workflows": sorted(set(workflows)),
        "signals": active_signals,
        "pass1_modules": ordered_mods[:8],
        "deferred_modules": ordered_mods[8:],
        "all_modules": ordered_mods,
        "compliance_candidates": ordered_grc,
    }


def format_profile_yaml(profile: dict[str, Any], full_bytes: int, bundle_bytes: int) -> str:
    pct = (1.0 - (bundle_bytes / full_bytes)) * 100.0 if full_bytes else 0.0
    lines = [
        "```yaml",
        "repo_profile:",
        f"  target_name: \"{profile['target_name']}\"",
        f"  date_utc: \"{profile['date_utc']}\"",
        f"  org_tier: \"{profile['org_tier']}\"",
        f"  files_scanned: {profile['files_scanned']}",
        f"  detected_signals: {json.dumps(profile['signals'])}",
        f"  pass1_modules: {json.dumps(profile['pass1_modules'])}   # Tier 1->5 (cap <= 8)",
        f"  deferred_modules: {json.dumps(profile['deferred_modules'])}",
        f"  compliance_candidates: {json.dumps(profile['compliance_candidates'])}",
        f"  context_savings: \"{bundle_bytes/1024:.1f} KB (~{bundle_bytes//4:,} tok) vs {full_bytes/1024:.1f} KB full (-{pct:.1f}%)\"",
        "```",
    ]
    return "\n".join(lines)


def build_bundle(
    profile: dict[str, Any],
    parts: dict[str, str],
    modules: dict[str, str],
    *,
    include_all_passes: bool = True,
    lite_core: bool = True,
    prompt_letter: str = "A",
) -> str:
    """Assemble a custom repo-tailored playbook containing ONLY matched modules + verification gates."""
    selected_sec = profile["all_modules"] if include_all_passes else profile["pass1_modules"]
    selected_grc = profile["compliance_candidates"]

    # Always prepend shared GRC track preambles when any framework from that track is selected
    grc_with_preambles: list[str] = []
    for prefix in ("9A", "9B", "9C"):
        track_items = [g for g in selected_grc if g.startswith(f"{prefix}.")]
        if track_items:
            if f"{prefix}.0" in modules:
                grc_with_preambles.append(f"{prefix}.0")
            grc_with_preambles.extend(track_items)

    chunks: list[str] = []
    chunks.append(
        f"# Custom `sequrity` Audit Bundle — `{profile['target_name']}`\n\n"
        f"> Auto-generated on `{profile['date_utc']}` (`org_tier={profile['org_tier']}`) · "
        f"**{len(selected_sec)}** security modules + **{len(selected_grc)}** compliance frameworks · "
        f"100% LLM-agnostic."
    )

    prompt_block = extract_prompt(parts, prompt_letter)
    if prompt_block:
        chunks.append(f"## Active Prompt\n\n{prompt_block}")

    if lite_core:
        core_ids = ["2.1", "2.3", "2.4", "2.5"]
        chunks.append("## Core Workflow & Verification Gates (Micro-Core)\n\n" + "\n\n---\n\n".join(modules[i] for i in core_ids if i in modules))
    else:
        chunks.append(parts.get("0", ""))
        chunks.append(parts.get("2", ""))

    sec_blocks = [modules[m] for m in selected_sec if m in modules]
    if sec_blocks:
        chunks.append("## Routed Security Hardening Modules\n\n" + "\n\n---\n\n".join(sec_blocks))

    grc_blocks = [modules[g] for g in grc_with_preambles if g in modules]
    if grc_blocks:
        chunks.append("## Routed Compliance Framework Modules\n\n" + "\n\n---\n\n".join(grc_blocks))

    return "\n\n---\n\n".join(chunks) + "\n"


def _require_playbook(path_str: str) -> Path:
    p = Path(path_str)
    if not p.is_file():
        print(f"ERROR: playbook not found: {p}", file=sys.stderr)
        raise SystemExit(2)
    return p


def _require_repo(path_str: str) -> Path:
    p = Path(path_str)
    if not p.is_dir():
        print(f"ERROR: repository directory not found: {p}", file=sys.stderr)
        raise SystemExit(2)
    return p


def cmd_profile(args: argparse.Namespace) -> int:
    playbook = _require_playbook(args.playbook)
    repo = _require_repo(args.repo)
    parts, modules = parse_playbook_sections(playbook)
    profile = scan_repo(repo, org_tier=args.org_tier)
    bundle_preview = build_bundle(profile, parts, modules, include_all_passes=True, lite_core=True)
    full_bytes = playbook.stat().st_size
    bundle_bytes = len(bundle_preview.encode("utf-8"))
    if args.json:
        profile["full_playbook_bytes"] = full_bytes
        profile["tailored_bundle_bytes"] = bundle_bytes
        profile["context_reduction_pct"] = round((1.0 - bundle_bytes / full_bytes) * 100.0, 1)
        print(json.dumps(profile, indent=2))
    else:
        print(format_profile_yaml(profile, full_bytes, bundle_bytes))
    return 0


def cmd_bundle(args: argparse.Namespace) -> int:
    playbook = _require_playbook(args.playbook)
    repo = _require_repo(args.repo)
    parts, modules = parse_playbook_sections(playbook)
    profile = scan_repo(repo, org_tier=args.org_tier)
    bundle = build_bundle(
        profile,
        parts,
        modules,
        include_all_passes=(args.pass_mode == "all"),
        lite_core=args.lite,
        prompt_letter=args.prompt,
    )
    full_bytes = playbook.stat().st_size
    b_bytes = len(bundle.encode("utf-8"))
    pct = (1.0 - b_bytes / full_bytes) * 100.0
    header_card = format_profile_yaml(profile, full_bytes, b_bytes)
    final_bundle = bundle.replace("\n\n---\n\n", f"\n\n{header_card}\n\n---\n\n", 1)

    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(final_bundle, encoding="utf-8")
        print(
            f"Wrote tailored bundle to {out_path}: {b_bytes/1024:.1f} KB (~{b_bytes//4:,} tok) "
            f"vs {full_bytes/1024:.1f} KB full (-{pct:.1f}% context)",
            file=sys.stderr,
        )
    else:
        sys.stdout.write(final_bundle)
        print(
            f"[sequrity_cli] {b_bytes/1024:.1f} KB (~{b_bytes//4:,} tok) vs {full_bytes/1024:.1f} KB (-{pct:.1f}%)",
            file=sys.stderr,
        )
    return 0


def cmd_slice(args: argparse.Namespace) -> int:
    playbook = _require_playbook(args.playbook)
    parts, modules = parse_playbook_sections(playbook)
    selected: list[str] = []
    missing: list[str] = []
    for raw_id in args.ids:
        cid = raw_id.strip().lstrip("§").replace("Part ", "")
        if cid in modules:
            selected.append(modules[cid])
        elif cid in parts:
            selected.append(parts[cid])
        else:
            missing.append(raw_id)
    if missing:
        print(f"ERROR: unknown Part/module ID(s): {', '.join(missing)}", file=sys.stderr)
        return 2
    out = "\n\n---\n\n".join(selected) + "\n"
    sys.stdout.write(out)
    b = len(out.encode("utf-8"))
    print(f"[sequrity_cli] sliced {len(selected)} section(s): {b/1024:.1f} KB (~{b//4:,} tok)", file=sys.stderr)
    return 0


def cmd_list(args: argparse.Namespace) -> int:
    playbook = _require_playbook(args.playbook)
    parts, modules = parse_playbook_sections(playbook)
    if args.kind in ("all", "parts"):
        print(f"=== Parts ({len(parts)}) ===")
        for pid, body in parts.items():
            title = body.splitlines()[0].lstrip("# ").strip()
            b = len(body.encode("utf-8"))
            print(f"  {pid:<4}  {b/1024:5.1f} KB (~{b//4:6,} tok)  {title}")
    if args.kind in ("all", "modules"):
        print(f"=== Modules ({len(modules)}) ===")
        for mid, body in modules.items():
            title = body.splitlines()[0].lstrip("# ").strip()
            b = len(body.encode("utf-8"))
            print(f"  {mid:<5} {b/1024:5.1f} KB (~{b//4:6,} tok)  {title}")
    return 0


def cmd_diff(args: argparse.Namespace) -> int:
    repo = _require_repo(args.repo).resolve()
    snap_dir = Path(args.snapshot_dir) if args.snapshot_dir else (repo / ".security-snapshots")
    snap_file = snap_dir / "manifest.json"
    current = scan_repo(repo, org_tier=args.org_tier)
    report: dict[str, Any] = {"baseline_exists": snap_file.is_file(), "deltas": {}}

    if snap_file.is_file():
        prev = json.loads(snap_file.read_text(encoding="utf-8"))
        for key in ("manifests", "workflows", "all_modules", "compliance_candidates"):
            old_s, new_s = set(prev.get(key, [])), set(current.get(key, []))
            added, removed = sorted(new_s - old_s), sorted(old_s - new_s)
            if added or removed:
                report["deltas"][key] = {"added": added, "removed": removed}
    else:
        report["deltas"]["initial_surface"] = {
            "manifests": current["manifests"],
            "workflows": current["workflows"],
            "modules": current["all_modules"],
        }

    if args.save:
        snap_dir.mkdir(parents=True, exist_ok=True)
        tmp = snap_file.with_suffix(".json.tmp")
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(current, fh, indent=2)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, snap_file)
        report["saved_snapshot"] = str(snap_file)

    print(json.dumps(report, indent=2))
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="sequrity_cli.py", description="Zero-dependency profiler, slicer & bundle builder for sequrity.md")
    p.add_argument("--playbook", default=str(DEFAULT_PLAYBOOK), help="Path to sequrity.md")
    sub = p.add_subparsers(dest="command", required=True)

    sp_prof = sub.add_parser("profile", help="Profile a repository and output its Repo Profile Card")
    sp_prof.add_argument("repo", nargs="?", default=".")
    sp_prof.add_argument("--org-tier", choices=["startup", "enterprise", "regulated"], default="startup")
    sp_prof.add_argument("--json", action="store_true")
    sp_prof.add_argument("--playbook", default=argparse.SUPPRESS, help="Path to sequrity.md")
    sp_prof.set_defaults(func=cmd_profile)

    sp_bun = sub.add_parser("bundle", help="Generate a repo-tailored custom .md playbook with ONLY matched modules")
    sp_bun.add_argument("repo", nargs="?", default=".")
    sp_bun.add_argument("--org-tier", choices=["startup", "enterprise", "regulated"], default="startup")
    sp_bun.add_argument("--pass-mode", choices=["1", "all"], default="all", help="Include Pass-1 (<=8 modules) or all matched")
    sp_bun.add_argument("--lite", action="store_true", default=True, help="Use compact §2.1/2.3-2.5 Micro-Core (default)")
    sp_bun.add_argument("--full-core", dest="lite", action="store_false", help="Include full Parts 0 & 2 instead of Micro-Core")
    sp_bun.add_argument("--prompt", choices=["A", "B", "C", "D", "E", "F"], default="A")
    sp_bun.add_argument("--out", "-o", help="Output file path (defaults to stdout)")
    sp_bun.add_argument("--playbook", default=argparse.SUPPRESS, help="Path to sequrity.md")
    sp_bun.set_defaults(func=cmd_bundle)

    sp_sl = sub.add_parser("slice", help="Slice exact Part(s) (e.g., 7, 9A) or module(s) (e.g., 2.7, 7.12, 9B.1)")
    sp_sl.add_argument("ids", nargs="+")
    sp_sl.add_argument("--playbook", default=argparse.SUPPRESS, help="Path to sequrity.md")
    sp_sl.set_defaults(func=cmd_slice)

    sp_ls = sub.add_parser("list", help="List available Part and module IDs with sizes")
    sp_ls.add_argument("--kind", choices=["all", "parts", "modules"], default="all")
    sp_ls.add_argument("--playbook", default=argparse.SUPPRESS, help="Path to sequrity.md")
    sp_ls.set_defaults(func=cmd_list)

    sp_df = sub.add_parser("diff", help="Snapshot and diff a repository's security-relevant surface")
    sp_df.add_argument("repo", nargs="?", default=".")
    sp_df.add_argument("--org-tier", choices=["startup", "enterprise", "regulated"], default="startup")
    sp_df.add_argument("--snapshot-dir", help="Custom snapshot directory (default: <repo>/.security-snapshots)")
    sp_df.add_argument("--save", action="store_true", help="Atomically update baseline manifest.json")
    sp_df.add_argument("--playbook", default=argparse.SUPPRESS, help="Path to sequrity.md")
    sp_df.set_defaults(func=cmd_diff)

    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
