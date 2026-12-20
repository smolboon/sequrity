# Drop `sequrity.md` Into Any Repo & Harden It in 3 Minutes

> **100% LLM-Agnostic · Zero Runtime Dependencies · Works With Any IDE, CLI Agent, Web Chat, or CI Pipeline**  
> Pick the path that matches your workflow — start with a single Markdown file or 1-command `uvx` hardening, adopt legacy repos without breaking existing builds, standardize team defaults, and close the loop mechanically.

| Situation | Recommended Path | Time | First Action |
|---|---|---|---|
| No CLI / air-gapped / any chat UI | **Path 1 — Zero-CLI Drop-In** | ~1 min | Drop [`sequrity.md`](../sequrity.md) (or [`sequrity-lite.md`](../sequrity-lite.md)) into repo root |
| Fastest end-to-end audit or PR review | **Path 2 — 1-Command `uvx` Hardening** | ~2 min | `uvx --from git+https://github.com/smolboon/sequrity sequrity harden .` |
| Existing repo with legacy findings | **Path 3 — Legacy Baseline Adoption** | ~2 min | `sequrity scan . --save-baseline .sequrity-baseline.json` |
| Multi-developer repo + CI / pre-commit | **Path 4 — Team Standardization** | ~3 min | Commit `.sequrity.toml`, `THREAT-MODEL.md`, CI Action & hooks |
| Merging fixes with proof & no regressions | **Path 5 — Verify & Close the Loop** | ~2 min | `validate-findings --repo .`, `§2.8` tests, `diff --save` |

---

## Path 1: Zero-CLI Pure Markdown Drop-In (Any IDE, CLI Agent, or Web Chat)

Zero Python, zero plugins, zero vendor config files required.

1. **Drop one file into your repository root** (choose full or compact):
   ```bash
   # Full master playbook (~186K tok; self-slicing for 8K–1M+ models):
   curl -fsSL https://raw.githubusercontent.com/smolboon/sequrity/main/sequrity.md -o sequrity.md

   # Or compact standalone edition (~7.3K tok; ideal for 16K–64K local/web models & fast PRs):
   curl -fsSL https://raw.githubusercontent.com/smolboon/sequrity/main/sequrity-lite.md -o sequrity-lite.md
   ```
2. **Keep audit artifacts out of git and production containers:**
   - Add `sequrity*.md` to `.dockerignore` (so playbooks never ship in images).
   - Add `.security-ledger.json`, `.security-snapshots/`, `engagement_journal.jsonl`, `*.har`, and `*.pcap` to `.gitignore`.
3. **Paste one prompt into any coding agent or IDE chat:**
   - **Full repo audit & fix loop:** *"Read `sequrity.md` Part 0 and run Prompt A on this repository."*
   - **PR diff gate before merge:** *"Read `sequrity.md` Part 0 and run Prompt B on the current branch diff."*
   - **Chat-only web UI (no filesystem access):** Run the 5-second `§1.1` profiler locally, extract only matched modules via `sequrity_slice <id>` (defined in Part 0), and paste the profile + sliced module + target files into any chat window.

---

## Path 2: 1-Command `uvx` Hardening (`harden`, `--pr`, `--budget`, `report`)

Run without cloning or creating a virtualenv via `uvx` (or `pipx install`, `python3 -m sequrity`, or standalone `python3 scripts/sequrity_cli.py` — Python 3.10+ stdlib only):

```bash
# 1. Full repo hardening (prepares ignores, runs recon + static scan, writes tailored sequrity-bundle.md):
uvx --from git+https://github.com/smolboon/sequrity sequrity harden .

# 2. Surgical PR diff gate (scopes to git-changed files; ~90-97% smaller bundle -> pr-sequrity-bundle.md):
uvx --from git+https://github.com/smolboon/sequrity sequrity harden . --pr

# 3. Tune bundle size to your LLM's context window (small <=24K tok | medium [default] | large):
uvx --from git+https://github.com/smolboon/sequrity sequrity harden . --budget small

# 4. Preview without modifying files, or run a 1-second repo setup health check:
uvx --from git+https://github.com/smolboon/sequrity sequrity harden . --dry-run
uvx --from git+https://github.com/smolboon/sequrity sequrity doctor .
```

| `--budget` Preset | Target Context Window | What `sequrity harden` Includes |
|---|---|---|
| **`small`** | `16K–32K` local / compact models (`<=24K` tok) | Pass-1 highest-priority modules + compact Part 2 core + recon & leads |
| **`medium`** *(default)* | `64K–128K` models (`~15K–45K` tok) | All matched stack modules + compact Part 2 core + defaults + org context |
| **`large`** | `200K–1M+` models | All matched modules + full Part 2 verification/remediation protocol |

**Generate a Self-Contained Offline HTML Posture Dashboard (`sequrity report`):**
```bash
# Standalone offline HTML5 report (dark/light mode, zero CDN calls, XSS-escaped, filterable leads & prompt):
uvx --from git+https://github.com/smolboon/sequrity sequrity report . -o security-report.html

# Or generate both the tailored LLM bundle and HTML dashboard in one pass:
uvx --from git+https://github.com/smolboon/sequrity sequrity harden . --report security-report.html

# Optional shields.io endpoint JSON for repository status badges:
uvx --from git+https://github.com/smolboon/sequrity sequrity report . --format badge-json
```

---

## Path 3: Adopting `sequrity` on a Legacy Repo Without Blocking Existing Debt

Roll out deterministic PR gating immediately on mature codebases without freezing merges on pre-existing findings:

1. **Snapshot existing debt once** (deterministic, line-shift-immune `sha256(rule_id|file|normalized_snippet)[:16]` fingerprints; stores redacted snippets only — never raw secrets):
   ```bash
   sequrity scan . --save-baseline .sequrity-baseline.json
   git add .sequrity-baseline.json && git commit -m "chore(security): capture initial sequrity baseline"
   ```
2. **Gate PRs strictly on *new* regressions:**
   ```bash
   sequrity scan . --changed-only --baseline .sequrity-baseline.json --fail-on P1
   ```
   - `--fail-on` evaluates **only `new` findings** — pre-existing baselined debt does not fail the build, while any newly introduced `P0`/`P1` blocks merge immediately.
   - **PR tamper protection:** In `--changed-only` / `--staged` mode, `sequrity` loads `.sequrity-baseline.json` strictly from `git:<base_ref>` — a PR cannot silence its own new vulnerability by editing the baseline file on PR head.
   - SARIF 2.1.0 output automatically sets `baselineState: "unchanged"` on baselined items and `baselineState: "new"` on regressions.
3. **Burn down legacy debt over time:** Run `sequrity report . --baseline .sequrity-baseline.json -o security-report.html` to track new, baselined, and resolved counts, and refresh `.sequrity-baseline.json` via `--save-baseline` as cleanup PRs land.

---

## Path 4: Team Standardization (`.sequrity.toml`, Context Files, GitHub Action & Pre-Commit)

Scaffold team defaults and optional threat-model/org-context starters in one command:

```bash
sequrity init . --org-tier startup --jurisdictions EU,US-CA \
  --with-config --with-threat-model --with-org-context --update-ignores
```

### 1. Commit `.sequrity.toml` (Shared Project Defaults)
```toml
# .sequrity.toml — Explicit CLI flags always take precedence.
# In PR / --changed-only mode, sequrity reads this file strictly from git:<base_ref>.
[project]
org_tier = "startup"             # startup | enterprise | regulated
jurisdictions = ["EU", "US-CA"]  # EU, UK, US-CA, US-FED, US-DOD, IN, BR, VN, SA, AE, AU, NZ
include_modules = []             # extra §X.Y security modules to always route
frameworks = []                  # extra 9X.Y GRC frameworks to always route
budget = "medium"                # small (<=24K tok) | medium | large

[scan]
fail_on = "P1"                   # P0 | P1 | P2 | P3 | none
exclude_tests = false
ignore_rules = []                # only suppress rules with a documented ADR
```

### 2. Optional Owner-Maintained Context Files (`§2.7` & `§2.9`)
- **`THREAT-MODEL.md`** *(<=250 lines)*: Declares principals (`P1`/`P2`), crown jewels (`A1`), `Wanted`/`Not wanted` classes, and `### S1` path-mapped surfaces + invariants so `harden --pr` and `pr-bundle` map changed files directly to affected trust boundaries.
- **`.security-audit/context.md`**: Captures deployment facts absent from code (gateway/proxy header stripping, internal queue metadata, multi-tenant severity rules) under `## Topic` + `Signals: word1, word2` headings — auto-injected **only** when matching identifiers appear in the audited codebase.
- **Tamper-proof PR reads:** In PR mode, `.sequrity.toml`, `THREAT-MODEL.md`, `.security-audit/context.md`, and `--baseline` are all read strictly from `git:<base_ref>`, never PR head.

### 3. Drop-In GitHub Action (40-Char SHA Pinned) & Pre-Commit Hooks
Add a PR security gate workflow (`.github/workflows/sequrity.yml`) using a 40-char commit SHA pin (never mutable `@vN` tags):
```yaml
# Inside a workflow job with top-level `permissions: {}` and checkout `persist-credentials: false`:
- uses: smolboon/sequrity@904a8c77c5d99d07e7a368a01d391ed257ae08b6 # v1.3.0
  with:
    mode: pr-gate
    fail-on: P1
    baseline-file: .sequrity-baseline.json   # optional: gate new findings only
    sarif-file: sequrity.sarif
    report-file: security-report.html        # optional: offline HTML report
```

Add fast local staged-file checks to `.pre-commit-config.yaml`:
```yaml
repos:
  - repo: https://github.com/smolboon/sequrity
    rev: v1.3.0
    hooks:
      - id: sequrity-scan          # fast P0 secrets & critical sinks (<100ms)
      # - id: sequrity-scan-strict # optional P0 + P1 gate
      # - id: sequrity-doctor      # optional manual-stage setup health check
```

---

## Path 5: Verifying Fixes & Closing the Loop

Never merge LLM-generated audit findings or fixes on trust alone — verify mechanically in three steps:

1. **Mechanically validate findings JSON against the live repo (`validate-findings`):**
   ```bash
   sequrity validate-findings .security-ledger.json --repo .
   ```
   Verifies every cited path stays inside `--repo` (no symlink escapes), every line number is within file bounds, traces follow `entrypoint -> propagation* -> sink`, fingerprints are unique and sorted, and `needs_validation`/`rejected` entries carry no fabricated severity or remediation.
2. **Lock each fixed bug class with a seen-to-fail regression test (`§2.8` / Prompt G):**
   - Write a deterministic unit, property, or seeded model test asserting the security invariant on the **real** component (injected clock/IDs/randomness, zero live network).
   - Confirm the test **fails** on the unfixed code (or a temporary scratch plant — never commit the plant), record the seed/replay command in `.security-ledger.json`, confirm it **passes** after the fix, and replay twice identically while keeping existing tests green.
3. **Re-scan and snapshot the hardened attack surface (`diff --save`):**
   ```bash
   sequrity scan . --baseline .sequrity-baseline.json --fail-on P1
   sequrity diff . --save
   ```
   `diff --save` atomically updates `.security-snapshots/manifest.json` (`§2.6`), enabling **Prompt E** on future releases to triage *only* security deltas (new secrets, auth/status flips, new routes/workflows, and stack drift).
