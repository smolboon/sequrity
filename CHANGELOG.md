# Changelog

## Unreleased

- Added six new defensive auditing modules to `sequrity.md` (with zero renumbering of existing `§X.Y` IDs), a `.security-audit/context.md` governance starter in `§2.7`, CLI pointers in `§2.9`, and corresponding rows in `sequrity-lite.md` and Part 10.1: `§2.9` (Structured Multi-Pass Source Auditing, Threat-Model & Adversarial Verification), `§4.11` (Multi-Tenant Data Isolation, Derived Copies & State Lifecycle), `§6.11` (Resource Exhaustion, Availability & Spend Amplification Hardening), `§7.16` (Memory Safety, Native Binary, FFI, Kernel & Firmware Hardening), `§7.17` (Message Brokers, Wire Protocols & State-Machine Hardening), and `§7.18` (Local IPC, Privileged Helpers & Native OS Daemons), adapted from Cloudflare's MIT-licensed `security-audit-skill` (`b76cf16`).
- Integrated all 17 framework, reverse-proxy, and serverless/edge security defaults (Apache Superset, Django, Flask, Rails, Spring Boot, Express, Vite, Nginx, Caddy, Envoy, Cloudflare Workers/Pages/Durable Objects/Workers AI & MCP/Services/Tunnel/Terraform/CI, and generic static/serverless hosts) into both `sequrity.md` and a deterministic `FRAMEWORK_DEFAULTS` engine (`detect_framework_defaults`, capped at `<=3072 B` and auto-injected into `bundle`/`pr-bundle` only when matched) plus targeted domain enrichments across Parts 3–8.
- Upgraded `scripts/sequrity_cli.py` with:
  - Phase-0 routing for the new modules and lockfile-aware (`package-lock.json`, `Cargo.lock`, `go.sum`) untrusted-input parser and security dependency detection.
  - Signal-filtered `.security-audit/context.md` selection (`parse_org_context`, `select_org_context_topics`, `--org-context`) alongside base-ref-only `THREAT-MODEL.md`/`.security-audit/context.md` loading in `pr-bundle`.
  - New `advise` subcommand (`advise_repo`: offline execution readiness, code/proxy route counts, state/trust hotspots, lockfile parser/security dependencies, git-history security-fix seeds, and stated invariants).
  - New `validate-findings` subcommand (`validate_findings_document`: mechanical verdict separation rejecting severity on `needs_validation`/`rejected`, `overall_severity <= impact`, trace order, safe repo-relative path validation, and live `--repo` file/line bounds checking).
  - 11 new ReDoS-safe static pre-scan rules (`25` → `36` total rules, adding `SEQ-EXP-001`, `SEQ-CF-002`, `SEQ-PY-004`, and `SEQ-PROXY-002` alongside the earlier 7 rules).
- Added Check 19 (`section_29_errors`), Check 20 (`FRAMEWORK_DEFAULTS` module/fields verification + `validate_findings_document` seen-to-fail guard), and Check 21 (`Verified As Of: YYYY-MM` regulatory freshness stamps on `§9A.0`/`§9B.0`/`§9C.0` and `sequrity-lite.md`) to `scripts/validate_sequrity.py`, along with `tests/test_section_29.py`, `tests/test_cloudflare_tooling.py`, `tests/test_benchmark_and_ux.py`, and expanded unit/fixture tests.
- Tightened high-volume static scan rules and signal routing to near-zero false positives on real production repositories: context-aware guards on `SEQ-IAC-002` (allows Terraform ALB port `80`/`443` TCP ingress and `egress`/route blocks while catching SSH/DB/wide-range `0.0.0.0/0` & AWS v5 `cidr_ipv4`), `SEQ-JS-001` (allows direct `DOMPurify.sanitize`/`sanitizeHtml` and empty `innerHTML = ''` resets while catching raw/partial/comment-bypass sinks), `SEQ-AUTH-001` (allows pure `SessionCreationPolicy.STATELESS` Spring JWT resource servers with zero cookie/session auth while catching stateful/hybrid/Rails `:marshal`), `SEQ-MEM-001` (comment filtering), Trojan-Source bidi override rejection in `validate_findings_document` prose fields, and tighter `SIGNAL_SPECS` (eliminating false fintech/SWIFT/SQL/Section-508/CSRD triggers on `actions/checkout`, Apple `SwiftUI`, `<button aria-label>`, and plain prose).
- Added offline empirical precision/recall, routing & adversarial benchmark harness (`bench/sequrity_bench.py`, `bench/eval_cases.json`, `bench/README.md`): 48 realistic vulnerable/clean static cases (100% precision, 100% recall, 0 FP), 8 multi-file repo/monorepo routing archetypes (-83.3% average context reduction), and 12 adversarial `validate-findings` payloads (100% catch rate).
- Added zero-dependency PEP 517/660 packaging (`pyproject.toml`, `_build_backend.py`, `sequrity/` package shim exposing `sequrity` and `python3 -m sequrity` for `uvx`/`pipx` without cloning, while keeping `scripts/sequrity_cli.py` standalone), 1-command `harden` workflow (`--pr`, `--budget small|medium|large`, `--dry-run`, `--json`, embedded `advise` recon brief, and ready-to-paste LLM prompt), tamper-resistant `.sequrity.toml` project config (loaded strictly from git base ref in PR/`--changed-only` mode, validated by `doctor`, scaffolded by `init --with-config`), new `doctor` health-check subcommand, enhanced `init` drop-in flags (`--drop-in`, `--drop-in-lite`, `--with-threat-model`, `--with-org-context`, `--with-config`, `--update-ignores`), 4 additional high-signal static scan rules (`36` → `40`: `SEQ-TLS-001`, `SEQ-AUTH-002`, `SEQ-K8S-002` with `drop: [ALL]` awareness, `SEQ-NEXT-001` with `contentSecurityPolicy` awareness; 56-case offline benchmark at 100% precision/recall), 30-second Drop-In Quickstart in `sequrity.md` Part 0, and refreshed `docs/architecture.archify.json` + light/dark SVGs.
- `sequrity.md` §2.2 and §2.3 now describe defensive control checks for edge rules, request-rate limits, and canonicalization: what to configure, which benign staging probes to run, which evidence to record, and what passes or fails. The seven-question gate and the two-technique evidence bar remain. The same control checks are in `sequrity-lite.md`. The §2.6 mitigation note points at those checks.
- `scripts/validate_sequrity.py` rejects a fixed set of offensive procedure phrases if they reappear in §2.2 or §2.3, or in the lite control subsection. No compliance frameworks were added.

## 1.4.0

### Changed

- `scan`, Action `pr-gate`, and Action `scan` use four outcomes: **0** pass, **1** finding at or above the threshold, **2** inconclusive, **3** usage or infrastructure error. Exit 2 is not a pass.
- On `main` or `master`, `scan --changed-only` and `pr-gate` with no `--base` compare `HEAD~1` and print a warning. A diff that covers 0 files, or compares a ref to itself, is inconclusive and fails the gate unless `--allow-inconclusive` / `allow-inconclusive: "true"`.
- `fail-on` is case-insensitive (`p1` = `P1`). Unknown `fail-on` or Action `mode` values exit 3 and do not scan.
- `bundle --include-scan` labels embedded leads `REVIEW` when no fail threshold is set.
- `bundle` and `pr-bundle` exit 0 with no traceback when stdout is closed (`bundle | head`). On Python 3.13+ the stdout flush happens before shutdown, so a closed pipe does not become exit status 120.
- Unknown `explain` / `slice` ids and other usage errors exit 3 (previously 2), so exit 2 means only inconclusive.
- `init` pins `uses: smolboon/sequrity@<40-char SHA> # <version>` instead of `@main`.

### Updating the init pin

`RELEASE_PIN_SHA` and `RELEASE_PIN_VERSION` in `scripts/sequrity_cli.py` are the latest **tagged** release at the time the constant was set (v1.3.0 = `904a8c77c5d99d07e7a368a01d391ed257ae08b6`). v1.4.0's own commit does not exist until the tag is created. After tagging, update both constants from:

```bash
git rev-parse vX.Y.Z
```
