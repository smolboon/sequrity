# `sequrity`

[![Validate sequrity.md](https://github.com/smolboon/sequrity/actions/workflows/validate-playbook.yml/badge.svg)](https://github.com/smolboon/sequrity/actions/workflows/validate-playbook.yml)
&nbsp; **[sequrity.si](https://sequrity.si)** · [50 Rules](https://sequrity.si/rules) · [36 Frameworks](https://sequrity.si/frameworks) · [Sample HTML Report](https://sequrity.si/demo-report)

> **100% LLM-Agnostic, Repo-Adaptive Security & Compliance Playbook Suite ([`sequrity.md`](./sequrity.md), [`sequrity-lite.md`](./sequrity-lite.md), [`scripts/sequrity_cli.py`](./scripts/sequrity_cli.py), [`action.yml`](./action.yml), and [`.pre-commit-hooks.yaml`](./.pre-commit-hooks.yaml)) to Make Any Repository Secure, Exploit-Free & Audit-Ready.**

---

## The Problem `sequrity` Solves

Shipping secure, compliant software today breaks down along five predictable fault lines:

1. **Fragmented Security & Compliance Silos:** Application security checklists, cloud/K8s/IaC guides, AI/MCP and smart-contract threat models, and global compliance standards (`SOC 2`, `ISO 27001`, `GDPR`, `HIPAA`, `PCI DSS`, `EU AI Act`, `EU CRA`, `FedRAMP`, `DPDPA`, etc.) are scattered across hundreds of disconnected docs, vendor PDFs, and stale spreadsheets.
2. **LLM Context Blowout & Speculative False Positives:** Dumping a massive generic security handbook into an AI assistant overwhelms `8K–128K` context windows, causes mid-audit drift, wastes tokens on irrelevant tech stacks (e.g., auditing Solidity or Spring rules on a Next.js + Supabase repo), and floods engineers with noisy `"could potentially"` false positives.
3. **Vendor, Model & IDE Lock-In:** Most AI security kits require proprietary editor plugins, vendor-specific slash-command runtimes, or cloud-only SaaS subscriptions that fail with local open-weight models, web chat UIs, air-gapped environments, or standard CI pipelines.
4. **Slow, Unfocused Pull Request Reviews:** Without diff-scoped guidance and deterministic pre-checks, PR reviews either skip security checks under delivery pressure or re-scan untouched parts of the codebase.
5. **Duplicated Remediation Across Audits:** Engineering teams fix the same root causes (authZ, secrets, encryption, CI pinning, logging) repeatedly without mapping closed security PRs into reusable audit evidence across multiple overlapping regulations.

---

## What `sequrity` Offers

`sequrity` solves all five problems in one self-contained, zero-dependency defensive engineering suite:

- **One Unified, 100% LLM-Agnostic Knowledge Base:** Consolidates **90+ defensive security hardening modules** (Web/API, Multi-Tenant Data Lifecycle, Resource Exhaustion & Spend Bounds, Memory Safety/Native/FFI/Kernel, Message Brokers & Wire Protocols, Local IPC & Privileged Helpers, Next.js, Node/Vite, Python/Superset, Go, Rust, async workers, Electron/MV3, Supabase/Firebase/Cloudflare & Serverless/Edge, Nginx/Caddy/Envoy defaults, AI/LLM/MCP/RAG, Web3/Solidity, AWS/GCP/Azure, Terraform/OpenTofu IaC, PostgreSQL/Redis/OpenSearch, Docker/K8s, IdP & Enterprise Perimeter), **17 operational workflows**, **608+ individually cited real-world vulnerability patterns**, and **all 36 global GRC & regulatory compliance frameworks** — ready for *any* cloud or local LLM (`8K–1M+` context), CI bot, or human engineer.
- **Adaptive Phase-0 Routing & 3-Tier Context Ladder:** Automatically fingerprints your repository (or git PR diff), manifests, workflows, lockfile (`package-lock.json`/`Cargo.lock`/`go.sum`) untrusted-input parser & security dependencies, matched framework/proxy/edge security defaults (`FRAMEWORK_DEFAULTS`, auto-injected with a `<=3 KB` cap), base-ref `THREAT-MODEL.md` + signal-filtered `.security-audit/context.md` (`--org-context`), and target jurisdictions (`--jurisdictions EU,US-CA,IN,...`) so audits load **only** matched `§X.Y` security modules and `9X.Y` compliance frameworks — cutting prompt size by **60–97%** via [`sequrity-lite.md`](./sequrity-lite.md) (`~7.3K` tok), [`sequrity_cli.py bundle`](./scripts/sequrity_cli.py), or git-diff `pr-bundle`. See [`docs/DROP-IN-GUIDE.md`](./docs/DROP-IN-GUIDE.md) for a 60-second setup guide for Claude Code, Codex, Cursor, Windsurf, Copilot, Gemini CLI, local Ollama/LM Studio, and web chat UIs.
- **Zero-False-Positive Verification & Class-Level Fixes:** Enforces a **5-Minute STRIDE-Light Threat Model Card** (`§2.1`), **Two-Pass & Adversarial Second-Check Source Auditing (`§2.9`)**, **7-Question Verification Gate** (`§2.3`), **11 Battle-Tested False-Positive Traps** (`§2.4`), and mechanical JSON finding validation ([`sequrity_cli.py validate-findings`](./scripts/sequrity_cli.py)) before applying **5-Wave class-level remediations** (`§2.7`) locked down with automated regression tests (`§2.8`).
- **Deterministic Zero-Dependency Pre-Scanner (`50` Rules + Python AST), Baselines, Offline HTML Dashboard, 1-Command `harden`, `.sequrity.toml`, Audit Advisor, Repo Doctor, GitHub Action & Pre-Commit Hooks:** Run via `uvx --from git+https://github.com/smolboon/sequrity sequrity`, `python3 -m sequrity`, or standalone [`scripts/sequrity_cli.py`](./scripts/sequrity_cli.py) (Python 3.10+ stdlib only, zero runtime or build dependencies). Pairs 1-command repo/PR hardening (`harden --budget small|medium|large --report`), tamper-resistant `.sequrity.toml` team config and `.sequrityignore` / `--baseline` debt tracking (read strictly from git base ref in PR/`--changed-only` mode, with fingerprint multiplicity tracking and SARIF `baselineState` / `partialFingerprints`), offline zero-network HTML dashboards (`report` with CSP `'sha256-...'`, PR diff scoping, and `--format badge-json|json`), 1-second repo health checks (`doctor`), drop-in scaffolding (`init --drop-in --with-threat-model --with-config --update-ignores`), offline readiness & lens advisor (`advise`), mechanical findings validator (`validate-findings --repo .`, incl. Trojan-Source bidi protection), and `50` ReDoS-safe static rules (`scan`) plus a multi-line Python AST analyzer with docstring zero-FP suppression (covering secrets, SQL/command/code/template injection, deserialization, TLS/auth/JWT/OAuth/OIDC, GraphQL introspection, MCP server binding, Web3/Solidity `delegatecall`/`tx.origin`/initializers, CI/CD & npm lifecycle supply-chain risks, K8s/Docker/Terraform, and Next.js SVG/SSR guards) — with `.sequrityignore`, `--exclude-tests`, `--format markdown|sarif`, drop-in [`action.yml`](./action.yml) (`baseline-file`, `report-file`), and instant [`.pre-commit-hooks.yaml`](./.pre-commit-hooks.yaml) (`sequrity-scan`, `sequrity-scan-strict`, `sequrity-doctor`).
- **"Fix Once, Satisfy Many" Technical ↔ GRC Cross-Walk:** Maps every engineering fix in Parts 3–8 directly to control clauses and reusable CI evidence across all 36 frameworks in Parts 9A–9C, with built-in regulatory conflict resolvers (tokenized audit-log vs. PII retention splits, FIPS 140-3 / PQC, hardware FIDO2 MFA, private SBOMs) and explicit `Verified As Of: YYYY-MM` freshness stamps.
- **Self-Verified Playbook Integrity, Scale Benchmark & LLM Eval Harness:** Continuously enforces its own quality rules via a **22-check** CI validator (`333` anchors, `155` coordinates, `540` `§X.Y` cross-refs, `136/136` exhaustive shell slicer proofs, `32` `§3.2` + `50` CLI ReDoS-tested rules, `action.yml` & `.pre-commit-hooks.yaml` audits, a defensive-phrase guard on `§2.2`/`§2.3`, §2.8 seen-to-fail and §2.9 methodology checks, Prompt G check, Part 10.1 cross-walk tag check, Check 20 `FRAMEWORK_DEFAULTS`/`validate-findings` guard, Check 21 Part 9 regulatory freshness stamps, and Check 22 `pyproject.toml`/wheel/version-sync verification), **218** stdlib unit tests, an offline **76-case precision/recall, 8-repo routing & 500-file polyglot scale benchmark** ([`bench/sequrity_bench.py`](./bench/sequrity_bench.py): **100% precision / 100% recall / 0 FP**, **-83.3%** avg context reduction, `500`-file polyglot scan in `~162ms` with `0` FP), a runnable vendor-neutral LLM A/B harness ([`bench/llm_eval_harness.py`](./bench/llm_eval_harness.py) across `10` cases & 4 arms), and live `uses: ./` GitHub Action dogfooding.

---

## Architecture

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="./docs/architecture-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="./docs/architecture-light.svg" />
  <img alt="sequrity — Adaptive Repo Security & Compliance Architecture" src="./docs/architecture-light.svg" width="100%" />
</picture>

*Generated and source-verified with [Archify](https://github.com/tt-a1i/archify) ([`docs/architecture.archify.json`](./docs/architecture.archify.json)). Left-to-right: a target repository or git PR diff feeds the zero-dependency Python CLI (**Phase-0 Profiler, Harden, Advisor, Doctor, Report & Router** + **50-Rule Static & Python AST Pre-Scanner with Baselines** + **Bundle, Framework-Defaults & Slice Engine**, also packaged via [`pyproject.toml`](./pyproject.toml), [`action.yml`](./action.yml), and [`.pre-commit-hooks.yaml`](./.pre-commit-hooks.yaml)) which slices **only** matched modules from `sequrity.md` (or uses standalone `sequrity-lite.md`) into any LLM or engineer to produce 7Q-gated & mechanically validated fixes, GRC evidence, offline HTML security reports, and redacted SARIF 2.1.0 / PR gates — continuously verified by 22-check CI, 218 tests, and a 500-file scale benchmark.*

---

## Pick Your Tier (Works With ANY LLM `8K–1M+` Context or Human Engineer)

| Tier | Best For | Size / Est. Tokens | How to Run |
|---|---|---:|---|
| **Tier 1: [`sequrity-lite.md`](./sequrity-lite.md)** | `8K–64K` local/web LLMs, fast PR reviews, 60-sec pre-ship checks | `28.6 KB` / **`~7.3K` tok** | `curl -fsSL https://raw.githubusercontent.com/smolboon/sequrity/main/sequrity-lite.md -o sequrity-lite.md` |
| **Tier 2: `sequrity` CLI ([`scripts/sequrity_cli.py`](./scripts/sequrity_cli.py))** | **Optimal depth + speed** — 1-command `harden` auto-profiles your repo or PR diff, injects `advise` recon, matched framework defaults & signal-filtered org context, runs deterministic **50-rule + Python AST SARIF 2.1.0** pre-scans (with `--baseline` debt tracking & offline HTML `report`), and builds budget-tuned bundles containing **ONLY** matched `§X.Y` & `9X.Y` modules (**~60–97% smaller**) | **`~6K–55K` tok** (PR- or repo-tailored) | `uvx --from git+https://github.com/smolboon/sequrity sequrity harden .` *(or `python3 scripts/sequrity_cli.py ...` — stdlib only)* |
| **Tier 3: [`sequrity.md`](./sequrity.md)** | Full single-file drop-in reference for `≥200K–1M` LLMs, air-gapped teams, or manual slicing | `731 KB` / `~187K` tok | `curl -fsSL https://raw.githubusercontent.com/smolboon/sequrity/main/sequrity.md -o sequrity.md` *(or `sequrity init . --drop-in`)* |

*(Tip: add `sequrity.md`, `sequrity-lite.md`, and `*-sequrity-bundle.md` to `.dockerignore` or `.gitignore` if you don't want to ship them in production builds. Every scan command inside `sequrity.md` and `sequrity_cli.py` automatically skips them to prevent self-hits.)*

---

## 30-Second Quickstart

### Option A — Drop-In GitHub Action & Local Pre-Commit Hook (Zero Config)

**GitHub Actions PR Gate (uses [`action.yml`](./action.yml) — SARIF 2.1.0 + Job Summary + optional PR bundle):**
```yaml
# This tree is v1.4.0. Pin the latest tagged release SHA (v1.3.0 until v1.4.0 is tagged).
# `init` emits this pin. After tagging, update it with: git rev-parse v1.4.0
- uses: smolboon/sequrity@904a8c77c5d99d07e7a368a01d391ed257ae08b6 # v1.3.0
  with:
    mode: pr-gate                  # scan | pr-gate | bundle (unknown values exit 3)
    org-tier: startup              # startup | enterprise | regulated
    jurisdictions: EU,US-CA        # optional geo compliance overlays
    fail-on: P1                    # P0 | P1 | P2 | P3 | none (case-insensitive)
    allow-inconclusive: "false"   # true exits 0 on an inconclusive diff; verdict stays INCONCLUSIVE
    sarif-file: sequrity.sarif
    baseline-file: .sequrity-baseline.json # optional: gate only NEW findings (base-ref verified in PRs)
    report-file: sequrity-report.html      # optional: offline HTML security posture dashboard
```

**Local Pre-Commit Hook (uses [`.pre-commit-hooks.yaml`](./.pre-commit-hooks.yaml) — instant `<100ms` staged-file scan, zero virtualenv):**
```yaml
repos:
  - repo: https://github.com/smolboon/sequrity
    rev: v1.3.0
    hooks:
      - id: sequrity-scan          # P0 secrets & critical sinks (or sequrity-scan-strict for P0+P1)
      # - id: sequrity-doctor      # optional: enforce repo security hygiene & strict self-checks
```

### Option B — Zero-Dependency CLI (`harden`, `doctor`, `report`, `init`, `profile`, `advise`, `bundle`, `pr-bundle`, `scan`, `validate-findings`, `explain`, `slice`, `list`, `diff`)

Run instantly with **`uvx`** (no clone required), **`pipx install`**, **`python3 -m sequrity`**, or standalone **`python3 scripts/sequrity_cli.py`** (Python 3.10+ stdlib only, zero dependencies):

```bash
# 0. One-command repo or PR hardening (no clone needed — prepares ignores, recon, leads, bundle & optional HTML report!)
uvx --from git+https://github.com/smolboon/sequrity sequrity harden .                     # full repo (budget=medium)
uvx --from git+https://github.com/smolboon/sequrity sequrity harden . --pr                # surgical PR diff gate
uvx --from git+https://github.com/smolboon/sequrity sequrity harden . --budget small      # <=24K tok (<=96 KB) for local models
uvx --from git+https://github.com/smolboon/sequrity sequrity harden . --report            # also emit offline HTML dashboard
uvx --from git+https://github.com/smolboon/sequrity sequrity doctor .                     # 1-second setup health check

# 1. Auto-scaffold .sequrityignore, optional .sequrity.toml / THREAT-MODEL.md / org context & CI / pre-commit snippets
python3 scripts/sequrity_cli.py init /path/to/repo --org-tier startup --jurisdictions EU --with-config

# 2. Surgical PR Diff Bundle (~90-97% context reduction) + matched framework defaults + base-ref org context + leads
python3 scripts/sequrity_cli.py pr-bundle /path/to/repo --base main --include-scan -o pr-sequrity-bundle.md

# 3. Fast local deterministic pre-scanner (50 rules + Python AST; text | json | markdown | sarif) + baseline debt tracking
python3 scripts/sequrity_cli.py scan /path/to/repo --format sarif --exclude-tests --fail-on P1 -o results.sarif
python3 scripts/sequrity_cli.py scan /path/to/repo --save-baseline .sequrity-baseline.json
python3 scripts/sequrity_cli.py scan /path/to/repo --baseline .sequrity-baseline.json --fail-on P1
python3 scripts/sequrity_cli.py report /path/to/repo -o sequrity-report.html              # offline HTML posture dashboard
python3 scripts/sequrity_cli.py explain --list                # list all 50 rules
python3 scripts/sequrity_cli.py explain SEQ-BAAS-001 --with-module

# 4. Offline audit readiness, route/parser/history/invariant lenses & tailored bundle (all 36 GRC frameworks)
python3 scripts/sequrity_cli.py advise /path/to/repo --request audit --jurisdictions EU
python3 scripts/sequrity_cli.py profile /path/to/repo --jurisdictions EU,US-CA,IN --org-context .security-audit/context.md
python3 scripts/sequrity_cli.py bundle /path/to/repo --org-tier startup --jurisdictions EU --include-scan -o tailored-sequrity-bundle.md

# 5. Mechanically validate JSON findings or .security-ledger.json (verdict separation, trace order & real file:line bounds)
python3 scripts/sequrity_cli.py validate-findings findings.json --repo /path/to/repo

# 6. Extract any single module, full Part, or SEQ-* rule remediation section
python3 scripts/sequrity_cli.py slice 2.7 7.14 9B.1 SEQ-AI-001
python3 scripts/sequrity_cli.py list --kind parts

# 7. Track security-relevant surface drift over time (manifests, workflows, routed modules)
python3 scripts/sequrity_cli.py diff /path/to/repo --save
```

### Option C — Pure Markdown Drop-In (No Python Required)

- **60-Second Pre-Ship Check:** Scan **[The 15 Non-Negotiable Code Invariants](./sequrity.md#the-15-non-negotiable-code-invariants-60-second-pre-ship-cheat-card)** before merging or launching.
- **5-Minute PR Diff Gate:** Paste **[Prompt B](./sequrity.md#prompt-b--fast-pr--git-diff-security-gate)** into any LLM to audit only your changed diff and emit a deterministic `BLOCK_MERGE` / `APPROVE` verdict + SARIF-mapped JSON.
- **Full Repo Hardening + Compliance Sprint:** Paste **[Prompt A](./sequrity.md#prompt-a--full-repo-security--compliance-audit--fix-loop)** — runs the **5-second Phase 0 Profiler** ([`§1.1`](./sequrity.md#11-copy-paste-1-command-repo-profiler-5-seconds)) + **5-Minute STRIDE-Light Card** ([`§2.1`](./sequrity.md#21-the-6-phase-non-linear-secure-your-repo-workflow)), routes **only** to exact matching `§X.Y` & Stage A/B compliance frameworks, filters noise via the **7-Question Gate** & **11 False-Positive Traps**, applies class-level fixes, and locks regressions with automated tests.
- **Dedicated Compliance & Audit Readiness:** Paste **[Prompt F](./sequrity.md#prompt-f--dedicated-compliance--audit-readiness)** + **[Two-Stage Tiered Compliance Router](./sequrity.md#14-two-stage-tiered-compliance-router-org-tier--atomic-triggers--all-36-frameworks)**.
- **Pure POSIX Shell Slicer (`bash`/`zsh`, 100% fence- & string-safe across all 136 sections):**

```bash
sequrity_slice() { awk -v id="$1" 'BEGIN{p=0;c=0;lvl=0} /^[[:space:]]*```/{c=!c} !c && /^#{2,3} /{if(p && (lvl==3 || $1=="##")) exit; if(index(id,".") && $1=="###" && ("x"$2)==("x"id)){p=1;lvl=3} else if(!index(id,".") && $1=="##" && $2=="Part" && ("x"$3)==("x"id":")){p=1;lvl=2}} p{print}' "${2:-sequrity.md}"; }
sequrity_slice 2.7   # Report templates & governance starters (safe across internal ### fences)
sequrity_slice 5.10  # Automated CI matrix (safe against awk numeric 5.1 == 5.10 coercion)
sequrity_slice 6     # Full Part 6 (safe against Part 0 heading collisions)
sequrity_slice 7.14  # Supabase, Firebase (BaaS) & Serverless / Edge Functions
sequrity_slice 9B.1  # EU & UK GDPR
```

---

## Gate exit codes

`scan`, Action mode `pr-gate`, and Action mode `scan` share one contract. A diff that examined nothing is not a pass.

| Exit | Outcome | When |
|---:|---|---|
| 0 | pass | No finding at or above `--fail-on` / `fail-on`, and the scan covered at least one file |
| 1 | finding | At least one finding at or above the threshold (`P0` is the highest) |
| 2 | inconclusive | The scan covered 0 files, or the diff compared a ref to itself (`--base HEAD` on `HEAD`, or `--base main` while `main` is `HEAD`). The report says `INCONCLUSIVE` / `Not Tested` and never `PASS`. Fails the gate unless `--allow-inconclusive` or `allow-inconclusive: "true"` |
| 3 | usage or infrastructure | Unknown `fail-on` or Action `mode`, a missing path, or git cannot resolve the requested ref |

`fail-on` is case-insensitive (`p1` and `P1` are the same). `none` reports findings and exits 0 unless the scope is inconclusive.

On `main` or `master`, `scan --changed-only` and `pr-gate` with no base compare `HEAD~1` and print a warning. That is one commit, not a full history scan. Pass `--base <ref>` for a merge range. Checkout needs `fetch-depth: 0` (or at least 2) or `HEAD~1` does not exist and the gate is inconclusive. An explicit base is never rewritten to `HEAD~1`.

Untracked files are included only with `--include-untracked` / `include-untracked: "true"`.

`bundle --include-scan` is not a gate. When findings are present and no threshold is set, the embedded heading is `REVIEW`, not `PASS`.

`init` writes `uses: smolboon/sequrity@<40-char SHA> # <version>` using `RELEASE_PIN_SHA` and `RELEASE_PIN_VERSION` in [`scripts/sequrity_cli.py`](./scripts/sequrity_cli.py). Those constants are the latest **tagged** release at build time (currently v1.3.0 = `904a8c77c5d99d07e7a368a01d391ed257ae08b6`). When you cut a release, set them from `git rev-parse vX.Y.Z`.

---

## What's Inside [`sequrity.md`](./sequrity.md)

| Part | Coverage |
|---|---|
| **[Part 0](./sequrity.md#part-0-60-second-quickstart--spoon-fed-llm-prompts)** | 60-second quickstart, 7 spoon-fed universal LLM prompts (`A–G`), graceful fallback matrix, composable modes, fail-closed guardrails & **15 Non-Negotiable Code Invariants** |
| **[Part 1](./sequrity.md#part-1-phase-0--auto-repo-fingerprinting--adaptive-routing-matrix)** | 1-command Phase 0 repo profiler, live baseline companion, subsection-granular stack router, Two-Stage Tiered Compliance Router & Profile Card |
| **[Part 2](./sequrity.md#part-2-core-execution-protocol--find-verify-fix--lock)** | 6-phase workflow + **5-Minute STRIDE-Light Card**, 7Q Gate (Web + Source + Smart Contracts), 11 FP traps, evidence/OTel redaction, 5-Wave fix order, `SECURITY.md`, `THREAT-MODEL.md` & `.security-audit/context.md` starters, **Seen-to-Fail Invariants (`§2.8`)**, and **Structured Multi-Pass Source Auditing & Adversarial Verification (`§2.9`)** |
| **[Part 3](./sequrity.md#part-3-attack-surface-secrets-leaks-shadow-apis-dnstls--supply-chain-hardening)** | Attack surface mapping, ReDoS-tested secret regex catalog (32 patterns), source/bundle leaks, shadow APIs, DNS/TLS + **PQC (FIPS 203/204/205)**, SHA-pinned CI/CD (incl. runner-file injection & SLSA/Cosign binding) & SBOM/vendored supply chain |
| **[Part 4](./sequrity.md#part-4-authentication-authorization-identity--session-hardening)** | Auth enforcement, IDOR/BOLA/BFLA, sessions/cookies, JWT/crypto + crypto-agility, OAuth/OIDC/DPoP, SAML 2.0, MFA/WebAuthn, password reset, rate limiting, CAPTCHA & **Multi-Tenant Data Isolation, Derived Copies & State Lifecycle (`§4.11`)** |
| **[Part 5](./sequrity.md#part-5-input-validation-safe-execution-fileegress-controls--http-protocol-hardening)** | SQL/NoSQL/LDAP/XPath, subprocess/converters, SSTI, unsafe & ML model deserialization, XXE, path/archive safety, socket-level SSRF, uploads, HTTP framing/cache/Nginx+Caddy+Envoy proxy defaults & multi-language Semgrep starter |
| **[Part 6](./sequrity.md#part-6-client-side-browser-security-business-logic-race-conditions--edge-case-bugs)** | XSS/mXSS/HTMLi, DOM/`postMessage`/prototype pollution, CSRF, CORS, clickjacking, open redirects, business logic + **Canonical Webhook HMAC**, TOCTOU races, fail-open bugs, security headers baseline & **Resource Exhaustion, Availability & Spend Amplification (`§6.11`)** |
| **[Part 7](./sequrity.md#part-7-modern-apis-web-frameworks--mobile-application-hardening)** | REST/SPA, GraphQL & Fintech ledgers, gRPC, WebSockets, Next.js (incl. React2Shell), Node.js/Vite, Laravel, Spring Boot/RabbitMQ, ASP.NET/SharePoint/NTLM, Android APK, iOS IPA, **Python (`FastAPI`/`Django`/`Flask`/`Superset`)**, **Go/Rust/Async Workers**, **Electron/MV3**, **Supabase/Firebase/Cloudflare & Serverless/Edge (`§7.14`)**, **Memory Safety/Native/FFI/Kernel/Firmware (`§7.16`)**, **Message Brokers & Wire Protocols (`§7.17`)**, and **Local IPC, Privileged Helpers & OS Daemons (`§7.18`)** |
| **[Part 8](./sequrity.md#part-8-aillm-web3smart-contracts-cloudiam-kubernetes--enterprise-perimeter-hardening)** | AI/LLM & MCP server/client OAuth security, RAG/`pgvector` RLS, Web3/Solidity/UUPS & token safety, Cloud/S3/EKS IRSA + **Terraform/OpenTofu IaC & Direct Datastore Hardening (`PostgreSQL`, `Redis`, `OpenSearch`/`Elasticsearch`)**, **Docker Compose** & Kubernetes `NetworkPolicy`/PSS, Entra/Okta IdP & Enterprise Perimeter/CISA KEV |
| **[Part 9A](./sequrity.md#part-9a-core-security-assurance-gov-cloud--sector-frameworks-13-frameworks)** | 13 Core Security, Assurance, Gov-Cloud & Sector Frameworks (`ISO 27001:2022`, `SOC 2`, `NIST CSF 2.0`, `NIST 800-53r5`, `CIS v8`, `UK CE/CE+`, `TPRM`, `FedRAMP CR26/20x`, `CMMC 2.0`, `AU ISM`, `NZISM`, `SOX ITGC`, `TISAX`) + Regulatory Precedence & SLA Conflict Resolver |
| **[Part 9B](./sequrity.md#part-9b-global-privacy-healthcare-hipaa-regional-grc-accessibility--sustainability-12-frameworks)** | 12 Global Privacy, Healthcare, Regional GRC, Accessibility & ESG Frameworks (`GDPR`, `CCPA/CPRA`, `ISO 27701:2025`, `India DPDPA`, `Brazil LGPD`, `Vietnam PDPL`, `Saudi GRC`, `UAE GRC`, `HIPAA`, `WCAG 2.2`, `Section 508`, `EU CSRD`) |
| **[Part 9C](./sequrity.md#part-9c-ai-governance-financialpayments-productcritical-infra-security--export-controls-11-frameworks)** | 11 AI, Financial, Product Security & Export Frameworks (`EU AI Act`, `ISO 42001`, `NIST AI RMF`, `PCI DSS v4.0.1`, `EU DORA`, `SWIFT CSP`, `EU CRA`, `EU NIS2`, `US TSA`, `US ITAR`, `US EAR`) |
| **[Part 10](./sequrity.md#part-10-unified-security-to-compliance-cross-walk-100-coverage-index--attribution)** | "Fix Once, Satisfy Many" Technical↔GRC Cross-Walk, 100% coverage index & upstream attribution |

---

## Automated CI Verification

This repository continuously enforces its own quality & security rules via [`.github/workflows/validate-playbook.yml`](./.github/workflows/validate-playbook.yml) (`permissions: {}`, 40-char SHA-pinned checkout, `persist-credentials: false`), [`scripts/validate_sequrity.py`](./scripts/validate_sequrity.py), [`tests/test_sequrity_cli.py`](./tests/test_sequrity_cli.py), and live dogfooding of its own [`action.yml`](./action.yml) (`uses: ./`). Run all checks locally anytime:

```bash
python3 scripts/sync_coordinates.py --check
python3 scripts/validate_sequrity.py
python3 -m unittest discover -s tests -v
python3 bench/sequrity_bench.py
python3 scripts/sequrity_cli.py scan . --format text --fail-on P2
```

Verified automatically on every push and PR:
- **Exact Line Coordinates, Links & `§` Cross-References:** 100% valid internal `#anchor` links (`0` broken), exact `L###–L###` coordinates on every Part & `###` module (`scripts/sync_coordinates.py --check` fails if a heading edit leaves the TOC or slicing index stale), and 100% valid prose `§X.Y` cross-references across `sequrity.md` & `sequrity-lite.md`
- **Exhaustive Shell Slicer Proof:** `sequrity_slice` extracted directly from `sequrity.md` and verified line-for-line across all **136/136** sections (`13` Parts + `123` modules, `0` truncated/unbalanced fences)
- **Live `§3.2` Secret Regex, `50`-Rule + Python AST Pre-Scanner, Offline Scale Benchmark & LLM Eval Harness:** all **32** `§3.2` patterns + all **50** CLI static pre-scanner rules (plus Python AST multi-line analysis) mapped to real `sequrity.md` modules, verified `<50ms` (actual `~1.5ms`) on 20 KB minified-JS input, and validated by [`bench/sequrity_bench.py`](./bench/sequrity_bench.py) (**76** realistic vulnerable/clean cases: **100% precision, 100% recall, 0 FP**; **8** repo/monorepo routing archetypes averaging **-83.3%** context reduction; **12** adversarial `validate-findings` payloads with **100%** catch rate; **500-file polyglot scale suite** across 8 stacks in `~162ms` with **0 FP**; plus [`bench/llm_eval_harness.py`](./bench/llm_eval_harness.py) & [`bench/eval_cases.json`](./bench/eval_cases.json) for vendor-neutral 4-arm LLM A/B evaluations)
- **Code, Config & Live `rg` Execution:** 100% syntax pass across all `bash`/`python`/`yaml`/`json`/`xml` blocks + live piped-stdin `rg` commands (`0` `rc=2`, `0` self-hits). Command examples stay valid on ripgrep 14 and 15 (no nested brace globs; CI prints `rg --version`)
- **100% CLI Routing, SARIF 2.1.0, Packaging, Action & Pre-Commit Self-Audit:** 100% reachability of all security modules & all 36 GRC frameworks, **22-check** validator (incl. Check 20 `FRAMEWORK_DEFAULTS`/`validate-findings` guard, Check 21 Part 9 `Verified As Of: YYYY-MM` regulatory freshness stamps, and Check 22 `pyproject.toml`/wheel/version-sync check), **218** stdlib unit tests (covering `harden` full/PR/budget/`--report` modes, `--baseline`/`--save-baseline` multiplicity & PR base-ref tamper resistance, offline HTML `report` XSS/CSP/PR isolation, Python AST & 50-rule precision/FP guards, tamper-resistant `.sequrity.toml`/`.sequrityignore` base-ref loading, symlink & atomic-write security hardening, monorepo routing hygiene, `doctor`, `init`, zero-dep reproducible PEP 517 wheel/sdist builds, `advise`, `validate-findings`, SARIF 2.1.0, four-state scan outcomes, seen-to-fail planted defects, seeded properties, `action.yml` simulation, LLM eval harness export/mock/score, and `§2.8`/`§2.9` checks), zero `${{ }}` shell interpolation in `action.yml`, executable `.pre-commit-hooks.yaml`, and live `uses: ./` Action dogfooding

---

## Attribution & License

This repository synthesizes and adapts open-source security & compliance specifications into a unified defensive, LLM-agnostic handbook suite:

1. **[`elementalsouls/Claude-BugHunter`](https://github.com/elementalsouls/Claude-BugHunter)** by **Sachin Sharma (ElementalSoul)** — Code under **MIT**, methodology/content under **CC BY 4.0** (incorporating vendored foundations from [`shuvonsec/claude-bug-bounty`](https://github.com/shuvonsec/claude-bug-bounty) and community contributors; see [upstream credits](https://github.com/elementalsouls/Claude-BugHunter/blob/main/docs/credits.md)).
2. **[`Sushegaad/Claude-Skills-Governance-Risk-and-Compliance`](https://github.com/Sushegaad/Claude-Skills-Governance-Risk-and-Compliance)** by **Hemant Naik (Sushegaad)** — **MIT License**.
3. **[`anomalyco/tear`](https://github.com/anomalyco/tear/tree/0ec1fd4)** by **Anomaly** — **MIT License** (Copyright (c) 2026 Anomaly), reviewed at commit `0ec1fd4`. §2.8 paraphrases its testing principles; tear is optional tooling, not a dependency.
4. **[`cloudflare/security-audit-skill`](https://github.com/cloudflare/security-audit-skill/tree/b76cf16)** by **Cloudflare, Inc.** — **MIT License** (Copyright (c) 2025–2026 Cloudflare, Inc.), reviewed at commit `b76cf16`. §2.9, §4.11, §6.11, §7.16–§7.18, framework/proxy/edge security defaults, repository threat-model conventions, and domain enrichments adapt its published auditing specifications; no Node.js runner or benchmark code is vendored.

Architecture diagram generated and verified with **[`tt-a1i/archify`](https://github.com/tt-a1i/archify)** (Apache-2.0).

See [`LICENSE`](./LICENSE) for full licensing terms and authorized-use notice.
