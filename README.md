# `sequrity`

[![Validate sequrity.md](https://github.com/smolboon/sequrity/actions/workflows/validate-playbook.yml/badge.svg)](https://github.com/smolboon/sequrity/actions/workflows/validate-playbook.yml)

> **100% LLM-Agnostic, Repo-Adaptive Security & Compliance Playbook Suite ([`sequrity.md`](./sequrity.md), [`sequrity-lite.md`](./sequrity-lite.md), and [`scripts/sequrity_cli.py`](./scripts/sequrity_cli.py)) to Make Any Repository Secure, Exploit-Free & Audit-Ready.**

**[`sequrity.md`](./sequrity.md)** consolidates **85+ application, API, BaaS/Serverless, AI/MCP, Web3, cloud/IaC, datastore & infrastructure security hardening modules**, **16 operational workflows**, **608+ individually cited real-world vulnerability patterns**, and **36 global GRC & regulatory compliance frameworks** into **one self-contained, repo-adaptive Markdown handbook** — with zero proprietary plugins, zero slash-command runtime dependencies, and zero LLM vendor lock-in.

---

## Pick Your Tier (Works With ANY LLM `8K–1M+` Context or Human Engineer)

| Tier | Best For | Size / Est. Tokens | How to Run |
|---|---|---:|---|
| **Tier 1: [`sequrity-lite.md`](./sequrity-lite.md)** | `8K–64K` local/web LLMs, fast PR reviews, 60-sec pre-ship checks | `21 KB` / **`~5.2K` tok** | `curl -fsSL https://raw.githubusercontent.com/smolboon/sequrity/main/sequrity-lite.md -o sequrity-lite.md` |
| **Tier 2: [`scripts/sequrity_cli.py`](./scripts/sequrity_cli.py)** | **Optimal depth + speed** — auto-profiles your repo or PR diff, runs deterministic **SARIF 2.1.0** pre-scans, and builds custom bundles containing **ONLY** matched `§X.Y` & `9X.Y` modules (**~60–96% smaller**) | **`~6K–55K` tok** (PR- or repo-tailored) | `python3 scripts/sequrity_cli.py pr-bundle . --include-scan -o pr-sequrity-bundle.md` *(Python 3.10+ stdlib only, zero `pip install`)* |
| **Tier 3: [`sequrity.md`](./sequrity.md)** | Full single-file drop-in reference for `≥200K–1M` LLMs, air-gapped teams, or manual slicing | `622 KB` / `~159K` tok | `curl -fsSL https://raw.githubusercontent.com/smolboon/sequrity/main/sequrity.md -o sequrity.md` |

*(Tip: add `sequrity.md`, `sequrity-lite.md`, and `*-sequrity-bundle.md` to `.dockerignore` or `.gitignore` if you don't want to ship them in production builds. Every scan command inside `sequrity.md` and `sequrity_cli.py` automatically skips them to prevent self-hits.)*

---

## 30-Second Quickstart

### Option A — Zero-Dependency CLI (`profile`, `bundle`, `pr-bundle`, `scan`, `slice`, `list`, `diff`)

```bash
# 1. Surgical PR Diff Bundle (~90-96% context reduction) + redacted pre-scan leads
python3 scripts/sequrity_cli.py pr-bundle /path/to/repo --base main --include-scan -o pr-sequrity-bundle.md

# 2. Fast local deterministic pre-scanner with SARIF 2.1.0 (GitHub Code Scanning ready) & CI gating
python3 scripts/sequrity_cli.py scan /path/to/repo --format sarif --fail-on P1 -o results.sarif

# 3. Full repo profiling & tailored bundle (supports 100% of security modules + all 36 GRC frameworks)
python3 scripts/sequrity_cli.py profile /path/to/repo --jurisdictions EU,US-CA,IN
python3 scripts/sequrity_cli.py bundle /path/to/repo --org-tier startup --jurisdictions EU --include-scan -o tailored-sequrity-bundle.md

# 4. Extract any single module (e.g., 2.7, 5.10, 7.14, 9B.1) or full Part (e.g., 6, 7, 9A)
python3 scripts/sequrity_cli.py slice 2.7 7.14 9B.1
python3 scripts/sequrity_cli.py list --kind parts

# 5. Track security-relevant surface drift over time (manifests, workflows, routed modules)
python3 scripts/sequrity_cli.py diff /path/to/repo --save
```

### Option B — Pure Markdown Drop-In (No Python Required)

- **60-Second Pre-Ship Check:** Scan **[The 15 Non-Negotiable Code Invariants](./sequrity.md#the-15-non-negotiable-code-invariants-60-second-pre-ship-cheat-card)** before merging or launching.
- **5-Minute PR Diff Gate:** Paste **[Prompt B](./sequrity.md#prompt-b--fast-pr--git-diff-security-gate)** into any LLM to audit only your changed diff and emit a deterministic `BLOCK_MERGE` / `APPROVE` verdict + SARIF-mapped JSON.
- **Full Repo Hardening + Compliance Sprint:** Paste **[Prompt A](./sequrity.md#prompt-a--full-repo-security--compliance-audit--fix-loop)** — runs the **5-second Phase 0 Profiler** ([`§1.1`](./sequrity.md#11-copy-paste-1-command-repo-profiler-5-seconds)) + **5-Minute STRIDE-Light Card** ([`§2.1`](./sequrity.md#21-the-6-phase-non-linear-secure-your-repo-workflow)), routes **only** to exact matching `§X.Y` & Stage A/B compliance frameworks, filters noise via the **7-Question Gate** & **11 False-Positive Traps**, applies class-level fixes, and locks regressions with automated tests.
- **Dedicated Compliance & Audit Readiness:** Paste **[Prompt F](./sequrity.md#prompt-f--dedicated-compliance--audit-readiness)** + **[Two-Stage Tiered Compliance Router](./sequrity.md#14-two-stage-tiered-compliance-router-org-tier--atomic-triggers--all-36-frameworks)**.
- **Pure POSIX Shell Slicer (`bash`/`zsh`, 100% fence- & string-safe across all 129 sections):**

```bash
sequrity_slice() { awk -v id="$1" 'BEGIN{p=0;c=0;lvl=0} /^[[:space:]]*```/{c=!c} !c && /^#{2,3} /{if(p && (lvl==3 || $1=="##")) exit; if(index(id,".") && $1=="###" && ("x"$2)==("x"id)){p=1;lvl=3} else if(!index(id,".") && $1=="##" && $2=="Part" && ("x"$3)==("x"id":")){p=1;lvl=2}} p{print}' "${2:-sequrity.md}"; }
sequrity_slice 2.7   # Report templates & governance starters (safe across internal ### fences)
sequrity_slice 5.10  # Automated CI matrix (safe against awk numeric 5.1 == 5.10 coercion)
sequrity_slice 6     # Full Part 6 (safe against Part 0 heading collisions)
sequrity_slice 7.14  # Supabase, Firebase (BaaS) & Serverless / Edge Functions
sequrity_slice 9B.1  # EU & UK GDPR
```

---

## What's Inside [`sequrity.md`](./sequrity.md)

| Part | Coverage |
|---|---|
| **[Part 0](./sequrity.md#part-0-60-second-quickstart--spoon-fed-llm-prompts)** | 60-second quickstart, 6 spoon-fed universal LLM prompts (`A–F`), graceful fallback matrix, composable modes, fail-closed guardrails & **15 Non-Negotiable Code Invariants** |
| **[Part 1](./sequrity.md#part-1-phase-0--auto-repo-fingerprinting--adaptive-routing-matrix)** | 1-command Phase 0 repo profiler, live baseline companion, subsection-granular stack router, Two-Stage Tiered Compliance Router & Profile Card |
| **[Part 2](./sequrity.md#part-2-core-execution-protocol--find-verify-fix--lock)** | 6-phase workflow + **5-Minute STRIDE-Light Threat Model Card**, 7-Question Verification Gate (Web + Source + Smart Contracts), 11 FP traps, secret/HAR/`Location:` + **OpenTelemetry/APM log redaction**, 5-Wave fix order, SARIF/JSON PR contract & `SECURITY.md` starter |
| **[Part 3](./sequrity.md#part-3-attack-surface-secrets-leaks-shadow-apis-dnstls--supply-chain-hardening)** | Attack surface mapping, ReDoS-tested secret regex catalog (32 patterns), source/bundle leaks, shadow APIs, DNS/TLS + **PQC (FIPS 203/204/205)**, SHA-pinned CI/CD & SBOM supply chain |
| **[Part 4](./sequrity.md#part-4-authentication-authorization-identity--session-hardening)** | Auth enforcement, IDOR/BOLA/BFLA, sessions/cookies, JWT/crypto + crypto-agility, OAuth/OIDC, SAML 2.0, MFA/WebAuthn, password reset, rate limiting & CAPTCHA |
| **[Part 5](./sequrity.md#part-5-input-validation-safe-execution-fileegress-controls--http-protocol-hardening)** | SQL/NoSQL/LDAP/XPath, subprocess/converters, SSTI, unsafe & ML model deserialization, XXE, path/archive safety, socket-level SSRF, uploads, HTTP smuggling/cache/Host & multi-language Semgrep starter |
| **[Part 6](./sequrity.md#part-6-client-side-browser-security-business-logic-race-conditions--edge-case-bugs)** | XSS/mXSS/HTMLi, DOM/`postMessage`/prototype pollution, CSRF, CORS, clickjacking, open redirects, business logic + **Canonical Inbound/Outbound Webhook HMAC & Replay Pattern**, TOCTOU races, fail-open bugs & security headers baseline |
| **[Part 7](./sequrity.md#part-7-modern-apis-web-frameworks--mobile-application-hardening)** | REST/SPA, GraphQL & Fintech ledgers, gRPC, WebSockets, Next.js (incl. React2Shell), Node.js, Laravel, Spring Boot/RabbitMQ, ASP.NET/SharePoint/NTLM, Android APK, iOS IPA, **Python (`FastAPI`/`Django`/`Flask`)**, **Go/Rust/Async Workers (`Celery`/`BullMQ`/`Sidekiq`)**, **Desktop (`Electron`)/MV3 Extensions** & **Supabase/Firebase (BaaS) + Serverless/Edge (`Cloudflare Workers`, `AWS Lambda`, `Vercel Edge`)** |
| **[Part 8](./sequrity.md#part-8-aillm-web3smart-contracts-cloudiam-kubernetes--enterprise-perimeter-hardening)** | AI/LLM & MCP server/client OAuth security, RAG/`pgvector` RLS, Web3/Solidity/UUPS & token safety, Cloud/S3/EKS IRSA + **Terraform/OpenTofu IaC & Direct Datastore Hardening (`PostgreSQL`, `Redis`, `OpenSearch`/`Elasticsearch`)**, **Docker Compose** & Kubernetes `NetworkPolicy`/PSS, Entra/Okta IdP & Enterprise Perimeter/CISA KEV |
| **[Part 9A](./sequrity.md#part-9a-core-security-assurance-gov-cloud--sector-frameworks-13-frameworks)** | 13 Core Security, Assurance, Gov-Cloud & Sector Frameworks (`ISO 27001:2022`, `SOC 2`, `NIST CSF 2.0`, `NIST 800-53r5`, `CIS v8`, `UK CE/CE+`, `TPRM`, `FedRAMP CR26/20x`, `CMMC 2.0`, `AU ISM`, `NZISM`, `SOX ITGC`, `TISAX`) + Regulatory Precedence & SLA Conflict Resolver |
| **[Part 9B](./sequrity.md#part-9b-global-privacy-healthcare-hipaa-regional-grc-accessibility--sustainability-12-frameworks)** | 12 Global Privacy, Healthcare, Regional GRC, Accessibility & ESG Frameworks (`GDPR`, `CCPA/CPRA`, `ISO 27701:2025`, `India DPDPA`, `Brazil LGPD`, `Vietnam PDPL`, `Saudi GRC`, `UAE GRC`, `HIPAA`, `WCAG 2.2`, `Section 508`, `EU CSRD`) |
| **[Part 9C](./sequrity.md#part-9c-ai-governance-financialpayments-productcritical-infra-security--export-controls-11-frameworks)** | 11 AI, Financial, Product Security & Export Frameworks (`EU AI Act`, `ISO 42001`, `NIST AI RMF`, `PCI DSS v4.0.1`, `EU DORA`, `SWIFT CSP`, `EU CRA`, `EU NIS2`, `US TSA`, `US ITAR`, `US EAR`) |
| **[Part 10](./sequrity.md#part-10-unified-security-to-compliance-cross-walk-100-coverage-index--attribution)** | "Fix Once, Satisfy Many" Technical↔GRC Cross-Walk, 100% coverage index & upstream attribution |

---

## Automated CI Verification

This repository continuously enforces its own quality & security rules via [`.github/workflows/validate-playbook.yml`](./.github/workflows/validate-playbook.yml) (`permissions: {}`, 40-char SHA-pinned checkout, `persist-credentials: false`), [`scripts/validate_sequrity.py`](./scripts/validate_sequrity.py), and [`tests/test_sequrity_cli.py`](./tests/test_sequrity_cli.py). Run all three gates locally anytime:

```bash
python3 scripts/validate_sequrity.py
python3 -m unittest discover -s tests -v
python3 scripts/sequrity_cli.py scan . --format text --fail-on P2
```

Verified automatically on every push and PR:
- **Exact Line Coordinates, Links & `§` Cross-References:** 100% valid internal `#anchor` links (`0` broken), exact `L###–L###` coordinates on every Part & `###` module, and 100% valid prose `§X.Y` cross-references across `sequrity.md` & `sequrity-lite.md`
- **Exhaustive Shell Slicer Proof:** `sequrity_slice` extracted directly from `sequrity.md` and verified line-for-line across all **129/129** sections (`13` Parts + `116` modules, `0` truncated/unbalanced fences)
- **Live `§3.2` Secret Regex & `scan` ReDoS Benchmarks:** all **32** `§3.2` patterns + all **17** CLI static pre-scanner rules compiled, tested against synthetic positives/negatives (incl. safe `yaml.SafeLoader`/`torch weights_only=True` zero-FP proofs), and verified `<50ms` (actual `<1ms`) on 20 KB minified-JS input
- **Code, Config & Live `rg` Execution:** 100% syntax pass across all `bash`/`python`/`yaml`/`json`/`xml` blocks + live piped-stdin `rg` commands (`0` `rc=2`, `0` self-hits)
- **100% CLI Routing, SARIF 2.1.0 & Workflow Self-Audit:** 100% reachability of all security modules & all 36 GRC frameworks, **25** stdlib unit tests (5 repo archetypes, real `git diff` `pr-bundle`, secret redaction, SARIF 2.1.0, inline suppression, symlink/self-contamination & `--help` rendering guards), `sequrity-lite.md` gate, and dogfooded 0-finding repo scan

---

## Attribution & License

This repository synthesizes and adapts two open-source projects into a unified defensive, LLM-agnostic handbook suite:

1. **[`elementalsouls/Claude-BugHunter`](https://github.com/elementalsouls/Claude-BugHunter)** by **Sachin Sharma (ElementalSoul)** — Code under **MIT**, methodology/content under **CC BY 4.0** (incorporating vendored foundations from [`shuvonsec/claude-bug-bounty`](https://github.com/shuvonsec/claude-bug-bounty) and community contributors; see [upstream credits](https://github.com/elementalsouls/Claude-BugHunter/blob/main/docs/credits.md)).
2. **[`Sushegaad/Claude-Skills-Governance-Risk-and-Compliance`](https://github.com/Sushegaad/Claude-Skills-Governance-Risk-and-Compliance)** by **Hemant Naik (Sushegaad)** — **MIT License**.

See [`LICENSE`](./LICENSE) for full licensing terms and authorized-use notice.
