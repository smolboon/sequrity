# `sequrity`

[![Validate sequrity.md](https://github.com/smolboon/sequrity/actions/workflows/validate-playbook.yml/badge.svg)](https://github.com/smolboon/sequrity/actions/workflows/validate-playbook.yml)

> **One Drop-In, 100% LLM-Agnostic Markdown File ([`sequrity.md`](./sequrity.md)) to Make Any Repository, App, or Codebase Secure, Exploit-Free & Audit-Ready.**

**[`sequrity.md`](./sequrity.md)** consolidates **85 application/infrastructure/AI/Web3/cloud security hardening modules** (plus Python, Go, Rust, async workers, Electron/MV3 extensions, Docker Compose & PQC readiness), **16 operational workflows**, **608+ individually cited real-world vulnerability patterns**, and **36 global GRC & regulatory compliance frameworks** into **one self-contained, repo-adaptive file** — with zero proprietary plugins, zero slash-command runtime dependencies, and zero LLM vendor lock-in.

---

## 30-Second Quickstart

### 1. Drop `sequrity.md` into your repository (or download it standalone)

```bash
curl -fsSL https://raw.githubusercontent.com/smolboon/sequrity/main/sequrity.md -o sequrity.md
```

*(Tip: add `sequrity.md` to `.dockerignore` or `.gitignore` if you don't want to ship it in production builds. Every scan command inside `sequrity.md` automatically excludes `sequrity.md` to prevent self-hits.)*

### 2. Pick your speed — works with ANY LLM (`8K–1M+` context) or human engineer

- **60-Second Pre-Ship Check:** Scan **[The 15 Non-Negotiable Code Invariants](./sequrity.md#the-15-non-negotiable-code-invariants-60-second-pre-ship-cheat-card)** before merging or launching.
- **5-Minute PR Diff Gate:** Copy **[Prompt B](./sequrity.md#prompt-b--fast-pr--git-diff-security-gate)** into any LLM to audit only your changed diff and emit a deterministic `BLOCK_MERGE` / `APPROVE` verdict + SARIF-mapped JSON.
- **Full Repo Hardening + Compliance Sprint:** Copy **[Prompt A](./sequrity.md#prompt-a--full-repo-security--compliance-audit--fix-loop)** — runs the **5-second Phase 0 Profiler** ([`§1.1`](./sequrity.md#11-copy-paste-1-command-repo-profiler-5-seconds)), routes **only** to exact matching `§X.Y` modules & Stage A/B compliance frameworks, filters noise via the **7-Question Gate** & **11 False-Positive Traps**, applies class-level fixes, and locks regressions with automated tests.
- **Dedicated Compliance & Audit Readiness:** Copy **[Prompt F](./sequrity.md#prompt-f--dedicated-compliance--audit-readiness)** + **[Two-Stage Tiered Compliance Router](./sequrity.md#14-two-stage-tiered-compliance-router-org-tier--atomic-triggers--all-36-frameworks)**.
- **Small / Medium Context LLMs (`8K–128K` tokens) & Chat-Only Web UIs:** Use the built-in **[Context-Window Slicing Index](./sequrity.md#context-window-slicing-index-exact-line-ranges--sed-extractors)** (`12.6–62.7 KB` per Part), exact `L###–L###` ranges on all 120+ modules in the TOC, or extract any single module by ID:

```bash
sequrity_slice() { awk -v id="$1" 'BEGIN{p=0} /^#{2,3} /{if(p) exit; if($2==id) p=1} p{print}' sequrity.md; }
sequrity_slice 7.12   # e.g., Go/Rust/Workers
sequrity_slice 9B.1   # e.g., EU & UK GDPR
```

---

## What's Inside [`sequrity.md`](./sequrity.md)

| Part | Coverage |
|---|---|
| **[Part 0](./sequrity.md#part-0-60-second-quickstart--spoon-fed-llm-prompts)** | 60-second quickstart, 6 spoon-fed universal LLM prompts (`A–F`), graceful fallback matrix, composable modes, fail-closed guardrails & **15 Non-Negotiable Code Invariants** |
| **[Part 1](./sequrity.md#part-1-phase-0--auto-repo-fingerprinting--adaptive-routing-matrix)** | 1-command Phase 0 repo profiler, live baseline companion, subsection-granular stack router, Two-Stage Tiered Compliance Router & Profile Card |
| **[Part 2](./sequrity.md#part-2-core-execution-protocol--find-verify-fix--lock)** | 6-phase workflow, 7-Question Verification Gate (Web + Source + Smart Contracts), 11 FP traps, secret/HAR/`Location:` redaction, 5-Wave fix order, SARIF/JSON PR contract & `SECURITY.md` starter |
| **[Part 3](./sequrity.md#part-3-attack-surface-secrets-leaks-shadow-apis-dnstls--supply-chain-hardening)** | Attack surface mapping, ReDoS-safe secret regex catalog, source/bundle leaks, shadow APIs, DNS/TLS + **PQC (FIPS 203/204/205)**, SHA-pinned CI/CD & SBOM supply chain |
| **[Part 4](./sequrity.md#part-4-authentication-authorization-identity--session-hardening)** | Auth enforcement, IDOR/BOLA/BFLA, sessions/cookies, JWT/crypto + crypto-agility, OAuth/OIDC, SAML 2.0, MFA/WebAuthn, password reset, rate limiting & CAPTCHA |
| **[Part 5](./sequrity.md#part-5-input-validation-safe-execution-fileegress-controls--http-protocol-hardening)** | SQL/NoSQL/LDAP/XPath, subprocess/converters, SSTI, unsafe & ML model deserialization, XXE, path/archive safety, socket-level SSRF, uploads, HTTP smuggling/cache/Host & multi-language Semgrep starter |
| **[Part 6](./sequrity.md#part-6-client-side-browser-security-business-logic-race-conditions--edge-case-bugs)** | XSS/mXSS/HTMLi, DOM/`postMessage`/prototype pollution, CSRF, CORS, clickjacking, open redirects, business logic, TOCTOU races, fail-open bugs & security headers baseline |
| **[Part 7](./sequrity.md#part-7-modern-apis-web-frameworks--mobile-application-hardening)** | REST/SPA, GraphQL & Fintech ledgers, gRPC, WebSockets, Next.js (incl. React2Shell), Node.js, Laravel, Spring Boot/RabbitMQ, ASP.NET/SharePoint/NTLM, Android APK, iOS IPA, **Python (`FastAPI`/`Django`/`Flask`)**, **Go/Rust/Async Workers (`Celery`/`BullMQ`/`Sidekiq`)** & **Desktop (`Electron`)/MV3 Extensions** |
| **[Part 8](./sequrity.md#part-8-aillm-web3smart-contracts-cloudiam-kubernetes--enterprise-perimeter-hardening)** | AI/LLM & MCP server/client OAuth security, RAG/`pgvector` RLS, Web3/Solidity/UUPS & token safety, Cloud/S3/EKS IRSA, **Docker Compose** & Kubernetes `NetworkPolicy`/PSS, Entra/Okta IdP & Enterprise Perimeter/CISA KEV |
| **[Part 9A](./sequrity.md#part-9a-core-security-assurance-gov-cloud--sector-frameworks-13-frameworks)** | 13 Core Security, Assurance, Gov-Cloud & Sector Frameworks (`ISO 27001:2022`, `SOC 2`, `NIST CSF 2.0`, `NIST 800-53r5`, `CIS v8`, `UK CE/CE+`, `TPRM`, `FedRAMP CR26/20x`, `CMMC 2.0`, `AU ISM`, `NZISM`, `SOX ITGC`, `TISAX`) + Regulatory Precedence & SLA Conflict Resolver |
| **[Part 9B](./sequrity.md#part-9b-global-privacy-healthcare-hipaa-regional-grc-accessibility--sustainability-12-frameworks)** | 12 Global Privacy, Healthcare, Regional GRC, Accessibility & ESG Frameworks (`GDPR`, `CCPA/CPRA`, `ISO 27701:2025`, `India DPDPA`, `Brazil LGPD`, `Vietnam PDPL`, `Saudi GRC`, `UAE GRC`, `HIPAA`, `WCAG 2.2`, `Section 508`, `EU CSRD`) |
| **[Part 9C](./sequrity.md#part-9c-ai-governance-financialpayments-productcritical-infra-security--export-controls-11-frameworks)** | 11 AI, Financial, Product Security & Export Frameworks (`EU AI Act`, `ISO 42001`, `NIST AI RMF`, `PCI DSS v4.0.1`, `EU DORA`, `SWIFT CSP`, `EU CRA`, `EU NIS2`, `US TSA`, `US ITAR`, `US EAR`) |
| **[Part 10](./sequrity.md#part-10-unified-security-to-compliance-cross-walk-100-coverage-index--attribution)** | "Fix Once, Satisfy Many" Technical↔GRC Cross-Walk, 100% 121-module coverage index & upstream attribution |

---

## Automated CI Verification

This repository continuously enforces its own quality rules via [`.github/workflows/validate-playbook.yml`](./.github/workflows/validate-playbook.yml) (`permissions: {}`, 40-char SHA-pinned checkout) and [`scripts/validate_sequrity.py`](./scripts/validate_sequrity.py). Run it locally anytime:

```bash
python3 scripts/validate_sequrity.py
```

Verified automatically on every push and PR:
- **Exact Line Coordinates & Links:** `172` heading anchors (`0` broken) + exact `L###–L###` convergence on every Part and `###` module
- **Code & Config Syntax:** 100% pass across all `bash`, `python`, `yaml`, `json`, and `xml` fenced blocks
- **Live Piped-Stdin `rg` Suite:** 100% of standalone `rg` scans pass with `0` `rc=2` errors and `0` `sequrity.md` self-hits
- **Hygiene:** `0` table mismatches · `0` unpinned `actions/*@vN` tags · `0` vendor/LLM lock-in hits

---

## Attribution & License

This repository synthesizes and adapts two open-source projects into a unified defensive, LLM-agnostic single-file handbook:

1. **[`elementalsouls/Claude-BugHunter`](https://github.com/elementalsouls/Claude-BugHunter)** by **Sachin Sharma (ElementalSoul)** — Code under **MIT**, methodology/content under **CC BY 4.0** (incorporating vendored foundations from [`shuvonsec/claude-bug-bounty`](https://github.com/shuvonsec/claude-bug-bounty) and community contributors; see [upstream credits](https://github.com/elementalsouls/Claude-BugHunter/blob/main/docs/credits.md)).
2. **[`Sushegaad/Claude-Skills-Governance-Risk-and-Compliance`](https://github.com/Sushegaad/Claude-Skills-Governance-Risk-and-Compliance)** by **Hemant Naik (Sushegaad)** — **MIT License**.

See [`LICENSE`](./LICENSE) for full licensing terms and authorized-use notice.
