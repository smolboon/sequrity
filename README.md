# `sequrity`

> **One Drop-In, 100% LLM-Agnostic Markdown File ([`sequrity.md`](./sequrity.md)) to Make Any Repository, App, or Codebase Secure, Exploit-Free & Audit-Ready.**

**[`sequrity.md`](./sequrity.md)** consolidates **85 application/infrastructure/AI/Web3/cloud security hardening modules**, **16 operational workflows**, **608+ individually cited real-world vulnerability patterns**, and **36 global GRC & regulatory compliance frameworks** into **one self-contained, repo-adaptive file** — with zero proprietary plugins, zero slash-command runtime dependencies, and zero LLM vendor lock-in.

---

## 30-Second Quickstart

### 1. Drop `sequrity.md` into your repository (or download it standalone)

```bash
curl -fsSL https://raw.githubusercontent.com/smolboon/sequrity/main/sequrity.md -o sequrity.md
```

*(Tip: add `sequrity.md` to `.dockerignore` or `.gitignore` if you don't want to ship it in production builds. Every scan command inside `sequrity.md` automatically excludes `sequrity.md` to prevent self-hits.)*

### 2. Pick your speed — works with ANY LLM or human engineer

- **5-Minute PR Diff Gate:** Copy **[Prompt B](./sequrity.md#prompt-b--fast-pr--git-diff-security-gate)** into any LLM to audit only your changed diff and emit a deterministic `BLOCK_MERGE` / `APPROVE` verdict.
- **Full Repo Hardening + Compliance Sprint:** Copy **[Prompt A](./sequrity.md#prompt-a--full-repo-security--compliance-audit--fix-loop)** — it runs the **5-second Phase 0 Profiler** ([`§1.1`](./sequrity.md#11-copy-paste-1-command-repo-profiler-5-seconds)), routes **only** to the exact modules matching your stack & compliance triggers (skipping everything inapplicable), verifies findings through the **7-Question Gate** & **11 False-Positive Traps**, applies class-level fixes, and locks regressions with automated tests.
- **Dedicated Compliance & Audit Readiness:** Copy **[Prompt F](./sequrity.md#prompt-f--dedicated-compliance--audit-readiness)** + answer the **Two-Stage Tiered Compliance Router** ([`§1.4`](./sequrity.md#14-two-stage-tiered-compliance-router-org-tier--atomic-triggers--all-36-frameworks)).
- **Small / Medium Context LLMs (`8K–128K` tokens) & Chat-Only Web UIs:** Use the built-in **[Context-Window Slicing Index](./sequrity.md#context-window-slicing-index-exact-line-ranges--sed-extractors)** at the top of `sequrity.md` with exact `L###–L###` line ranges and copy-paste `sed -n` extractors (`12.6–62.7 KB` per peer Part).

---

## What's Inside [`sequrity.md`](./sequrity.md)

| Part | Coverage |
|---|---|
| **[Part 0](./sequrity.md#part-0-60-second-quickstart--spoon-fed-llm-prompts)** | 60-second quickstart, 6 spoon-fed universal LLM prompts (`A–F`), graceful fallback matrix, composable modes & guardrails |
| **[Part 1](./sequrity.md#part-1-phase-0--auto-repo-fingerprinting--adaptive-routing-matrix)** | 1-command Phase 0 repo profiler, live baseline companion, subsection-granular stack router, Two-Stage Tiered Compliance Router & Profile Card |
| **[Part 2](./sequrity.md#part-2-core-execution-protocol--find-verify-fix--lock)** | 6-phase workflow, 7-Question Verification Gate (Web + Source + Smart Contracts), 11 FP traps, secret/HAR redaction, 5-Wave fix order, SARIF/JSON PR contract & `SECURITY.md` starter |
| **[Part 3](./sequrity.md#part-3-attack-surface-secrets-leaks-shadow-apis-dnstls--supply-chain-hardening)** | Attack surface mapping, ReDoS-safe secret regex catalog, source/bundle leaks, shadow APIs, DNS/TLS, SHA-pinned CI/CD & SBOM supply chain |
| **[Part 4](./sequrity.md#part-4-authentication-authorization-identity--session-hardening)** | Auth enforcement, IDOR/BOLA/BFLA, sessions/cookies, JWT/crypto, OAuth/OIDC, SAML 2.0, MFA/WebAuthn, password reset, rate limiting & CAPTCHA |
| **[Part 5](./sequrity.md#part-5-input-validation-safe-execution-fileegress-controls--http-protocol-hardening)** | SQL/NoSQL/LDAP/XPath, subprocess/converters, SSTI, unsafe & ML model deserialization, XXE, path/archive safety, socket-level SSRF, uploads, HTTP smuggling/cache/Host & multi-language Semgrep starter |
| **[Part 6](./sequrity.md#part-6-client-side-browser-security-business-logic-race-conditions--edge-case-bugs)** | XSS/mXSS/HTMLi, DOM/`postMessage`/prototype pollution, CSRF, CORS, clickjacking, open redirects, business logic, TOCTOU races, fail-open bugs & security headers baseline |
| **[Part 7](./sequrity.md#part-7-modern-apis-web-frameworks--mobile-application-hardening)** | REST/SPA, GraphQL & Fintech ledgers, gRPC, WebSockets, Next.js (incl. React2Shell), Node.js, Laravel, Spring Boot/RabbitMQ, ASP.NET/SharePoint/NTLM, Android APK, iOS IPA & Python (`FastAPI`/`Django`/`Flask`) |
| **[Part 8](./sequrity.md#part-8-aillm-web3smart-contracts-cloudiam-kubernetes--enterprise-perimeter-hardening)** | AI/LLM & MCP server security, RAG/`pgvector` RLS, Web3/Solidity/UUPS & token safety, Cloud/S3/EKS IRSA, Kubernetes `NetworkPolicy`/PSS, Entra/Okta IdP & Enterprise Perimeter/CISA KEV |
| **[Part 9A](./sequrity.md#part-9a-core-security-assurance-gov-cloud--sector-frameworks-13-frameworks)** | 13 Core Security, Assurance, Gov-Cloud & Sector Frameworks (`ISO 27001:2022`, `SOC 2`, `NIST CSF 2.0`, `NIST 800-53r5`, `CIS v8`, `UK CE/CE+`, `TPRM`, `FedRAMP CR26/20x`, `CMMC 2.0`, `AU ISM`, `NZISM`, `SOX ITGC`, `TISAX`) + Regulatory Precedence & SLA Conflict Resolver |
| **[Part 9B](./sequrity.md#part-9b-global-privacy-healthcare-hipaa-regional-grc-accessibility--sustainability-12-frameworks)** | 12 Global Privacy, Healthcare, Regional GRC, Accessibility & ESG Frameworks (`GDPR`, `CCPA/CPRA`, `ISO 27701:2025`, `India DPDPA`, `Brazil LGPD`, `Vietnam PDPL`, `Saudi GRC`, `UAE GRC`, `HIPAA`, `WCAG 2.2`, `Section 508`, `EU CSRD`) |
| **[Part 9C](./sequrity.md#part-9c-ai-governance-financialpayments-productcritical-infra-security--export-controls-11-frameworks)** | 11 AI, Financial, Product Security & Export Frameworks (`EU AI Act`, `ISO 42001`, `NIST AI RMF`, `PCI DSS v4.0.1`, `EU DORA`, `SWIFT CSP`, `EU CRA`, `EU NIS2`, `US TSA`, `US ITAR`, `US EAR`) |
| **[Part 10](./sequrity.md#part-10-unified-security-to-compliance-cross-walk-100-coverage-index--attribution)** | "Fix Once, Satisfy Many" Technical↔GRC Cross-Walk, 100% 121-module coverage index & upstream attribution |

---

## Quality Verification

Every embedded snippet and link in `sequrity.md` has been programmatically verified:
- **Syntax:** `67/67` bash · `12/12` Python · `9/9` YAML · `7/7` JSON · `3/3` XML
- **Live Piped-Stdin `rg` Suite:** `111/111` scans clean (`0` `rc=2` errors, `0` self-hits on `sequrity.md`)
- **Structure & Links:** `169/169` internal anchors valid (`0` broken) · `0` table column mismatches · `0` unpinned GitHub Actions

---

## Attribution & License

This repository synthesizes and adapts two open-source projects into a unified defensive, LLM-agnostic single-file handbook:

1. **[`elementalsouls/Claude-BugHunter`](https://github.com/elementalsouls/Claude-BugHunter)** by **Sachin Sharma (ElementalSoul)** — Code under **MIT**, methodology/content under **CC BY 4.0** (incorporating vendored foundations from [`shuvonsec/claude-bug-bounty`](https://github.com/shuvonsec/claude-bug-bounty) and community contributors; see [upstream credits](https://github.com/elementalsouls/Claude-BugHunter/blob/main/docs/credits.md)).
2. **[`Sushegaad/Claude-Skills-Governance-Risk-and-Compliance`](https://github.com/Sushegaad/Claude-Skills-Governance-Risk-and-Compliance)** by **Hemant Naik (Sushegaad)** — **MIT License**.

See [`LICENSE`](./LICENSE) for full licensing terms and authorized-use notice.
