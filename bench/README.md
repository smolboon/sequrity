# `sequrity` Offline Empirical Benchmark Suite

This directory provides a **zero-dependency, offline, reproducible** benchmark harness for measuring the real-world precision, recall, context-reduction efficiency, and adversarial gate integrity of `sequrity`.

## Run Locally

```bash
# Human-readable summary
python3 bench/sequrity_bench.py

# Markdown table (for release notes / PR descriptions)
python3 bench/sequrity_bench.py --markdown

# Machine-readable JSON
python3 bench/sequrity_bench.py --json
```

## What Each Suite Measures

1. **Suite A — Static Pre-Scanner Precision & Recall (56 Production-Shaped Cases):**
   - **28 vulnerable cases** across Terraform (AWS v4/v5 SGs & IMDSv1), Next.js/React (incl. `dangerouslyAllowSVG` without CSP), DOM JS, Spring Boot (stateful, hybrid OAuth2, commented-out stateless), Rails, GitHub Actions, Cloudflare Workers/Pages/Wrangler, Nginx, Envoy, Caddy, Apache Superset, Express, Python/Django (incl. `django-insecure-` & weak JWT secrets), Node/Python TLS verification disabled, Kubernetes (`hostNetwork` / `SYS_ADMIN` caps), C/Rust, Docker, Supabase, Prisma, and Solidity.
   - **28 realistic clean production cases** that naïve regex scanners typically false-positive on (AWS ALB port `80`/`443` `0.0.0.0/0` ingress & `egress` rules, `DOMPurify.sanitize(...)` & `sanitizeHtml(...)` in `dangerouslySetInnerHTML`, `el.innerHTML = ''`, pure `SessionCreationPolicy.STATELESS` Spring JWT resource servers, Kubernetes `capabilities.drop: [ALL]`, Next.js `dangerouslyAllowSVG` paired with `contentSecurityPolicy`, `yaml.SafeLoader`, `torch.load(..., weights_only=True)`, multi-stage non-root Dockerfiles, hardened CI/proxy configs, and doc comments).
   - Reports exact **TP / FP / FN / TN, Precision, Recall, F1, and total runtime (ms)**.

2. **Suite B — Adaptive Router, Context Savings & Monorepo Signal Hygiene (8 Archetypes):**
   - Verifies that real-world benign tokens (`actions/checkout`, Apple `SwiftUI`, `<button aria-label>`, English `"select an option from"`, `"upload icon"`) **never** trigger false fintech, SWIFT banking, SQL, or Federal Section 508 / EU CSRD module bloat.
   - Verifies exact target module recall, `pass1_modules <= 8` tier capping, `FRAMEWORK_DEFAULTS` matching, and `-60%` to `-90%+` token/context reduction vs full `sequrity.md`.

3. **Suite C — Mechanical Findings Validator (`validate-findings`) Adversarial Gate (12 Payloads):**
   - Verifies 100% rejection of spoofed/malformed LLM findings (`needs_validation` carrying `overall_severity`, inflated severity `overall_severity > impact`, `../` path traversal, symlink escape, line numbers past EOF, unsorted/duplicate fingerprints, bidi control characters, unknown verdicts, out-of-order traces) and 0% false rejections on valid findings arrays and `.security-ledger.json`.

## Running Empirical LLM A/B Evaluations (`bench/eval_cases.json`)

`bench/eval_cases.json` defines 10 vendor-neutral vulnerability evaluation tracks (covering Next.js, Cloudflare Durable Objects, Nginx, Spring Boot, Multi-Tenant Cache, GitHub Actions, Terraform, Solidity, Kafka DLQ, and Local IPC) with expected `§X.Y` module mappings and a mechanical grading gate (`sequrity validate-findings <output.json> --repo <target>`).

To compare any model across tracks:
1. Run your target model with a **bare security prompt** (baseline).
2. Run the same model with **`sequrity-lite.md`** (~7.1K tokens).
3. Run the same model with **`sequrity bundle <repo> --include-scan`** (or **`pr-bundle`** for PR diffs).
4. Validate every output mechanically via `sequrity validate-findings <out.json> --repo <repo>` and score precision, recall, and token cost per confirmed true positive.
