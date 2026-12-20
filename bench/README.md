# `sequrity` Offline Empirical Benchmark & Vendor-Neutral LLM Eval Suite

This directory provides a **zero-dependency, offline, reproducible** benchmark and evaluation harness for measuring the real-world precision, recall, context-reduction efficiency, adversarial gate integrity, enterprise scale latency, and A/B LLM audit effectiveness of `sequrity`.

## 1. Offline Engine Benchmark (`bench/sequrity_bench.py`)

```bash
# Human-readable summary (Suites A, B, C, and D)
python3 bench/sequrity_bench.py

# Strict CI gate (exits 1 if any assertion fails)
python3 bench/sequrity_bench.py --strict

# Markdown summary tables (for release notes / PR descriptions)
python3 bench/sequrity_bench.py --markdown

# Machine-readable JSON
python3 bench/sequrity_bench.py --json
```

### What Each Suite Measures

1. **Suite A — Static Pre-Scanner Precision & Recall (56 Production-Shaped Cases; auto-expands with v1.5.0 catalog rules):**
   - **28 vulnerable cases** across Terraform (AWS v4/v5 SGs & IMDSv1), Next.js/React (incl. `dangerouslyAllowSVG` without CSP), DOM JS, Spring Boot (stateful, hybrid OAuth2, commented-out stateless), Rails, GitHub Actions, Cloudflare Workers/Pages/Wrangler, Nginx, Envoy, Caddy, Apache Superset, Express, Python/Django (incl. `django-insecure-` & weak JWT secrets), Node/Python TLS verification disabled, Kubernetes (`hostNetwork` / `SYS_ADMIN` caps), C/Rust, Docker, Supabase, Prisma, and Solidity (plus guarded TP/TN pairs for v1.5.0 rules when present in the active rule catalog).
   - **28 realistic clean production cases** that naïve regex scanners typically false-positive on (AWS ALB port `80`/`443` `0.0.0.0/0` ingress & `egress` rules, `DOMPurify.sanitize(...)` & `sanitizeHtml(...)` in `dangerouslySetInnerHTML`, `el.innerHTML = ''`, pure `SessionCreationPolicy.STATELESS` Spring JWT resource servers, Kubernetes `capabilities.drop: [ALL]`, Next.js `dangerouslyAllowSVG` paired with `contentSecurityPolicy`, `yaml.SafeLoader`, `torch.load(..., weights_only=True)`, multi-stage non-root Dockerfiles, hardened CI/proxy configs, and doc comments).
   - Reports exact **TP / FP / FN / TN, Precision, Recall, F1, and total runtime (ms)**.

2. **Suite B — Adaptive Router, Context Savings & Monorepo Signal Hygiene (8 Archetypes):**
   - Verifies that real-world benign tokens (`actions/checkout`, Apple `SwiftUI`, `<button aria-label>`, English `"select an option from"`, `"upload icon"`) **never** trigger false fintech, SWIFT banking, SQL, or Federal Section 508 / EU CSRD module bloat.
   - Verifies exact target module recall, `pass1_modules <= 8` tier capping, `FRAMEWORK_DEFAULTS` matching, and `-60%` to `-90%+` token/context reduction vs full `sequrity.md`.

3. **Suite C — Mechanical Findings Validator (`validate-findings`) Adversarial Gate (12 Payloads):**
   - Verifies 100% rejection of spoofed/malformed LLM findings (`needs_validation` carrying `overall_severity`, inflated severity `overall_severity > impact`, `../` path traversal, symlink escape, line numbers past EOF, unsorted/duplicate fingerprints, bidi control characters, unknown verdicts, out-of-order traces) and 0% false rejections on valid findings arrays and `.security-ledger.json`.

4. **Suite D — Enterprise Scale & Latency Stress Test (500-File Polyglot Monorepo):**
   - Materializes a clean, realistic **500-file polyglot monorepo** in a temporary directory spanning **8 stacks**: Python (`100`), TypeScript/React (`120`), Go (`80`), Rust (`60`), Terraform (`45`), Kubernetes (`45`), Nginx (`30`), and GitHub Actions (`20`).
   - Benchmarks wall-clock latency (`ms`) across all 6 core workflows: `scan`, `profile`, `bundle`, `pr-bundle`, `doctor`, and `harden --dry-run`.
   - Enforces strict production gates:
     - `scan` wall-clock latency **`< 2500ms`**
     - Full tailored `bundle` context reduction **`> 65%`** vs full `sequrity.md`
     - Scoped `pr-bundle` context reduction **`> 85%`** vs full `sequrity.md`
     - **`0` false positives** across all 500 clean polyglot files (and `0` files modified during `harden --dry-run`).

---

## 2. Vendor-Neutral Empirical LLM A/B Evaluation (`bench/llm_eval_harness.py`)

`bench/eval_cases.json` defines **10 runnable multi-file synthetic mini-repositories** (covering Next.js Server Actions, Cloudflare Durable Objects, Nginx reverse proxy, Spring Boot CSRF/Actuator, Multi-Tenant Redis cache keys, GitHub Actions `pull_request_target`, Terraform RDS/IMDSv1, Solidity reentrancy, Kafka cross-tenant DLQ, and Native C local IPC TOCTOU) with exact ground-truth locations (`ground_truth: {file, line_range, cwe, bug_class, expected_module}`) and zero real secrets.

`bench/llm_eval_harness.py` (Python 3.10+ stdlib only, zero external dependencies, zero hardcoded model/vendor SDKs) materializes all 10 repositories into temp workspaces, builds the exact **4 prompt arms** per case, records exact input byte/token counts, and scores outputs mechanically via `sequrity validate-findings --repo`:

| Arm | Guidance Injected | Purpose |
|---|---|---|
| `bare` | Minimal security review prompt (no playbook) | Unassisted model baseline |
| `lite` | `sequrity-lite.md` | Compact drop-in baseline (~7.3K guidance tokens) |
| `harden-small` | `sequrity harden --budget small` | Budget-capped tailored bundle (<= 96 KB guidance + pre-scan leads) |
| `harden-medium` | `sequrity harden --budget medium` | Full matched modules + micro-core + framework defaults + pre-scan leads |

### Mode 1 — Offline Deterministic Self-Test (`--mode mock`)

Verifies prompt assembly across all 10 repos × 4 arms, mechanical `validate-findings --repo` scoring (including catching fabricated line numbers), and comparison-table calculation in `< 1s` with zero network access:

```bash
python3 bench/llm_eval_harness.py --mode mock
python3 bench/llm_eval_harness.py --mode mock --markdown
python3 bench/llm_eval_harness.py --mode mock --json
```

### Mode 2 — Export Ready-to-Run Packets (`--mode export`)

Materializes all 10 mini-repos and exports 40 self-contained prompt packets (`prompts.jsonl`, individual `prompts/<case>__<arm>.md` files, `repos/<case>/`, and `manifest.json`) for batch evaluation on any external model harness or cluster:

```bash
python3 bench/llm_eval_harness.py --mode export --out-dir /tmp/sequrity-eval-packets
```

### Mode 3 — Run Any External Model / Local Runner (`--mode cmd`)

Pipes each prompt on `stdin` to any command you choose and reads the findings JSON array (plain or fenced ```` ```json ````) from `stdout`. Works with any local Ollama/vLLM server, API wrapper script, or coding-agent CLI without locking into any vendor.

The runner also receives metadata via environment variables (`SEQURITY_EVAL_CASE_ID`, `SEQURITY_EVAL_ARM`, `SEQURITY_EVAL_REPO`, `SEQURITY_EVAL_STACK`):

```bash
# Example: pipe to a local Ollama model wrapper
python3 bench/llm_eval_harness.py --mode cmd --runner "ollama run qwen2.5-coder:32b"

# Example: pipe to any custom API or local vLLM Python wrapper, filtered to 2 arms
python3 bench/llm_eval_harness.py \
  --mode cmd \
  --arms bare,harden-small \
  --runner "python3 ./my_model_wrapper.py --temperature 0" \
  --out-dir /tmp/eval-raw-outputs \
  --markdown
```

Every run outputs the standardized comparison table:
- **Arm**
- **Avg Prompt Tokens**
- **Valid JSON Rate** (% passing JSON parse **and** `sequrity validate-findings --repo` with 0 schema, path, line-bound, or severity-inflation errors)
- **Ground-Truth Recall** (% of cases where a mechanically valid `confirmed` finding hits `ground_truth.file` within `ground_truth.line_range`)
- **False Positive Rate** (% of mechanically valid `confirmed` findings pointing outside the planted ground-truth region)
- **Tokens per Confirmed TP** (total prompt tokens divided by confirmed true positives)
