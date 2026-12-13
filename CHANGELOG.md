# Changelog

## Unreleased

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
