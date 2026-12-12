# Changelog

## Unreleased

- `sequrity.md` §2.2 and §2.3 now describe defensive control checks for edge rules, request-rate limits, and canonicalization: what to configure, which benign staging probes to run, which evidence to record, and what passes or fails. The seven-question gate and the two-technique evidence bar remain. The same control checks are in `sequrity-lite.md`. The §2.6 mitigation note points at those checks.
- `scripts/validate_sequrity.py` rejects a fixed set of offensive procedure phrases if they reappear in §2.2 or §2.3, or in the lite control subsection. No compliance frameworks were added.
