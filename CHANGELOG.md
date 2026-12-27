# Changelog

## v1.0.0

- Added 8-class structural reward-hacking and test-gaming diff auditor (`uncheat diff`) catching `CHEAT-TEST-SKIP`, `CHEAT-ASSERT-DROP`, `CHEAT-ASSERT-WEAKEN`, `CHEAT-ORACLE-OVERFIT`, `CHEAT-GATE-TAMPER`, `CHEAT-LINT-SILENCE`, `CHEAT-ERROR-SWALLOW`, and `CHEAT-HOLLOW-STUB` across Rust, Go, TypeScript/JS, Python, Java/Kotlin, C/C++, and CI configs with 0% false positives on legitimate regression-test additions.
- Added crash-safe atomic Red-to-Green baseline test-revert prover (`uncheat prove`) with FIPS 180-4 SHA-256 verification receipts to catch `CHEAT-VACUOUS-TEST`.
- Added diff-scoped sub-second micro-mutation verifier (`uncheat mutate`) mutating only changed production lines.
- Added Claude Code / Codex / Cursor / Antigravity `Stop` & `PreToolUse` hook gates (`uncheat hook stop`, `uncheat hook pre-tool`, `uncheat install-hooks`), reusable GitHub Action (`action.yml`), zero-CDN HTML scorecard (`uncheat html`), SARIF 2.1.0, stdio MCP server (`uncheat mcp`), 40-case SWE-Bench corpus benchmark (`uncheat bench`), and 26 self-tests.
