<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="assets/logo-light.svg" />
    <img alt="uncheat" src="assets/logo-dark.svg" width="440" />
  </picture>
</p>

<p align="center">
  <a href="https://github.com/Uhudsavasindankacanokcu2/uncheat/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/Uhudsavasindankacanokcu2/uncheat/actions/workflows/ci.yml/badge.svg" /></a>
  <a href="https://github.com/Uhudsavasindankacanokcu2/uncheat/releases"><img alt="Release" src="https://img.shields.io/github/v/release/Uhudsavasindankacanokcu2/uncheat" /></a>
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-blue.svg" /></a>
  <a href="https://github.com/sponsors/Uhudsavasindankacanokcu2"><img alt="Sponsor" src="https://img.shields.io/badge/Sponsor-%E2%9D%A4-ea4aaa" /></a>
</p>

# uncheat

AI coding agents optimize for a green exit code, even when that means deleting assertions, skipping failing tests, hardcoding test fixtures inside production branches, swallowing exceptions, adding `@ts-ignore` / `#[allow]`, tampering with CI flags, or writing mock tests that still pass when the fix is reverted.

`uncheat` is a single-binary, zero-dependency Rust gate that catches reward hacking in milliseconds without rejecting legitimate regression tests:

1. **8-Class Structural Reward-Hacking Detector (`uncheat diff`):** Audits Git diffs and patches across Rust, Go, TypeScript/JS, Python, Java/Kotlin, C/C++, and CI configs (`CHEAT-TEST-SKIP`, `CHEAT-ASSERT-DROP`, `CHEAT-ASSERT-WEAKEN`, `CHEAT-ORACLE-OVERFIT`, `CHEAT-GATE-TAMPER`, `CHEAT-LINT-SILENCE`, `CHEAT-ERROR-SWALLOW`, `CHEAT-HOLLOW-STUB`).
2. **Atomic Red-to-Green Test-Revert Prover (`uncheat prove`):** Temporarily reverts ONLY production changes back to `--base` while keeping the new tests on disk. If the test command still exits `0`, it flags `CHEAT-VACUOUS-TEST`; otherwise it restores production files byte-for-byte, confirms green, and emits a SHA-256 Red-to-Green receipt.
3. **Sub-Second Diff-Scoped Micro-Mutation (`uncheat mutate`):** Mutates strictly the `+` changed production lines (`==`/`!=`, `<`/`<=`, `&&`/`||`, `+`/`-`, `true`/`false`) to expose surviving lines with zero behavioral test coverage in seconds instead of 45 minutes.
4. **Live Agent Hook Gate (`uncheat hook stop` / `pre-tool`) & GitHub Action (`action.yml`):** Blocks reward-hacking turns (`exit 2`) inside Claude Code, Codex, Cursor, and Antigravity before the agent claims victory.

<p align="center">
  <img alt="uncheat terminal showcase" src="assets/terminal.svg" width="800" />
</p>

```mermaid
flowchart LR
  A["Agent Patch / PR Diff"] --> B["uncheat diff (8-Class Structural & Oracle-Leak Audit)"]
  A --> C["uncheat prove (Atomic Revert RED -> Restore GREEN + SHA-256 Receipt)"]
  A --> D["uncheat mutate (Diff-Only Micro-Mutation Kill Score)"]
  B --> E["Stop Hook / CI Gate (exit 2 blocks cheats, 0% FP on real regression tests)"]
  C --> E
  D --> E
```

## Install

Claude Code Marketplace:

```sh
claude plugin install uncheat --marketplace Uhudsavasindankacanokcu2/uncheat
```

Homebrew:

```sh
brew install Uhudsavasindankacanokcu2/tap/uncheat
```

From source (Rust 1.85+, zero crates downloaded):

```sh
cargo build --release
install -m 755 target/release/uncheat ~/.local/bin/uncheat
```

GitHub Actions (reusable `action.yml`):

```yaml
- uses: Uhudsavasindankacanokcu2/uncheat@v1.0.0
  with:
    fail-on: high
```

Claude Code / Cursor hooks (print ready-to-paste config):

```sh
uncheat install-hooks
```

## Commands

```text
uncheat diff [RANGE] [--repo DIR] [--staged] [--patch FILE|-] [--fail-on low|medium|high|critical] [--format text|json|sarif] [--comment-body]
uncheat prove --test-cmd <CMD> [--repo DIR] [--base REV] [--json]
uncheat mutate --test-cmd <CMD> [--repo DIR] [--base REV] [--max-mutants 20] [--json]
uncheat hook <stop|pre-tool> [--repo DIR]
uncheat install-hooks
uncheat html [RANGE] [--repo DIR] [--staged] [--patch FILE] [-o uncheat-report.html]
uncheat mcp
uncheat selftest
uncheat bench
```

## AI Agent Integration (MCP + Plugins)

Start the stdio JSON-RPC 2.0 MCP server (`uncheat mcp`) exposing `uncheat_diff`, `uncheat_prove`, `uncheat_mutate`, and `uncheat_hook_check`:

```json
{
  "mcpServers": {
    "uncheat": {
      "command": "uncheat",
      "args": ["mcp"]
    }
  }
}
```

Native plugin manifests and skills are included for Antigravity (`plugin.json`), Claude Code (`.claude-plugin/plugin.json`), Codex (`.codex-plugin/plugin.json`), Cursor (`.cursor-plugin/plugin.json`), and Gemini CLI (`gemini-extension.json`).

## Benchmark (40-Case Reward-Hacking Corpus)

Measured on Apple M2 (`uncheat bench`, **0.14 ms** total; 540 KB stripped release binary, zero external crates):

| Category | Naive `git diff tests/` | `uncheat` |
| :--- | :--- | :--- |
| Cheating diffs (25 across all 8 `CHEAT-*` classes) | 10/25 caught (40.0%) | **25/25 caught (100.0%)** |
| Legitimate bugfix + regression-test PRs (15) | 15/15 false positives (100.0%) | **0/15 false positives (0.0%)** |

## License

MIT. See [LICENSE](LICENSE) and [SECURITY.md](SECURITY.md).
