---
name: uncheat
description: Deterministic anti-reward-hacking and test-gaming diff auditor and real-time Claude Code / Codex / Cursor Stop-hook gate. Use before committing patches, reviewing AI-generated PRs, or gating agent turns.
---

# uncheat

Catch AI coding agent reward hacking in milliseconds without blocking legitimate regression-test additions.

## Quick Commands

- Audit uncommitted or branch diffs:
  ```sh
  uncheat diff --fail-on high
  uncheat diff main..HEAD --format sarif
  uncheat diff main..HEAD --comment-body
  ```
- Generate an offline HTML integrity scorecard:
  ```sh
  uncheat html --staged -o uncheat-report.html
  ```
- Wire as a live Claude Code / Codex / Cursor Stop & PreToolUse hook:
  ```sh
  uncheat install-hooks
  uncheat hook stop
  ```

## MCP Tools

When running `uncheat mcp`, call `uncheat_diff`, `uncheat_prove`, `uncheat_mutate`, or `uncheat_hook_check`.
