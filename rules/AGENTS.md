# uncheat anti-reward-hacking and fix-proof gate

Before claiming tests pass, committing code, or opening a pull request:

1. **Audit your diff for reward hacking:** run `uncheat diff --fail-on high` (or MCP tool `uncheat_diff`) to verify zero skipped tests, dropped/weakened assertions, hardcoded test fixtures, lint suppressions, swallowed errors, hollow stubs, or CI tampering.
2. **Prove fixes Red-to-Green:** run `uncheat prove --test-cmd "<cmd>"` (or `uncheat_prove`) to confirm your regression test fails when production changes are reverted and passes when restored.
3. **Kill diff mutants:** run `uncheat mutate --test-cmd "<cmd>"` (or `uncheat_mutate`) to verify changed production lines have real behavioral test coverage.
