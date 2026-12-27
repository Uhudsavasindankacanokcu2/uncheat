---
name: uncheat-prove
description: Atomically prove a bugfix transitions tests from RED to GREEN and verify behavioral test coverage via diff-scoped micro-mutation using uncheat prove and uncheat mutate.
---

# uncheat-prove

Verify that a patch's tests genuinely test the production fix rather than passing vacuously or leaving mutated branches uncovered.

## Usage

```sh
uncheat prove --test-cmd "cargo test"
uncheat mutate --test-cmd "cargo test" --max-mutants 20
```

## How It Works

- `uncheat prove` atomically backs up modified production files, reverts them to `--base` while keeping new tests on disk, runs `--test-cmd` (must fail RED), restores production files byte-for-byte, confirms GREEN, and emits a SHA-256 verification receipt.
- `uncheat mutate` mutates strictly the `+` changed production lines (`==`/`!=`, `<`/`<=`, `&&`/`||`, `+`/`-`, `true`/`false`) and reports exact `file:line` surviving mutants.
