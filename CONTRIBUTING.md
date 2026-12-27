# Contributing

Keep `uncheat` zero-dependency (`[dependencies]` empty in `Cargo.toml`). Before opening a pull request:

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo run -- selftest
```
