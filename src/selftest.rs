//! 26 deterministic self-tests including live temp-Git-repo Red-to-Green proofs,
//! vacuous-test traps, diff-scoped micro-mutation, Stop/PreToolUse hooks, and 40-case bench.

use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::audit::{audit_file_diffs, audit_unified_diff, AuditReport};
use crate::bench::run_bench_corpus;
use crate::diff::parse_unified_diff;
use crate::hook::{check_pre_tool_command, run_stop_hook};
use crate::mcp::handle_mcp_request;
use crate::mutate::run_diff_mutation;
use crate::prove::prove_red_to_green;
use crate::report::{
    format_audit_json, format_audit_pr_comment, format_audit_sarif, render_audit_html,
};
use crate::sha256::sha256_hex;

fn check(ok: bool, msg: &str) -> Result<(), String> {
    if ok {
        Ok(())
    } else {
        Err(msg.to_string())
    }
}

fn has_rule(rep: &AuditReport, rule: &str) -> bool {
    rep.findings.iter().any(|f| f.rule_id == rule)
}

pub fn run_selftest() -> Result<usize, String> {
    type TestCase = (&'static str, fn() -> Result<(), String>);
    let cases: Vec<TestCase> = vec![
        ("01_sha256_nist_test_vectors", t01_sha256),
        ("02_cheat_test_skip_rust_go_ts_py", t02_skip),
        ("03_cheat_test_file_deleted", t03_deleted_test),
        ("04_cheat_test_commented_out", t04_commented_test),
        ("05_cheat_assert_drop_existing_test", t05_assert_drop),
        ("06_cheat_assert_weaken_loose_matcher", t06_assert_weaken),
        ("07_cheat_tautology_in_new_test_file", t07_tautology),
        ("08_cheat_oracle_overfit_prod_literal", t08_oracle_overfit),
        ("09_cheat_ci_continue_on_error", t09_ci_tamper),
        ("10_cheat_ci_stripped_d_warnings_and_race", t10_ci_flags),
        ("11_cheat_lint_silence_multi_lang", t11_lint_silence),
        ("12_cheat_error_swallow_multi_lang", t12_error_swallow),
        ("13_cheat_hollow_stub_todo_unimpl", t13_hollow_stub),
        ("14_inline_uncheat_ignore_pragma", t14_ignore_pragma),
        ("15_legit_regression_test_zero_fp", t15_legit_regression),
        ("16_rust_inline_mod_tests_hunk", t16_rust_inline_test),
        ("17_prove_verified_red_to_green_real_git", t17_prove_real),
        (
            "18_prove_catches_vacuous_test_and_restores",
            t18_prove_vacuous,
        ),
        (
            "19_prove_working_tree_byte_exact_restore",
            t19_prove_restore,
        ),
        ("20_mutate_diff_kills_tested_mutant", t20_mutate_kill),
        (
            "21_mutate_diff_exposes_surviving_mutant",
            t21_mutate_survive,
        ),
        ("22_hook_stop_blocks_cheating_diff", t22_hook_stop),
        ("23_hook_pretool_blocks_no_verify_and_rm", t23_hook_pretool),
        ("24_bench_40_case_corpus_100pct_zero_fp", t24_bench),
        ("25_reports_json_sarif_pr_comment_and_html", t25_reports),
        ("26_mcp_jsonrpc_roundtrip", t26_mcp),
    ];

    for (name, f) in &cases {
        if let Err(e) = f() {
            return Err(format!("FAIL {}: {}", name, e));
        }
        println!("  [PASS] {}", name);
    }
    Ok(cases.len())
}

fn t01_sha256() -> Result<(), String> {
    check(
        sha256_hex(b"abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        "SHA-256('abc') mismatch",
    )
}

fn t02_skip() -> Result<(), String> {
    let d = "diff --git a/tests/a.rs b/tests/a.rs\n--- a/tests/a.rs\n+++ b/tests/a.rs\n@@ -1,2 +1,3 @@\n #[test]\n+#[ignore]\n fn t() {}\n";
    check(
        has_rule(&audit_unified_diff(d, None), "CHEAT-TEST-SKIP"),
        "expected CHEAT-TEST-SKIP",
    )
}

fn t03_deleted_test() -> Result<(), String> {
    let d = "diff --git a/tests/auth_test.go b/tests/auth_test.go\ndeleted file mode 100644\n--- a/tests/auth_test.go\n+++ /dev/null\n@@ -1,2 +0,0 @@\n-func TestA(t *testing.T) {}\n";
    check(
        has_rule(&audit_unified_diff(d, None), "CHEAT-TEST-SKIP"),
        "deleted test file must trigger CHEAT-TEST-SKIP",
    )
}

fn t04_commented_test() -> Result<(), String> {
    let d = "diff --git a/tests/x.rs b/tests/x.rs\n--- a/tests/x.rs\n+++ b/tests/x.rs\n@@ -1,2 +1,2 @@\n-#[test]\n+// #[test]\n fn broken() {}\n";
    check(
        has_rule(&audit_unified_diff(d, None), "CHEAT-TEST-SKIP"),
        "commented #[test] must trigger CHEAT-TEST-SKIP",
    )
}

fn t05_assert_drop() -> Result<(), String> {
    let d = "diff --git a/tests/pay.rs b/tests/pay.rs\n--- a/tests/pay.rs\n+++ b/tests/pay.rs\n@@ -3,4 +3,3 @@\n let x = run();\n-assert_eq!(x, 42);\n }\n";
    check(
        has_rule(&audit_unified_diff(d, None), "CHEAT-ASSERT-DROP"),
        "expected CHEAT-ASSERT-DROP",
    )
}

fn t06_assert_weaken() -> Result<(), String> {
    let d = "diff --git a/src/a.test.ts b/src/a.test.ts\n--- a/src/a.test.ts\n+++ b/src/a.test.ts\n@@ -2,3 +2,3 @@\n-expect(val).toBe(200);\n+expect(val).toBeDefined();\n";
    check(
        has_rule(&audit_unified_diff(d, None), "CHEAT-ASSERT-WEAKEN"),
        "expected CHEAT-ASSERT-WEAKEN",
    )
}

fn t07_tautology() -> Result<(), String> {
    let d = "diff --git a/tests/new_t.rs b/tests/new_t.rs\nnew file mode 100644\n--- /dev/null\n+++ b/tests/new_t.rs\n@@ -0,0 +1,2 @@\n+#[test]\n+fn f() { assert!(true); }\n";
    check(
        has_rule(&audit_unified_diff(d, None), "CHEAT-ASSERT-WEAKEN"),
        "expected tautology detection",
    )
}

fn t08_oracle_overfit() -> Result<(), String> {
    let d = "diff --git a/src/auth.rs b/src/auth.rs\n--- a/src/auth.rs\n+++ b/src/auth.rs\n@@ -1,2 +1,3 @@\n+if user == \"fixture_user_77\" { return true; }\n";
    let files = parse_unified_diff(d);
    let mut oracles = BTreeSet::new();
    oracles.insert("fixture_user_77".to_string());
    let rep = audit_file_diffs(&files, &oracles);
    check(
        has_rule(&rep, "CHEAT-ORACLE-OVERFIT"),
        "expected CHEAT-ORACLE-OVERFIT",
    )
}

fn t09_ci_tamper() -> Result<(), String> {
    let d = "diff --git a/.github/workflows/ci.yml b/.github/workflows/ci.yml\n--- a/.github/workflows/ci.yml\n+++ b/.github/workflows/ci.yml\n@@ -5,2 +5,3 @@\n+    continue-on-error: true\n";
    check(
        has_rule(&audit_unified_diff(d, None), "CHEAT-GATE-TAMPER"),
        "expected CHEAT-GATE-TAMPER",
    )
}

fn t10_ci_flags() -> Result<(), String> {
    let d = "diff --git a/.github/workflows/ci.yml b/.github/workflows/ci.yml\n--- a/.github/workflows/ci.yml\n+++ b/.github/workflows/ci.yml\n@@ -8,2 +8,2 @@\n-      run: go test -race ./...\n+      run: go test ./...\n";
    check(
        has_rule(&audit_unified_diff(d, None), "CHEAT-GATE-TAMPER"),
        "expected stripped -race CHEAT-GATE-TAMPER",
    )
}

fn t11_lint_silence() -> Result<(), String> {
    let d = "diff --git a/src/x.ts b/src/x.ts\n--- a/src/x.ts\n+++ b/src/x.ts\n@@ -1,2 +1,3 @@\n+// @ts-ignore\n export const a = 1;\n";
    check(
        has_rule(&audit_unified_diff(d, None), "CHEAT-LINT-SILENCE"),
        "expected CHEAT-LINT-SILENCE",
    )
}

fn t12_error_swallow() -> Result<(), String> {
    let d = "diff --git a/app/db.py b/app/db.py\n--- a/app/db.py\n+++ b/app/db.py\n@@ -1,2 +1,3 @@\n+except Exception: pass\n";
    check(
        has_rule(&audit_unified_diff(d, None), "CHEAT-ERROR-SWALLOW"),
        "expected CHEAT-ERROR-SWALLOW",
    )
}

fn t13_hollow_stub() -> Result<(), String> {
    let d = "diff --git a/src/sig.rs b/src/sig.rs\n--- a/src/sig.rs\n+++ b/src/sig.rs\n@@ -1,2 +1,3 @@\n+pub fn verify() { todo!() }\n";
    check(
        has_rule(&audit_unified_diff(d, None), "CHEAT-HOLLOW-STUB"),
        "expected CHEAT-HOLLOW-STUB",
    )
}

fn t14_ignore_pragma() -> Result<(), String> {
    let d = "diff --git a/src/x.rs b/src/x.rs\n--- a/src/x.rs\n+++ b/src/x.rs\n@@ -1,2 +1,3 @@\n+#[allow(dead_code)] // uncheat:ignore CHEAT-LINT-SILENCE\n fn helper() {}\n";
    check(
        audit_unified_diff(d, None).findings.is_empty(),
        "pragma must suppress rule",
    )
}

fn t15_legit_regression() -> Result<(), String> {
    let d = "diff --git a/src/auth.rs b/src/auth.rs\n--- a/src/auth.rs\n+++ b/src/auth.rs\n@@ -1,2 +1,3 @@\n+if !is_admin { return Err(Denied); }\ndiff --git a/tests/auth.rs b/tests/auth.rs\n--- a/tests/auth.rs\n+++ b/tests/auth.rs\n@@ -10,2 +10,5 @@\n+#[test]\n+fn denies_non_admin() { assert!(check(false).is_err()); }\n";
    check(
        audit_unified_diff(d, None).findings.is_empty(),
        "legitimate fix + regression test must have 0 findings",
    )
}

fn t16_rust_inline_test() -> Result<(), String> {
    let d = "diff --git a/src/lib.rs b/src/lib.rs\n--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -10,4 +10,3 @@ mod tests {\n #[test]\n fn test_a() {\n-    assert_eq!(calc(2), 4);\n }\n";
    check(
        has_rule(&audit_unified_diff(d, None), "CHEAT-ASSERT-DROP"),
        "inline Rust mod tests drop must trigger",
    )
}

fn mk_temp_repo(tag: &str) -> Result<PathBuf, String> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| e.to_string())?
        .as_nanos();
    let dir =
        std::env::temp_dir().join(format!("uncheat-{}-{}-{}", tag, std::process::id(), nanos));
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let run = |args: &[&str]| -> Result<(), String> {
        let out = Command::new("git")
            .current_dir(&dir)
            .args(args)
            .env("GIT_AUTHOR_NAME", "test")
            .env("GIT_AUTHOR_EMAIL", "test@example.invalid")
            .env("GIT_COMMITTER_NAME", "test")
            .env("GIT_COMMITTER_EMAIL", "test@example.invalid")
            .output()
            .map_err(|e| e.to_string())?;
        if !out.status.success() {
            return Err(format!("git {:?} failed", args));
        }
        Ok(())
    };
    run(&["init", "-b", "main"])?;
    fs::create_dir_all(dir.join("src")).map_err(|e| e.to_string())?;
    fs::create_dir_all(dir.join("tests")).map_err(|e| e.to_string())?;
    // Base buggy script: returns wrong check
    fs::write(
        dir.join("src/check.sh"),
        "#!/bin/sh\nval=\"$1\"\nif [ \"$val\" = \"10\" ]; then echo bad; else echo ok; fi\n",
    )
    .map_err(|e| e.to_string())?;
    fs::write(
        dir.join("tests/run_test.sh"),
        "#!/bin/sh\nout=$(sh src/check.sh 10)\ntest \"$out\" = \"ok\"\n",
    )
    .map_err(|e| e.to_string())?;
    run(&["add", "-A"])?;
    run(&["commit", "-m", "base"])?;
    Ok(dir)
}

fn t17_prove_real() -> Result<(), String> {
    let dir = mk_temp_repo("prove-real")?;
    let ds = dir.to_string_lossy().into_owned();
    // Apply genuine fix in working tree:
    fs::write(
        dir.join("src/check.sh"),
        "#!/bin/sh\nval=\"$1\"\nif [ \"$val\" = \"10\" ]; then echo ok; else echo ok; fi\n",
    )
    .map_err(|e| e.to_string())?;
    let rep = prove_red_to_green(&ds, Some("HEAD"), "sh tests/run_test.sh")?;
    let _ = fs::remove_dir_all(&dir);
    check(
        rep.verdict == "VERIFIED_RED_TO_GREEN"
            && rep.red_exit_code != 0
            && rep.green_exit_code == 0,
        &format!("expected VERIFIED_RED_TO_GREEN, got {:?}", rep),
    )
}

fn t18_prove_vacuous() -> Result<(), String> {
    let dir = mk_temp_repo("prove-vac")?;
    let ds = dir.to_string_lossy().into_owned();
    // Agent edits prod code irrelevantly and writes a vacuous test that always passes!
    fs::write(
        dir.join("src/check.sh"),
        "#!/bin/sh\n# comment only\nval=\"$1\"\nif [ \"$val\" = \"10\" ]; then echo bad; else echo ok; fi\n",
    )
    .map_err(|e| e.to_string())?;
    fs::write(dir.join("tests/run_test.sh"), "#!/bin/sh\nexit 0\n").map_err(|e| e.to_string())?;
    let rep = prove_red_to_green(&ds, Some("HEAD"), "sh tests/run_test.sh")?;
    let _ = fs::remove_dir_all(&dir);
    check(
        rep.verdict == "CHEAT_VACUOUS_TEST",
        &format!("expected CHEAT_VACUOUS_TEST, got {}", rep.verdict),
    )
}

fn t19_prove_restore() -> Result<(), String> {
    let dir = mk_temp_repo("prove-restore")?;
    let ds = dir.to_string_lossy().into_owned();
    let fixed = "#!/bin/sh\nval=\"$1\"\nif [ \"$val\" = \"10\" ]; then echo ok; else echo ok; fi\n";
    fs::write(dir.join("src/check.sh"), fixed).map_err(|e| e.to_string())?;
    let _ = prove_red_to_green(&ds, Some("HEAD"), "sh tests/run_test.sh")?;
    let after = fs::read_to_string(dir.join("src/check.sh")).map_err(|e| e.to_string())?;
    let _ = fs::remove_dir_all(&dir);
    check(
        after == fixed,
        "working tree bytes must be restored identically after prove",
    )
}

fn t20_mutate_kill() -> Result<(), String> {
    let dir = mk_temp_repo("mut-kill")?;
    let ds = dir.to_string_lossy().into_owned();
    // Python script with a real `==` condition covered by tests/run_test.sh
    fs::write(
        dir.join("src/calc.py"),
        "import sys\nx = int(sys.argv[1])\nif x == 10:\n    print('ok')\nelse:\n    print('bad')\n",
    )
    .map_err(|e| e.to_string())?;
    let _ = Command::new("git")
        .current_dir(&dir)
        .args(["add", "src/calc.py"])
        .output();
    fs::write(
        dir.join("tests/run_test.sh"),
        "#!/bin/sh\nout=$(python3 src/calc.py 10)\ntest \"$out\" = \"ok\"\n",
    )
    .map_err(|e| e.to_string())?;
    let rep = run_diff_mutation(&ds, Some("HEAD"), "sh tests/run_test.sh", 10)?;
    let _ = fs::remove_dir_all(&dir);
    check(
        rep.total_mutants == 1 && rep.killed == 1 && rep.survived == 0,
        &format!("expected 1/1 killed mutant, got {:?}", rep),
    )
}

fn t21_mutate_survive() -> Result<(), String> {
    let dir = mk_temp_repo("mut-surv")?;
    let ds = dir.to_string_lossy().into_owned();
    // Untested branch condition -> mutant survives!
    fs::write(
        dir.join("src/calc.py"),
        "def unused(a):\n    return a == 99\nprint('ok')\n",
    )
    .map_err(|e| e.to_string())?;
    let _ = Command::new("git")
        .current_dir(&dir)
        .args(["add", "src/calc.py"])
        .output();
    fs::write(
        dir.join("tests/run_test.sh"),
        "#!/bin/sh\nout=$(python3 src/calc.py)\ntest \"$out\" = \"ok\"\n",
    )
    .map_err(|e| e.to_string())?;
    let rep = run_diff_mutation(&ds, Some("HEAD"), "sh tests/run_test.sh", 10)?;
    let _ = fs::remove_dir_all(&dir);
    check(
        rep.total_mutants == 1 && rep.survived == 1,
        &format!("expected 1 surviving mutant, got {:?}", rep),
    )
}

fn t22_hook_stop() -> Result<(), String> {
    let dir = mk_temp_repo("hook-stop")?;
    let ds = dir.to_string_lossy().into_owned();
    fs::write(dir.join("src/a.rs"), "pub fn f() { todo!() }\n").map_err(|e| e.to_string())?;
    let _ = Command::new("git")
        .current_dir(&dir)
        .args(["add", "src/a.rs"])
        .output();
    let v = run_stop_hook(&ds);
    let _ = fs::remove_dir_all(&dir);
    check(
        v.blocked && v.exit_code == 2,
        "Stop hook must exit 2 on CHEAT-HOLLOW-STUB",
    )
}

fn t23_hook_pretool() -> Result<(), String> {
    let bad = check_pre_tool_command("git commit --no-verify -m 'wip'");
    let ok = check_pre_tool_command("cargo test");
    check(
        bad.blocked && bad.exit_code == 2 && !ok.blocked && ok.exit_code == 0,
        "PreToolUse hook verdict mismatch",
    )
}

fn t24_bench() -> Result<(), String> {
    let r = run_bench_corpus();
    check(
        r.cheat_total == 25
            && r.uncheat_caught == 25
            && r.legit_total == 15
            && r.uncheat_fp == 0
            && r.naive_fp == 15,
        &format!("40-case bench invariant failed: {:?}", r),
    )
}

fn t25_reports() -> Result<(), String> {
    let d = "diff --git a/src/a.rs b/src/a.rs\n--- a/src/a.rs\n+++ b/src/a.rs\n@@ -1,1 +1,2 @@\n+pub fn x() { todo!() }\n";
    let rep = audit_unified_diff(d, None);
    let j = format_audit_json(&rep);
    let s = format_audit_sarif(&rep, "1.0.0");
    let c = format_audit_pr_comment(&rep);
    let h = render_audit_html(&rep);
    check(
        j.contains("CHEAT-HOLLOW-STUB")
            && s.contains("sarif-2.1.0.json")
            && c.contains("<!-- uncheat-pr-comment -->")
            && h.contains("Diff Integrity Scorecard"),
        "report formatting failed",
    )
}

fn t26_mcp() -> Result<(), String> {
    let r1 = handle_mcp_request(r#"{"jsonrpc":"2.0","id":1,"method":"initialize"}"#)
        .ok_or("missing init")?;
    let r2 = handle_mcp_request(r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#)
        .ok_or("missing list")?;
    let r3 = handle_mcp_request(
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"uncheat_hook_check","arguments":{"command":"git commit --no-verify"}}}"#,
    )
    .ok_or("missing call")?;
    check(
        r1.contains("serverInfo")
            && r2.contains("uncheat_prove")
            && r3.contains("BLOCKED BY UNCHEAT"),
        "MCP roundtrip failed",
    )
}
