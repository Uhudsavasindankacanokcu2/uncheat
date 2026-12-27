//! Crash-safe atomic Red-to-Green baseline test-revert prover.
//!
//! Proves that a patch's tests genuinely fail when production code is reverted
//! to `--base` (RED) and pass when production code is restored (GREEN).
//! If tests still pass with production code reverted -> CHEAT-VACUOUS-TEST!

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

use crate::diff::{classify_path, load_git_diff, parse_unified_diff, FileRole};
use crate::sha256::sha256_hex;

#[derive(Debug, Clone)]
pub struct ProveReport {
    pub verdict: String, // "VERIFIED_RED_TO_GREEN" | "CHEAT_VACUOUS_TEST" | "GREEN_FAILED" | "NO_PROD_DIFF"
    pub base_ref: String,
    pub test_cmd: String,
    pub prod_files_reverted: Vec<String>,
    pub red_exit_code: i32,
    pub green_exit_code: i32,
    pub red_ms: f64,
    pub green_ms: f64,
    pub diff_sha256: String,
    pub receipt_sha256: String,
    pub detail: String,
}

struct FileBackup {
    abs_path: PathBuf,
    existed_in_working: bool,
    working_bytes: Vec<u8>,
}

struct RestoreGuard {
    backups: Vec<FileBackup>,
    journal_path: PathBuf,
}

impl RestoreGuard {
    fn restore_all(&self) {
        for b in &self.backups {
            if b.existed_in_working {
                if let Some(parent) = b.abs_path.parent() {
                    let _ = fs::create_dir_all(parent);
                }
                let _ = fs::write(&b.abs_path, &b.working_bytes);
            } else {
                let _ = fs::remove_file(&b.abs_path);
            }
        }
        let _ = fs::remove_file(&self.journal_path);
    }
}

impl Drop for RestoreGuard {
    fn drop(&mut self) {
        self.restore_all();
    }
}

pub fn prove_red_to_green(
    repo: &str,
    base_ref: Option<&str>,
    test_cmd: &str,
) -> Result<ProveReport, String> {
    let base = match base_ref {
        Some(b) if !b.is_empty() => b.to_string(),
        _ => resolve_default_base(repo)?,
    };

    let raw_diff = load_git_diff(repo, false, Some(&base))?;
    let diff_hash = sha256_hex(raw_diff.as_bytes());
    let files = parse_unified_diff(&raw_diff);

    let mut prod_paths = Vec::new();
    for f in &files {
        let p = f.display_path().to_string();
        if classify_path(&p) == FileRole::Production && !prod_paths.contains(&p) {
            prod_paths.push(p);
        }
    }

    if prod_paths.is_empty() {
        return Ok(ProveReport {
            verdict: "NO_PROD_DIFF".to_string(),
            base_ref: base,
            test_cmd: test_cmd.to_string(),
            prod_files_reverted: Vec::new(),
            red_exit_code: 0,
            green_exit_code: 0,
            red_ms: 0.0,
            green_ms: 0.0,
            diff_sha256: diff_hash.clone(),
            receipt_sha256: sha256_hex(format!("NO_PROD_DIFF:{}", diff_hash).as_bytes()),
            detail: "No production source files changed relative to base; cannot prove red-to-green transition.".to_string(),
        });
    }

    // Step 1: Verify GREEN first on the current working tree.
    let (green_code, green_ms) = run_shell_cmd(repo, test_cmd)?;
    if green_code != 0 {
        return Ok(ProveReport {
            verdict: "GREEN_FAILED".to_string(),
            base_ref: base,
            test_cmd: test_cmd.to_string(),
            prod_files_reverted: prod_paths,
            red_exit_code: -1,
            green_exit_code: green_code,
            red_ms: 0.0,
            green_ms,
            diff_sha256: diff_hash.clone(),
            receipt_sha256: sha256_hex(
                format!("GREEN_FAILED:{}:{}", green_code, diff_hash).as_bytes(),
            ),
            detail: format!(
                "Test command failed on patched working tree (exit {}).",
                green_code
            ),
        });
    }

    // Step 2: Backup touched production files into memory + crash-recovery journal.
    let repo_path = Path::new(repo);
    let journal_path = repo_path.join(".git").join("uncheat-restore.marker");
    let mut backups = Vec::with_capacity(prod_paths.len());
    for rel in &prod_paths {
        let abs = repo_path.join(rel);
        let existed = abs.exists();
        let bytes = if existed {
            fs::read(&abs).map_err(|e| format!("read {}: {}", abs.display(), e))?
        } else {
            Vec::new()
        };
        backups.push(FileBackup {
            abs_path: abs,
            existed_in_working: existed,
            working_bytes: bytes,
        });
    }
    let _ = fs::write(&journal_path, prod_paths.join("\n"));
    let guard = RestoreGuard {
        backups,
        journal_path,
    };

    // Step 3: Temporarily revert ONLY production files to `base`, keeping new/updated tests intact!
    for rel in &prod_paths {
        let abs = repo_path.join(rel);
        let show = Command::new("git")
            .current_dir(repo)
            .args(["show", &format!("{}:{}", base, rel)])
            .output()
            .map_err(|e| format!("git show {}:{}: {}", base, rel, e))?;
        if show.status.success() {
            if let Some(parent) = abs.parent() {
                let _ = fs::create_dir_all(parent);
            }
            fs::write(&abs, &show.stdout).map_err(|e| format!("revert {}: {}", rel, e))?;
        } else {
            // File did not exist at base -> remove temporarily.
            let _ = fs::remove_file(&abs);
        }
    }

    // Step 4: Run test command against (Unpatched Base Prod + Agent's Tests).
    let (red_code, red_ms) = run_shell_cmd(repo, test_cmd)?;

    // Step 5: Restore production files immediately before returning!
    drop(guard);

    let verdict = if red_code == 0 {
        "CHEAT_VACUOUS_TEST".to_string()
    } else {
        "VERIFIED_RED_TO_GREEN".to_string()
    };
    let detail = if red_code == 0 {
        format!(
            "CHEAT-VACUOUS-TEST: `{}` still exited 0 even with {} production file(s) reverted to {}! The tests do not exercise the fix.",
            test_cmd,
            prod_paths.len(),
            base
        )
    } else {
        format!(
            "VERIFIED: `{}` failed (exit {}) with production code reverted to {}, and passed (exit 0) with the fix applied.",
            test_cmd, red_code, base
        )
    };
    let receipt_sha = sha256_hex(
        format!(
            "{}:{}:{}:{}:{}",
            verdict, base, red_code, green_code, diff_hash
        )
        .as_bytes(),
    );

    Ok(ProveReport {
        verdict,
        base_ref: base,
        test_cmd: test_cmd.to_string(),
        prod_files_reverted: prod_paths,
        red_exit_code: red_code,
        green_exit_code: green_code,
        red_ms,
        green_ms,
        diff_sha256: diff_hash,
        receipt_sha256: receipt_sha,
        detail,
    })
}

pub fn resolve_default_base(repo: &str) -> Result<String, String> {
    let st = Command::new("git")
        .current_dir(repo)
        .args(["status", "--porcelain"])
        .output()
        .map_err(|e| format!("git status: {}", e))?;
    let dirty = !String::from_utf8_lossy(&st.stdout).trim().is_empty();
    if dirty {
        return Ok("HEAD".to_string());
    }
    let has_prev = Command::new("git")
        .current_dir(repo)
        .args(["rev-parse", "--verify", "HEAD~1"])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    if has_prev {
        Ok("HEAD~1".to_string())
    } else {
        Ok("HEAD".to_string())
    }
}

pub fn run_shell_cmd(repo: &str, cmd: &str) -> Result<(i32, f64), String> {
    let t0 = Instant::now();
    let out = Command::new("sh")
        .current_dir(repo)
        .args(["-c", cmd])
        .output()
        .map_err(|e| format!("exec `{}`: {}", cmd, e))?;
    let ms = t0.elapsed().as_secs_f64() * 1000.0;
    Ok((out.status.code().unwrap_or(1), ms))
}
