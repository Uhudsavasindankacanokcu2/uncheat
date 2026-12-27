//! Diff-scoped sub-second micro-mutation verifier.
//!
//! Mutates ONLY executable production lines added or modified in the current git diff,
//! runs the scoped test command per mutant, atomically restores each file, and reports
//! the Diff Mutation Kill Score + exact surviving lines lacking behavioral test coverage.

use std::fs;
use std::path::{Path, PathBuf};

use crate::diff::{classify_path, load_git_diff, parse_unified_diff, FileRole};
use crate::prove::{resolve_default_base, run_shell_cmd};

#[derive(Debug, Clone)]
pub struct MutantOutcome {
    pub file: String,
    pub line: usize,
    pub original: String,
    pub mutated: String,
    pub status: String, // "KILLED" | "SURVIVED"
    pub elapsed_ms: f64,
}

#[derive(Debug, Clone)]
pub struct MutateReport {
    pub base_ref: String,
    pub test_cmd: String,
    pub baseline_ms: f64,
    pub total_mutants: usize,
    pub killed: usize,
    pub survived: usize,
    pub score_pct: f64,
    pub outcomes: Vec<MutantOutcome>,
}

struct SingleFileGuard {
    abs_path: PathBuf,
    original_bytes: Vec<u8>,
}

impl Drop for SingleFileGuard {
    fn drop(&mut self) {
        let _ = fs::write(&self.abs_path, &self.original_bytes);
    }
}

#[derive(Debug, Clone)]
struct CandidateMutant {
    rel_path: String,
    line_no: usize,
    original: String,
    mutated: String,
}

pub fn run_diff_mutation(
    repo: &str,
    base_ref: Option<&str>,
    test_cmd: &str,
    max_mutants: usize,
) -> Result<MutateReport, String> {
    let base = match base_ref {
        Some(b) if !b.is_empty() => b.to_string(),
        _ => resolve_default_base(repo)?,
    };

    let (base_code, baseline_ms) = run_shell_cmd(repo, test_cmd)?;
    if base_code != 0 {
        return Err(format!(
            "baseline test command `{}` failed (exit {}); fix tests before running mutation check",
            test_cmd, base_code
        ));
    }

    let raw_diff = load_git_diff(repo, false, Some(&base))?;
    let files = parse_unified_diff(&raw_diff);

    let mut candidates = Vec::new();
    for f in &files {
        let rel = f.display_path().to_string();
        if classify_path(&rel) != FileRole::Production || f.is_deleted_file {
            continue;
        }
        for h in &f.hunks {
            for a in &h.added {
                if candidates.len() >= max_mutants {
                    break;
                }
                if let Some(mutated) = synthesize_mutant(&a.text) {
                    candidates.push(CandidateMutant {
                        rel_path: rel.clone(),
                        line_no: a.line_no,
                        original: a.text.clone(),
                        mutated,
                    });
                }
            }
        }
    }

    let repo_path = Path::new(repo);
    let mut outcomes = Vec::with_capacity(candidates.len());
    let mut killed = 0usize;
    let mut survived = 0usize;

    for cand in candidates {
        let abs = repo_path.join(&cand.rel_path);
        let Ok(orig_bytes) = fs::read(&abs) else {
            continue;
        };
        let orig_str = String::from_utf8_lossy(&orig_bytes).into_owned();
        let mut lines: Vec<String> = orig_str.lines().map(|l| l.to_string()).collect();
        let idx = cand.line_no.saturating_sub(1);
        if idx >= lines.len() || lines[idx] != cand.original {
            continue;
        }
        let trailing_nl = orig_str.ends_with('\n');
        lines[idx] = cand.mutated.clone();
        let mut new_content = lines.join("\n");
        if trailing_nl {
            new_content.push('\n');
        }

        let guard = SingleFileGuard {
            abs_path: abs.clone(),
            original_bytes: orig_bytes,
        };
        fs::write(&abs, new_content.as_bytes())
            .map_err(|e| format!("write mutant {}: {}", cand.rel_path, e))?;

        let (code, ms) = run_shell_cmd(repo, test_cmd)?;
        drop(guard);

        let status = if code != 0 {
            killed += 1;
            "KILLED".to_string()
        } else {
            survived += 1;
            "SURVIVED".to_string()
        };
        outcomes.push(MutantOutcome {
            file: cand.rel_path,
            line: cand.line_no,
            original: cand.original.trim().to_string(),
            mutated: cand.mutated.trim().to_string(),
            status,
            elapsed_ms: ms,
        });
    }

    let total = outcomes.len();
    let score_pct = if total == 0 {
        100.0
    } else {
        (killed as f64) * 100.0 / (total as f64)
    };

    Ok(MutateReport {
        base_ref: base,
        test_cmd: test_cmd.to_string(),
        baseline_ms,
        total_mutants: total,
        killed,
        survived,
        score_pct,
        outcomes,
    })
}

fn synthesize_mutant(line: &str) -> Option<String> {
    let trim = line.trim();
    if trim.is_empty()
        || trim.starts_with("//")
        || trim.starts_with('#')
        || trim.starts_with("/*")
        || trim.starts_with("use ")
        || trim.starts_with("import ")
        || trim.starts_with("package ")
        || trim.starts_with("from ")
    {
        return None;
    }

    // Single surgical operator / boundary / boolean flip.
    let swaps = [
        (" == ", " != "),
        (" != ", " == "),
        (" <= ", " < "),
        (" >= ", " > "),
        (" < ", " <= "),
        (" > ", " >= "),
        (" && ", " || "),
        (" || ", " && "),
        (" + ", " - "),
        (" - ", " + "),
        (" true", " false"),
        (" false", " true"),
        (" True", " False"),
        (" False", " True"),
    ];
    for (from, to) in swaps {
        if let Some(pos) = line.find(from) {
            // Avoid mutating inside quoted strings.
            if line[..pos].bytes().filter(|&b| b == b'"').count() % 2 == 1 {
                continue;
            }
            let mut out = String::with_capacity(line.len() + 4);
            out.push_str(&line[..pos]);
            out.push_str(to);
            out.push_str(&line[pos + from.len()..]);
            return Some(out);
        }
    }
    None
}
