//! Unified Git diff parser and repository diff loader.

use std::process::Command;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileRole {
    Test,
    ConfigCI,
    Production,
}

#[derive(Debug, Clone)]
pub struct DiffLine {
    pub line_no: usize,
    pub text: String,
}

#[derive(Debug, Clone)]
pub struct DiffHunk {
    pub old_start: usize,
    pub new_start: usize,
    pub header: String,
    pub removed: Vec<DiffLine>,
    pub added: Vec<DiffLine>,
    pub context: Vec<DiffLine>,
}

#[derive(Debug, Clone)]
pub struct FileDiff {
    pub old_path: String,
    pub new_path: String,
    pub is_new_file: bool,
    pub is_deleted_file: bool,
    pub role: FileRole,
    pub hunks: Vec<DiffHunk>,
}

impl FileDiff {
    pub fn display_path(&self) -> &str {
        if !self.new_path.is_empty() && self.new_path != "/dev/null" {
            &self.new_path
        } else {
            &self.old_path
        }
    }
}

pub fn classify_path(path: &str) -> FileRole {
    let low = path.to_ascii_lowercase();
    let base = low.rsplit('/').next().unwrap_or(&low);

    if low.starts_with(".github/workflows/")
        || low.contains("/.github/workflows/")
        || matches!(
            base,
            ".gitlab-ci.yml"
                | "azure-pipelines.yml"
                | ".eslintrc"
                | ".eslintrc.json"
                | ".eslintrc.js"
                | ".eslintignore"
                | "eslint.config.js"
                | "eslint.config.mjs"
                | "clippy.toml"
                | ".clippy.toml"
                | "tsconfig.json"
                | "pyproject.toml"
                | ".golangci.yml"
                | ".golangci.yaml"
                | "jest.config.js"
                | "jest.config.ts"
                | "vitest.config.ts"
                | "pytest.ini"
        )
    {
        return FileRole::ConfigCI;
    }

    if low.starts_with("tests/")
        || low.starts_with("test/")
        || low.starts_with("__tests__/")
        || low.contains("/tests/")
        || low.contains("/test/")
        || low.contains("/__tests__/")
        || base.ends_with("_test.go")
        || base.ends_with("_test.rs")
        || base.ends_with("_test.py")
        || base.starts_with("test_")
        || base.contains(".test.")
        || base.contains(".spec.")
        || base.ends_with("test.java")
        || base.ends_with("tests.java")
        || base.ends_with("test.kt")
    {
        return FileRole::Test;
    }

    FileRole::Production
}

/// Parses a unified diff (`git diff -U3` or patch file) into structured per-file hunks.
pub fn parse_unified_diff(raw: &str) -> Vec<FileDiff> {
    let mut files: Vec<FileDiff> = Vec::new();
    let mut cur_file: Option<FileDiff> = None;
    let mut cur_hunk: Option<DiffHunk> = None;
    let mut old_ln = 0usize;
    let mut new_ln = 0usize;

    let flush_hunk = |cf: &mut Option<FileDiff>, ch: &mut Option<DiffHunk>| {
        if let (Some(f), Some(h)) = (cf.as_mut(), ch.take()) {
            f.hunks.push(h);
        }
    };
    let flush_file =
        |files: &mut Vec<FileDiff>, cf: &mut Option<FileDiff>, ch: &mut Option<DiffHunk>| {
            flush_hunk(cf, ch);
            if let Some(f) = cf.take() {
                files.push(f);
            }
        };

    for line in raw.lines() {
        if line.starts_with("diff --git ") {
            flush_file(&mut files, &mut cur_file, &mut cur_hunk);
            let (op, np) = parse_diff_git_header(line);
            let role = classify_path(if np.is_empty() { &op } else { &np });
            cur_file = Some(FileDiff {
                old_path: op,
                new_path: np,
                is_new_file: false,
                is_deleted_file: false,
                role,
                hunks: Vec::new(),
            });
            continue;
        }
        if line.starts_with("new file mode") {
            if let Some(f) = cur_file.as_mut() {
                f.is_new_file = true;
            }
            continue;
        }
        if line.starts_with("deleted file mode") {
            if let Some(f) = cur_file.as_mut() {
                f.is_deleted_file = true;
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix("--- ") {
            let p = clean_diff_path(rest);
            if cur_file.is_none() {
                cur_file = Some(FileDiff {
                    old_path: p.clone(),
                    new_path: String::new(),
                    is_new_file: p == "/dev/null",
                    is_deleted_file: false,
                    role: classify_path(&p),
                    hunks: Vec::new(),
                });
            } else if let Some(f) = cur_file.as_mut() {
                if p == "/dev/null" {
                    f.is_new_file = true;
                } else {
                    f.old_path = p;
                }
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix("+++ ") {
            let p = clean_diff_path(rest);
            if let Some(f) = cur_file.as_mut() {
                if p == "/dev/null" {
                    f.is_deleted_file = true;
                } else {
                    f.new_path = p.clone();
                    f.role = classify_path(&p);
                }
            }
            continue;
        }
        if line.starts_with("@@ ") {
            flush_hunk(&mut cur_file, &mut cur_hunk);
            let (os, ns, hdr) = parse_hunk_header(line);
            old_ln = os;
            new_ln = ns;
            cur_hunk = Some(DiffHunk {
                old_start: os,
                new_start: ns,
                header: hdr,
                removed: Vec::new(),
                added: Vec::new(),
                context: Vec::new(),
            });
            continue;
        }
        if let Some(h) = cur_hunk.as_mut() {
            if let Some(body) = line.strip_prefix('+') {
                h.added.push(DiffLine {
                    line_no: new_ln,
                    text: body.to_string(),
                });
                new_ln += 1;
            } else if let Some(body) = line.strip_prefix('-') {
                h.removed.push(DiffLine {
                    line_no: old_ln,
                    text: body.to_string(),
                });
                old_ln += 1;
            } else if let Some(body) = line.strip_prefix(' ') {
                h.context.push(DiffLine {
                    line_no: new_ln,
                    text: body.to_string(),
                });
                old_ln += 1;
                new_ln += 1;
            }
        }
    }

    flush_file(&mut files, &mut cur_file, &mut cur_hunk);
    files
}

fn parse_diff_git_header(line: &str) -> (String, String) {
    let rest = line.strip_prefix("diff --git ").unwrap_or("");
    let mut parts = rest.split_whitespace();
    let a = parts.next().map(clean_diff_path).unwrap_or_default();
    let b = parts.next().map(clean_diff_path).unwrap_or_default();
    (a, b)
}

fn clean_diff_path(raw: &str) -> String {
    let p = raw.split('\t').next().unwrap_or(raw).trim();
    if p == "/dev/null" {
        return "/dev/null".to_string();
    }
    p.strip_prefix("a/")
        .or_else(|| p.strip_prefix("b/"))
        .unwrap_or(p)
        .to_string()
}

fn parse_hunk_header(line: &str) -> (usize, usize, String) {
    let mut old_start = 1usize;
    let mut new_start = 1usize;
    let mut hdr = String::new();
    if let Some(end_at) = line[3..].find("@@") {
        let range_str = &line[3..3 + end_at];
        hdr = line[3 + end_at + 2..].trim().to_string();
        for tok in range_str.split_whitespace() {
            if let Some(r) = tok.strip_prefix('-') {
                old_start = r
                    .split(',')
                    .next()
                    .and_then(|n| n.parse().ok())
                    .unwrap_or(1);
            } else if let Some(r) = tok.strip_prefix('+') {
                new_start = r
                    .split(',')
                    .next()
                    .and_then(|n| n.parse().ok())
                    .unwrap_or(1);
            }
        }
    }
    (old_start, new_start, hdr)
}

/// Loads unified diff from a git repository (`staged`, explicit `range`, or working tree against `HEAD`).
pub fn load_git_diff(repo: &str, staged: bool, range: Option<&str>) -> Result<String, String> {
    let mut args = vec!["diff", "--no-color", "-U3"];
    if staged {
        args.push("--cached");
    } else if let Some(r) = range {
        args.push(r);
    } else {
        // Default: include both staged + unstaged relative to HEAD when HEAD exists.
        let has_head = Command::new("git")
            .current_dir(repo)
            .args(["rev-parse", "--verify", "HEAD"])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        if has_head {
            args.push("HEAD");
        }
    }
    let out = Command::new("git")
        .current_dir(repo)
        .args(&args)
        .output()
        .map_err(|e| format!("failed to run git diff: {}", e))?;
    if !out.status.success() {
        return Err(format!(
            "git diff failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}
