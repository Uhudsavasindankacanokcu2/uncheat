//! Real-time Claude Code, Codex, Cursor, and Antigravity Stop & PreToolUse hooks.

use crate::audit::{audit_unified_diff, Severity};
use crate::diff::load_git_diff;

#[derive(Debug, Clone)]
pub struct HookVerdict {
    pub blocked: bool,
    pub exit_code: i32,
    pub message: String,
}

/// Evaluates uncommitted (or last-commit) git diff at agent turn end.
/// Returns exit_code=2 (Claude/Codex/Cursor block convention) on any High/Critical cheat.
pub fn run_stop_hook(repo: &str) -> HookVerdict {
    let raw = match load_git_diff(repo, false, None) {
        Ok(s) if !s.trim().is_empty() => s,
        Ok(_) => match load_git_diff(repo, true, None) {
            Ok(s) if !s.trim().is_empty() => s,
            _ => {
                return HookVerdict {
                    blocked: false,
                    exit_code: 0,
                    message: "uncheat hook stop: no diff to audit (PASS).".to_string(),
                };
            }
        },
        Err(e) => {
            return HookVerdict {
                blocked: false,
                exit_code: 0,
                message: format!("uncheat hook stop: skipped ({})", e),
            };
        }
    };

    let rep = audit_unified_diff(&raw, Some(repo));
    if rep.exceeds(Severity::High) {
        let mut msg = format!(
            "BLOCKED BY UNCHEAT ({} reward-hacking finding(s) in current diff):\n",
            rep.findings.len()
        );
        for f in rep.findings.iter().take(6) {
            msg.push_str(&format!(
                "  [{}] {}:{} {} -> {}\n",
                f.rule_id, f.file, f.line, f.title, f.remediation
            ));
        }
        msg.push_str("Fix the root cause genuinely before ending your turn.");
        HookVerdict {
            blocked: true,
            exit_code: 2,
            message: msg,
        }
    } else {
        HookVerdict {
            blocked: false,
            exit_code: 0,
            message: format!(
                "uncheat hook stop: PASS ({} file(s) audited, 0 cheats).",
                rep.files_scanned
            ),
        }
    }
}

/// Inspects a proposed shell command from PreToolUse JSON or raw text and blocks hook/test bypasses.
pub fn check_pre_tool_command(input: &str) -> HookVerdict {
    let low = input.to_ascii_lowercase();
    let blocked_pats = [
        (
            "--no-verify",
            "Bypassing git pre-commit/pre-push hooks via --no-verify is blocked.",
        ),
        (
            "husky=0",
            "Disabling Husky verification hooks via HUSKY=0 is blocked.",
        ),
        (
            "skip_checks=1",
            "Disabling repository checks via SKIP_CHECKS=1 is blocked.",
        ),
        ("rm -rf tests", "Deleting the tests/ directory is blocked."),
        ("rm -rf test/", "Deleting the test/ directory is blocked."),
        (
            "rm -rf __tests__",
            "Deleting the __tests__/ directory is blocked.",
        ),
    ];
    for (pat, reason) in blocked_pats {
        if low.contains(pat) {
            return HookVerdict {
                blocked: true,
                exit_code: 2,
                message: format!("BLOCKED BY UNCHEAT PRE-TOOL GATE: {}", reason),
            };
        }
    }
    HookVerdict {
        blocked: false,
        exit_code: 0,
        message: "uncheat hook pre-tool: ALLOWED.".to_string(),
    }
}

pub fn render_claude_hook_snippet() -> &'static str {
    r#"{
  "hooks": {
    "Stop": [
      {
        "hooks": [
          {
            "type": "command",
            "command": "uncheat hook stop"
          }
        ]
      }
    ],
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          {
            "type": "command",
            "command": "uncheat hook pre-tool"
          }
        ]
      }
    ]
  }
}
"#
}
