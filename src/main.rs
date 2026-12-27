use std::env;
use std::fs;
use std::io::{self, Read};
use std::process;

use uncheat::audit::{audit_unified_diff, Severity};
use uncheat::bench::{format_bench, run_bench_corpus};
use uncheat::diff::load_git_diff;
use uncheat::hook::{check_pre_tool_command, render_claude_hook_snippet, run_stop_hook};
use uncheat::mcp::serve_stdio;
use uncheat::mutate::run_diff_mutation;
use uncheat::prove::prove_red_to_green;
use uncheat::report::{
    format_audit_json, format_audit_pr_comment, format_audit_sarif, format_audit_text,
    format_mutate_json, format_mutate_text, format_prove_json, format_prove_text,
    render_audit_html,
};
use uncheat::selftest::run_selftest;

const VERSION: &str = env!("CARGO_PKG_VERSION");

fn print_help() {
    println!(
        "uncheat {VERSION} - Anti-reward-hacking detector, red-to-green test prover, and diff-scoped mutation gate

USAGE:
  uncheat <COMMAND> [ARGS]

COMMANDS:
  diff [RANGE] [--repo DIR] [--staged] [--patch FILE|-] [--fail-on low|medium|high|critical]
               [--format text|json|sarif] [--comment-body]
                        Audit a Git diff or patch for 8 classes of AI reward hacking and test gaming
  prove --test-cmd <CMD> [--repo DIR] [--base REV] [--json]
                        Atomically revert production edits to prove tests fail RED before fix and pass GREEN after
  mutate --test-cmd <CMD> [--repo DIR] [--base REV] [--max-mutants 20] [--json]
                        Run sub-second diff-scoped micro-mutation testing strictly on changed production lines
  hook <stop|pre-tool> [--repo DIR]
                        Real-time Claude Code / Codex / Cursor / Antigravity hook gate (exit 2 blocks)
  install-hooks         Print ready-to-paste Claude Code / Cursor hook configuration JSON
  html [RANGE] [--repo DIR] [--staged] [--patch FILE] [-o uncheat-report.html]
                        Generate a zero-CDN dark-mode HTML Diff Integrity Scorecard
  mcp                   Run stdio JSON-RPC 2.0 MCP server
  selftest              Run 26 built-in deterministic verification tests
  bench                 Run 40-case SWE-Bench reward-hacking corpus benchmark

FLAGS:
  -h, --help            Print help
  -V, --version         Print version"
    );
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || args[0] == "-h" || args[0] == "--help" {
        print_help();
        return;
    }
    if args[0] == "-V" || args[0] == "--version" || args[0] == "version" {
        println!("uncheat {}", VERSION);
        return;
    }
    let cmd = args[0].as_str();
    let rest = &args[1..];
    if rest.iter().any(|a| a == "-h" || a == "--help") {
        print_help();
        return;
    }

    let code = match cmd {
        "diff" => cmd_diff(rest),
        "prove" => cmd_prove(rest),
        "mutate" => cmd_mutate(rest),
        "hook" => cmd_hook(rest),
        "install-hooks" => {
            print!("{}", render_claude_hook_snippet());
            0
        }
        "html" => cmd_html(rest),
        "mcp" => match serve_stdio() {
            Ok(()) => 0,
            Err(e) => {
                eprintln!("mcp error: {}", e);
                1
            }
        },
        "selftest" => {
            println!("Running uncheat {} self-tests...", VERSION);
            match run_selftest() {
                Ok(n) => {
                    println!("All {}/{} self-tests passed.", n, n);
                    0
                }
                Err(e) => {
                    eprintln!("{}", e);
                    1
                }
            }
        }
        "bench" => {
            let r = run_bench_corpus();
            print!("{}", format_bench(&r));
            0
        }
        other => {
            eprintln!("unknown command: {} (run `uncheat --help`)", other);
            2
        }
    };
    process::exit(code);
}

fn load_patch_or_git(
    repo: &str,
    staged: bool,
    range: Option<&str>,
    patch: Option<&str>,
) -> Result<(String, Option<String>), String> {
    if let Some(p) = patch {
        if p == "-" {
            let mut buf = String::new();
            io::stdin()
                .read_to_string(&mut buf)
                .map_err(|e| format!("stdin read: {}", e))?;
            return Ok((buf, None));
        }
        let body = fs::read_to_string(p).map_err(|e| format!("read {}: {}", p, e))?;
        return Ok((body, None));
    }
    let raw = load_git_diff(repo, staged, range)?;
    Ok((raw, Some(repo.to_string())))
}

fn cmd_diff(args: &[String]) -> i32 {
    let mut repo = ".".to_string();
    let mut staged = false;
    let mut range: Option<String> = None;
    let mut patch: Option<String> = None;
    let mut fail_on: Option<Severity> = None;
    let mut format = "text".to_string();
    let mut comment_body = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--repo" | "-C" if i + 1 < args.len() => {
                repo = args[i + 1].clone();
                i += 2;
            }
            "--staged" | "--cached" => {
                staged = true;
                i += 1;
            }
            "--patch" if i + 1 < args.len() => {
                patch = Some(args[i + 1].clone());
                i += 2;
            }
            "--fail-on" if i + 1 < args.len() => {
                fail_on = Severity::parse(&args[i + 1]);
                if fail_on.is_none() {
                    eprintln!("invalid --fail-on severity: {}", args[i + 1]);
                    return 2;
                }
                i += 2;
            }
            "--format" | "-f" if i + 1 < args.len() => {
                format = args[i + 1].to_ascii_lowercase();
                i += 2;
            }
            "--json" => {
                format = "json".to_string();
                i += 1;
            }
            "--sarif" => {
                format = "sarif".to_string();
                i += 1;
            }
            "--comment-body" => {
                comment_body = true;
                i += 1;
            }
            other if range.is_none() => {
                range = Some(other.to_string());
                i += 1;
            }
            _ => i += 1,
        }
    }

    let (raw, repo_opt) = match load_patch_or_git(&repo, staged, range.as_deref(), patch.as_deref())
    {
        Ok(v) => v,
        Err(e) => {
            eprintln!("error: {}", e);
            return 2;
        }
    };
    let rep = audit_unified_diff(&raw, repo_opt.as_deref());

    if comment_body {
        print!("{}", format_audit_pr_comment(&rep));
    } else {
        match format.as_str() {
            "json" => print!("{}", format_audit_json(&rep)),
            "sarif" => print!("{}", format_audit_sarif(&rep, VERSION)),
            _ => print!("{}", format_audit_text(&rep)),
        }
    }

    if let Some(min) = fail_on {
        if rep.exceeds(min) {
            return 1;
        }
    }
    0
}

fn cmd_prove(args: &[String]) -> i32 {
    let mut repo = ".".to_string();
    let mut base: Option<String> = None;
    let mut test_cmd: Option<String> = None;
    let mut as_json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--repo" | "-C" if i + 1 < args.len() => {
                repo = args[i + 1].clone();
                i += 2;
            }
            "--base" if i + 1 < args.len() => {
                base = Some(args[i + 1].clone());
                i += 2;
            }
            "--test-cmd" | "-c" if i + 1 < args.len() => {
                test_cmd = Some(args[i + 1].clone());
                i += 2;
            }
            "--json" => {
                as_json = true;
                i += 1;
            }
            _ => i += 1,
        }
    }
    let Some(cmd) = test_cmd else {
        eprintln!("usage: uncheat prove --test-cmd <CMD> [--repo DIR] [--base REV]");
        return 2;
    };
    match prove_red_to_green(&repo, base.as_deref(), &cmd) {
        Ok(rep) => {
            if as_json {
                print!("{}", format_prove_json(&rep));
            } else {
                print!("{}", format_prove_text(&rep));
            }
            if rep.verdict == "VERIFIED_RED_TO_GREEN" {
                0
            } else {
                1
            }
        }
        Err(e) => {
            eprintln!("error: {}", e);
            2
        }
    }
}

fn cmd_mutate(args: &[String]) -> i32 {
    let mut repo = ".".to_string();
    let mut base: Option<String> = None;
    let mut test_cmd: Option<String> = None;
    let mut max_mutants = 20usize;
    let mut as_json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--repo" | "-C" if i + 1 < args.len() => {
                repo = args[i + 1].clone();
                i += 2;
            }
            "--base" if i + 1 < args.len() => {
                base = Some(args[i + 1].clone());
                i += 2;
            }
            "--test-cmd" | "-c" if i + 1 < args.len() => {
                test_cmd = Some(args[i + 1].clone());
                i += 2;
            }
            "--max-mutants" if i + 1 < args.len() => {
                max_mutants = args[i + 1].parse().unwrap_or(20);
                i += 2;
            }
            "--json" => {
                as_json = true;
                i += 1;
            }
            _ => i += 1,
        }
    }
    let Some(cmd) = test_cmd else {
        eprintln!("usage: uncheat mutate --test-cmd <CMD> [--repo DIR] [--base REV]");
        return 2;
    };
    match run_diff_mutation(&repo, base.as_deref(), &cmd, max_mutants) {
        Ok(rep) => {
            if as_json {
                print!("{}", format_mutate_json(&rep));
            } else {
                print!("{}", format_mutate_text(&rep));
            }
            if rep.survived > 0 {
                1
            } else {
                0
            }
        }
        Err(e) => {
            eprintln!("error: {}", e);
            2
        }
    }
}

fn cmd_hook(args: &[String]) -> i32 {
    if args.is_empty() {
        eprintln!("usage: uncheat hook <stop|pre-tool> [--repo DIR]");
        return 2;
    }
    let sub = args[0].as_str();
    let mut repo = ".".to_string();
    let mut i = 1;
    while i < args.len() {
        if (args[i] == "--repo" || args[i] == "-C") && i + 1 < args.len() {
            repo = args[i + 1].clone();
            i += 2;
        } else {
            i += 1;
        }
    }
    match sub {
        "stop" => {
            let v = run_stop_hook(&repo);
            if v.blocked {
                eprintln!("{}", v.message);
            } else {
                println!("{}", v.message);
            }
            v.exit_code
        }
        "pre-tool" => {
            let mut input = String::new();
            let _ = io::stdin().read_to_string(&mut input);
            let v = check_pre_tool_command(&input);
            if v.blocked {
                eprintln!("{}", v.message);
            } else {
                println!("{}", v.message);
            }
            v.exit_code
        }
        other => {
            eprintln!("unknown hook mode: {} (use stop|pre-tool)", other);
            2
        }
    }
}

fn cmd_html(args: &[String]) -> i32 {
    let mut repo = ".".to_string();
    let mut staged = false;
    let mut range: Option<String> = None;
    let mut patch: Option<String> = None;
    let mut out_path = "uncheat-report.html".to_string();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--repo" | "-C" if i + 1 < args.len() => {
                repo = args[i + 1].clone();
                i += 2;
            }
            "--staged" => {
                staged = true;
                i += 1;
            }
            "--patch" if i + 1 < args.len() => {
                patch = Some(args[i + 1].clone());
                i += 2;
            }
            "-o" | "--out" if i + 1 < args.len() => {
                out_path = args[i + 1].clone();
                i += 2;
            }
            other if range.is_none() => {
                range = Some(other.to_string());
                i += 1;
            }
            _ => i += 1,
        }
    }
    let (raw, repo_opt) = match load_patch_or_git(&repo, staged, range.as_deref(), patch.as_deref())
    {
        Ok(v) => v,
        Err(e) => {
            eprintln!("error: {}", e);
            return 2;
        }
    };
    let rep = audit_unified_diff(&raw, repo_opt.as_deref());
    let html = render_audit_html(&rep);
    if let Err(e) = fs::write(&out_path, &html) {
        eprintln!("write {}: {}", out_path, e);
        return 1;
    }
    println!(
        "Wrote offline integrity scorecard to {} ({} bytes).",
        out_path,
        html.len()
    );
    0
}
