//! Stdio JSON-RPC 2.0 MCP server for uncheat.

use std::io::{self, BufRead, Write};

use crate::audit::audit_unified_diff;
use crate::diff::load_git_diff;
use crate::hook::{check_pre_tool_command, run_stop_hook};
use crate::json::{escape_json, parse_json, JsonVal};
use crate::mutate::run_diff_mutation;
use crate::prove::prove_red_to_green;
use crate::report::{format_audit_text, format_mutate_text, format_prove_text};

pub fn serve_stdio() -> Result<(), String> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = stdout.lock();

    for line in stdin.lock().lines() {
        let raw = line.map_err(|e| format!("stdin read error: {}", e))?;
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(resp) = handle_mcp_request(trimmed) {
            writeln!(out, "{}", resp).map_err(|e| format!("stdout write error: {}", e))?;
            out.flush().map_err(|e| format!("flush error: {}", e))?;
        }
    }
    Ok(())
}

pub fn handle_mcp_request(line: &str) -> Option<String> {
    let req = parse_json(line).ok()?;
    let method = req.get("method").and_then(|v| v.as_str()).unwrap_or("");
    let id_json = match req.get("id") {
        Some(JsonVal::Str(s)) => escape_json(s),
        Some(JsonVal::Num(n)) => format!("{}", *n as i64),
        _ => {
            if method.starts_with("notifications/") {
                return None;
            }
            "null".to_string()
        }
    };

    match method {
        "initialize" => Some(format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{{\"protocolVersion\":\"2024-11-05\",\"capabilities\":{{\"tools\":{{}}}},\"serverInfo\":{{\"name\":\"uncheat\",\"version\":\"{}\"}}}}}}",
            id_json,
            env!("CARGO_PKG_VERSION")
        )),
        "notifications/initialized" => None,
        "tools/list" => Some(format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{{\"tools\":[{{\"name\":\"uncheat_diff\",\"description\":\"Audit a unified patch or live Git diff for AI agent reward hacking (skipped tests, dropped/weakened assertions, hardcoded test oracles, lint suppressions, error swallowing, hollow stubs, CI tampering).\",\"inputSchema\":{{\"type\":\"object\",\"properties\":{{\"repo\":{{\"type\":\"string\"}},\"patch\":{{\"type\":\"string\"}},\"range\":{{\"type\":\"string\"}},\"staged\":{{\"type\":\"boolean\"}}}}}}}},{{\"name\":\"uncheat_prove\",\"description\":\"Atomically revert production edits to base while keeping new tests to prove the test suite fails RED without the fix and passes GREEN with it (catches CHEAT-VACUOUS-TEST).\",\"inputSchema\":{{\"type\":\"object\",\"properties\":{{\"repo\":{{\"type\":\"string\"}},\"base\":{{\"type\":\"string\"}},\"test_cmd\":{{\"type\":\"string\"}}}},\"required\":[\"test_cmd\"]}}}},{{\"name\":\"uncheat_mutate\",\"description\":\"Run sub-second diff-scoped micro-mutation testing strictly on added/modified production lines to measure behavioral test kill rate.\",\"inputSchema\":{{\"type\":\"object\",\"properties\":{{\"repo\":{{\"type\":\"string\"}},\"base\":{{\"type\":\"string\"}},\"test_cmd\":{{\"type\":\"string\"}},\"max_mutants\":{{\"type\":\"integer\"}}}},\"required\":[\"test_cmd\"]}}}},{{\"name\":\"uncheat_hook_check\",\"description\":\"Evaluate Stop-hook diff integrity or check a shell command against PreToolUse bypass rules (--no-verify, test deletion).\",\"inputSchema\":{{\"type\":\"object\",\"properties\":{{\"repo\":{{\"type\":\"string\"}},\"command\":{{\"type\":\"string\"}}}}}}}}]}}}}",
            id_json
        )),
        "tools/call" => {
            let params = req.get("params");
            let tool = params
                .and_then(|p| p.get("name"))
                .and_then(|n| n.as_str())
                .unwrap_or("");
            let args = params.and_then(|p| p.get("arguments"));
            match dispatch_tool(tool, args) {
                Ok(text) => Some(format!(
                    "{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{{\"content\":[{{\"type\":\"text\",\"text\":{}}}]}}}}",
                    id_json,
                    escape_json(&text)
                )),
                Err(err) => Some(format!(
                    "{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{{\"isError\":true,\"content\":[{{\"type\":\"text\",\"text\":{}}}]}}}}",
                    id_json,
                    escape_json(&err)
                )),
            }
        }
        _ => Some(format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":{},\"error\":{{\"code\":-32601,\"message\":\"method not found\"}}}}",
            id_json
        )),
    }
}

fn dispatch_tool(name: &str, args: Option<&JsonVal>) -> Result<String, String> {
    let repo = args
        .and_then(|a| a.get("repo"))
        .and_then(|v| v.as_str())
        .unwrap_or(".");
    match name {
        "uncheat_diff" => {
            if let Some(patch) = args.and_then(|a| a.get("patch")).and_then(|v| v.as_str()) {
                let rep = audit_unified_diff(patch, None);
                return Ok(format_audit_text(&rep));
            }
            let staged = args
                .and_then(|a| a.get("staged"))
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let range = args.and_then(|a| a.get("range")).and_then(|v| v.as_str());
            let raw = load_git_diff(repo, staged, range)?;
            let rep = audit_unified_diff(&raw, Some(repo));
            Ok(format_audit_text(&rep))
        }
        "uncheat_prove" => {
            let cmd = args
                .and_then(|a| a.get("test_cmd"))
                .and_then(|v| v.as_str())
                .ok_or_else(|| "uncheat_prove requires 'test_cmd'".to_string())?;
            let base = args.and_then(|a| a.get("base")).and_then(|v| v.as_str());
            let rep = prove_red_to_green(repo, base, cmd)?;
            Ok(format_prove_text(&rep))
        }
        "uncheat_mutate" => {
            let cmd = args
                .and_then(|a| a.get("test_cmd"))
                .and_then(|v| v.as_str())
                .ok_or_else(|| "uncheat_mutate requires 'test_cmd'".to_string())?;
            let base = args.and_then(|a| a.get("base")).and_then(|v| v.as_str());
            let max_m = args
                .and_then(|a| a.get("max_mutants"))
                .and_then(|v| v.as_i64())
                .unwrap_or(20)
                .clamp(1, 200) as usize;
            let rep = run_diff_mutation(repo, base, cmd, max_m)?;
            Ok(format_mutate_text(&rep))
        }
        "uncheat_hook_check" => {
            if let Some(cmd) = args.and_then(|a| a.get("command")).and_then(|v| v.as_str()) {
                let v = check_pre_tool_command(cmd);
                return Ok(format!("exit={} {}", v.exit_code, v.message));
            }
            let v = run_stop_hook(repo);
            Ok(format!("exit={} {}", v.exit_code, v.message))
        }
        other => Err(format!("unknown tool '{}'", other)),
    }
}
