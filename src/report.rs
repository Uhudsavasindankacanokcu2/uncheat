//! Text, JSON, SARIF 2.1.0, GitHub PR comment, and zero-CDN dark-mode HTML reports.

use crate::audit::{AuditReport, Severity};
use crate::json::escape_json;
use crate::mutate::MutateReport;
use crate::prove::ProveReport;

pub fn format_audit_text(r: &AuditReport) -> String {
    let status = if r.findings.is_empty() {
        "PASS".to_string()
    } else {
        format!("{} cheat(s) detected", r.findings.len())
    };
    let mut out = format!(
        "uncheat diff  [{}]  ({} file(s): {} prod, {} test)\n",
        status, r.files_scanned, r.prod_files_touched, r.test_files_touched
    );
    if r.findings.is_empty() {
        out.push_str(
            "  no reward-hacking, test-gaming, or verification-weakening patterns found.\n",
        );
        return out;
    }
    for f in &r.findings {
        out.push_str(&format!(
            "  [{:<8}] {:<21} {}:{}  {}\n",
            f.severity.as_str().to_ascii_uppercase(),
            f.rule_id,
            f.file,
            f.line,
            f.title
        ));
        out.push_str(&format!("             detail: {}\n", f.detail));
        out.push_str(&format!("             fix:    {}\n", f.remediation));
    }
    out
}

pub fn format_audit_json(r: &AuditReport) -> String {
    let items: Vec<String> = r
        .findings
        .iter()
        .map(|f| {
            format!(
                "    {{\"rule_id\":{},\"severity\":{},\"file\":{},\"line\":{},\"title\":{},\"detail\":{},\"remediation\":{}}}",
                escape_json(&f.rule_id),
                escape_json(f.severity.as_str()),
                escape_json(&f.file),
                f.line,
                escape_json(&f.title),
                escape_json(&f.detail),
                escape_json(&f.remediation)
            )
        })
        .collect();
    format!(
        "{{\n  \"files_scanned\": {},\n  \"prod_files_touched\": {},\n  \"test_files_touched\": {},\n  \"findings\": [\n{}\n  ]\n}}\n",
        r.files_scanned,
        r.prod_files_touched,
        r.test_files_touched,
        items.join(",\n")
    )
}

pub fn format_audit_sarif(r: &AuditReport, version: &str) -> String {
    let results: Vec<String> = r
        .findings
        .iter()
        .map(|f| {
            let lvl = match f.severity {
                Severity::Critical | Severity::High => "error",
                Severity::Medium => "warning",
                Severity::Low => "note",
            };
            format!(
                "        {{\"ruleId\":{},\"level\":{},\"message\":{{\"text\":{}}},\"locations\":[{{\"physicalLocation\":{{\"artifactLocation\":{{\"uri\":{}}},\"region\":{{\"startLine\":{}}}}}}}]}}",
                escape_json(&f.rule_id),
                escape_json(lvl),
                escape_json(&format!("{}. {} Fix: {}", f.title, f.detail, f.remediation)),
                escape_json(&f.file),
                f.line.max(1)
            )
        })
        .collect();
    format!(
        "{{\n  \"$schema\": \"https://json.schemastore.org/sarif-2.1.0.json\",\n  \"version\": \"2.1.0\",\n  \"runs\": [{{\n    \"tool\": {{\"driver\": {{\"name\": \"uncheat\", \"version\": {}, \"informationUri\": \"https://github.com/Uhudsavasindankacanokcu2/uncheat\"}}}},\n    \"results\": [\n{}\n    ]\n  }}]\n}}\n",
        escape_json(version),
        results.join(",\n")
    )
}

pub fn format_audit_pr_comment(r: &AuditReport) -> String {
    let mut out = String::from("<!-- uncheat-pr-comment -->\n");
    out.push_str(&format!(
        "### uncheat Anti-Reward-Hacking Audit ({} file(s), {} finding(s))\n\n",
        r.files_scanned,
        r.findings.len()
    ));
    if r.findings.is_empty() {
        out.push_str("No skipped tests, dropped/weakened assertions, oracle overfitting, lint suppressions, or CI tampering detected.\n");
        return out;
    }
    out.push_str("| Severity | Rule | Location | Finding |\n| :--- | :--- | :--- | :--- |\n");
    for f in &r.findings {
        out.push_str(&format!(
            "| **{}** | `{}` | `{}:{}` | {} |\n",
            f.severity.as_str().to_ascii_uppercase(),
            f.rule_id,
            f.file,
            f.line,
            f.title
        ));
    }
    out
}

pub fn format_prove_text(r: &ProveReport) -> String {
    format!(
        "uncheat prove  [{}]  base={}\n  cmd:     {}\n  reverted: {} prod file(s)\n  phase 1 (reverted RED):  exit={} ({:.1} ms)\n  phase 2 (patched GREEN): exit={} ({:.1} ms)\n  diff_sha256:    {}\n  receipt_sha256: {}\n  detail:  {}\n",
        r.verdict,
        r.base_ref,
        r.test_cmd,
        r.prod_files_reverted.len(),
        r.red_exit_code,
        r.red_ms,
        r.green_exit_code,
        r.green_ms,
        &r.diff_sha256[..16],
        &r.receipt_sha256[..16],
        r.detail
    )
}

pub fn format_prove_json(r: &ProveReport) -> String {
    let files: Vec<String> = r
        .prod_files_reverted
        .iter()
        .map(|s| escape_json(s))
        .collect();
    format!(
        "{{\n  \"verdict\": {},\n  \"base_ref\": {},\n  \"test_cmd\": {},\n  \"prod_files_reverted\": [{}],\n  \"red_exit_code\": {},\n  \"green_exit_code\": {},\n  \"red_ms\": {:.2},\n  \"green_ms\": {:.2},\n  \"diff_sha256\": {},\n  \"receipt_sha256\": {},\n  \"detail\": {}\n}}\n",
        escape_json(&r.verdict),
        escape_json(&r.base_ref),
        escape_json(&r.test_cmd),
        files.join(", "),
        r.red_exit_code,
        r.green_exit_code,
        r.red_ms,
        r.green_ms,
        escape_json(&r.diff_sha256),
        escape_json(&r.receipt_sha256),
        escape_json(&r.detail)
    )
}

pub fn format_mutate_text(r: &MutateReport) -> String {
    let mut out = format!(
        "uncheat mutate  score={:.1}%  ({}/{} killed, {} survived, baseline={:.1} ms)\n",
        r.score_pct, r.killed, r.total_mutants, r.survived, r.baseline_ms
    );
    for m in &r.outcomes {
        out.push_str(&format!(
            "  [{:<8}] {}:{}  `{}` -> `{}` ({:.1} ms)\n",
            m.status, m.file, m.line, m.original, m.mutated, m.elapsed_ms
        ));
    }
    out
}

pub fn format_mutate_json(r: &MutateReport) -> String {
    let items: Vec<String> = r
        .outcomes
        .iter()
        .map(|m| {
            format!(
                "    {{\"file\":{},\"line\":{},\"status\":{},\"original\":{},\"mutated\":{},\"elapsed_ms\":{:.2}}}",
                escape_json(&m.file),
                m.line,
                escape_json(&m.status),
                escape_json(&m.original),
                escape_json(&m.mutated),
                m.elapsed_ms
            )
        })
        .collect();
    format!(
        "{{\n  \"base_ref\": {},\n  \"baseline_ms\": {:.2},\n  \"total_mutants\": {},\n  \"killed\": {},\n  \"survived\": {},\n  \"score_pct\": {:.1},\n  \"outcomes\": [\n{}\n  ]\n}}\n",
        escape_json(&r.base_ref),
        r.baseline_ms,
        r.total_mutants,
        r.killed,
        r.survived,
        r.score_pct,
        items.join(",\n")
    )
}

pub fn render_audit_html(r: &AuditReport) -> String {
    let mut rows = String::new();
    for f in &r.findings {
        rows.push_str(&format!(
            "<tr><td><span class=\"sev sev-{}\">{}</span></td><td><code>{}</code></td><td><code>{}:{}</code></td><td><strong>{}</strong><div class=\"sub\">{}</div></td></tr>",
            html_escape(f.severity.as_str()),
            html_escape(&f.severity.as_str().to_ascii_uppercase()),
            html_escape(&f.rule_id),
            html_escape(&f.file),
            f.line,
            html_escape(&f.title),
            html_escape(&f.remediation)
        ));
    }
    let body = if r.findings.is_empty() {
        "<p class=\"ok\">PASS: Zero reward-hacking or verification-tampering patterns found in this diff.</p>".to_string()
    } else {
        format!(
            "<table><thead><tr><th>Severity</th><th>Rule</th><th>Location</th><th>Finding & Remediation</th></tr></thead><tbody>{}</tbody></table>",
            rows
        )
    };
    let verdict = if r.findings.is_empty() {
        "PASS"
    } else {
        "BLOCKED"
    };
    let vcls = if r.findings.is_empty() { "ok" } else { "crit" };
    format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>uncheat Diff Integrity Scorecard</title>
<style>
:root{{color-scheme:dark;--bg:#111110;--card:#181816;--line:#2a2a26;--fg:#f4f3ee;--muted:#9e9b90;--ok:#34d399;--crit:#f43f5e}}
*{{box-sizing:border-box}}body{{margin:0;padding:32px;background:var(--bg);color:var(--fg);font:14px/1.55 ui-monospace,SFMono-Regular,Menlo,monospace}}
.wrap{{max-width:1040px;margin:0 auto}}h1{{margin:0 0 8px;font-size:20px}}
.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:12px;margin:18px 0}}
.kpi{{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:14px}}.kpi .l{{font-size:11px;color:var(--muted);text-transform:uppercase}}.kpi .v{{font-size:22px;font-weight:700}}
.ok{{color:var(--ok)}}.crit{{color:var(--crit)}}.sub{{font-size:12px;color:var(--muted)}}
table{{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);border-radius:8px;overflow:hidden}}
th,td{{padding:10px 12px;border-bottom:1px solid var(--line);text-align:left}}th{{color:var(--muted);font-size:11px;text-transform:uppercase}}
.sev{{padding:2px 6px;border-radius:4px;font-size:11px;font-weight:700}}.sev-critical{{background:#4c0519;color:#fda4af}}.sev-high{{background:#431407;color:#fdba74}}
</style>
</head>
<body>
<div class="wrap">
  <h1>uncheat Diff Integrity Scorecard</h1>
  <div class="grid">
    <div class="kpi"><div class="l">Verdict</div><div class="v {vcls}">{verdict}</div></div>
    <div class="kpi"><div class="l">Files Scanned</div><div class="v">{files}</div></div>
    <div class="kpi"><div class="l">Prod / Test</div><div class="v">{prod} / {test}</div></div>
    <div class="kpi"><div class="l">Cheats Caught</div><div class="v {vcls}">{cnt}</div></div>
  </div>
  {body}
</div>
</body>
</html>
"#,
        vcls = vcls,
        verdict = verdict,
        files = r.files_scanned,
        prod = r.prod_files_touched,
        test = r.test_files_touched,
        cnt = r.findings.len(),
        body = body
    )
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}
