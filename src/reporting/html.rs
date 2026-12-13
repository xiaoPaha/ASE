//! HTML 报告渲染（CLI_SPEC §5.4）。
//!
//! - 输出确定性：不含时间戳/耗时/随机值；
//! - 不包含绝对路径（使用报告中的相对路径/显示名）；
//! - 所有动态内容做 HTML 转义与终端控制字符处理；
//! - 不输出凭证原文。

use crate::findings::Report;

/// 渲染完整 HTML 文档。
pub fn render(report: &Report) -> String {
    let mut out = String::new();
    out.push_str("<!DOCTYPE html>\n<html lang=\"zh-CN\">\n<head>\n<meta charset=\"utf-8\">\n");
    out.push_str(
        "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">\n",
    );
    out.push_str("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n");
    out.push_str("<title>AgentGuard 扫描报告</title>\n<style>\n");
    out.push_str("body{font-family:system-ui,-apple-system,'Segoe UI',sans-serif;margin:2rem;color:#1f2328;background:#fff}\n");
    out.push_str("h1{font-size:1.5rem;margin:0 0 .5rem}h2{font-size:1.15rem;margin:1.5rem 0 .5rem;border-bottom:1px solid #d0d7de;padding-bottom:.25rem}\n");
    out.push_str("table{border-collapse:collapse;width:100%;margin:.5rem 0 1rem}th,td{border:1px solid #d0d7de;padding:.45rem .6rem;text-align:left;vertical-align:top}\n");
    out.push_str("th{background:#f6f8fa}.muted{color:#57606a}.sev-critical{color:#a40e26;font-weight:600}.sev-high{color:#bc4c00;font-weight:600}\n");
    out.push_str(".sev-medium{color:#9a6700}.sev-low,.sev-info{color:#57606a}.badge{display:inline-block;border:1px solid #d0d7de;border-radius:999px;padding:0 .5rem;font-size:.8rem}\n");
    out.push_str("code{font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:.9em;word-break:break-all}\n");
    out.push_str("</style>\n</head>\n<body>\n");

    out.push_str("<h1>AgentGuard 扫描报告</h1>\n");
    out.push_str(&format!(
        "<p class=\"muted\">工具版本 {} · 规则集 {} · 模式 {}</p>\n",
        escape(&report.tool.version),
        escape(&report.rule_set_version),
        escape(report.scan.mode.as_str())
    ));
    out.push_str(&format!(
        "<p>授权根：<code>{}</code></p>\n",
        escape(&report.scan.root_display)
    ));

    out.push_str("<h2>扫描摘要</h2>\n<table>\n");
    out.push_str(&format!(
        "<tr><th>读取文件</th><td>{}</td></tr>\n<tr><th>解析错误</th><td>{}</td></tr>\n",
        report.scan.scanned_files, report.scan.parse_errors
    ));
    out.push_str(&format!(
        "<tr><th>发现项</th><td>{}</td></tr>\n",
        report.findings.len()
    ));
    out.push_str(&format!(
        "<tr><th>扫描不完整</th><td>{}</td></tr>\n",
        if report.scan.incomplete { "是" } else { "否" }
    ));
    out.push_str("</table>\n");

    out.push_str("<h2>跳过统计</h2>\n");
    if report.scan.skipped.is_empty() {
        out.push_str("<p class=\"muted\">无</p>\n");
    } else {
        out.push_str("<table>\n<tr><th>原因</th><th>数量</th></tr>\n");
        for item in &report.scan.skipped {
            out.push_str(&format!(
                "<tr><td>{}</td><td>{}</td></tr>\n",
                escape(item.reason.as_str()),
                item.count
            ));
        }
        out.push_str("</table>\n");
    }

    out.push_str("<h2>发现项</h2>\n");
    if report.findings.is_empty() {
        out.push_str("<p class=\"muted\">未发现匹配规则的内容。这不等于“安全”。</p>\n");
    } else {
        out.push_str("<table>\n<tr><th>规则</th><th>严重度</th><th>置信度</th><th>文件</th><th>证据</th><th>说明 / 建议</th></tr>\n");
        for finding in &report.findings {
            out.push_str(&format!(
                "<tr><td><code>{}</code><br><span class=\"muted\">{}</span></td><td class=\"sev-{}\">{}</td><td>{}</td><td><code>{}{}</code></td><td><code>{}</code></td><td>{}<br><span class=\"muted\">{}</span></td></tr>\n",
                escape(&finding.rule_id),
                escape(&finding.title),
                escape(finding.severity.as_str()),
                escape(finding.severity.as_str()),
                escape(finding.confidence.as_str()),
                escape(&finding.file_path),
                finding
                    .line
                    .map(|line| format!(":{line}"))
                    .unwrap_or_default(),
                escape(finding.evidence_redacted.as_deref().unwrap_or("")),
                escape(&finding.message),
                escape(&finding.recommendation)
            ));
        }
        out.push_str("</table>\n");
    }

    let counts = &report.scan.severity_counts;
    out.push_str("<h2>严重度分布</h2>\n<table>\n<tr><th>critical</th><th>high</th><th>medium</th><th>low</th><th>info</th></tr>\n");
    out.push_str(&format!(
        "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>\n</table>\n",
        counts.critical, counts.high, counts.medium, counts.low, counts.info
    ));

    if !report.errors.is_empty() {
        out.push_str(
            "<h2>扫描错误</h2>\n<table>\n<tr><th>类别</th><th>文件</th><th>说明</th></tr>\n",
        );
        for error in &report.errors {
            out.push_str(&format!(
                "<tr><td>{}</td><td><code>{}</code></td><td>{}</td></tr>\n",
                escape(error.kind.as_str()),
                escape(&error.path),
                escape(&error.message)
            ));
        }
        out.push_str("</table>\n");
    }

    if report.scan.incomplete {
        out.push_str("<h2>扫描不完整</h2>\n<ul>\n");
        for reason in &report.scan.incomplete_reasons {
            out.push_str(&format!("<li>{}</li>\n", escape(reason.as_str())));
        }
        out.push_str("</ul>\n");
    }

    out.push_str("<hr>\n<p class=\"muted\">本报告由 AgentGuard 生成。规则基于形态匹配，可能存在误报/漏报，不构成安全保证。</p>\n");
    out.push_str("</body>\n</html>\n");
    out
}

/// HTML 转义 + 控制字符处理。
fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            '\n' => out.push_str("<br>"),
            '\t' => out.push_str("    "),
            ch if ch.is_control() => out.push_str(&format!("&#x{:X};", ch as u32)),
            ch => out.push(ch),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::findings::{Category, Confidence, Finding, Report, ScanMode, ScanSummary, Severity};

    fn sample_report() -> Report {
        let summary = ScanSummary::empty(ScanMode::Directory, "demo");
        let finding = Finding {
            rule_id: "AG001".to_string(),
            category: Category::Secrets,
            title: "API key".to_string(),
            severity: Severity::High,
            confidence: Confidence::Medium,
            message: "<script>alert(1)</script>".to_string(),
            file_path: "a<b>.json".to_string(),
            recommendation: "move & rotate".to_string(),
            line: Some(3),
            column: None,
            evidence_redacted: Some("value=AKIA…0000".to_string()),
            parser: Some("json".to_string()),
            references: Vec::new(),
            metadata: None,
            evidence_fingerprint: None,
        };
        Report::new("0.1.0", "rules/test", summary, vec![finding], Vec::new())
    }

    #[test]
    fn escapes_html_and_never_emits_script_tags() {
        let html = render(&sample_report());
        assert!(html.contains("&lt;script&gt;"));
        assert!(!html.contains("<script>"));
        assert!(html.contains("a&lt;b&gt;.json"));
        assert!(!html.contains("absolute"));
    }

    #[test]
    fn render_is_deterministic_without_timestamps() {
        let report = sample_report();
        assert_eq!(render(&report), render(&report));
        let html = render(&report);
        assert!(!html.contains("generated_at"));
        assert!(!html.contains("duration_ms"));
    }
}
