//! 终端文本渲染（CLI_SPEC §5.1 的 10 项）。
//!
//! 所有来自扫描结果的动态内容都经 `escape_terminal` 处理；不输出绝对路径。

use crate::findings::{Report, Severity};
use crate::safety::escape_terminal;
use std::time::Duration;

/// 渲染终端文本报告。
pub fn render(report: &Report, excludes: &[String], elapsed: Duration) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "agentguard {}（规则集 {}）\n",
        report.tool.version, report.rule_set_version
    ));
    out.push_str(&format!("扫描模式：{}\n", report.scan.mode.as_str()));
    out.push_str(&format!(
        "授权根：{}\n",
        escape_terminal(&report.scan.root_display)
    ));
    out.push_str("生效的排除规则：\n");
    if excludes.is_empty() {
        out.push_str("  （无）\n");
    } else {
        for pattern in excludes {
            out.push_str(&format!("  {}\n", escape_terminal(pattern)));
        }
    }
    out.push_str(&format!(
        "文件：读取 {}，解析错误 {}，跳过 {}\n",
        report.scan.scanned_files,
        report.scan.parse_errors,
        report
            .scan
            .skipped
            .iter()
            .map(|item| format!("{}={}", item.reason.as_str(), item.count))
            .collect::<Vec<_>>()
            .join(" ")
    ));

    out.push('\n');
    if report.findings.is_empty() {
        out.push_str("发现项：无\n");
    } else {
        out.push_str(&format!("发现项（共 {}）：\n", report.findings.len()));
        for finding in &report.findings {
            let line = finding
                .line
                .map(|line| format!(":{line}"))
                .unwrap_or_default();
            out.push_str(&format!(
                "- [{}] {} {}（置信度 {}）{}{}\n",
                finding.severity.as_str(),
                finding.rule_id,
                finding.title,
                finding.confidence.as_str(),
                escape_terminal(&finding.file_path),
                line
            ));
            out.push_str(&format!("  {}\n", escape_terminal(&finding.message)));
            if let Some(evidence) = &finding.evidence_redacted {
                out.push_str(&format!("  证据：{}\n", escape_terminal(evidence)));
            }
            out.push_str(&format!(
                "  建议：{}\n",
                escape_terminal(&finding.recommendation)
            ));
        }
    }

    let counts = &report.scan.severity_counts;
    out.push_str(&format!(
        "\n严重度分布：critical={} high={} medium={} low={} info={}\n",
        counts.critical, counts.high, counts.medium, counts.low, counts.info
    ));
    out.push_str(&format!("规则集版本：{}\n", report.rule_set_version));
    out.push_str(&format!("扫描耗时：{} ms\n", elapsed.as_millis()));

    if !report.errors.is_empty() {
        out.push_str("\n扫描错误（不改变退出码）：\n");
        for error in &report.errors {
            out.push_str(&format!(
                "  - [{}] {}: {}\n",
                error.kind.as_str(),
                escape_terminal(&error.path),
                escape_terminal(&error.message)
            ));
        }
    }

    if report.scan.incomplete {
        out.push_str("\n[!] 扫描不完整：\n");
        if report.scan.incomplete_reasons.is_empty() {
            out.push_str("  - （无具体原因）\n");
        }
        for reason in &report.scan.incomplete_reasons {
            out.push_str(&format!("  - {}\n", reason.as_str()));
        }
    } else if report.errors.is_empty() {
        out.push_str("\n扫描完整：是\n");
    } else {
        out.push_str("\n扫描完成：是（存在错误，见上；不影响退出码）\n");
    }
    out
}

/// 严重度阈值的中文显示（text 模式不直接使用，保留给需要的地方）。
pub fn severity_label(severity: Severity) -> &'static str {
    severity.as_str()
}
