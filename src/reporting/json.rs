//! JSON 渲染。
//!
//! 契约来源：`specs/FINDING_SCHEMA.md`。
//!
//! 输出要求（CLI_SPEC §5.2）：
//! - stdout 只放一个合法 JSON 文档；
//! - 不含耗时、时间戳、绝对路径，保证相同输入产生字节级一致的结果；
//! - 失败与发现项严格分离。

use crate::findings::Report;

/// 把报告渲染为 JSON 字符串（2 空格缩进，末尾一个换行）。
///
/// 渲染是纯函数：同一份 [`Report`] 多次渲染结果完全一致。
pub fn render(report: &Report) -> Result<String, serde_json::Error> {
    let mut output = serde_json::to_string_pretty(report)?;
    output.push('\n');
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::findings::{
        Category, Confidence, Finding, Report, ScanMode, ScanSummary, Severity, SkipReason,
        SkippedCount,
    };
    use serde_json::Value;

    fn finding(rule_id: &str, severity: Severity, line: u64) -> Finding {
        Finding {
            rule_id: rule_id.to_string(),
            category: Category::Secrets,
            title: "credential-like value in config".to_string(),
            severity,
            confidence: Confidence::Medium,
            message: "在配置中发现形似凭证的值。".to_string(),
            file_path: "configs/agent.json".to_string(),
            recommendation: "改为从环境变量读取并轮换。".to_string(),
            line: Some(line),
            column: None,
            evidence_redacted: Some("env.API_KEY = sk-1…9f3a (len=32)".to_string()),
            parser: Some("json".to_string()),
            references: vec!["https://example.com/docs".to_string()],
            metadata: None,
            evidence_fingerprint: None,
        }
    }

    fn empty_report() -> Report {
        Report::new(
            "0.1.0",
            "rules/test",
            ScanSummary::empty(ScanMode::Directory, "demo-project"),
            Vec::new(),
            Vec::new(),
        )
    }

    #[test]
    fn renders_valid_empty_report() {
        let text = render(&empty_report()).expect("render should succeed");
        let value: Value = serde_json::from_str(&text).expect("must be valid json");

        assert_eq!(value["schema_version"], "agentguard.report/v1");
        assert_eq!(value["tool"]["name"], "agentguard");
        assert_eq!(value["tool"]["version"], "0.1.0");
        assert_eq!(value["rule_set_version"], "rules/test");
        assert_eq!(value["scan"]["mode"], "directory");
        assert_eq!(value["scan"]["root_display"], "demo-project");
        assert_eq!(value["scan"]["scanned_files"], 0);
        assert_eq!(value["scan"]["parse_errors"], 0);
        assert_eq!(value["scan"]["findings_total"], 0);
        assert_eq!(value["scan"]["incomplete"], false);
        assert_eq!(value["scan"]["incomplete_reasons"], serde_json::json!([]));
        assert_eq!(value["scan"]["skipped"], serde_json::json!([]));
        assert!(value["findings"].as_array().unwrap().is_empty());
        assert!(value["errors"].as_array().unwrap().is_empty());

        for key in ["critical", "high", "medium", "low", "info"] {
            assert_eq!(value["scan"]["severity_counts"][key], 0);
        }
    }

    #[test]
    fn renders_findings_with_contract_fields() {
        let report = Report::new(
            "0.1.0",
            "rules/test",
            ScanSummary::empty(ScanMode::Directory, "demo-project"),
            vec![finding("AG001", Severity::High, 7)],
            Vec::new(),
        );
        let value: Value = serde_json::from_str(&render(&report).unwrap()).unwrap();
        let item = &value["findings"][0];

        assert_eq!(item["rule_id"], "AG001");
        assert_eq!(item["category"], "secrets");
        assert_eq!(item["severity"], "high");
        assert_eq!(item["confidence"], "medium");
        assert_eq!(item["file_path"], "configs/agent.json");
        assert_eq!(item["line"], 7);
        assert!(item.get("id").is_none());
        assert!(item.get("duration_ms").is_none());
        assert_eq!(value["scan"]["findings_total"], 1);
        assert_eq!(value["scan"]["severity_counts"]["high"], 1);
    }

    #[test]
    fn render_is_deterministic() {
        let report = Report::new(
            "0.1.0",
            "rules/test",
            ScanSummary::empty(ScanMode::File, "agent.json"),
            vec![
                finding("AG002", Severity::Low, 2),
                finding("AG001", Severity::High, 1),
            ],
            Vec::new(),
        );
        let first = render(&report).unwrap();
        let second = render(&report).unwrap();
        assert_eq!(first, second);
        assert!(first.ends_with('\n'));

        // 发现项按契约排序：high 在 low 之前。
        let value: Value = serde_json::from_str(&first).unwrap();
        assert_eq!(value["findings"][0]["severity"], "high");
        assert_eq!(value["findings"][1]["severity"], "low");
    }

    #[test]
    fn skipped_counts_are_sorted_by_reason_in_json() {
        // 与 FINDING_SCHEMA §2 一致：`skipped` 按 `reason` 升序（as_str 字符串序）。
        let mut summary = ScanSummary::empty(ScanMode::Directory, "demo");
        summary.skipped = vec![
            SkippedCount {
                reason: SkipReason::Utf16Unsupported,
                count: 1,
            },
            SkippedCount {
                reason: SkipReason::TooLarge,
                count: 1,
            },
            SkippedCount {
                reason: SkipReason::ReparsePoint,
                count: 1,
            },
            SkippedCount {
                reason: SkipReason::PermissionDenied,
                count: 1,
            },
            SkippedCount {
                reason: SkipReason::MaxFiles,
                count: 1,
            },
            SkippedCount {
                reason: SkipReason::IoError,
                count: 1,
            },
            SkippedCount {
                reason: SkipReason::InvalidUtf8,
                count: 1,
            },
            SkippedCount {
                reason: SkipReason::Excluded,
                count: 1,
            },
            SkippedCount {
                reason: SkipReason::CloudPlaceholder,
                count: 1,
            },
            SkippedCount {
                reason: SkipReason::Binary,
                count: 3,
            },
            SkippedCount {
                reason: SkipReason::UnsupportedExt,
                count: 1,
            },
            SkippedCount {
                reason: SkipReason::TooDeep,
                count: 1,
            },
        ];
        let report = Report::new("0.1.0", "rules/test", summary, Vec::new(), Vec::new());
        let value: Value = serde_json::from_str(&render(&report).unwrap()).unwrap();
        let reasons: Vec<&str> = value["scan"]["skipped"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| item["reason"].as_str().unwrap())
            .collect();
        assert_eq!(
            reasons,
            vec![
                "binary",
                "cloud_placeholder",
                "excluded",
                "invalid_utf8",
                "io_error",
                "max_files",
                "permission_denied",
                "reparse_point",
                "too_deep",
                "too_large",
                "unsupported_ext",
                "utf16_unsupported",
            ]
        );
        assert_eq!(value["scan"]["skipped"][0]["count"], 3);
    }
}
