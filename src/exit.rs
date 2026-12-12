//! 退出码定义与优先级组合。
//!
//! 契约来源：`specs/CLI_SPEC.md` §4。
//!
//! ```text
//! 0  扫描完成，且没有达到 --fail-on 阈值的发现项
//! 1  扫描完成，且存在达到或超过 --fail-on 阈值的发现项
//! 2  用法或配置错误
//! 3  扫描未能安全完成
//! ```
//!
//! 多条件同时成立时按 **2 > 3 > 1 > 0** 的优先级取最高者。

use crate::findings::{Finding, Severity};

/// 进程退出码。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExitCode {
    /// 扫描完成，未达到失败阈值。
    Success = 0,
    /// 扫描完成，存在达到失败阈值的发现项。
    Findings = 1,
    /// 用法或配置错误。
    Usage = 2,
    /// 扫描未能安全完成。
    ScanError = 3,
}

impl ExitCode {
    /// 转为进程退出码数值。
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// 优先级权重：数值越大优先级越高（对应 2 > 3 > 1 > 0）。
    const fn priority(self) -> u8 {
        match self {
            Self::Success => 0,
            Self::Findings => 1,
            Self::ScanError => 2,
            Self::Usage => 3,
        }
    }
}

/// 按优先级合并两个退出码。
///
/// 优先级：`Usage` > `ScanError` > `Findings` > `Success`。
pub const fn combine(left: ExitCode, right: ExitCode) -> ExitCode {
    if left.priority() >= right.priority() {
        left
    } else {
        right
    }
}

/// 根据发现项与扫描状态计算退出码。
///
/// - `threshold` 为 `None`（对应 `--fail-on never`）时永不返回 [`ExitCode::Findings`]；
/// - `incomplete` 为真时返回 [`ExitCode::ScanError`]，且优先于 `Findings`。
pub fn resolve(findings: &[Finding], threshold: Option<Severity>, incomplete: bool) -> ExitCode {
    let findings_code = if findings.iter().any(|f| f.severity.meets(threshold)) {
        ExitCode::Findings
    } else {
        ExitCode::Success
    };
    let scan_code = if incomplete {
        ExitCode::ScanError
    } else {
        ExitCode::Success
    };
    combine(findings_code, scan_code)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::findings::{Category, Confidence, Finding};

    fn finding(rule_id: &str, severity: Severity) -> Finding {
        Finding {
            rule_id: rule_id.to_string(),
            category: Category::Secrets,
            title: "t".to_string(),
            severity,
            confidence: Confidence::Medium,
            message: "m".to_string(),
            file_path: "a.json".to_string(),
            recommendation: "r".to_string(),
            line: None,
            column: None,
            evidence_redacted: None,
            parser: None,
            references: Vec::new(),
            metadata: None,
            evidence_fingerprint: None,
        }
    }

    #[test]
    fn combine_respects_priority() {
        assert_eq!(
            combine(ExitCode::Usage, ExitCode::ScanError),
            ExitCode::Usage
        );
        assert_eq!(
            combine(ExitCode::ScanError, ExitCode::Usage),
            ExitCode::Usage
        );
        assert_eq!(
            combine(ExitCode::Findings, ExitCode::ScanError),
            ExitCode::ScanError
        );
        assert_eq!(
            combine(ExitCode::Success, ExitCode::Findings),
            ExitCode::Findings
        );
    }

    #[test]
    fn resolve_threshold_matrix() {
        // (发现项等级, 阈值, 期望)
        let cases = [
            (Severity::Critical, Some(Severity::High), true),
            (Severity::High, Some(Severity::High), true),
            (Severity::Medium, Some(Severity::High), false),
            (Severity::Low, Some(Severity::Medium), false),
            (Severity::Info, Some(Severity::Info), true),
            (Severity::Info, None, false),
        ];
        for (severity, threshold, expect_fail) in cases {
            let items = vec![finding("AG001", severity)];
            let code = resolve(&items, threshold, false);
            let expected = if expect_fail {
                ExitCode::Findings
            } else {
                ExitCode::Success
            };
            assert_eq!(
                code, expected,
                "severity={severity:?} threshold={threshold:?}"
            );
        }
    }

    #[test]
    fn resolve_incomplete_overrides_findings() {
        let items = vec![finding("AG001", Severity::Critical)];
        assert_eq!(
            resolve(&items, Some(Severity::High), true),
            ExitCode::ScanError
        );
        assert_eq!(resolve(&[], None, true), ExitCode::ScanError);
        assert_eq!(resolve(&[], None, false), ExitCode::Success);
    }
}
