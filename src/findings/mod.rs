//! 发现项与报告数据结构。
//!
//! 契约来源：`specs/FINDING_SCHEMA.md`（版本 `agentguard.report/v1`）。
//! 本模块只负责数据与纯函数（排序、去重、统计），不做任何 IO。

use crate::safety::sha256;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::cmp::Ordering;
use std::collections::HashSet;

/// 报告 schema 版本，只出现在报告顶层一次。
pub const SCHEMA_VERSION: &str = "agentguard.report/v1";

/// 工具标识。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolInfo {
    /// 工具名，固定为 `agentguard`。
    pub name: String,
    /// 与 `Cargo.toml` 一致的版本号。
    pub version: String,
}

impl ToolInfo {
    /// 构造工具标识。
    pub fn new(version: impl Into<String>) -> Self {
        Self {
            name: "agentguard".to_string(),
            version: version.into(),
        }
    }
}

/// 风险等级。序关系：`Critical` 最高，`Info` 最低。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    /// 强证据表明存在严重凭证暴露或极高风险配置。
    Critical,
    /// 配置明确授予高影响能力或出现强风险信号。
    High,
    /// 值得处理、但依赖上下文的风险。
    Medium,
    /// 安全卫生问题或较低影响风险。
    Low,
    /// 提示信息，不代表漏洞。
    Info,
}

impl Severity {
    /// 稳定的小写标识（JSON 序列化值）。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Critical => "critical",
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
            Self::Info => "info",
        }
    }

    /// 是否达到或超过阈值；`threshold` 为 `None` 表示永不判定为失败。
    pub fn meets(self, threshold: Option<Self>) -> bool {
        threshold.is_some_and(|value| self <= value)
    }
}

impl std::fmt::Display for Severity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// 置信度：证据对命中的支持程度，与 [`Severity`] 分离表示。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Confidence {
    /// 证据充分。
    High,
    /// 证据一般。
    Medium,
    /// 证据较弱。
    Low,
}

impl Confidence {
    /// 稳定的小写标识。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
        }
    }
}

/// 发现项类别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    /// 凭证、密钥类。
    Secrets,
    /// MCP 配置。
    Mcp,
    /// 文件访问范围声明。
    FileAccess,
    /// 命令执行配置。
    CommandExec,
    /// 网络与外部访问。
    Network,
    /// 其它 Agent 配置风险。
    Other,
}

impl Category {
    /// 稳定标识；同时用于排序（按字符串升序）。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Secrets => "secrets",
            Self::Mcp => "mcp",
            Self::FileAccess => "file_access",
            Self::CommandExec => "command_exec",
            Self::Network => "network",
            Self::Other => "other",
        }
    }
}

/// 扫描模式。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanMode {
    /// 目录模式。
    Directory,
    /// 单文件模式。
    File,
    /// 配置列表模式。
    ConfigList,
}

impl ScanMode {
    /// 稳定标识。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Directory => "directory",
            Self::File => "file",
            Self::ConfigList => "config_list",
        }
    }
}

/// 跳过原因（封闭枚举，见 FINDING_SCHEMA §2）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SkipReason {
    /// 二进制内容。
    Binary,
    /// 超过单文件大小上限。
    TooLarge,
    /// 超过目录深度上限。
    TooDeep,
    /// 达到文件数量上限。
    MaxFiles,
    /// 命中排除规则。
    Excluded,
    /// 不在支持的文件类型范围内。
    UnsupportedExt,
    /// 非法 UTF-8。
    InvalidUtf8,
    /// UTF-16 等非 UTF-8 编码。
    Utf16Unsupported,
    /// 重解析点（符号链接/junction/mount point）。
    ReparsePoint,
    /// 云同步占位文件。
    CloudPlaceholder,
    /// 无读取权限。
    PermissionDenied,
    /// 其它读取错误。
    IoError,
}

impl SkipReason {
    /// 稳定标识；同时用于排序（按字符串升序）。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Binary => "binary",
            Self::TooLarge => "too_large",
            Self::TooDeep => "too_deep",
            Self::MaxFiles => "max_files",
            Self::Excluded => "excluded",
            Self::UnsupportedExt => "unsupported_ext",
            Self::InvalidUtf8 => "invalid_utf8",
            Self::Utf16Unsupported => "utf16_unsupported",
            Self::ReparsePoint => "reparse_point",
            Self::CloudPlaceholder => "cloud_placeholder",
            Self::PermissionDenied => "permission_denied",
            Self::IoError => "io_error",
        }
    }
}

/// 扫描不完整的原因（封闭枚举，见 FINDING_SCHEMA §2）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IncompleteReason {
    /// 根不可读。
    RootUnreadable,
    /// 根被安全策略拒绝。
    RootRejected,
    /// 达到时间上限。
    Timeout,
    /// 达到文件数量上限。
    MaxFiles,
    /// 内部错误。
    InternalError,
    /// 路径安全校验失败。
    SecurityCheck,
}

impl IncompleteReason {
    /// 稳定标识。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RootUnreadable => "root_unreadable",
            Self::RootRejected => "root_rejected",
            Self::Timeout => "timeout",
            Self::MaxFiles => "max_files",
            Self::InternalError => "internal_error",
            Self::SecurityCheck => "security_check",
        }
    }
}

/// 扫描期错误类别（见 FINDING_SCHEMA §8）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanErrorKind {
    /// 根不可读。
    RootUnreadable,
    /// 内部错误。
    Internal,
    /// 超时。
    Timeout,
    /// 安全校验失败。
    SecurityCheck,
    /// 解析失败。
    ParseFailure,
}

impl ScanErrorKind {
    /// 稳定标识。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RootUnreadable => "root_unreadable",
            Self::Internal => "internal",
            Self::Timeout => "timeout",
            Self::SecurityCheck => "security_check",
            Self::ParseFailure => "parse_failure",
        }
    }
}

/// 单条扫描错误；与发现项严格分离。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanError {
    /// 错误类别。
    pub kind: ScanErrorKind,
    /// 相对路径（或显示路径）。
    pub path: String,
    /// 中文说明；必须已脱敏、已转义。
    pub message: String,
}

/// 去重指纹：脱敏前匹配值的 SHA-256。
///
/// 只在内存中参与去重。它**不实现 `Serialize`**、`Debug` 也会脱敏，
/// 因此不会进入 JSON、终端、日志或任何报告。
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct EvidenceFingerprint([u8; 32]);

impl EvidenceFingerprint {
    /// 对原始匹配值计算指纹；原始值不会被保存或记录。
    pub fn of_raw_value(raw: &str) -> Self {
        Self(sha256::digest(raw.as_bytes()))
    }

    /// 使用已计算好的 32 字节摘要构造（供上层复用指纹时使用）。
    pub fn from_digest(digest: [u8; 32]) -> Self {
        Self(digest)
    }
}

impl std::fmt::Debug for EvidenceFingerprint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("EvidenceFingerprint(<redacted>)")
    }
}

/// 去重键；只有存在证据指纹时才构造。
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct DedupKey {
    rule_id: String,
    file_path: String,
    line: u64,
    evidence_fingerprint: EvidenceFingerprint,
}

/// 一条发现项。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Finding {
    /// 稳定唯一规则 ID。
    pub rule_id: String,
    /// 类别。
    pub category: Category,
    /// 英文短标题，稳定。
    pub title: String,
    /// 风险等级（序列化为小写）。
    pub severity: Severity,
    /// 置信度（序列化为小写）。
    pub confidence: Confidence,
    /// 中文解释。
    pub message: String,
    /// 相对授权根的路径，分隔符统一为 `/`。
    pub file_path: String,
    /// 中文修复建议。
    pub recommendation: String,
    /// 1 起始行号。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<u64>,
    /// 1 起始列号。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub column: Option<u64>,
    /// 脱敏后的证据片段。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence_redacted: Option<String>,
    /// 产生该发现的解析器标识。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parser: Option<String>,
    /// 参考链接；只允许 `http` / `https`。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub references: Vec<String>,
    /// 规则自定义结构化信息；不得含凭证原文。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<Map<String, Value>>,
    /// 去重指纹（脱敏前匹配值的 SHA-256）。
    ///
    /// **仅内存使用**：`serde(skip)` 保证它不进入序列化结果；
    /// 类型本身也不实现 `Serialize`，`Debug` 输出已脱敏。
    #[serde(skip)]
    pub(crate) evidence_fingerprint: Option<EvidenceFingerprint>,
}

impl Finding {
    /// 设置去重指纹（链式调用）。
    ///
    /// 规则实现（TASK-003 起）在生成发现项时调用：
    ///
    /// ```text
    /// Finding { .. }.with_evidence_fingerprint(EvidenceFingerprint::of_raw_value(raw))
    /// ```
    ///
    /// 传入的应是**脱敏前**的匹配值；该值不会被保存，只保留 32 字节摘要。
    pub fn with_evidence_fingerprint(mut self, fingerprint: EvidenceFingerprint) -> Self {
        self.evidence_fingerprint = Some(fingerprint);
        self
    }

    /// 计算去重键。
    ///
    /// 契约（FINDING_SCHEMA §5.2）为 `(rule_id, file_path, line, evidence_hash)`。
    /// 没有指纹时返回 `None`：无法证明是同一处匹配，因此**不参与去重**，
    /// 避免把没有证据的发现项错误合并成一条。
    fn dedup_key(&self) -> Option<DedupKey> {
        let evidence_fingerprint = self.evidence_fingerprint?;
        Some(DedupKey {
            rule_id: self.rule_id.clone(),
            file_path: self.file_path.clone(),
            line: self.line.unwrap_or(0),
            evidence_fingerprint,
        })
    }
}

/// 某类跳过原因的计数。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkippedCount {
    /// 跳过原因。
    pub reason: SkipReason,
    /// 数量。
    pub count: u64,
}

/// 各风险等级的数量；固定包含全部 5 个键。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeverityCounts {
    /// Critical 数量。
    pub critical: u64,
    /// High 数量。
    pub high: u64,
    /// Medium 数量。
    pub medium: u64,
    /// Low 数量。
    pub low: u64,
    /// Info 数量。
    pub info: u64,
}

impl SeverityCounts {
    /// 从发现项统计各等级数量。
    pub fn from_findings(findings: &[Finding]) -> Self {
        let mut counts = Self::default();
        for finding in findings {
            let slot = match finding.severity {
                Severity::Critical => &mut counts.critical,
                Severity::High => &mut counts.high,
                Severity::Medium => &mut counts.medium,
                Severity::Low => &mut counts.low,
                Severity::Info => &mut counts.info,
            };
            *slot += 1;
        }
        counts
    }

    /// 总数。
    pub const fn total(&self) -> u64 {
        self.critical + self.high + self.medium + self.low + self.info
    }
}

/// 扫描摘要（对应 FINDING_SCHEMA §2 的 `scan` 对象）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanSummary {
    /// 扫描模式。
    pub mode: ScanMode,
    /// 授权根显示名。
    pub root_display: String,
    /// 实际读取的文件数。
    pub scanned_files: u64,
    /// 跳过统计，按 `reason` 升序。
    pub skipped: Vec<SkippedCount>,
    /// 解析失败文件数。
    pub parse_errors: u64,
    /// 等于 `findings.len()`。
    pub findings_total: u64,
    /// 各等级数量。
    pub severity_counts: SeverityCounts,
    /// 扫描是否未能完整完成。
    pub incomplete: bool,
    /// 不完整原因。
    pub incomplete_reasons: Vec<IncompleteReason>,
}

impl ScanSummary {
    /// 构造一个空摘要（尚无扫描能力时的安全默认值）。
    pub fn empty(mode: ScanMode, root_display: impl Into<String>) -> Self {
        Self {
            mode,
            root_display: root_display.into(),
            scanned_files: 0,
            skipped: Vec::new(),
            parse_errors: 0,
            findings_total: 0,
            severity_counts: SeverityCounts::default(),
            incomplete: false,
            incomplete_reasons: Vec::new(),
        }
    }

    /// 按发现项重算 `findings_total` 与 `severity_counts`。
    pub fn apply_findings(mut self, findings: &[Finding]) -> Self {
        self.findings_total = findings.len() as u64;
        self.severity_counts = SeverityCounts::from_findings(findings);
        self
    }

    /// 跳过统计按 `reason.as_str()` 字符串升序归一化。
    ///
    /// 契约见 FINDING_SCHEMA §2（`skipped` 按 `reason` 升序）。使用字符串序而非
    /// 枚举声明序，保证与 JSON 中的 `reason` 字面值排序一致。
    pub fn normalize_skipped(mut self) -> Self {
        self.skipped
            .sort_by(|a, b| a.reason.as_str().cmp(b.reason.as_str()));
        self
    }
}

/// 报告信封（JSON 顶层结构）。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Report {
    /// schema 版本，固定为 [`SCHEMA_VERSION`]。
    pub schema_version: String,
    /// 工具标识。
    pub tool: ToolInfo,
    /// 规则集版本。
    pub rule_set_version: String,
    /// 扫描摘要。
    pub scan: ScanSummary,
    /// 发现项（已排序、已去重）。
    pub findings: Vec<Finding>,
    /// 扫描错误；与发现项分离。
    pub errors: Vec<ScanError>,
}

impl Report {
    /// 构造报告：对发现项排序、去重，对错误排序，并重算摘要统计。
    ///
    /// - 发现项排序键见 FINDING_SCHEMA §5.1（含稳定次级排序）；
    /// - 发现项去重见 [`dedup_findings`]；
    /// - `references` 只保留 `http` / `https`（见 [`sanitize_references`]）；
    /// - 错误排序见 [`sort_errors`]。
    pub fn new(
        tool_version: impl Into<String>,
        rule_set_version: impl Into<String>,
        scan: ScanSummary,
        mut findings: Vec<Finding>,
        mut errors: Vec<ScanError>,
    ) -> Self {
        sort_findings(&mut findings);
        let mut findings = dedup_findings(findings);
        for finding in &mut findings {
            sanitize_references(finding);
        }
        sort_errors(&mut errors);
        let scan = scan.normalize_skipped().apply_findings(&findings);
        Self {
            schema_version: SCHEMA_VERSION.to_string(),
            tool: ToolInfo::new(tool_version),
            rule_set_version: rule_set_version.into(),
            scan,
            findings,
            errors,
        }
    }
}

/// 按契约键排序，并追加稳定次级排序。
///
/// 主排序键（FINDING_SCHEMA §5.1）：
/// `(severity 降序, category 升序, rule_id 升序, file_path 升序, line 升序)`。
///
/// `Severity` 的序关系是 `Critical < High < ...`，因此升序排列即"严重度高在前"；
/// 缺省 `line` 视为 0。
///
/// 主键相同的发现项再按
/// `(column, confidence, title, message, evidence_redacted, recommendation, parser, references, metadata)`
/// 排序，保证输出顺序**不依赖遍历顺序**。
pub fn sort_findings(findings: &mut [Finding]) {
    findings.sort_by(compare_findings);
}

/// 发现项的全序比较。
fn compare_findings(a: &Finding, b: &Finding) -> Ordering {
    a.severity
        .cmp(&b.severity)
        .then_with(|| a.category.as_str().cmp(b.category.as_str()))
        .then_with(|| a.rule_id.cmp(&b.rule_id))
        .then_with(|| a.file_path.cmp(&b.file_path))
        .then_with(|| a.line.unwrap_or(0).cmp(&b.line.unwrap_or(0)))
        // 次级排序：主键相同时保证结果与输入顺序无关。
        .then_with(|| a.column.unwrap_or(0).cmp(&b.column.unwrap_or(0)))
        .then_with(|| a.confidence.cmp(&b.confidence))
        .then_with(|| a.title.cmp(&b.title))
        .then_with(|| a.message.cmp(&b.message))
        .then_with(|| a.evidence_redacted.cmp(&b.evidence_redacted))
        .then_with(|| a.recommendation.cmp(&b.recommendation))
        .then_with(|| a.parser.cmp(&b.parser))
        .then_with(|| a.references.cmp(&b.references))
        .then_with(|| format!("{:?}", a.metadata).cmp(&format!("{:?}", b.metadata)))
}

/// 按去重键合并重复发现项，保留首次出现者。
///
/// - 键为 `(rule_id, file_path, line, evidence_fingerprint)`；
/// - 指纹来自**脱敏前**匹配值的 SHA-256，只在内存中使用；
/// - **没有指纹的发现项不参与去重**：无法证明是同一处匹配，避免误合并；
/// - 不同规则命中同一位置**不合并**（它们是不同结论）。
pub fn dedup_findings(findings: Vec<Finding>) -> Vec<Finding> {
    let mut seen: HashSet<DedupKey> = HashSet::new();
    findings
        .into_iter()
        .filter(|finding| match finding.dedup_key() {
            Some(key) => seen.insert(key),
            None => true,
        })
        .collect()
}

/// 按 `(kind, path, message)` 升序排序扫描错误，保证输出与输入顺序无关。
pub fn sort_errors(errors: &mut [ScanError]) {
    errors.sort_by(|a, b| {
        a.kind
            .as_str()
            .cmp(b.kind.as_str())
            .then_with(|| a.path.cmp(&b.path))
            .then_with(|| a.message.cmp(&b.message))
    });
}

/// 判断参考链接是否允许保留：只允许 `http` / `https`。
pub fn is_allowed_reference(url: &str) -> bool {
    let lower = url.to_ascii_lowercase();
    lower.starts_with("http://") || lower.starts_with("https://")
}

/// 过滤非法参考链接（`javascript:`、`data:`、`vbscript:` 等）。
///
/// **校验责任**：规则作者必须只提供 `http` / `https` 链接（FINDING_SCHEMA §3.2）；
/// 本函数是报告组装阶段的**最终防线**，防止非法 scheme 进入任何渲染器
/// （尤其是未来的 HTML 报告）。
pub fn sanitize_references(finding: &mut Finding) {
    finding.references.retain(|url| is_allowed_reference(url));
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn sample(rule_id: &str, severity: Severity, file: &str, line: Option<u64>) -> Finding {
        Finding {
            rule_id: rule_id.to_string(),
            category: Category::Secrets,
            title: "t".to_string(),
            severity,
            confidence: Confidence::Medium,
            message: "m".to_string(),
            file_path: file.to_string(),
            recommendation: "r".to_string(),
            line,
            column: None,
            evidence_redacted: Some("***".to_string()),
            parser: None,
            references: Vec::new(),
            metadata: None,
            evidence_fingerprint: None,
        }
    }

    fn with_raw(finding: Finding, raw: &str) -> Finding {
        finding.with_evidence_fingerprint(EvidenceFingerprint::of_raw_value(raw))
    }

    #[test]
    fn severity_and_confidence_serialize_lowercase() {
        assert_eq!(
            serde_json::to_string(&Severity::Critical).unwrap(),
            "\"critical\""
        );
        assert_eq!(serde_json::to_string(&Confidence::Low).unwrap(), "\"low\"");
        assert_eq!(
            serde_json::to_string(&Category::CommandExec).unwrap(),
            "\"command_exec\""
        );
        assert_eq!(
            serde_json::to_string(&ScanMode::ConfigList).unwrap(),
            "\"config_list\""
        );
    }

    #[test]
    fn finding_omits_optional_fields_and_forbidden_keys() {
        let value = serde_json::to_value(sample("AG001", Severity::High, "a.json", None)).unwrap();
        assert!(value.get("line").is_none());
        assert!(value.get("id").is_none());
        assert!(value.get("duration_ms").is_none());
        assert!(value.get("absolute_path").is_none());
        assert!(value.get("evidence_fingerprint").is_none());
        assert_eq!(value["severity"], json!("high"));
        assert_eq!(value["confidence"], json!("medium"));
        assert_eq!(value["file_path"], json!("a.json"));
    }

    #[test]
    fn severity_counts_always_has_all_keys() {
        let value = serde_json::to_value(SeverityCounts::default()).unwrap();
        for key in ["critical", "high", "medium", "low", "info"] {
            assert_eq!(value[key], json!(0), "missing key {key}");
        }
    }

    #[test]
    fn sorting_is_stable_and_order_independent() {
        let mut findings = vec![
            sample("AG002", Severity::Low, "b.json", Some(3)),
            sample("AG001", Severity::High, "a.json", Some(9)),
            sample("AG003", Severity::Critical, "c.json", None),
            sample("AG001", Severity::High, "a.json", Some(2)),
        ];
        sort_findings(&mut findings);
        let order: Vec<(&str, Option<u64>)> = findings
            .iter()
            .map(|f| (f.rule_id.as_str(), f.line))
            .collect();
        assert_eq!(
            order,
            vec![
                ("AG003", None),
                ("AG001", Some(2)),
                ("AG001", Some(9)),
                ("AG002", Some(3)),
            ]
        );
    }

    #[test]
    fn sorting_uses_secondary_keys_when_primary_keys_equal() {
        let mut alpha = sample("AG001", Severity::High, "a.json", Some(1));
        alpha.title = "alpha".to_string();
        let mut beta = sample("AG001", Severity::High, "a.json", Some(1));
        beta.title = "beta".to_string();

        let mut forward = vec![beta.clone(), alpha.clone()];
        sort_findings(&mut forward);
        let mut backward = vec![alpha, beta];
        sort_findings(&mut backward);

        let titles =
            |items: &[Finding]| -> Vec<String> { items.iter().map(|f| f.title.clone()).collect() };
        assert_eq!(titles(&forward), vec!["alpha", "beta"]);
        assert_eq!(titles(&forward), titles(&backward));
    }

    #[test]
    fn dedup_merges_same_raw_value_same_rule_and_location() {
        let base = sample("AG001", Severity::High, "a.json", Some(7));
        let findings = vec![
            with_raw(base.clone(), "sk-live-aaaaaaaa"),
            with_raw(base.clone(), "sk-live-aaaaaaaa"),
            with_raw(base, "sk-live-aaaaaaaa"),
        ];
        assert_eq!(dedup_findings(findings).len(), 1);
    }

    #[test]
    fn dedup_keeps_distinct_raw_values_even_if_redaction_is_identical() {
        // 两个不同原始值，脱敏后都是 "***"：不能被合并。
        let base = sample("AG001", Severity::High, "a.json", Some(7));
        let findings = vec![
            with_raw(base.clone(), "sk-live-aaaaaaaa"),
            with_raw(base, "sk-live-bbbbbbbb"),
        ];
        assert_eq!(dedup_findings(findings).len(), 2);
    }

    #[test]
    fn dedup_keeps_findings_without_fingerprint() {
        // 无证据指纹：无法证明是同一匹配，不参与去重。
        let findings = vec![
            sample("AG001", Severity::High, "a.json", Some(1)),
            sample("AG001", Severity::High, "a.json", Some(1)),
        ];
        assert_eq!(dedup_findings(findings).len(), 2);
    }

    #[test]
    fn dedup_keeps_different_rules_at_same_location() {
        let findings = vec![
            with_raw(
                sample("AG001", Severity::High, "a.json", Some(1)),
                "same-raw",
            ),
            with_raw(
                sample("AG020", Severity::High, "a.json", Some(1)),
                "same-raw",
            ),
        ];
        assert_eq!(dedup_findings(findings).len(), 2);
    }

    #[test]
    fn fingerprint_never_appears_in_serialization_or_debug() {
        let fingerprint = EvidenceFingerprint::of_raw_value("sk-live-super-secret");
        let finding = sample("AG001", Severity::High, "a.json", Some(1))
            .with_evidence_fingerprint(fingerprint);

        let json = serde_json::to_string(&finding).unwrap();
        assert!(!json.contains("evidence_fingerprint"));
        assert!(!json.contains("sk-live-super-secret"));
        assert!(!json.contains("redacted>") || json.contains("***"));

        let debug = format!("{fingerprint:?}");
        assert_eq!(debug, "EvidenceFingerprint(<redacted>)");
        assert!(!debug.contains("sk-live"));
    }

    #[test]
    fn skipped_reasons_are_sorted_by_as_str() {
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
                count: 1,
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
        let summary = summary.normalize_skipped();
        let reasons: Vec<&str> = summary.skipped.iter().map(|s| s.reason.as_str()).collect();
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
    }

    #[test]
    fn errors_are_sorted_by_kind_then_path_then_message() {
        let errors = vec![
            ScanError {
                kind: ScanErrorKind::Timeout,
                path: "b".to_string(),
                message: "m".to_string(),
            },
            ScanError {
                kind: ScanErrorKind::SecurityCheck,
                path: "a".to_string(),
                message: "m".to_string(),
            },
            ScanError {
                kind: ScanErrorKind::Internal,
                path: "z".to_string(),
                message: "m".to_string(),
            },
            ScanError {
                kind: ScanErrorKind::Internal,
                path: "a".to_string(),
                message: "b".to_string(),
            },
        ];
        let report = Report::new(
            "0.1.0",
            "rules/test",
            ScanSummary::empty(ScanMode::Directory, "demo"),
            Vec::new(),
            errors,
        );
        let ordered: Vec<(&str, &str)> = report
            .errors
            .iter()
            .map(|e| (e.kind.as_str(), e.path.as_str()))
            .collect();
        assert_eq!(
            ordered,
            vec![
                ("internal", "a"),
                ("internal", "z"),
                ("security_check", "a"),
                ("timeout", "b"),
            ]
        );
    }

    #[test]
    fn references_are_limited_to_http_and_https() {
        assert!(is_allowed_reference("https://example.com/a"));
        assert!(is_allowed_reference("HTTP://example.com"));
        assert!(!is_allowed_reference("javascript:alert(1)"));
        assert!(!is_allowed_reference("data:text/html,x"));
        assert!(!is_allowed_reference("vbscript:msgbox(1)"));
        assert!(!is_allowed_reference("file:///c:/secret"));

        let mut finding = sample("AG001", Severity::Low, "a.json", Some(1));
        finding.references = vec![
            "https://ok.example/a".to_string(),
            "javascript:alert(1)".to_string(),
            "http://ok.example/b".to_string(),
            "data:text/html,x".to_string(),
        ];
        let report = Report::new(
            "0.1.0",
            "rules/test",
            ScanSummary::empty(ScanMode::Directory, "demo"),
            vec![finding],
            Vec::new(),
        );
        assert_eq!(
            report.findings[0].references,
            vec![
                "https://ok.example/a".to_string(),
                "http://ok.example/b".to_string()
            ]
        );
    }

    #[test]
    fn report_new_sorts_dedups_and_counts() {
        let keyed = sample("AG001", Severity::High, "a.json", Some(1));
        let findings = vec![
            sample("AG002", Severity::Low, "b.json", Some(1)),
            with_raw(keyed.clone(), "same-raw"),
            with_raw(keyed, "same-raw"),
        ];
        let report = Report::new(
            "0.1.0",
            "rules/test",
            ScanSummary::empty(ScanMode::Directory, "demo"),
            findings,
            Vec::new(),
        );
        assert_eq!(report.schema_version, SCHEMA_VERSION);
        assert_eq!(report.tool.name, "agentguard");
        assert_eq!(report.findings.len(), 2);
        assert_eq!(report.scan.findings_total, 2);
        assert_eq!(report.scan.severity_counts.high, 1);
        assert_eq!(report.scan.severity_counts.low, 1);
        assert_eq!(report.scan.severity_counts.total(), 2);
    }
}
