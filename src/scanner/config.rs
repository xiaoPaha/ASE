//! 扫描配置与资源上限。
//!
//! 默认值必须与 `specs/CLI_SPEC.md` §3 和 `specs/PATH_AND_FILE_SAFETY.md` §8 保持一致。

use super::exclude::ExcludeSet;
use std::time::Duration;

/// 单文件大小上限：1 MiB。
pub const DEFAULT_MAX_FILE_SIZE: u64 = 1_048_576;
/// 文件数量上限。
pub const DEFAULT_MAX_FILES: u64 = 50_000;
/// 目录深度上限。
pub const DEFAULT_MAX_DEPTH: u32 = 32;
/// 扫描超时（秒）。
pub const DEFAULT_TIMEOUT_SECS: u64 = 60;
/// 单个目录允许枚举的条目上限（防止超大目录耗尽内存）。
pub const DEFAULT_MAX_DIR_ENTRIES: u64 = 100_000;

/// 资源上限。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanLimits {
    /// 单文件大小上限（字节）。
    pub max_file_size: u64,
    /// 文件数量上限。
    pub max_files: u64,
    /// 目录深度上限（根为 0）。
    pub max_depth: u32,
    /// 扫描总时长上限。
    pub timeout: Duration,
    /// 单个目录的条目上限；超过则整目录跳过并标记扫描不完整。
    pub max_dir_entries: u64,
}

impl Default for ScanLimits {
    fn default() -> Self {
        Self {
            max_file_size: DEFAULT_MAX_FILE_SIZE,
            max_files: DEFAULT_MAX_FILES,
            max_depth: DEFAULT_MAX_DEPTH,
            timeout: Duration::from_secs(DEFAULT_TIMEOUT_SECS),
            max_dir_entries: DEFAULT_MAX_DIR_ENTRIES,
        }
    }
}

impl ScanLimits {
    /// 由 CLI 参数构造（`max_dir_entries` 使用默认值）。
    pub fn new(max_file_size: u64, max_files: u64, max_depth: u32, timeout: Duration) -> Self {
        Self {
            max_file_size,
            max_files,
            max_depth,
            timeout,
            ..Self::default()
        }
    }
}

/// 扫描配置。
#[derive(Debug, Clone)]
pub struct ScanConfig {
    /// 资源上限。
    pub limits: ScanLimits,
    /// 排除规则。
    pub excludes: ExcludeSet,
    /// 扩展名过滤（`None` 表示不过滤，交给后续分类层）。
    ///
    /// 当前 CLI 没有对应参数（`CLI_SPEC.md` 未定义），仅作为库接口提供给后续任务。
    pub extensions: Option<Vec<String>>,
    /// 是否允许危险扫描根（对应 CLI 的 `--allow-broad-root`）。
    pub allow_broad_root: bool,
}

impl Default for ScanConfig {
    fn default() -> Self {
        Self {
            limits: ScanLimits::default(),
            excludes: ExcludeSet::new(true, &[]),
            extensions: None,
            allow_broad_root: false,
        }
    }
}

impl ScanConfig {
    /// 由 CLI 的排除参数构造配置。
    pub fn with_excludes(user_patterns: &[String], no_default_excludes: bool) -> Self {
        Self {
            excludes: ExcludeSet::new(!no_default_excludes, user_patterns),
            ..Self::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_match_cli_spec() {
        let limits = ScanLimits::default();
        assert_eq!(limits.max_file_size, 1_048_576);
        assert_eq!(limits.max_files, 50_000);
        assert_eq!(limits.max_depth, 32);
        assert_eq!(limits.timeout, Duration::from_secs(60));
        assert_eq!(limits.max_dir_entries, 100_000);
    }
}
