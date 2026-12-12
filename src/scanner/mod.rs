//! 安全文件遍历与读取基础设施（TASK-002）。
//!
//! 职责边界：
//! - 发现常规文件、执行资源上限、归类跳过原因；
//! - 在打开阶段复核句柄身份与最终路径（TOCTOU 第二道防线）；
//! - **不做**任何内容解析或检测规则（TASK-002A / 003 / 004 负责）。
//!
//! ## 授权模型（不可伪造）
//!
//! [`ScanScope`] 是**不透明结构体**：内部字段私有，外部无法构造或修改。
//! 唯一获取方式是 [`scan_directory`] / [`scan_single_file`] 的返回值；
//! [`FileMeta`] 的绝对路径同样私有。因此读取入口 [`read_text`] 只能使用
//! 扫描引擎产生、且已通过完整守卫与句柄验证的授权对象。

pub mod config;
pub mod exclude;
pub mod reader;
mod walker;

use crate::findings::{
    IncompleteReason, ScanError, ScanMode, ScanSummary, SkipReason, SkippedCount,
};
use crate::safety::guard::{self, RootKind};
use crate::safety::path::{strip_verbatim, to_slash_path};
use crate::safety::win;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Instant;

pub use config::{ScanConfig, ScanLimits};
pub use exclude::ExcludeSet;
pub use reader::{read_text, read_text_until, FileBody, ReadError};

/// 一个被发现、可进入读取阶段的常规文件。
///
/// 绝对路径与内部字段对外不可见、不可修改；外部只能读取显示用信息。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileMeta {
    pub(crate) relative_path: String,
    pub(crate) absolute_path: PathBuf,
    pub(crate) size: u64,
}

impl FileMeta {
    /// 相对扫描根的路径（`/` 分隔）。
    pub fn relative_path(&self) -> &str {
        &self.relative_path
    }

    /// 文件大小（字节）。
    pub fn size(&self) -> u64 {
        self.size
    }

    /// 绝对路径（仅 crate 内可见，供安全读取使用）。
    pub(crate) fn absolute_path(&self) -> &Path {
        &self.absolute_path
    }
}

/// 扫描范围：不透明授权对象，外部无法构造。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanScope {
    inner: ScopeInner,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ScopeInner {
    Directory {
        root: PathBuf,
        root_final: PathBuf,
        deadline: Instant,
    },
    SingleFile {
        path: PathBuf,
        final_path: PathBuf,
        deadline: Instant,
    },
}

impl ScanScope {
    fn bind_directory(canonical: PathBuf, deadline: Instant) -> Result<Self, ScanStartError> {
        let root_final = final_path_or_fail(&canonical)?;
        Ok(Self {
            inner: ScopeInner::Directory {
                root: canonical,
                root_final,
                deadline,
            },
        })
    }

    fn bind_file(canonical: PathBuf, deadline: Instant) -> Result<Self, ScanStartError> {
        let final_path = final_path_or_fail(&canonical)?;
        Ok(Self {
            inner: ScopeInner::SingleFile {
                path: canonical,
                final_path,
                deadline,
            },
        })
    }

    /// 授权根的绝对路径。
    pub fn root_path(&self) -> &Path {
        match &self.inner {
            ScopeInner::Directory { root, .. } => root,
            ScopeInner::SingleFile { path, .. } => path,
        }
    }

    /// 本次扫描的共享截止时间。
    pub fn deadline(&self) -> Instant {
        match &self.inner {
            ScopeInner::Directory { deadline, .. } | ScopeInner::SingleFile { deadline, .. } => {
                *deadline
            }
        }
    }

    /// 授权根的句柄最终路径（仅 crate 内可见）。
    pub(crate) fn final_root(&self) -> &Path {
        match &self.inner {
            ScopeInner::Directory { root_final, .. } => root_final,
            ScopeInner::SingleFile { final_path, .. } => final_path,
        }
    }

    /// 是否为目录模式（仅 crate 内可见）。
    pub(crate) fn is_directory(&self) -> bool {
        matches!(self.inner, ScopeInner::Directory { .. })
    }
}

/// 取路径的句柄最终路径；失败或平台不支持都视为不可验证（fail-closed）。
///
/// 打开时不跟随最终组件的重解析点。
fn final_path_or_fail(path: &Path) -> Result<PathBuf, ScanStartError> {
    match win::final_path_of_path_no_follow(path) {
        Ok(Some(final_path)) => Ok(final_path),
        Ok(None) => Err(ScanStartError::RootUnreadable(
            "当前平台不支持句柄级路径验证，按 fail-closed 策略拒绝扫描".to_string(),
        )),
        Err(error) => Err(ScanStartError::RootUnreadable(format!(
            "无法验证根路径身份：{error}"
        ))),
    }
}

/// 一次扫描的发现结果。
#[derive(Debug, Clone)]
pub struct ScanOutcome {
    /// 扫描摘要（发现数、跳过统计、不完整标记）。
    pub summary: ScanSummary,
    /// 已发现文件（按相对路径排序）。
    pub files: Vec<FileMeta>,
    /// 扫描期错误（与发现项分离）。
    pub errors: Vec<ScanError>,
    /// 绑定的扫描范围；后续读取必须使用它。
    pub scope: ScanScope,
    /// 遍历与读取共享的截止时间。
    pub deadline: Instant,
}

/// 启动扫描失败（对应退出码 2 或 3）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScanStartError {
    /// 根被安全策略拒绝（退出码 2）。
    RootRejected(String),
    /// 根不可读、无法规范化或无法验证身份（退出码 3）。
    RootUnreadable(String),
}

/// 扫描一个目录。
pub fn scan_directory(root: &Path, config: &ScanConfig) -> Result<ScanOutcome, ScanStartError> {
    let start = Instant::now();
    let deadline = start.checked_add(config.limits.timeout).unwrap_or(start);

    let canonical = prepare_root(root, RootKind::Directory, config)?;
    let scope = ScanScope::bind_directory(canonical.clone(), deadline)?;

    let metadata = std::fs::metadata(&canonical)
        .map_err(|error| ScanStartError::RootUnreadable(format!("无法读取扫描根：{error}")))?;
    if !metadata.is_dir() {
        return Err(ScanStartError::RootRejected(
            "扫描根不是目录（单文件请使用 scan_single_file）".to_string(),
        ));
    }

    let walked = walker::walk(&canonical, config, deadline);
    Ok(finalize(
        ScanMode::Directory,
        directory_display(&canonical),
        walked.files,
        walked.skipped,
        walked.errors,
        walked.incomplete_reasons,
        scope,
        deadline,
    ))
}

/// 扫描单个文件（不遍历其父目录）。
pub fn scan_single_file(file: &Path, config: &ScanConfig) -> Result<ScanOutcome, ScanStartError> {
    let start = Instant::now();
    let deadline = start.checked_add(config.limits.timeout).unwrap_or(start);

    let canonical = prepare_root(file, RootKind::File, config)?;
    let scope = ScanScope::bind_file(canonical.clone(), deadline)?;

    let metadata = std::fs::metadata(&canonical)
        .map_err(|error| ScanStartError::RootUnreadable(format!("无法读取文件：{error}")))?;
    if !metadata.is_file() {
        return Err(ScanStartError::RootRejected(
            "扫描对象不是常规文件".to_string(),
        ));
    }

    let mut skipped: BTreeMap<SkipReason, u64> = BTreeMap::new();
    let mut files = Vec::new();
    if metadata.len() > config.limits.max_file_size {
        *skipped.entry(SkipReason::TooLarge).or_insert(0) += 1;
    } else {
        files.push(FileMeta {
            relative_path: single_file_display(file),
            absolute_path: canonical.clone(),
            size: metadata.len(),
        });
    }

    Ok(finalize(
        ScanMode::File,
        single_file_display(file),
        files,
        skipped,
        Vec::new(),
        Vec::new(),
        scope,
        deadline,
    ))
}

#[allow(clippy::too_many_arguments)]
fn finalize(
    mode: ScanMode,
    root_display: String,
    files: Vec<FileMeta>,
    skipped: BTreeMap<SkipReason, u64>,
    errors: Vec<ScanError>,
    mut incomplete_reasons: Vec<IncompleteReason>,
    scope: ScanScope,
    deadline: Instant,
) -> ScanOutcome {
    incomplete_reasons.sort_by(|left, right| left.as_str().cmp(right.as_str()));
    incomplete_reasons.dedup();

    let mut skipped: Vec<SkippedCount> = skipped
        .into_iter()
        .map(|(reason, count)| SkippedCount { reason, count })
        .collect();
    skipped.sort_by(|left, right| left.reason.as_str().cmp(right.reason.as_str()));

    let mut summary = ScanSummary::empty(mode, root_display);
    summary.scanned_files = files.len() as u64;
    summary.skipped = skipped;
    summary.incomplete = !incomplete_reasons.is_empty();
    summary.incomplete_reasons = incomplete_reasons;

    ScanOutcome {
        summary,
        files,
        errors,
        scope,
        deadline,
    }
}

fn prepare_root(
    path: &Path,
    kind: RootKind,
    config: &ScanConfig,
) -> Result<PathBuf, ScanStartError> {
    // 1) 规范化前的硬拒绝 + 逐组件重解析链解析（不跟随目标、不联网）。
    let resolved = guard::resolve_root(path).map_err(|error| match error {
        guard::RootResolveError::Rejected(reason) => ScanStartError::RootRejected(reason),
        guard::RootResolveError::NotFound(reason) | guard::RootResolveError::Unreadable(reason) => {
            ScanStartError::RootUnreadable(reason)
        }
    })?;
    guard::check_hard_raw(&resolved).map_err(ScanStartError::RootRejected)?;
    // 解析后的 DOS 形式路径仍可用于判断映射网络驱动器（最终路径可能是卷 GUID）。
    guard::check_hard_drive(&resolved).map_err(ScanStartError::RootRejected)?;

    // 2) 不用 canonicalize（会跟随重解析点）：用不跟随的句柄取最终路径。
    let final_path = match win::final_path_of_path_no_follow(&resolved) {
        Ok(Some(path)) => path,
        Ok(None) => {
            return Err(ScanStartError::RootUnreadable(
                "当前平台不支持句柄级路径验证，按 fail-closed 策略拒绝扫描".to_string(),
            ))
        }
        Err(error) => {
            return Err(ScanStartError::RootUnreadable(format!(
                "无法验证根路径身份 {}：{error}",
                resolved.to_string_lossy()
            )))
        }
    };

    // 3) 最终路径的硬拒绝：UNC、网络驱动器、设备路径不可被覆盖。
    guard::check_hard_canonical(&final_path).map_err(ScanStartError::RootRejected)?;

    // 4) 危险根：可被显式覆盖。
    if !config.allow_broad_root {
        guard::check_dangerous(&final_path, kind).map_err(ScanStartError::RootRejected)?;
    }

    Ok(final_path)
}

fn directory_display(canonical: &Path) -> String {
    let stripped = strip_verbatim(canonical);
    stripped
        .file_name()
        .map(|name| name.to_string_lossy().to_string())
        .unwrap_or_else(|| stripped.to_string_lossy().to_string())
}

fn single_file_display(input: &Path) -> String {
    let stripped = strip_verbatim(input);
    if stripped.is_absolute() {
        stripped
            .file_name()
            .map(|name| name.to_string_lossy().to_string())
            .unwrap_or_else(|| ".".to_string())
    } else {
        to_slash_path(&stripped)
    }
}
