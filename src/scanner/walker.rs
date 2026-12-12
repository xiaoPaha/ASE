//! 目录遍历：确定性顺序、资源上限、跳过原因归类。
//!
//! 只做"发现"，不解析内容；所有安全判定在打开/读取阶段由 [`super::reader`] 复核。
//!
//! 目录枚举采用**两遍扫描**：
//! 1. 第一遍只计数并检查超时/文件数/目录条目上限，不把条目装入内存；
//! 2. 第二遍仅在条目数不超过上限时收集、排序并处理。
//!
//! 这样内存占用有上界，且"目录条目超限"是确定性的（整目录跳过），不会因
//! 文件系统返回顺序不同而改变结果。

use super::config::ScanConfig;
use super::FileMeta;
use crate::findings::{IncompleteReason, ScanError, ScanErrorKind, SkipReason};
use crate::safety::path::{is_cloud_placeholder, is_reparse_point, to_slash_path};
use std::collections::BTreeMap;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::time::Instant;

/// 遍历结果。
pub(crate) struct WalkResult {
    pub files: Vec<FileMeta>,
    pub skipped: BTreeMap<SkipReason, u64>,
    pub errors: Vec<ScanError>,
    pub incomplete_reasons: Vec<IncompleteReason>,
}

/// 遍历目录树；`deadline` 与读取阶段共享。
pub(crate) fn walk(root: &Path, config: &ScanConfig, deadline: Instant) -> WalkResult {
    let mut walker = Walker {
        config,
        deadline,
        files: Vec::new(),
        skipped: BTreeMap::new(),
        errors: Vec::new(),
        incomplete_reasons: Vec::new(),
        stopped: false,
    };
    walker.walk_dir(root, Path::new(""), 0);
    walker.finish()
}

struct Walker<'a> {
    config: &'a ScanConfig,
    deadline: Instant,
    files: Vec<FileMeta>,
    skipped: BTreeMap<SkipReason, u64>,
    errors: Vec<ScanError>,
    incomplete_reasons: Vec<IncompleteReason>,
    stopped: bool,
}

impl Walker<'_> {
    fn walk_dir(&mut self, absolute: &Path, relative: &Path, depth: u32) {
        if self.stopped || self.check_timeout() {
            return;
        }

        // 第一遍：只计数，不保存条目。
        match self.count_entries(absolute) {
            Ok(true) => {}
            Ok(false) => return,
            Err(error) => {
                self.on_dir_error(&error, relative, depth);
                return;
            }
        }

        // 测试钩子：仅在 debug 构建下生效，用于模拟"两遍枚举之间目录增长"。
        #[cfg(debug_assertions)]
        self.test_pause_between_passes(absolute);

        // 第二遍：条目数已确认不超过上限，可以安全地装入内存。
        // 但两遍之间目录可能增长，因此**每次添加前**都重新检查上限。
        let read_dir = match fs::read_dir(absolute) {
            Ok(entries) => entries,
            Err(error) => {
                self.on_dir_error(&error, relative, depth);
                return;
            }
        };
        let mut entries = Vec::new();
        for entry in read_dir {
            if self.stopped || self.check_timeout() {
                return;
            }
            if entries.len() as u64 >= self.config.limits.max_dir_entries {
                // 第二遍超过上限：立即停止收集并标记不完整，不再继续装入内存。
                self.mark_incomplete(IncompleteReason::MaxFiles);
                self.skip(SkipReason::MaxFiles);
                return;
            }
            match entry {
                Ok(entry) => entries.push(entry),
                Err(error) => self.skip(io_skip_reason(&error)),
            }
        }
        entries.sort_by_key(|entry| {
            let name = entry.file_name().to_string_lossy().to_lowercase();
            (name, entry.file_name())
        });

        let mut subdirectories: Vec<(PathBuf, PathBuf, u32)> = Vec::new();
        for entry in entries {
            if self.stopped || self.check_timeout() {
                return;
            }

            let name = entry.file_name();
            let child_relative = relative.join(&name);
            if self.config.excludes.is_excluded(&child_relative) {
                self.skip(SkipReason::Excluded);
                continue;
            }

            let metadata = match entry.metadata() {
                Ok(metadata) => metadata,
                Err(error) => {
                    self.skip(io_skip_reason(&error));
                    continue;
                }
            };

            // 统一跳过所有重解析点与云占位文件（即使目标在根内）。
            if is_reparse_point(&metadata) {
                self.skip(SkipReason::ReparsePoint);
                continue;
            }
            if is_cloud_placeholder(&metadata) {
                self.skip(SkipReason::CloudPlaceholder);
                continue;
            }

            if metadata.is_dir() {
                let child_depth = depth + 1;
                if child_depth > self.config.limits.max_depth {
                    self.skip(SkipReason::TooDeep);
                    continue;
                }
                subdirectories.push((entry.path(), child_relative, child_depth));
            } else if metadata.is_file() {
                if !super::exclude::extension_allowed(&self.config.extensions, &entry.path()) {
                    self.skip(SkipReason::UnsupportedExt);
                    continue;
                }
                if metadata.len() > self.config.limits.max_file_size {
                    self.skip(SkipReason::TooLarge);
                    continue;
                }
                if self.files.len() as u64 >= self.config.limits.max_files {
                    self.mark_incomplete(IncompleteReason::MaxFiles);
                    self.skip(SkipReason::MaxFiles);
                    self.stopped = true;
                    return;
                }
                self.files.push(FileMeta {
                    relative_path: to_slash_path(&child_relative),
                    absolute_path: entry.path(),
                    size: metadata.len(),
                });
            } else {
                // 设备、管道等特殊文件：统一按 I/O 跳过，不尝试打开。
                self.skip(SkipReason::IoError);
            }
        }

        for (child_absolute, child_relative, child_depth) in subdirectories {
            if self.stopped {
                return;
            }
            self.walk_dir(&child_absolute, &child_relative, child_depth);
        }
    }

    /// 第一遍计数。返回 `Ok(true)` 表示可以进入第二遍；`Ok(false)` 表示已停止。
    fn count_entries(&mut self, absolute: &Path) -> Result<bool, std::io::Error> {
        let limit = self.config.limits.max_dir_entries;
        let mut count: u64 = 0;
        let entries = fs::read_dir(absolute)?;
        for entry in entries {
            if self.stopped || self.check_timeout() {
                return Ok(false);
            }
            if self.files.len() as u64 >= self.config.limits.max_files {
                self.mark_incomplete(IncompleteReason::MaxFiles);
                self.skip(SkipReason::MaxFiles);
                self.stopped = true;
                return Ok(false);
            }
            match entry {
                Ok(_) => {}
                Err(error) => {
                    self.skip(io_skip_reason(&error));
                }
            }
            count += 1;
            if count > limit {
                // 整目录跳过：保证结果与文件系统返回顺序无关。
                self.mark_incomplete(IncompleteReason::MaxFiles);
                self.skip(SkipReason::MaxFiles);
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// 测试钩子：仅 debug 构建存在，用于模拟两遍枚举之间目录增长。
    #[cfg(debug_assertions)]
    fn test_pause_between_passes(&self, absolute: &Path) {
        let Some(target) = std::env::var_os("AGENTGUARD_TEST_PAUSE_DIR") else {
            return;
        };
        if !crate::safety::path::same_path(&PathBuf::from(target), absolute) {
            return;
        }
        if let Some(milliseconds) = std::env::var("AGENTGUARD_TEST_PAUSE_MS")
            .ok()
            .and_then(|raw| raw.parse::<u64>().ok())
        {
            std::thread::sleep(std::time::Duration::from_millis(milliseconds));
        }
    }

    fn on_dir_error(&mut self, error: &std::io::Error, relative: &Path, depth: u32) {
        if depth == 0 {
            self.errors.push(ScanError {
                kind: ScanErrorKind::RootUnreadable,
                path: relative_display(relative),
                message: format!("无法读取扫描根目录：{}", error.kind()),
            });
            self.mark_incomplete(IncompleteReason::RootUnreadable);
            self.stopped = true;
        } else {
            self.skip(io_skip_reason(error));
        }
    }

    fn check_timeout(&mut self) -> bool {
        if Instant::now() >= self.deadline {
            self.mark_incomplete(IncompleteReason::Timeout);
            self.stopped = true;
            return true;
        }
        false
    }

    fn skip(&mut self, reason: SkipReason) {
        *self.skipped.entry(reason).or_insert(0) += 1;
    }

    fn mark_incomplete(&mut self, reason: IncompleteReason) {
        if !self.incomplete_reasons.contains(&reason) {
            self.incomplete_reasons.push(reason);
        }
    }

    fn finish(mut self) -> WalkResult {
        self.files.sort_by(|left, right| {
            left.relative_path
                .to_lowercase()
                .cmp(&right.relative_path.to_lowercase())
                .then_with(|| left.relative_path.cmp(&right.relative_path))
        });
        self.incomplete_reasons
            .sort_by(|left, right| left.as_str().cmp(right.as_str()));
        WalkResult {
            files: self.files,
            skipped: self.skipped,
            errors: self.errors,
            incomplete_reasons: self.incomplete_reasons,
        }
    }
}

fn io_skip_reason(error: &std::io::Error) -> SkipReason {
    match error.kind() {
        ErrorKind::PermissionDenied => SkipReason::PermissionDenied,
        _ => SkipReason::IoError,
    }
}

fn relative_display(relative: &Path) -> String {
    let text = to_slash_path(relative);
    if text.is_empty() {
        ".".to_string()
    } else {
        text
    }
}
