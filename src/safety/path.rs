//! 路径规范化、包含关系与文件属性判定。
//!
//! 设计约束（见 `specs/PATH_AND_FILE_SAFETY.md` §3）：
//! - **不使用字符串前缀**判断包含关系，一律按路径组件比较；
//! - Windows 下按**序数大小写不敏感**比较（Win32 `CompareStringOrdinal`，见 `win.rs`）；
//! - 所有形状检查（UNC / 设备）先统一 `/` 与 `\`，再剥离 `\\?\` 前缀。

use std::fs::Metadata;
use std::path::{Component, Path, PathBuf};

#[cfg(windows)]
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
#[cfg(windows)]
const FILE_ATTRIBUTE_OFFLINE: u32 = 0x0000_1000;

/// 把 `/` 统一成 `\`，用于形状判断（不改变语义，仅便于比较）。
pub fn normalize_separators(text: &str) -> String {
    text.replace('/', "\\")
}

/// 剥离 Windows 的 `\\?\` / `\\?\UNC\` 前缀（其它平台原样返回）。
///
/// 前缀匹配不区分大小写（`\\?\unc\`、`\\?\Unc\` 都是合法形式），
/// 且接受正斜杠形式（先统一分隔符）。
pub fn strip_verbatim(path: &Path) -> PathBuf {
    let normalized = normalize_separators(&path.to_string_lossy());
    if let Some(rest) = normalized.strip_prefix(r"\\?\") {
        let lower = rest.to_ascii_lowercase();
        if let Some(unc_rest) = lower.starts_with("unc\\").then(|| rest.get(4..)).flatten() {
            return PathBuf::from(format!(r"\\{unc_rest}"));
        }
        return PathBuf::from(rest);
    }
    path.to_path_buf()
}

/// 把路径拆成组件序列（组件保持原样，比较时再统一大小写）。
fn components(path: &Path) -> Vec<String> {
    path.components()
        .map(|component| match component {
            Component::Prefix(prefix) => prefix.as_os_str().to_string_lossy().into_owned(),
            Component::RootDir => "\\".to_string(),
            Component::CurDir => ".".to_string(),
            Component::ParentDir => "..".to_string(),
            Component::Normal(part) => part.to_string_lossy().into_owned(),
        })
        .collect()
}

/// 序数大小写不敏感的组件相等判定（可失败）。
///
/// Windows 使用 `CompareStringOrdinal(..., TRUE)`（`src/safety/win.rs`）：
/// 逐字符序数比较，不做多字符大小写展开（`ß` ≠ `SS`）。
/// API 失败返回 `None`，由调用方决定失败方向。
fn component_eq_checked(left: &str, right: &str) -> Option<bool> {
    if left == right {
        return Some(true);
    }
    crate::safety::win::ordinal_eq_checked(left, right)
}

/// 组件级 `same_path` 实现；`unknown_matches` 决定比较失败时的方向。
fn same_path_with<F>(left: &Path, right: &Path, compare: &F, unknown_matches: bool) -> bool
where
    F: Fn(&str, &str) -> Option<bool>,
{
    let left = components(&strip_verbatim(left));
    let right = components(&strip_verbatim(right));
    left.len() == right.len()
        && left
            .iter()
            .zip(right.iter())
            .all(|(a, b)| compare(a, b).unwrap_or(unknown_matches))
}

/// 组件级 `is_within` 实现；`unknown_matches` 决定比较失败时的方向。
fn is_within_with<F>(root: &Path, candidate: &Path, compare: &F, unknown_matches: bool) -> bool
where
    F: Fn(&str, &str) -> Option<bool>,
{
    let root = strip_verbatim(root);
    let candidate = strip_verbatim(candidate);
    let root_parts = components(&root);
    let candidate_parts = components(&candidate);

    if root_parts.is_empty() || candidate_parts.len() < root_parts.len() {
        return false;
    }
    if candidate_parts.iter().any(|part| part == "..") {
        return false;
    }
    root_parts
        .iter()
        .zip(candidate_parts.iter())
        .all(|(left, right)| compare(left, right).unwrap_or(unknown_matches))
}

/// `candidate` 是否位于 `root` 之内（含等于）。
///
/// - 先剥离 verbatim 前缀；
/// - 按组件逐段、序数大小写不敏感比较；
/// - 任意一段是 `..` 直接判为越界；
/// - 比较失败一律判为"不在范围内"（fail-closed）。
pub fn is_within(root: &Path, candidate: &Path) -> bool {
    is_within_with(root, candidate, &component_eq_checked, false)
}

/// 两个路径是否指向同一位置（组件级、序数大小写不敏感）。
///
/// 比较失败一律判为"不同"（fail-closed）。
pub fn same_path(left: &Path, right: &Path) -> bool {
    same_path_with(left, right, &component_eq_checked, false)
}

/// 危险根判断专用：比较失败视为"命中"，从而拒绝（fail-closed）。
pub(crate) fn same_path_unknown_as_match(left: &Path, right: &Path) -> bool {
    same_path_with(left, right, &component_eq_checked, true)
}

/// 危险根判断专用：比较失败视为"命中祖先"，从而拒绝（fail-closed）。
pub(crate) fn is_within_unknown_as_match(root: &Path, candidate: &Path) -> bool {
    is_within_with(root, candidate, &component_eq_checked, true)
}

/// 把相对路径转成 `/` 分隔的字符串，用于 `Finding.file_path`。
pub fn to_slash_path(path: &Path) -> String {
    path.components()
        .filter_map(|component| match component {
            Component::Normal(part) => Some(part.to_string_lossy().to_string()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("/")
}

/// 是否为重解析点（符号链接、junction、mount point 等）。
pub fn is_reparse_point(metadata: &Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
    }
    #[cfg(not(windows))]
    {
        metadata.file_type().is_symlink()
    }
}

/// 是否为云同步占位/离线文件（读取可能触发下载）。
pub fn is_cloud_placeholder(metadata: &Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        metadata.file_attributes() & FILE_ATTRIBUTE_OFFLINE != 0
    }
    #[cfg(not(windows))]
    {
        let _ = metadata;
        false
    }
}

/// 是否为设备路径（`\\.\`、`\\?\GLOBALROOT` 等）。
///
/// 大小写不敏感，并接受正斜杠形式（`//./PhysicalDrive0`）。
pub fn is_device_path(path: &Path) -> bool {
    let text = normalize_separators(&path.to_string_lossy()).to_ascii_lowercase();
    text.starts_with(r"\\.\") || text.starts_with(r"\\?\globalroot")
}

/// 是否为 UNC 网络路径。
///
/// 统一处理正斜杠、反斜杠与混合分隔符，识别普通形式 `\\server\share`
/// 与扩展形式 `\\?\UNC\server\share`——两者都必须在规范化**之前**拒绝。
pub fn is_unc_path(path: &Path) -> bool {
    let text = normalize_separators(&path.to_string_lossy()).to_ascii_lowercase();
    if text.starts_with(r"\\?\unc\") {
        return true;
    }
    text.starts_with(r"\\") && !text.starts_with(r"\\?\")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_verbatim_prefixes() {
        assert_eq!(
            strip_verbatim(Path::new(r"\\?\C:\work\a")),
            PathBuf::from(r"C:\work\a")
        );
        assert_eq!(
            strip_verbatim(Path::new(r"\\?\UNC\server\share\a")),
            PathBuf::from(r"\\server\share\a")
        );
        assert_eq!(
            strip_verbatim(Path::new(r"C:\work\a")),
            PathBuf::from(r"C:\work\a")
        );
    }

    #[test]
    fn strips_extended_unc_prefix_case_insensitively() {
        assert_eq!(
            strip_verbatim(Path::new(r"\\?\UNC\server\share\a")),
            PathBuf::from(r"\\server\share\a")
        );
        assert_eq!(
            strip_verbatim(Path::new(r"\\?\unc\server\share\a")),
            PathBuf::from(r"\\server\share\a")
        );
        // 正斜杠 / 混合分隔符形式。
        assert_eq!(
            strip_verbatim(Path::new(r"//?/UNC/server/share/a")),
            PathBuf::from(r"\\server\share\a")
        );
    }

    #[test]
    fn containment_is_component_based_not_string_prefix() {
        assert!(is_within(
            Path::new(r"C:\work\a"),
            Path::new(r"C:\work\a\b.txt")
        ));
        assert!(is_within(Path::new(r"C:\work\a"), Path::new(r"C:\work\a")));
        // 字符串前缀会误判为包含，组件比较必须拒绝。
        assert!(!is_within(
            Path::new(r"C:\work\a"),
            Path::new(r"C:\work\ab\c.txt")
        ));
        assert!(!is_within(Path::new(r"C:\work\a"), Path::new(r"C:\work")));
    }

    #[test]
    fn containment_is_case_insensitive_and_separator_agnostic() {
        assert!(is_within(
            Path::new(r"C:\WORK\A"),
            Path::new(r"c:\work\a\b.txt")
        ));
        assert!(is_within(
            Path::new(r"\\?\C:\Work\A"),
            Path::new(r"C:\work\a\b.txt")
        ));
        assert!(is_within(
            Path::new(r"C:/work/a"),
            Path::new(r"C:\work\a\b.txt")
        ));
    }

    #[test]
    fn parent_components_are_rejected() {
        assert!(!is_within(
            Path::new(r"C:\work\a"),
            Path::new(r"C:\work\a\..\b")
        ));
    }

    #[test]
    fn comparison_failure_policy_is_configurable() {
        // 比较失败（`None`）时由调用方决定失败方向：
        // 普通包含判断 fail-closed（视为不同/不在范围内），
        // 危险根判断视为命中（从而拒绝）。
        let unknown = |_: &str, _: &str| None;
        let left = Path::new(r"C:\work");
        let right = Path::new(r"c:\WORK");

        assert!(!same_path_with(left, right, &unknown, false));
        assert!(same_path_with(left, right, &unknown, true));

        let child = Path::new(r"C:\work\a");
        assert!(!is_within_with(left, child, &unknown, false));
        assert!(is_within_with(left, child, &unknown, true));
    }

    #[test]
    #[cfg(windows)]
    fn ordinal_comparison_matches_windows_semantics() {
        // 非 ASCII 的简单大小写：Windows 序数忽略大小写视为相同。
        assert!(same_path(
            Path::new("C:\\Work\\\u{00c4}"),
            Path::new("c:\\work\\\u{00e4}")
        ));
        // Unicode 大小写展开陷阱：`ß` 不得被展开成 `SS`。
        assert!(!same_path(
            Path::new("C:\\stra\u{00df}e"),
            Path::new("C:\\STRASSE")
        ));
        assert!(!same_path(
            Path::new("C:\\file\u{00df}"),
            Path::new("C:\\fileSS")
        ));
        // 希腊语末尾 sigma 也不做多字符展开。
        assert!(!same_path(
            Path::new("C:\\\u{03c2}"),
            Path::new("C:\\\u{03a3}\u{03a3}")
        ));
    }

    #[test]
    fn slash_path_uses_forward_slashes() {
        assert_eq!(
            to_slash_path(Path::new(r"configs\agent.json")),
            "configs/agent.json"
        );
    }

    #[test]
    fn detects_device_and_unc_paths_in_all_separator_forms() {
        assert!(is_device_path(Path::new(r"\\.\PhysicalDrive0")));
        assert!(is_device_path(Path::new(r"//./PhysicalDrive0")));
        assert!(is_device_path(Path::new(
            r"\\?\GLOBALROOT\Device\Harddisk0"
        )));
        assert!(is_device_path(Path::new(
            r"\\?\globalroot\Device\Harddisk0"
        )));

        assert!(is_unc_path(Path::new(r"\\server\share")));
        assert!(is_unc_path(Path::new(r"//server/share")));
        assert!(is_unc_path(Path::new(r"\/server\share")));
        assert!(is_unc_path(Path::new(r"\\?\UNC\server\share")));
        assert!(is_unc_path(Path::new(r"\\?\unc\server\share")));
        assert!(is_unc_path(Path::new(r"//?/UNC/server/share")));
        assert!(!is_unc_path(Path::new(r"\\?\C:\work")));
        assert!(!is_unc_path(Path::new(r"C:\work")));
        assert!(!is_unc_path(Path::new(r"C:/work")));
    }
}
