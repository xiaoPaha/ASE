//! 危险扫描根守卫（`specs/PATH_AND_FILE_SAFETY.md` §9）。
//!
//! 守卫拆成两层，**可覆盖性不同**：
//!
//! | 层 | 内容 | 是否可被 `--allow-broad-root` 覆盖 |
//! |---|---|---|
//! | 硬拒绝 [`check_hard_raw`] / [`check_hard_canonical`] | 设备路径、UNC、网络驱动器 | **否** |
//! | 危险根 [`check_dangerous`] | 盘符根、家目录本身、家目录祖先 | 是 |
//!
//! 顺序要求：先 [`check_hard_raw`]（不触碰文件系统），再规范化，
//! 再 [`check_hard_canonical`]，最后按需 [`check_dangerous`]。

use crate::safety::path::{
    is_device_path, is_reparse_point, is_unc_path, is_within_unknown_as_match,
    same_path_unknown_as_match, strip_verbatim,
};
use crate::safety::win;
use std::path::{Component, Path, PathBuf};

/// 重解析点链的最大跳数。
const MAX_LINK_HOPS: usize = 64;

/// 根路径解析失败。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RootResolveError {
    /// 被安全策略拒绝。
    Rejected(String),
    /// 路径不存在。
    NotFound(String),
    /// 无法读取或解析。
    Unreadable(String),
}

/// 链接探测抽象：**只读取链接自身信息，不跟随目标**。
///
/// 抽象出来是为了用确定性测试证明"中间组件 junction 指向 UNC 时，
/// 拒绝发生在任何网络访问之前"（见测试中的 `FakeProbe`）。
pub(crate) trait LinkProbe {
    fn is_reparse(&self, path: &Path) -> std::io::Result<bool>;
    fn read_link_target(&self, path: &Path) -> std::io::Result<PathBuf>;
    /// 目标盘符是否为映射网络驱动器（必须可注入，才能确定性测试顺序）。
    fn drive_is_remote(&self, drive_root: &Path) -> bool;
}

pub(crate) struct FsProbe;

impl LinkProbe for FsProbe {
    fn is_reparse(&self, path: &Path) -> std::io::Result<bool> {
        Ok(is_reparse_point(&std::fs::symlink_metadata(path)?))
    }

    fn read_link_target(&self, path: &Path) -> std::io::Result<PathBuf> {
        std::fs::read_link(path)
    }

    fn drive_is_remote(&self, drive_root: &Path) -> bool {
        win::is_remote_drive(drive_root)
    }
}

/// 在打开/规范化之前解析根路径**所有**组件的重解析点。
///
/// 逐组件（而非只检查最终组件）使用 `symlink_metadata` + `read_link`：
/// - 任何一步都只读取链接自身，不访问目标；
/// - 发现链接后先用 [`check_hard_raw`] 检查目标，UNC/设备目标在此拒绝；
/// - 拒绝之后不会继续探测更深的子路径，因此不会触发网络访问。
pub fn resolve_root(path: &Path) -> Result<PathBuf, RootResolveError> {
    resolve_root_with(&FsProbe, path)
}

pub(crate) fn resolve_root_with(
    probe: &dyn LinkProbe,
    path: &Path,
) -> Result<PathBuf, RootResolveError> {
    check_hard_raw(path).map_err(RootResolveError::Rejected)?;
    // F1：在探测任何组件（symlink_metadata）之前先拒绝网络驱动器输入，
    // 否则 `Z:\work` 会在 first_reparse 中先触发 SMB。
    check_hard_drive_with(probe, path).map_err(RootResolveError::Rejected)?;

    let mut current = std::path::absolute(path).map_err(|error| {
        RootResolveError::Unreadable(format!(
            "无法取得绝对路径 {}：{error}",
            path.to_string_lossy()
        ))
    })?;
    check_hard_raw(&current).map_err(RootResolveError::Rejected)?;
    check_hard_drive_with(probe, &current).map_err(RootResolveError::Rejected)?;

    for _ in 0..MAX_LINK_HOPS {
        let Some((prefix, target)) = first_reparse(probe, &current)? else {
            return Ok(current);
        };

        // 关键顺序：先拒绝目标（UNC/设备/网络驱动器），再考虑继续解析，
        // 绝不探测被拒绝目标内部（否则 symlink_metadata 会先触发网络访问）。
        check_hard_raw(&target).map_err(RootResolveError::Rejected)?;
        check_hard_drive_with(probe, &target).map_err(RootResolveError::Rejected)?;

        let rest = current.strip_prefix(&prefix).unwrap_or(Path::new(""));
        let base = if target.is_absolute() {
            target
        } else {
            prefix
                .parent()
                .map(|parent| parent.join(&target))
                .unwrap_or(target)
        };
        let next = base.join(rest);
        current = std::path::absolute(&next)
            .map_err(|error| RootResolveError::Unreadable(format!("无法规范化路径：{error}")))?;
        check_hard_raw(&current).map_err(RootResolveError::Rejected)?;
        check_hard_drive_with(probe, &current).map_err(RootResolveError::Rejected)?;
    }
    Err(RootResolveError::Unreadable(
        "根路径的重解析点层级过深".to_string(),
    ))
}

/// 找到路径中第一个重解析点组件，返回（该组件前缀，链接目标）。
fn first_reparse(
    probe: &dyn LinkProbe,
    path: &Path,
) -> Result<Option<(PathBuf, PathBuf)>, RootResolveError> {
    let components: Vec<Component<'_>> = path.components().collect();
    for index in 0..components.len() {
        let component = components[index];
        match component {
            Component::Prefix(_) | Component::RootDir | Component::CurDir => continue,
            Component::ParentDir => {
                return Err(RootResolveError::Unreadable(
                    "路径包含无法解析的 `..` 组件".to_string(),
                ))
            }
            Component::Normal(_) => {}
        }
        let prefix: PathBuf = components.iter().take(index + 1).collect();
        match probe.is_reparse(&prefix) {
            Ok(false) => {}
            Ok(true) => {
                let target = probe
                    .read_link_target(&prefix)
                    .map_err(|error| probe_error(&prefix, &error))?;
                return Ok(Some((prefix, target)));
            }
            Err(error) => return Err(probe_error(&prefix, &error)),
        }
    }
    Ok(None)
}

fn probe_error(path: &Path, error: &std::io::Error) -> RootResolveError {
    let message = format!("无法检查路径 {}：{error}", path.to_string_lossy());
    match error.kind() {
        std::io::ErrorKind::NotFound => RootResolveError::NotFound(message),
        _ => RootResolveError::Unreadable(message),
    }
}

/// 与 [`check_hard_drive`] 相同，但盘符类型来自可注入的探针（便于确定性测试）。
fn check_hard_drive_with(probe: &dyn LinkProbe, path: &Path) -> Result<(), String> {
    let path = strip_verbatim(path);
    if let Some(drive_root) = drive_root_of(&path) {
        if probe.drive_is_remote(&drive_root) {
            return Err(format!(
                "不允许扫描网络驱动器：{}",
                drive_root.to_string_lossy()
            ));
        }
    }
    Ok(())
}

/// 扫描对象类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RootKind {
    /// 目录模式。
    Directory,
    /// 单文件 / 配置列表模式。
    File,
}

/// 规范化前的**硬拒绝**：设备路径与 UNC 一律拒绝，不可覆盖。
///
/// 包含扩展形式 `\\?\UNC\server\share`（大小写不敏感）。
pub fn check_hard_raw(path: &Path) -> Result<(), String> {
    if is_device_path(path) {
        return Err("不允许扫描设备路径".to_string());
    }
    if is_unc_path(path) {
        return Err("不允许扫描 UNC 网络路径".to_string());
    }
    Ok(())
}

/// **不可覆盖**：网络驱动器（按盘符判断）。
///
/// 句柄最终路径可能是 `\\?\Volume{GUID}\...`，无法从中看出盘符；因此必须
/// 在解析后的 DOS 形式路径上单独检查映射网络驱动器。
pub fn check_hard_drive(path: &Path) -> Result<(), String> {
    let path = strip_verbatim(path);
    if let Some(drive_root) = drive_root_of(&path) {
        if win::is_remote_drive(&drive_root) {
            return Err(format!(
                "不允许扫描网络驱动器：{}",
                drive_root.to_string_lossy()
            ));
        }
    }
    Ok(())
}

/// 规范化后的**硬拒绝**：网络驱动器、UNC、设备路径一律拒绝，不可覆盖。
pub fn check_hard_canonical(canonical: &Path) -> Result<(), String> {
    let canonical = strip_verbatim(canonical);
    if is_unc_path(&canonical) {
        return Err("不允许扫描 UNC 网络路径".to_string());
    }
    if is_device_path(&canonical) {
        return Err("不允许扫描设备路径".to_string());
    }
    if let Some(drive_root) = drive_root_of(&canonical) {
        if win::is_remote_drive(&drive_root) {
            return Err(format!(
                "不允许扫描网络驱动器：{}",
                drive_root.to_string_lossy()
            ));
        }
    }
    Ok(())
}

/// **可覆盖**的危险根：盘符/卷根、家目录本身、家目录祖先。
pub fn check_dangerous(canonical: &Path, kind: RootKind) -> Result<(), String> {
    // 卷根（`\\?\Volume{GUID}\`）在句柄最终路径中很常见（卷没有 DOS 盘符时），
    // 它等价于盘符根，必须拒绝。
    if is_volume_root(canonical) {
        return Err("不允许扫描卷根目录".to_string());
    }

    let canonical = strip_verbatim(canonical);

    if is_drive_root(&canonical) {
        return Err("不允许扫描盘符根目录".to_string());
    }

    if kind == RootKind::Directory {
        if let Some(home) = home_dir() {
            // 危险根判断使用"比较失败即命中"的策略：
            // `CompareStringOrdinal` 失败时拒绝而不是放行。
            if same_path_unknown_as_match(&canonical, &home) {
                return Err("不允许扫描用户家目录本身".to_string());
            }
            if is_within_unknown_as_match(&canonical, &home) {
                return Err("不允许扫描用户家目录的祖先目录".to_string());
            }
        }
    }

    Ok(())
}

/// 是否为卷根（`\\?\Volume{GUID}\`）。
fn is_volume_root(path: &Path) -> bool {
    let text =
        crate::safety::path::normalize_separators(&path.to_string_lossy()).to_ascii_lowercase();
    let trimmed = text.trim_end_matches('\\');
    let Some(rest) = trimmed.strip_prefix(r"\\?\volume{") else {
        return false;
    };
    rest.ends_with('}') && !rest[..rest.len().saturating_sub(1)].contains('\\')
}

/// 是否为盘符根（`C:\`）。
fn is_drive_root(path: &Path) -> bool {
    let mut components = path.components();
    matches!(components.next(), Some(Component::Prefix(_)))
        && matches!(components.next(), Some(Component::RootDir))
        && components.next().is_none()
}

/// 取路径所在盘的根（`C:\`）。
fn drive_root_of(path: &Path) -> Option<PathBuf> {
    let mut components = path.components();
    match components.next()? {
        Component::Prefix(prefix) => {
            let name = prefix.as_os_str().to_string_lossy();
            Some(PathBuf::from(format!("{name}\\")))
        }
        _ => None,
    }
}

/// 用户家目录（Windows 用 `USERPROFILE`，其它平台用 `HOME`）。
///
/// 使用**句柄最终路径**表示，与扫描根/文件最终路径（可能是
/// `\\?\Volume{GUID}\...`）保持同一种表示，避免表示差异导致比较失效。
fn home_dir() -> Option<PathBuf> {
    let raw = std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME"))?;
    let path = PathBuf::from(raw);
    win::final_path_of_path_no_follow(&path)
        .ok()
        .flatten()
        .or_else(|| std::fs::canonicalize(&path).ok())
        .or(Some(path))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hard_raw_rejects_device_and_unc_including_verbatim() {
        assert!(check_hard_raw(Path::new(r"\\.\PhysicalDrive0")).is_err());
        assert!(check_hard_raw(Path::new(r"\\?\GLOBALROOT\Device\X")).is_err());
        assert!(check_hard_raw(Path::new(r"\\server\share")).is_err());
        assert!(check_hard_raw(Path::new(r"\\?\UNC\server\share")).is_err());
        assert!(check_hard_raw(Path::new(r"\\?\unc\server\share")).is_err());
        assert!(check_hard_raw(Path::new(r"C:\work")).is_ok());
        assert!(check_hard_raw(Path::new(r"\\?\C:\work")).is_ok());
    }

    #[test]
    fn dangerous_rejects_drive_root_but_hard_checks_do_not() {
        // 纯字符串判定，不访问文件系统。
        assert!(check_dangerous(Path::new(r"C:\"), RootKind::Directory).is_err());
        assert!(check_dangerous(Path::new(r"C:\work"), RootKind::Directory).is_ok());
    }

    #[test]
    fn hard_canonical_accepts_local_drive() {
        assert!(check_hard_canonical(Path::new(r"C:\")).is_ok());
    }

    #[test]
    fn hard_canonical_rejects_unc_and_device_forms() {
        for path in [
            r"\\server\share",
            r"\\?\UNC\server\share",
            r"//server/share",
            r"\\.\PhysicalDrive0",
        ] {
            assert!(
                check_hard_canonical(Path::new(path)).is_err(),
                "path={path}"
            );
        }
    }

    #[test]
    fn resolve_root_rejects_unc_and_reports_missing() {
        assert!(matches!(
            resolve_root(Path::new(r"\\?\UNC\server\share")),
            Err(RootResolveError::Rejected(_))
        ));
        assert!(matches!(
            resolve_root(Path::new("definitely-missing-root-xyz")),
            Err(RootResolveError::NotFound(_))
        ));
    }

    #[test]
    #[cfg(windows)]
    fn middle_component_junction_to_unc_is_rejected_before_probing_child() {
        use std::cell::RefCell;

        struct FakeProbe {
            links: Vec<(PathBuf, PathBuf)>,
            accessed: RefCell<Vec<PathBuf>>,
        }

        impl LinkProbe for FakeProbe {
            fn is_reparse(&self, path: &Path) -> std::io::Result<bool> {
                self.accessed.borrow_mut().push(path.to_path_buf());
                Ok(self.links.iter().any(|(link, _)| link == path))
            }

            fn read_link_target(&self, path: &Path) -> std::io::Result<PathBuf> {
                Ok(self
                    .links
                    .iter()
                    .find(|(link, _)| link == path)
                    .map(|(_, target)| target.clone())
                    .expect("link must exist"))
            }

            fn drive_is_remote(&self, _drive_root: &Path) -> bool {
                false
            }
        }

        let link = PathBuf::from(r"C:\work\a\link");
        let unc_target = PathBuf::from(r"\\203.0.113.1\share");
        let probe = FakeProbe {
            links: vec![(link.clone(), unc_target)],
            accessed: RefCell::new(Vec::new()),
        };

        // 中间组件 junction：更深的子路径绝不能被探测。
        let result = resolve_root_with(&probe, Path::new(r"C:\work\a\link\child"));
        assert!(matches!(result, Err(RootResolveError::Rejected(_))));

        let accessed = probe.accessed.borrow();
        assert!(!accessed
            .iter()
            .any(|path| path == Path::new(r"C:\work\a\link\child")));
        assert!(!accessed.iter().any(|path| path.starts_with(r"\\")));
        assert!(accessed.iter().any(|path| path == &link));
    }

    #[test]
    #[cfg(windows)]
    fn final_component_junction_to_unc_is_rejected() {
        use std::cell::RefCell;

        struct FakeProbe {
            links: Vec<(PathBuf, PathBuf)>,
            accessed: RefCell<Vec<PathBuf>>,
        }

        impl LinkProbe for FakeProbe {
            fn is_reparse(&self, path: &Path) -> std::io::Result<bool> {
                self.accessed.borrow_mut().push(path.to_path_buf());
                Ok(self.links.iter().any(|(link, _)| link == path))
            }

            fn read_link_target(&self, path: &Path) -> std::io::Result<PathBuf> {
                Ok(self
                    .links
                    .iter()
                    .find(|(link, _)| link == path)
                    .map(|(_, target)| target.clone())
                    .expect("link must exist"))
            }

            fn drive_is_remote(&self, _drive_root: &Path) -> bool {
                false
            }
        }

        let link = PathBuf::from(r"C:\work\link");
        let probe = FakeProbe {
            links: vec![(link.clone(), PathBuf::from(r"\\203.0.113.1\share"))],
            accessed: RefCell::new(Vec::new()),
        };
        let result = resolve_root_with(&probe, &link);
        assert!(matches!(result, Err(RootResolveError::Rejected(_))));
        assert!(!probe
            .accessed
            .borrow()
            .iter()
            .any(|path| path.starts_with(r"\\")));
    }

    #[test]
    #[cfg(windows)]
    fn junction_to_mapped_network_drive_is_rejected_before_probe() {
        use std::cell::RefCell;

        struct FakeProbe {
            links: Vec<(PathBuf, PathBuf)>,
            remote: Vec<PathBuf>,
            accessed: RefCell<Vec<PathBuf>>,
        }

        impl LinkProbe for FakeProbe {
            fn is_reparse(&self, path: &Path) -> std::io::Result<bool> {
                self.accessed.borrow_mut().push(path.to_path_buf());
                Ok(self.links.iter().any(|(link, _)| link == path))
            }

            fn read_link_target(&self, path: &Path) -> std::io::Result<PathBuf> {
                Ok(self
                    .links
                    .iter()
                    .find(|(link, _)| link == path)
                    .map(|(_, target)| target.clone())
                    .expect("link must exist"))
            }

            fn drive_is_remote(&self, drive_root: &Path) -> bool {
                let candidate = drive_root.to_string_lossy();
                self.remote
                    .iter()
                    .any(|root| root.to_string_lossy().eq_ignore_ascii_case(&candidate))
            }
        }

        let link = PathBuf::from(r"C:\work\link");
        let probe = FakeProbe {
            links: vec![(link.clone(), PathBuf::from(r"Z:\"))],
            remote: vec![PathBuf::from(r"Z:\")],
            accessed: RefCell::new(Vec::new()),
        };

        let result = resolve_root_with(&probe, Path::new(r"C:\work\link\child"));
        assert!(
            matches!(result, Err(RootResolveError::Rejected(_))),
            "result={result:?}"
        );

        let accessed = probe.accessed.borrow();
        assert!(!accessed
            .iter()
            .any(|path| path == Path::new(r"C:\work\link\child")));
        assert!(
            !accessed
                .iter()
                .any(|path| path.to_string_lossy().starts_with("Z:")),
            "不得探测映射网络驱动器上的任何路径"
        );
    }

    #[test]
    #[cfg(windows)]
    fn direct_mapped_drive_input_is_rejected_before_any_probe() {
        use std::cell::RefCell;

        struct FakeProbe {
            remote: Vec<PathBuf>,
            accessed: RefCell<Vec<PathBuf>>,
        }

        impl LinkProbe for FakeProbe {
            fn is_reparse(&self, path: &Path) -> std::io::Result<bool> {
                self.accessed.borrow_mut().push(path.to_path_buf());
                Ok(false)
            }

            fn read_link_target(&self, _path: &Path) -> std::io::Result<PathBuf> {
                unreachable!("不应需要读取链接目标")
            }

            fn drive_is_remote(&self, drive_root: &Path) -> bool {
                let candidate = drive_root.to_string_lossy();
                self.remote
                    .iter()
                    .any(|root| root.to_string_lossy().eq_ignore_ascii_case(&candidate))
            }
        }

        let probe = FakeProbe {
            remote: vec![PathBuf::from(r"Z:\")],
            accessed: RefCell::new(Vec::new()),
        };
        let result = resolve_root_with(&probe, Path::new(r"Z:\work"));
        assert!(
            matches!(result, Err(RootResolveError::Rejected(_))),
            "result={result:?}"
        );
        assert!(
            probe.accessed.borrow().is_empty(),
            "拒绝映射网络驱动器之前不得探测任何路径"
        );
    }

    #[test]
    #[cfg(windows)]
    fn relative_link_target_with_parent_components_is_resolved_lexically() {
        use std::cell::RefCell;

        struct FakeProbe {
            links: Vec<(PathBuf, PathBuf)>,
            accessed: RefCell<Vec<PathBuf>>,
        }

        impl LinkProbe for FakeProbe {
            fn is_reparse(&self, path: &Path) -> std::io::Result<bool> {
                self.accessed.borrow_mut().push(path.to_path_buf());
                Ok(self.links.iter().any(|(link, _)| link == path))
            }

            fn read_link_target(&self, path: &Path) -> std::io::Result<PathBuf> {
                Ok(self
                    .links
                    .iter()
                    .find(|(link, _)| link == path)
                    .map(|(_, target)| target.clone())
                    .expect("link must exist"))
            }

            fn drive_is_remote(&self, _drive_root: &Path) -> bool {
                false
            }
        }

        let link = PathBuf::from(r"C:\work\sub\link");
        let probe = FakeProbe {
            links: vec![(link.clone(), PathBuf::from(r"..\outside"))],
            accessed: RefCell::new(Vec::new()),
        };
        let result = resolve_root_with(&probe, Path::new(r"C:\work\sub\link\child"));
        assert_eq!(
            result.expect("相对链接应可解析"),
            PathBuf::from(r"C:\work\outside\child")
        );
        assert!(!probe
            .accessed
            .borrow()
            .iter()
            .any(|path| path.starts_with(r"\\")));
    }

    #[test]
    #[cfg(windows)]
    fn rejects_home_and_home_ancestors_but_allows_subdirectories() {
        let home = match home_dir() {
            Some(home) => home,
            None => return,
        };
        assert!(check_dangerous(&home, RootKind::Directory).is_err());

        if let Some(parent) = home.parent() {
            assert!(check_dangerous(parent, RootKind::Directory).is_err());
        }

        // 家目录下的普通子目录应允许（存在时）。
        let probe = home.join("agentguard-guard-probe");
        let _ = std::fs::create_dir_all(&probe);
        let canonical = std::fs::canonicalize(&probe).unwrap_or(probe.clone());
        assert!(check_dangerous(&canonical, RootKind::Directory).is_ok());
        let _ = std::fs::remove_dir(&probe);
    }
}
