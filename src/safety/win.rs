//! Windows 专有的安全能力（原始 Win32 FFI，不引入 crate 依赖）。
//!
//! 只暴露两件事：
//! - 判断盘符是否为网络驱动器（`GetDriveTypeW`）；
//! - 通过文件句柄取最终路径（`GetFinalPathNameByHandleW`），用于打开后复核文件确实位于授权根内。
//!
//! 非 Windows 平台提供保守的降级实现，调用方必须把 `None` 视为"无法验证"。

#[cfg(windows)]
mod imp {
    use std::ffi::OsString;
    use std::io;
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use std::os::windows::io::AsRawHandle;
    use std::path::{Path, PathBuf};

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetDriveTypeW(lp_root_path_name: *const u16) -> u32;
        fn GetFinalPathNameByHandleW(
            h_file: *mut core::ffi::c_void,
            lpsz_file_path: *mut u16,
            cch_file_path: u32,
            dw_flags: u32,
        ) -> u32;
        fn CompareStringOrdinal(
            lp_string1: *const u16,
            cch_count1: i32,
            lp_string2: *const u16,
            cch_count2: i32,
            b_ignore_case: i32,
        ) -> i32;
        fn GetShortPathNameW(
            lpsz_long_path: *const u16,
            lpsz_short_path: *mut u16,
            cch_buffer: u32,
        ) -> u32;
        fn MoveFileExW(
            lp_existing_file_name: *const u16,
            lp_new_file_name: *const u16,
            dw_flags: u32,
        ) -> i32;
    }

    const DRIVE_REMOTE: u32 = 4;
    const FILE_NAME_NORMALIZED: u32 = 0x0;
    const VOLUME_NAME_DOS: u32 = 0x1;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const CSTR_EQUAL: i32 = 2;
    const CSTR_LESS_THAN: i32 = 1;
    const CSTR_GREATER_THAN: i32 = 3;

    /// 判断盘符路径（如 `C:\`）是否为网络驱动器。
    pub fn is_remote_drive(drive_root: &Path) -> bool {
        let mut wide: Vec<u16> = drive_root.as_os_str().encode_wide().collect();
        wide.push(0);
        // SAFETY: `wide` 以 NUL 结尾，指针在调用期间有效。
        let drive_type = unsafe { GetDriveTypeW(wide.as_ptr()) };
        drive_type == DRIVE_REMOTE
    }

    /// Windows 序数大小写不敏感比较（`CompareStringOrdinal`）。
    ///
    /// 返回 `Some(ordering)`；API 失败时返回 `None`，调用方必须按"不相等"处理。
    /// 该比较是逐字符的序数比较，**不会**做 `ß -> SS` 这类多字符大小写展开，
    /// 因此不会把不同路径误判为相同。
    pub fn compare_ordinal_ignore_case(left: &str, right: &str) -> Option<std::cmp::Ordering> {
        let left: Vec<u16> = left.encode_utf16().collect();
        let right: Vec<u16> = right.encode_utf16().collect();
        // SAFETY: 两个缓冲区在调用期间有效，长度与指针一致。
        let result = unsafe {
            CompareStringOrdinal(
                left.as_ptr(),
                left.len() as i32,
                right.as_ptr(),
                right.len() as i32,
                1,
            )
        };
        match result {
            CSTR_LESS_THAN => Some(std::cmp::Ordering::Less),
            CSTR_EQUAL => Some(std::cmp::Ordering::Equal),
            CSTR_GREATER_THAN => Some(std::cmp::Ordering::Greater),
            _ => None,
        }
    }

    /// 序数大小写不敏感相等判定；API 失败时保守返回 `false`。
    pub fn ordinal_eq(left: &str, right: &str) -> bool {
        compare_ordinal_ignore_case(left, right) == Some(std::cmp::Ordering::Equal)
    }

    /// 序数大小写不敏感相等判定；API 失败时返回 `None`（调用方决定失败方向）。
    pub fn ordinal_eq_checked(left: &str, right: &str) -> Option<bool> {
        compare_ordinal_ignore_case(left, right)
            .map(|ordering| ordering == std::cmp::Ordering::Equal)
    }

    /// 打开路径并取它的最终路径（用于把根与文件统一成同一种路径表示）。
    pub fn final_path_of_path(path: &Path) -> io::Result<Option<PathBuf>> {
        use std::os::windows::fs::OpenOptionsExt;

        let metadata = std::fs::metadata(path)?;
        let mut options = std::fs::OpenOptions::new();
        options.read(true);
        if metadata.is_dir() {
            // 打开目录句柄需要 BACKUP_SEMANTICS。
            options.custom_flags(FILE_FLAG_BACKUP_SEMANTICS);
        }
        let handle = options.open(path)?;
        final_path(&handle)
    }

    /// 打开路径并取最终路径，但**不跟随最终组件的重解析点**。
    ///
    /// 用于在规范化前确认"根最终组件不是链接"；若路径组件在打开前被替换为
    /// 指向 UNC 的 junction，`FILE_FLAG_OPEN_REPARSE_POINT` 会打开链接本身，
    /// 不会触发目标访问。
    pub fn final_path_of_path_no_follow(path: &Path) -> io::Result<Option<PathBuf>> {
        use std::os::windows::fs::OpenOptionsExt;

        let mut options = std::fs::OpenOptions::new();
        options
            .read(true)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT);
        let handle = options.open(path)?;
        final_path(&handle)
    }

    /// 取路径的 8.3 短名；卷未启用 8.3 时返回 `None`。
    pub fn short_path_of_path(path: &Path) -> io::Result<Option<PathBuf>> {
        let wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
        let mut buffer = vec![0u16; 260];
        loop {
            // SAFETY: 输入以 NUL 结尾，缓冲区长度与指针一致。
            let len = unsafe {
                GetShortPathNameW(wide.as_ptr(), buffer.as_mut_ptr(), buffer.len() as u32)
            };
            if len == 0 {
                return Err(io::Error::last_os_error());
            }
            let required = len as usize;
            if required < buffer.len() {
                buffer.truncate(required);
                return Ok(Some(PathBuf::from(OsString::from_wide(&buffer))));
            }
            buffer.resize(required + 1, 0);
        }
    }

    /// 原子替换文件（目标存在时）；失败返回错误。
    pub fn replace_file(source: &Path, destination: &Path) -> io::Result<()> {
        const MOVEFILE_REPLACE_EXISTING: u32 = 0x1;
        const MOVEFILE_WRITE_THROUGH: u32 = 0x8;
        let source: Vec<u16> = source.as_os_str().encode_wide().chain(Some(0)).collect();
        let destination: Vec<u16> = destination
            .as_os_str()
            .encode_wide()
            .chain(Some(0))
            .collect();
        // SAFETY: 两个路径均以 NUL 结尾，指针在调用期间有效。
        let result = unsafe {
            MoveFileExW(
                source.as_ptr(),
                destination.as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        };
        if result == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    /// 通过句柄取得最终路径（Dos 卷路径形式，通常带 `\\?\` 前缀）。
    pub fn final_path(file: &std::fs::File) -> io::Result<Option<PathBuf>> {
        let handle = file.as_raw_handle();
        let mut buffer = vec![0u16; 260];
        loop {
            // SAFETY: 句柄来自有效的 `File`；缓冲区长度与指针一致。
            let len = unsafe {
                GetFinalPathNameByHandleW(
                    handle,
                    buffer.as_mut_ptr(),
                    buffer.len() as u32,
                    FILE_NAME_NORMALIZED | VOLUME_NAME_DOS,
                )
            };
            if len == 0 {
                return Err(io::Error::last_os_error());
            }
            let required = len as usize;
            if required < buffer.len() {
                buffer.truncate(required);
                break;
            }
            buffer.resize(required + 1, 0);
        }
        let path = PathBuf::from(OsString::from_wide(&buffer));
        Ok(Some(path))
    }
}

#[cfg(not(windows))]
mod imp {
    use std::io;
    use std::path::{Path, PathBuf};

    /// 非 Windows 平台无法可靠判断网络驱动器，保守返回 false。
    pub fn is_remote_drive(_drive_root: &Path) -> bool {
        false
    }

    /// 非 Windows 平台无法从句柄取最终路径。
    pub fn final_path(_file: &std::fs::File) -> io::Result<Option<PathBuf>> {
        Ok(None)
    }

    /// 非 Windows 平台没有 Windows 序数语义；提供 ASCII 保守回退。
    pub fn compare_ordinal_ignore_case(left: &str, right: &str) -> Option<std::cmp::Ordering> {
        let left = left.to_ascii_lowercase();
        let right = right.to_ascii_lowercase();
        Some(left.cmp(&right))
    }

    /// 非 Windows 平台的保守相等判定（仅 ASCII 大小写不敏感）。
    pub fn ordinal_eq(left: &str, right: &str) -> bool {
        left.eq_ignore_ascii_case(right)
    }

    /// 非 Windows 平台：ASCII 比较总是可给出确定结果。
    pub fn ordinal_eq_checked(left: &str, right: &str) -> Option<bool> {
        Some(left.eq_ignore_ascii_case(right))
    }

    /// 非 Windows 平台无法从句柄取最终路径。
    pub fn final_path_of_path(_path: &Path) -> io::Result<Option<PathBuf>> {
        Ok(None)
    }

    /// 非 Windows 平台无法从句柄取最终路径。
    pub fn final_path_of_path_no_follow(_path: &Path) -> io::Result<Option<PathBuf>> {
        Ok(None)
    }

    /// 非 Windows 平台没有 8.3 短名。
    pub fn short_path_of_path(_path: &Path) -> io::Result<Option<PathBuf>> {
        Ok(None)
    }

    /// 非 Windows 平台：先删除再重命名（非原子，仅测试用）。
    pub fn replace_file(source: &Path, destination: &Path) -> io::Result<()> {
        if destination.exists() {
            std::fs::remove_file(destination)?;
        }
        std::fs::rename(source, destination)
    }
}

pub use imp::{
    compare_ordinal_ignore_case, final_path, final_path_of_path, final_path_of_path_no_follow,
    is_remote_drive, ordinal_eq, ordinal_eq_checked, replace_file, short_path_of_path,
};
