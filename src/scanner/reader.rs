//! 安全读取：打开后复核句柄身份与最终路径，再按类别返回文本或跳过原因。
//!
//! 这一层是 TOCTOU 的第二道防线：遍历阶段的判定可能在打开前被替换，
//! 因此打开后必须重新验证"不是重解析点、仍在授权根内、大小未变"。
//!
//! **fail-closed 策略**：任何一项无法验证（包括平台不支持句柄级路径查询）都
//! 直接拒绝读取，绝不回退到"仅按路径字符串比较"的放行逻辑。
//!
//! ## 截止时间与阻塞 I/O
//!
//! 读取使用**分块循环**，每块之间检查共享截止时间，超时立即返回
//! [`ReadError::Timeout`]。但同步文件 I/O 的**单次** `read` 调用无法被强制中断：
//! 若底层存储/文件系统长期阻塞，该次调用会一直等待。安全边界是：
//! - 不访问网络路径（UNC/网络驱动器在根守卫阶段已拒绝）；
//! - 单次阻塞的时间由操作系统与存储决定，本工具无法给出硬上限；
//! - 这一点在 README 与整改报告中明确披露，不宣称"可严格中断"。

use super::{FileMeta, ScanConfig, ScanScope};
use crate::findings::SkipReason;
use crate::safety::path::{is_cloud_placeholder, is_reparse_point, is_within, same_path};
use crate::safety::win;
use std::fs::OpenOptions;
use std::io::{ErrorKind, Read};
use std::time::Instant;

/// 单次读取块大小（分块可让截止时间更及时生效）。
const READ_CHUNK_BYTES: usize = 8 * 1024;

/// 读取结果：文本，或一个明确的跳过原因。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileBody {
    /// 合法 UTF-8 文本（已剥离 BOM）。
    Text(String),
    /// 不应作为文本处理（二进制、UTF-16、非法 UTF-8、超限等）。
    Skipped(SkipReason),
}

/// 读取错误。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadError {
    /// 打开时文件已不存在。
    NotFound,
    /// 权限不足。
    PermissionDenied,
    /// 已超过扫描截止时间。
    Timeout,
    /// 安全校验失败（fail-closed）。
    Security(String),
    /// 其它 I/O 错误。
    Io(String),
}

/// 使用扫描范围自带的共享截止时间读取。
///
/// 调用方无法借此重置时间预算——deadline 来自 [`ScanScope`]。
pub fn read_text(
    scope: &ScanScope,
    file: &FileMeta,
    config: &ScanConfig,
) -> Result<FileBody, ReadError> {
    read_text_until(scope, file, config, scope.deadline())
}

/// 在显式截止时间下读取。
///
/// 传入的 `deadline` 只能**收紧**，不能放宽：实际使用
/// `min(deadline, scope.deadline())`，因此不会为已开始的扫描重新分配完整预算。
pub fn read_text_until(
    scope: &ScanScope,
    file: &FileMeta,
    config: &ScanConfig,
    deadline: Instant,
) -> Result<FileBody, ReadError> {
    let deadline = deadline.min(scope.deadline());
    if Instant::now() >= deadline {
        return Err(ReadError::Timeout);
    }

    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // 不跟随最终组件的重解析点；即使它是链接，也只打开链接本身。
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }

    let mut handle = options.open(file.absolute_path()).map_err(map_open_error)?;
    let metadata = handle
        .metadata()
        .map_err(|error| ReadError::Io(error.to_string()))?;

    if is_reparse_point(&metadata) {
        return Ok(FileBody::Skipped(SkipReason::ReparsePoint));
    }
    if is_cloud_placeholder(&metadata) {
        return Ok(FileBody::Skipped(SkipReason::CloudPlaceholder));
    }
    if !metadata.is_file() {
        return Err(ReadError::Security("句柄指向的不是常规文件".to_string()));
    }

    verify_containment(scope, &handle)?;

    if metadata.len() > config.limits.max_file_size {
        return Ok(FileBody::Skipped(SkipReason::TooLarge));
    }

    let buffer = match read_body(&mut handle, config.limits.max_file_size, deadline)? {
        BodyRead::Data(buffer) => buffer,
        BodyRead::TooLarge => return Ok(FileBody::Skipped(SkipReason::TooLarge)),
    };

    if buffer.starts_with(&[0xFF, 0xFE]) || buffer.starts_with(&[0xFE, 0xFF]) {
        return Ok(FileBody::Skipped(SkipReason::Utf16Unsupported));
    }
    if buffer.iter().take(8192).any(|byte| *byte == 0) {
        return Ok(FileBody::Skipped(SkipReason::Binary));
    }
    let text = match String::from_utf8(buffer) {
        Ok(text) => text,
        Err(_) => return Ok(FileBody::Skipped(SkipReason::InvalidUtf8)),
    };
    let text = text.strip_prefix('\u{feff}').unwrap_or(&text).to_string();
    Ok(FileBody::Text(text))
}

enum BodyRead {
    Data(Vec<u8>),
    TooLarge,
}

/// 分块读取并逐块检查截止时间；超过上限立即停止。
///
/// 边界：`limit` 可以是 `0` 或 `u64::MAX`，实现中不做 `limit + 1` 运算，
/// 因此不会溢出。`buffer.len()` 恒不超过 `limit`。
fn read_body<R: Read>(
    reader: &mut R,
    limit: u64,
    deadline: Instant,
) -> Result<BodyRead, ReadError> {
    let mut buffer = Vec::new();
    let mut chunk = [0u8; READ_CHUNK_BYTES];
    loop {
        if Instant::now() >= deadline {
            return Err(ReadError::Timeout);
        }
        let remaining = limit - buffer.len() as u64;
        // 已达上限时再读 1 字节用于判断"是否还有更多内容"，不参与缓冲。
        let want = if remaining == 0 {
            1
        } else {
            chunk.len().min(remaining as usize)
        };
        let read = reader
            .read(&mut chunk[..want])
            .map_err(|error| map_io_error(&error))?;
        if read == 0 {
            return Ok(BodyRead::Data(buffer));
        }
        if buffer.len() as u64 + read as u64 > limit {
            return Ok(BodyRead::TooLarge);
        }
        buffer.extend_from_slice(&chunk[..read]);
    }
}

/// 打开后复核：句柄的最终路径必须仍在授权范围内。
///
/// 根与文件都通过句柄取最终路径（统一 `\\?\Volume{GUID}\` 与盘符形式）；
/// 任一侧无法取得都视为不可验证并按 fail-closed 拒绝。
fn verify_containment(scope: &ScanScope, handle: &std::fs::File) -> Result<(), ReadError> {
    let candidate = match win::final_path(handle) {
        Ok(Some(path)) => path,
        Ok(None) => {
            return Err(ReadError::Security(
                "当前平台不支持句柄级路径验证，按 fail-closed 策略拒绝读取".to_string(),
            ))
        }
        Err(error) => {
            return Err(ReadError::Security(format!(
                "无法取得句柄最终路径：{error}"
            )))
        }
    };

    let root_final = scope.final_root();
    let contained = if scope.is_directory() {
        is_within(root_final, &candidate)
    } else {
        same_path(root_final, &candidate)
    };
    if contained {
        Ok(())
    } else {
        Err(ReadError::Security(format!(
            "句柄最终路径越出授权范围：{}",
            candidate.to_string_lossy()
        )))
    }
}

fn map_open_error(error: std::io::Error) -> ReadError {
    match error.kind() {
        ErrorKind::NotFound => ReadError::NotFound,
        ErrorKind::PermissionDenied => ReadError::PermissionDenied,
        _ => ReadError::Io(error.to_string()),
    }
}

fn map_io_error(error: &std::io::Error) -> ReadError {
    match error.kind() {
        ErrorKind::PermissionDenied => ReadError::PermissionDenied,
        _ => ReadError::Io(error.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    use std::time::Duration;

    /// 每次 `read` 都阻塞固定时间，用于验证"读取过程中"的截止时间检查。
    struct SlowReader {
        remaining: usize,
        delay: Duration,
    }

    impl Read for SlowReader {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            std::thread::sleep(self.delay);
            if self.remaining == 0 {
                return Ok(0);
            }
            let produced = self.remaining.min(buf.len()).min(4);
            for slot in buf.iter_mut().take(produced) {
                *slot = b'x';
            }
            self.remaining -= produced;
            Ok(produced)
        }
    }

    #[test]
    fn read_body_reports_timeout_between_chunks() {
        let mut reader = SlowReader {
            remaining: 1024,
            delay: Duration::from_millis(30),
        };
        let deadline = Instant::now() + Duration::from_millis(10);
        let result = read_body(&mut reader, 4096, deadline);
        assert!(matches!(result, Err(ReadError::Timeout)));
    }

    #[test]
    fn read_body_stops_at_limit() {
        let mut reader = Cursor::new(vec![b'a'; 10]);
        let deadline = Instant::now() + Duration::from_secs(5);
        let result = read_body(&mut reader, 4, deadline).expect("read");
        assert!(matches!(result, BodyRead::TooLarge));
    }

    #[test]
    fn read_body_returns_all_bytes() {
        let mut reader = Cursor::new(b"hello".to_vec());
        let deadline = Instant::now() + Duration::from_secs(5);
        let result = read_body(&mut reader, 16, deadline).expect("read");
        match result {
            BodyRead::Data(bytes) => assert_eq!(bytes, b"hello"),
            BodyRead::TooLarge => panic!("should not exceed limit"),
        }
    }

    #[test]
    fn read_body_handles_size_limit_boundaries_without_overflow() {
        let deadline = Instant::now() + Duration::from_secs(5);

        // 0：空文件可以读，非空文件必须判定超限。
        let mut empty = Cursor::new(Vec::new());
        assert!(matches!(
            read_body(&mut empty, 0, deadline).expect("read"),
            BodyRead::Data(bytes) if bytes.is_empty()
        ));
        let mut one = Cursor::new(vec![b'a']);
        assert!(matches!(
            read_body(&mut one, 0, deadline).expect("read"),
            BodyRead::TooLarge
        ));

        // 1：1 字节恰好通过，2 字节超限。
        let mut exact = Cursor::new(vec![b'a']);
        assert!(matches!(
            read_body(&mut exact, 1, deadline).expect("read"),
            BodyRead::Data(bytes) if bytes.len() == 1
        ));
        let mut too_big = Cursor::new(vec![b'a', b'b']);
        assert!(matches!(
            read_body(&mut too_big, 1, deadline).expect("read"),
            BodyRead::TooLarge
        ));

        // 普通值与 u64::MAX 不得 panic；u64::MAX 下任意内容都通过。
        let mut normal = Cursor::new(vec![b'x'; 32]);
        assert!(matches!(
            read_body(&mut normal, 16, deadline).expect("read"),
            BodyRead::TooLarge
        ));
        let mut huge = Cursor::new(vec![b'x'; 64]);
        assert!(matches!(
            read_body(&mut huge, u64::MAX, deadline).expect("read"),
            BodyRead::Data(bytes) if bytes.len() == 64
        ));
    }
}
