//! 应用层错误类型。
//!
//! 目前只有"用法/配置错误"一类；扫描期错误（根不可读、超时等）
//! 将在 TASK-002 引入，并映射到退出码 3。

use std::fmt;

/// 可预期的应用错误。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AppError {
    /// 用法或配置错误（对应退出码 2）。
    ///
    /// 消息面向用户，必须已做终端转义，且不得包含敏感内容。
    Usage(String),
}

impl fmt::Display for AppError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Usage(message) => write!(f, "{message}"),
        }
    }
}

impl std::error::Error for AppError {}
