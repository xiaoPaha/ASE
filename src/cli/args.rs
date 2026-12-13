//! CLI 参数定义（契约：`specs/CLI_SPEC.md`）。

use clap::{Args, Parser, Subcommand, ValueEnum};
use std::path::PathBuf;

/// 本地优先的 AI Agent 配置安全扫描器（MVP 开发中）。
#[derive(Debug, Parser)]
#[command(
    name = "agentguard",
    version,
    about = "本地优先的 AI Agent 配置安全扫描器（MVP 开发中）",
    // 关闭 ANSI 着色：帮助与错误输出统一做终端转义，避免控制序列注入。
    color = clap::ColorChoice::Never
)]
pub struct Cli {
    /// 子命令。
    #[command(subcommand)]
    pub command: Command,
}

/// 可用子命令。
#[derive(Debug, Subcommand)]
pub enum Command {
    /// 扫描目录或配置文件（当前版本尚未实现）
    Scan(ScanArgs),
}

/// 输出格式。`html` 需配合 `--output`。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
pub enum OutputFormat {
    /// 终端文本（默认）。
    #[default]
    Text,
    /// 机器可读 JSON。
    Json,
    /// HTML 报告（需配合 --output）。
    Html,
}

/// 失败阈值：达到或超过该级别时退出码为 1。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
pub enum FailOn {
    /// Critical 级别触发失败。
    Critical,
    /// High 级别及以上触发失败（默认）。
    #[default]
    High,
    /// Medium 级别及以上触发失败。
    Medium,
    /// Low 级别及以上触发失败。
    Low,
    /// Info 级别及以上触发失败。
    Info,
    /// 永不因发现项返回退出码 1。
    Never,
}

/// `scan` 子命令参数。
#[derive(Debug, Args)]
pub struct ScanArgs {
    /// 要扫描的目录或文件；与 --config 互斥
    #[arg(
        value_name = "PATH",
        required_unless_present = "config",
        conflicts_with = "config"
    )]
    pub path: Option<PathBuf>,

    /// 指定一个配置文件（可重复）；与 PATH 互斥
    #[arg(long = "config", value_name = "FILE")]
    pub config: Vec<PathBuf>,

    /// 输出格式
    #[arg(
        long = "format",
        value_name = "FORMAT",
        value_enum,
        default_value = "text"
    )]
    pub format: OutputFormat,

    /// 追加排除规则（glob），可重复
    #[arg(long = "exclude", value_name = "GLOB")]
    pub exclude: Vec<String>,

    /// 关闭内置默认排除列表
    #[arg(long = "no-default-excludes")]
    pub no_default_excludes: bool,

    /// 单文件大小上限（字节）
    #[arg(
        long = "max-file-size",
        value_name = "BYTES",
        default_value_t = 1_048_576
    )]
    pub max_file_size: u64,

    /// 文件数量上限
    #[arg(long = "max-files", value_name = "N", default_value_t = 50_000)]
    pub max_files: u64,

    /// 目录深度上限
    #[arg(long = "max-depth", value_name = "N", default_value_t = 32)]
    pub max_depth: u32,

    /// 扫描总时长上限（秒）
    #[arg(long = "timeout", value_name = "SECONDS", default_value_t = 60)]
    pub timeout: u64,

    /// 失败阈值：达到或超过该级别时退出码为 1
    #[arg(
        long = "fail-on",
        value_name = "SEVERITY",
        value_enum,
        default_value = "high"
    )]
    pub fail_on: FailOn,

    /// 允许危险扫描根（盘符根、家目录、网络路径）；使用时会打印警告
    #[arg(long = "allow-broad-root")]
    pub allow_broad_root: bool,

    /// HTML 报告输出文件（仅与 --format html 一起使用）
    #[arg(long = "output", value_name = "FILE")]
    pub output: Option<PathBuf>,

    /// 允许覆盖已存在的输出文件（仅与 --output 一起使用；共享/多用户目录慎用）
    #[arg(long = "force")]
    pub force: bool,
}
