//! AgentGuard —— 本地优先的 AI Agent 配置安全扫描器。
//!
//! 当前阶段（TASK-001）只实现 CLI 骨架、数据契约与 JSON 输出层，
//! **尚未实现任何文件遍历或检测规则**。命令行 `scan` 在参数校验通过后
//! 会以退出码 3 明确报告"尚未实现"，不会输出任何伪造结果。
//!
//! 对外契约：
//! - CLI：`specs/CLI_SPEC.md`
//! - 数据：`specs/FINDING_SCHEMA.md`

pub mod cli;
pub mod error;
pub mod exit;
pub mod findings;
pub mod reporting;
pub mod rules;
pub mod safety;
pub mod scanner;

pub use cli::run;
