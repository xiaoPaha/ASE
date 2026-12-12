//! AgentGuard 可执行入口。

use std::process::ExitCode;

fn main() -> ExitCode {
    ExitCode::from(agentguard::run().as_u8())
}
