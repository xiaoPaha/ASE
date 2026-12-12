# AgentGuard

本地优先、**只读**的 AI Agent / MCP 配置安全扫描器（Rust）。

对目录、单个配置文件或显式指定的配置文件做静态扫描，输出终端文本或 JSON。
程序不会执行被扫描项目中的任何内容，也不联网上传数据。

> 当前为 MVP 子集：规则基于形态匹配，尚未经过独立安全复核。
> 扫描结果只能作为排查线索，**不应作为唯一安全依据**。

## 功能

- 三种输入模式：目录、单文件、多个 `--config`
- 安全边界：拒绝盘符根 / 家目录 / UNC / 网络驱动器；跳过重解析点与云占位文件；资源上限（大小、数量、深度、超时）
- 检测规则：
  - `AG001` API Key 形态（high）
  - `AG002` 私钥块标记（critical）
  - `AG003` `.env` 凭证赋值（medium）
  - `AG020` MCP command 为 shell（high）
  - `AG021` MCP env 中出现凭证形态（high）
  - `AG022` MCP command 为绝对路径（medium）
  - `AG023` 通过 npx/uvx 等包管理器拉起（info）
  - `AG040/041/042` 文件访问范围：卷根 / 家目录 / 通配符
  - `AG060/061/062` 危险命令：递归删除 / 管道执行 / 编码命令
- 输出：终端 text；`--format json`（`agentguard.report/v1`）
- 凭证脱敏：长度 <12 → `***`；≥12 → 前 4 + `…` + 后 4；任何输出都不含原文

## 构建

要求：Rust 1.100+（edition 2021），依赖 `clap` / `serde` / `serde_json`。

```powershell
cargo build --release
# 或完全离线（依赖已缓存时）
cargo build --release --offline
```

产物：`target\release\agentguard.exe`

## 使用

```powershell
# 扫描目录（默认 text）
.\target\release\agentguard.exe scan "D:\your-project"

# JSON 输出（stdout 只有一个 JSON 文档）
.\target\release\agentguard.exe scan "D:\your-project" --format json

# 达 medium 即返回退出码 1
.\target\release\agentguard.exe scan "D:\your-project" --fail-on medium

# 只扫描显式指定的配置文件（每个文件独立授权）
.\target\release\agentguard.exe scan --config .\mcp.json --config .\.env
```

常用参数：

| 参数 | 说明 |
|---|---|
| `--format text\|json` | 输出格式（默认 text） |
| `--config <FILE>` | 可重复；与 PATH 互斥 |
| `--exclude <GLOB>` | 追加排除规则 |
| `--no-default-excludes` | 关闭默认排除列表 |
| `--max-file-size <BYTES>` | 默认 1048576 |
| `--max-files <N>` | 默认 50000 |
| `--max-depth <N>` | 默认 32 |
| `--timeout <SECONDS>` | 默认 60 |
| `--fail-on <critical\|high\|medium\|low\|info\|never>` | 默认 high |
| `--allow-broad-root` | 显式允许危险根（会打印警告） |

## 退出码

| 码 | 含义 |
|---|---|
| 0 | 完成，无达到阈值的发现 |
| 1 | 完成，存在达到/超过 `--fail-on` 的发现 |
| 2 | 用法/输入错误，或危险根被拒绝（不启动扫描） |
| 3 | 扫描未能安全完成（根不可读、超时、fail-closed） |

单个文件的读取失败或解析失败计入 `parse_errors`，**不改变退出码**，会在输出中单独列出。

## 安全约束

- 只读扫描，不执行被扫描项目中的命令/脚本，不启动 MCP Server
- 不联网、不上传文件或结果；拒绝 UNC / 网络驱动器
- 不越出授权根；跳过符号链接 / junction / 云占位文件
- 不输出完整凭证；不提供展示原文的开关
- 任何安全校验失败均 fail-closed

## 已知限制（MVP）

- 形态匹配无法确认凭证真实有效，无法保证零误报
- 不做高熵检测；不检测编码/加密/拼接后的凭证
- JSON 文件中非 `mcpServers.env` 的键值不会触发 AG001
- TOML/YAML 未结构化解析，按纯文本扫描
- 只识别 `mcpServers` 一种配置结构；不判断第三方 Server 是否恶意
- 不验证命令/路径是否真实存在，不展开通配符
- 尚未经过独立安全复核

## 仓库说明

本仓库只包含程序源码（`src/`、`Cargo.toml`、`Cargo.lock`）。
测试、规格、内部报告等未包含。
