# AgentGuard

本地优先、**只读**的 AI Agent / MCP 配置安全扫描器（Rust + Windows 桌面控制台）。

对目录、单个配置文件或显式指定的配置文件做静态扫描，输出终端文本、JSON 或 HTML 报告。
程序不会执行被扫描项目中的任何内容，也不联网上传数据。

> 当前为 **MVP 子集 + P1 扩展**：规则基于形态匹配，已由独立上下文的 AI 安全复核
> （结论 PASS WITH LIMITATIONS），**尚未完成人类独立安全审查**。
> 扫描结果只能作为排查线索，**不应作为唯一安全依据**。

## 功能

- 三种输入模式：目录、单文件、多个 `--config`
- 安全边界：拒绝盘符根 / 家目录 / UNC / 网络驱动器；跳过重解析点与云占位文件；
  资源上限（大小、数量、深度、超时）
- 结构化解析：JSON / TOML / YAML；解析失败时退化为纯文本扫描
- 输出：终端 text、JSON（`agentguard.report/v1`）、HTML（需 `--output`）
- 凭证脱敏：证据只保留字段名 + 掩码 + 长度，不输出凭证原文
- Windows 桌面控制台：一键扫描、一键安装环境

## 检测规则

| 规则 | 检测 | 严重度 |
|---|---|---|
| `AG001` | 常见 API Key 形态（`sk-`、`AKIA`、`ghp_`、`xoxb-`、`AIza` 等）；占位判断只匹配整值/明确前缀，不因值中包含 test/sample/fake 子串漏报 | high |
| `AG002` | PEM 私钥块标记 | critical |
| `AG003` | `.env` 凭证赋值 | medium |
| `AG004` | 结构化配置/`.env` 中的高熵字符串（P1，可能误报哈希/随机 ID） | low |
| `AG005` | Base64 编码后出现凭证/私钥形态（P1；含命令文本中的 Base64 子串） | medium |
| `AG006` | 字符串数组拼接后才出现的凭证（P1） | low |
| `AG020` | MCP `command` 为 shell 解释器 | high |
| `AG021` | MCP `env` 凭证：token/私钥、敏感键名非占位值、Base64 编码凭证；非敏感键高熵值降级为 AG004 | high |
| `AG022` | MCP `command` 为绝对路径 | medium |
| `AG023` | 通过 npx / uvx / pnpm / bunx / dlx 等拉起服务器 | info |
| `AG040/041/042` | 文件访问范围：卷根 / 家目录 / 通配符 | high / medium / medium |
| `AG060` | 递归强制删除（`rm -rf`、`del /s /q`、`Remove-Item -Recurse -Force`） | high |
| `AG061` | 下载内容并通过 shell 执行（pipe-to-shell） | high |
| `AG062` | 编码命令或超长 Base64 参数 | medium |

规则只做静态形态匹配；`high` 表示潜在影响，不代表已确认恶意。

### 检测边界（F3，重要）

静态形态匹配**无法彻底消除绕过**。以下内容可能漏报，结果只能作为排查线索：

- 变量间接引用（如 `${SECRET}`，运行时才解析）
- 运行时解密/生成、从远端拉取后再执行
- 拆分到无关联字段、不同文件或非字符串结构
- 非标准编码/加密（URL-safe Base64、自定义编码、压缩/加密）
- 语义等价但形态不同的命令写法

因此 AgentGuard 不声称“零漏报”，也不能替代人工审查或运行时防护。
已知的具体盲区以本 README 为准（内部规则清单未包含在本仓库）。

### 检出高风险命令时会发生什么

- **只报告，不执行、不拦截、不修改**被扫描的配置；
- 默认 `--fail-on high`，命中 high 时退出码为 `1`；仅 medium/low 时默认为 `0`；
- 每条发现包含规则、严重度、置信度、文件、脱敏证据和建议；
- 原始 `command` / `args` 不会打印到输出中，避免参数里夹带的 token 泄露。

## 桌面控制台

双击项目根目录的 **`AgentGuard-GUI.cmd`** 打开 WPF 控制台（使用 Windows 自带 PowerShell）：

- **一键扫描（打开 PowerShell）**：选择文件夹 → 在新 PowerShell 窗口运行扫描，结果显示并保留；
- **一键安装环境（自动配置）**：确认后在新 PowerShell 窗口检查/安装 Rust 与 MSVC Build Tools，
  最后执行 `cargo build --release`。

> 安装按钮会修改本机开发环境，且需要联网；`rustup-init` 下载后会校验 Authenticode 签名。
> 如果只想手动安装，见 <https://rustup.rs/> 与
> <https://visualstudio.microsoft.com/visual-cpp-build-tools/>（勾选“使用 C++ 的桌面开发”）。

GUI 自测（不显示窗口）：

```powershell
powershell -NoProfile -STA -ExecutionPolicy Bypass -File gui\AgentGuard-GUI.ps1 -SelfTest
```

## 构建

要求：Windows、Rust 1.100+（edition 2021）；依赖 `clap`、`serde`、`serde_json`、`toml`、`serde_yaml`。

```powershell
cargo build --release
# 依赖已缓存时可离线构建
cargo build --release --offline
```

产物：`target\release\agentguard.exe`

## 使用

```powershell
# 扫描目录（默认 text）
.\target\release\agentguard.exe scan "D:\your-project"

# JSON（stdout 只有一个 JSON 文档）
.\target\release\agentguard.exe scan "D:\your-project" --format json

# HTML 报告（必须配合 --output；默认拒绝覆盖）
.\target\release\agentguard.exe scan "D:\your-project" --format html --output report.html

# 覆盖已存在报告
.\target\release\agentguard.exe scan "D:\your-project" --format html --output report.html --force

# 达 medium 即返回退出码 1
.\target\release\agentguard.exe scan "D:\your-project" --fail-on medium

# 只扫描显式指定的配置文件（每个文件独立授权）
.\target\release\agentguard.exe scan --config .\mcp.json --config .\.env
```

常用参数：

| 参数 | 说明 |
|---|---|
| `--format text\|json\|html` | 输出格式（默认 text；html 需 `--output`） |
| `--output <FILE>` | HTML 输出文件；拒绝写入扫描根内部/扫描目标 |
| `--force` | 允许覆盖已存在的 `--output` 文件；共享/多用户目录慎用 |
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

## 已知限制

- 形态匹配无法确认凭证真实有效，无法保证零误报/漏报
- **F3 已知绕过**：变量间接引用、运行时解密/生成、跨字段/跨文件拆分、非标准编码/加密；
  这些无法用静态形态扫描可靠识别，结果只能作为线索
- **占位符判断（N1 修复）**：只匹配整值或明确占位前缀（`changeme`、`your_*`、`sk-example…`），
  不再因真实凭证值里包含 `test`/`sample`/`fake` 子串而漏报；文档语境抑制只用于 `.md`/`.rst` 等文档文件
- AG004 高熵会命中哈希、随机 ID；AG005 支持标准 Base64（含命令文本子串）；AG006 只覆盖字符串数组
- 结构化配置嵌套超过 32 层时会记录 `parse_error` 并退化为文本扫描；
  顶层 `mcpServers` 仍做浅层扫描，但更深的 MCP/路径声明不会产出结构规则结果
- 只识别 `mcpServers` 一种配置结构；不判断第三方 Server 是否恶意
- 不验证命令/路径是否真实存在，不展开通配符
- 输出写入在校验与替换之间仍有极窄 TOCTOU 窗口；NTFS ADS/硬链接别名未系统测试；
  **共享/多用户目录请谨慎使用 `--force`**
- 尚未完成人类独立安全审查；规则与盲区可能随版本变化

## 仓库说明

本仓库只包含程序源码与桌面控制台（`src/`、`gui/`、`Cargo.toml`、`Cargo.lock`、启动脚本、README）。
测试、规格与内部报告未包含。源码内嵌的单元测试使用**合成**凭证样本，不是真实密钥。
