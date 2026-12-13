# AgentGuard 桌面控制台

双击项目根目录的 `AgentGuard-GUI.cmd` 启动（PowerShell + WPF，无需额外安装 GUI 框架）。

## 两个按钮

### 一键扫描（打开 PowerShell）

1. 点击按钮，选择要扫描的文件夹；
2. 程序会打开一个新的 PowerShell 窗口，运行：
   `agentguard.exe scan <你选择的文件夹>`
3. 扫描结束后窗口保留，显示发现项与退出码（0/1/2/3）。

如果还没构建程序，`scan.ps1` 会尝试 `cargo build --release`（先离线，失败再联网）。

### 一键安装环境（自动配置）

点击后先弹确认框，确认后会打开 PowerShell 执行：

1. 检查 `cargo` / `rustc` / MSVC `link.exe`；
2. 缺少 Rust：下载 rustup-init 并安装 stable（当前用户，不需要管理员）；
3. 缺少 MSVC：尝试用 `winget` 安装 Visual Studio Build Tools（体积大，可能弹 UAC）；
4. 最后执行 `cargo build --release` 验证。

> 该按钮会修改本机开发环境（Rust 工具链、可能安装 VS Build Tools）。
> rustup-init 在运行前会校验 Authenticode 签名；winget 安装包由 winget 校验哈希。
> 如果不希望自动修改，请手动安装：<https://rustup.rs/> 和
> <https://visualstudio.microsoft.com/visual-cpp-build-tools/>（勾选“使用 C++ 的桌面开发”）。

## 环境要求

- Windows 10/11，自带 Windows PowerShell 5.1（WPF/.NET Framework 随系统提供）；
- 首次构建/安装需要网络；扫描本身不联网。

## 命令行/自测

```powershell
# 不显示界面，仅验证控件加载与渲染（可输出截图）
powershell -NoProfile -STA -ExecutionPolicy Bypass -File gui\AgentGuard-GUI.ps1 -SelfTest
powershell -NoProfile -STA -ExecutionPolicy Bypass -File gui\AgentGuard-GUI.ps1 -SelfTest -Screenshot gui.png

# 直接扫描（不经过 GUI）
powershell -NoProfile -ExecutionPolicy Bypass -File gui\scan.ps1 -Path "D:\your-project"
powershell -NoProfile -ExecutionPolicy Bypass -File gui\scan.ps1 -CheckOnly

# 只检查环境，不安装
powershell -NoProfile -ExecutionPolicy Bypass -File gui\install-env.ps1 -CheckOnly -NoPause
```

## 安全说明

- 扫描只读：不执行被扫描项目中的命令/脚本；
- 扫描器不联网；安装环境步骤需要联网下载 Rust/Build Tools；
- 报告可能包含脱敏后的证据；不要把报告随意公开。
