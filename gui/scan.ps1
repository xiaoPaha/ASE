<#
.SYNOPSIS
    在 PowerShell 中运行 AgentGuard 扫描。
.DESCRIPTION
    由 GUI 的“一键扫描”按钮调用；也可以直接运行：
        powershell -ExecutionPolicy Bypass -File gui\scan.ps1 -Path "D:\your-project"
    会自动查找 release/debug 二进制；缺失时尝试 cargo build。
#>
[CmdletBinding()]
param(
    [string]$Path = "",
    [switch]$CheckOnly,
    [switch]$NoPause
)

$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path -Parent $PSScriptRoot
Set-Location $projectRoot

# GUI 通过环境变量传递路径，避免命令行引号/尾随反斜杠问题。
if ([string]::IsNullOrWhiteSpace($Path)) {
    $Path = $env:AGENTGUARD_SCAN_PATH
}
if ([string]::IsNullOrWhiteSpace($Path)) {
    $Path = "."
}
# 去掉普通目录末尾的分隔符（盘符根保留，交由安全策略拒绝）。
if ($Path -notmatch '^[A-Za-z]:[\\/]$') {
    $Path = $Path.TrimEnd('\', '/')
}
if ([string]::IsNullOrWhiteSpace($Path)) {
    $Path = "."
}

function Find-AgentGuard {
    $candidates = @(
        (Join-Path $projectRoot 'target\release\agentguard.exe'),
        (Join-Path $projectRoot 'target\debug\agentguard.exe')
    )
    foreach ($candidate in $candidates) {
        if (Test-Path -LiteralPath $candidate) { return $candidate }
    }
    return $null
}

function Pause-IfNeeded {
    if (-not $NoPause) {
        Read-Host '按回车关闭窗口' | Out-Null
    }
}

$exe = Find-AgentGuard
if ($CheckOnly) {
    Write-Host ("项目目录：{0}" -f $projectRoot)
    Write-Host ("AgentGuard：{0}" -f $(if ($exe) { $exe } else { '未构建' }))
    Write-Host ("cargo：{0}" -f $(if (Get-Command cargo -ErrorAction SilentlyContinue) { '已安装' } else { '未安装' }))
    exit 0
}

if (-not $exe) {
    Write-Host '未找到已构建的 AgentGuard，尝试构建 release……' -ForegroundColor Yellow
    $cargo = Get-Command cargo -ErrorAction SilentlyContinue
    if (-not $cargo) {
        Write-Host '未安装 Rust（cargo 不存在）。请回到主界面点击“一键安装环境”。' -ForegroundColor Red
        Pause-IfNeeded
        exit 3
    }
    & cargo build --release --offline
    if ($LASTEXITCODE -ne 0) {
        Write-Host '离线构建失败，尝试联网构建……' -ForegroundColor Yellow
        & cargo build --release
    }
    if ($LASTEXITCODE -ne 0) {
        Write-Host '构建失败，请检查 Rust 环境或网络。' -ForegroundColor Red
        Pause-IfNeeded
        exit 3
    }
    $exe = Find-AgentGuard
}

if (-not $exe) {
    Write-Host '构建后仍未找到 agentguard.exe。' -ForegroundColor Red
    Pause-IfNeeded
    exit 3
}

try {
    $resolved = (Resolve-Path -LiteralPath $Path -ErrorAction Stop).Path
} catch {
    Write-Host ("扫描路径不存在：{0}" -f $Path) -ForegroundColor Red
    Pause-IfNeeded
    exit 2
}

Write-Host '========================================' -ForegroundColor Cyan
Write-Host ' AgentGuard 扫描' -ForegroundColor Cyan
Write-Host (" 程序：{0}" -f $exe)
Write-Host (" 目标：{0}" -f $resolved)
Write-Host '========================================' -ForegroundColor Cyan
Write-Host ''

& $exe scan $resolved
$code = $LASTEXITCODE
Write-Host ''
Write-Host ("扫描结束，退出码：{0}" -f $code) -ForegroundColor $(if ($code -eq 0) { 'Green' } elseif ($code -eq 1) { 'Yellow' } else { 'Red' })
Write-Host '（0=无阈值发现，1=有发现，2=参数/输入错误，3=扫描未完成）'
Pause-IfNeeded
exit $code
