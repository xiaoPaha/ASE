<#
.SYNOPSIS
    一键安装/检查 AgentGuard 运行环境（Rust + MSVC 构建工具）。
.DESCRIPTION
    由 GUI 的“一键安装环境”按钮调用，会打开新的 PowerShell 窗口执行。
    - 检查 cargo/rustc/link.exe；
    - 缺少 Rust 时下载 rustup-init 并安装 stable（per-user，不需要管理员）；
    - 缺少 MSVC 链接器时尝试用 winget 安装 VS Build Tools（可能触发 UAC）；
    - 最后验证 cargo build --release。

    安全说明：会修改当前用户的 Rust 工具链，并可能通过 winget 安装 Visual Studio
    Build Tools；脚本会在每一步打印将要执行的操作。
#>
[CmdletBinding()]
param(
    [switch]$CheckOnly,
    [switch]$NoPause
)

$ErrorActionPreference = 'Continue'
$projectRoot = Split-Path -Parent $PSScriptRoot
$script:failed = $false

function Pause-IfNeeded {
    if (-not $NoPause) {
        Read-Host '按回车关闭窗口' | Out-Null
    }
}

function Write-Step([string]$message) {
    Write-Host ''
    Write-Host ('==> ' + $message) -ForegroundColor Cyan
}

function Refresh-Path {
    $machine = [Environment]::GetEnvironmentVariable('Path', 'Machine')
    $user = [Environment]::GetEnvironmentVariable('Path', 'User')
    $env:PATH = "$machine;$user"
}

function Test-Cargo {
    return [bool](Get-Command cargo -ErrorAction SilentlyContinue)
}

function Test-Linker {
    if (Get-Command link.exe -ErrorAction SilentlyContinue) { return $true }
    $vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
    if (Test-Path -LiteralPath $vswhere) {
        $install = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath 2>$null
        if ($LASTEXITCODE -eq 0 -and $install) { return $true }
    }
    return $false
}

function Show-Status {
    Write-Host ("项目目录：{0}" -f $projectRoot)
    Write-Host ("cargo：{0}" -f $(if (Test-Cargo) { (& cargo --version) } else { '未安装' }))
    Write-Host ("rustc：{0}" -f $(if (Get-Command rustc -ErrorAction SilentlyContinue) { (& rustc --version) } else { '未安装' }))
    Write-Host ("MSVC 链接器：{0}" -f $(if (Test-Linker) { '已找到' } else { '未找到' }))
}

Write-Host '========================================' -ForegroundColor Cyan
Write-Host ' AgentGuard 环境安装/检查' -ForegroundColor Cyan
Write-Host '========================================' -ForegroundColor Cyan
Show-Status

if ($CheckOnly) {
    if ((Test-Cargo) -and (Test-Linker)) { exit 0 }
    exit 2
}

if (-not (Test-Cargo)) {
    Write-Step '未检测到 cargo，准备安装 Rust（rustup，per-user）'
    $rustupInit = Join-Path $env:TEMP 'rustup-init.exe'
    try {
        Write-Host '下载 https://win.rustup.rs/x86_64 ...'
        Invoke-WebRequest -Uri 'https://win.rustup.rs/x86_64' -OutFile $rustupInit -UseBasicParsing
    } catch {
        Write-Host ('下载 rustup 失败：{0}' -f $_.Exception.Message) -ForegroundColor Red
        Write-Host '请检查网络后重试，或手动安装：https://rustup.rs/'
        Pause-IfNeeded
        exit 3
    }

    # 下载的安装器会在本机执行，先验证 Authenticode 签名。
    $signature = Get-AuthenticodeSignature -FilePath $rustupInit
    if ($signature.Status -ne 'Valid') {
        Write-Host ('rustup-init 签名校验未通过：{0}' -f $signature.Status) -ForegroundColor Red
        Write-Host '出于安全考虑已停止执行。请从 https://rustup.rs/ 手动下载安装。'
        Remove-Item -LiteralPath $rustupInit -Force -ErrorAction SilentlyContinue
        Pause-IfNeeded
        exit 3
    }
    Write-Host ("签名校验通过：{0}" -f $signature.SignerCertificate.Subject)

    Write-Host '运行 rustup-init（stable, minimal）...'
    & $rustupInit -y --profile minimal --default-toolchain stable
    $code = $LASTEXITCODE
    Remove-Item -LiteralPath $rustupInit -Force -ErrorAction SilentlyContinue
    Refresh-Path
    if ($code -ne 0 -or -not (Test-Cargo)) {
        Write-Host 'Rust 安装未完成，请查看上面的输出。' -ForegroundColor Red
        Pause-IfNeeded
        exit 3
    }
    Write-Host 'Rust 安装完成。' -ForegroundColor Green
} else {
    Write-Host 'cargo 已安装，跳过 Rust 安装。' -ForegroundColor Green
}

if (-not (Test-Linker)) {
    Write-Step '未检测到 MSVC 链接器（link.exe）'
    $winget = Get-Command winget -ErrorAction SilentlyContinue
    if ($winget) {
        Write-Host '将尝试通过 winget 安装 Visual Studio 2022 Build Tools（VCTools）。'
        Write-Host '该步骤体积较大，可能弹出 UAC 管理员确认；如失败请按提示手动安装。'
        & winget install --id Microsoft.VisualStudio.2022.BuildTools -e `
            --accept-package-agreements --accept-source-agreements `
            --override '--wait --quiet --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended'
        if ($LASTEXITCODE -ne 0) {
            Write-Host 'winget 安装未成功。请手动安装：' -ForegroundColor Yellow
            Write-Host 'https://visualstudio.microsoft.com/visual-cpp-build-tools/（勾选“使用 C++ 的桌面开发”）'
            $script:failed = $true
        }
    } else {
        Write-Host '未找到 winget，无法自动安装 MSVC 构建工具。请手动安装：' -ForegroundColor Yellow
        Write-Host 'https://visualstudio.microsoft.com/visual-cpp-build-tools/（勾选“使用 C++ 的桌面开发”）'
        $script:failed = $true
    }
    Refresh-Path
} else {
    Write-Host 'MSVC 链接器已存在，跳过 Build Tools 安装。' -ForegroundColor Green
}

Write-Step '验证环境'
Show-Status
if (-not (Test-Cargo)) {
    Write-Host 'cargo 仍不可用，环境安装失败。' -ForegroundColor Red
    Pause-IfNeeded
    exit 3
}

Write-Step '构建 AgentGuard（release）'
Push-Location $projectRoot
try {
    & cargo build --release
    $buildCode = $LASTEXITCODE
} finally {
    Pop-Location
}
if ($buildCode -ne 0) {
    Write-Host '构建失败。若为依赖下载失败，请检查网络/代理后重试。' -ForegroundColor Red
    $script:failed = $true
} else {
    Write-Host '构建成功。' -ForegroundColor Green
}

if ($script:failed) {
    Write-Host ''
    Write-Host '环境安装过程中有步骤失败，请按上面的提示处理。' -ForegroundColor Yellow
    Pause-IfNeeded
    exit 3
}

Write-Host ''
Write-Host '全部完成：可以回到主界面点击“一键扫描”。' -ForegroundColor Green
Pause-IfNeeded
exit 0
