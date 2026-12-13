<#
.SYNOPSIS
    AgentGuard 桌面控制台（WPF）。
.DESCRIPTION
    两个按钮：
      1. 一键扫描：选择文件夹后，打开 PowerShell 窗口运行 AgentGuard；
      2. 一键安装环境：打开 PowerShell 安装/检查 Rust 与 MSVC 构建工具。
    双击项目根目录的 AgentGuard-GUI.cmd 即可启动。

    自测（不显示窗口）：
        powershell -STA -ExecutionPolicy Bypass -File gui\AgentGuard-GUI.ps1 -SelfTest
        powershell -STA -ExecutionPolicy Bypass -File gui\AgentGuard-GUI.ps1 -SelfTest -Screenshot out.png
#>
[CmdletBinding()]
param(
    [switch]$SelfTest,
    [string]$Screenshot,
    [int]$AutoCloseMs = 0
)

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName PresentationFramework
Add-Type -AssemblyName PresentationCore
Add-Type -AssemblyName WindowsBase
Add-Type -AssemblyName System.Windows.Forms

$script:GuiDir = $PSScriptRoot
$script:ProjectRoot = Split-Path -Parent $PSScriptRoot

[xml]$xaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="AgentGuard 控制台" Width="820" Height="620"
        WindowStartupLocation="CenterScreen"
        Background="#0B1220" Foreground="#E6EDF3"
        FontFamily="Microsoft YaHei UI" FontSize="14"
        ResizeMode="CanMinimize">
  <Grid Margin="28" Background="#0B1220">
    <Grid.RowDefinitions>
      <RowDefinition Height="Auto"/>
      <RowDefinition Height="Auto"/>
      <RowDefinition Height="*"/>
      <RowDefinition Height="Auto"/>
    </Grid.RowDefinitions>

    <StackPanel Grid.Row="0">
      <TextBlock Text="AgentGuard" FontSize="34" FontWeight="Bold" Foreground="#58A6FF"/>
      <TextBlock x:Name="SubtitleText" Margin="0,6,0,0" Foreground="#8B949E" TextWrapping="Wrap"/>
    </StackPanel>

    <Border Grid.Row="1" Margin="0,24,0,0" Padding="20" CornerRadius="10"
            Background="#111C2E" BorderBrush="#1F6FEB" BorderThickness="1">
      <StackPanel>
        <Button x:Name="ScanButton" Content="一键扫描（打开 PowerShell）"
                Height="58" FontSize="18" FontWeight="SemiBold"
                Background="#238636" Foreground="White" BorderThickness="0" Cursor="Hand"/>
        <TextBlock Text="选择文件夹后，在新 PowerShell 窗口运行 scan；窗口会保留结果。"
                   Margin="4,8,0,0" Foreground="#8B949E" FontSize="12" TextWrapping="Wrap"/>

        <Button x:Name="EnvButton" Content="一键安装环境（自动配置）"
                Height="58" FontSize="18" FontWeight="SemiBold" Margin="0,22,0,0"
                Background="#1F6FEB" Foreground="White" BorderThickness="0" Cursor="Hand"/>
        <TextBlock Text="检查/安装 Rust 与 MSVC 构建工具，随后自动构建；会打开 PowerShell 并显示每一步。"
                   Margin="4,8,0,0" Foreground="#8B949E" FontSize="12" TextWrapping="Wrap"/>
      </StackPanel>
    </Border>

    <Border Grid.Row="2" Margin="0,20,0,0" Padding="16" CornerRadius="10"
            Background="#0F172A" BorderBrush="#30363D" BorderThickness="1">
      <StackPanel>
        <TextBlock Text="环境状态" Foreground="#8B949E" FontSize="12"/>
        <TextBlock x:Name="StatusText" Margin="0,8,0,0" TextWrapping="Wrap" FontFamily="Consolas" FontSize="13"/>
      </StackPanel>
    </Border>

    <TextBlock Grid.Row="3" Margin="2,16,0,0" Foreground="#6E7681" FontSize="12" TextWrapping="Wrap"
               Text="说明：扫描只读，不执行目标项目中的命令。规则基于形态匹配，结果不构成安全保证。"/>
  </Grid>
</Window>
'@

$reader = New-Object System.Xml.XmlNodeReader $xaml
$window = [System.Windows.Markup.XamlReader]::Load($reader)
$scanButton = $window.FindName('ScanButton')
$envButton = $window.FindName('EnvButton')
$statusText = $window.FindName('StatusText')
$subtitle = $window.FindName('SubtitleText')

$subtitle.Text = "项目目录：$script:ProjectRoot"

function Test-Linker {
    if (Get-Command link.exe -ErrorAction SilentlyContinue) { return $true }
    $vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
    if (Test-Path -LiteralPath $vswhere) {
        $install = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath 2>$null
        if ($LASTEXITCODE -eq 0 -and $install) { return $true }
    }
    return $false
}

function Update-Status {
    $cargo = Get-Command cargo -ErrorAction SilentlyContinue
    $rustc = Get-Command rustc -ErrorAction SilentlyContinue
    $linker = Test-Linker

    $cargoText = if ($cargo) { (& cargo --version) } else { '未安装' }
    $rustcText = if ($rustc) { (& rustc --version) } else { '未安装' }
    $linkerText = if ($linker) { '已找到' } else { '未找到' }
    $ready = if ($cargo -and $linker) { '可以扫描' } else { '建议先安装环境' }

    $statusText.Text = @(
        "cargo  : $cargoText",
        "rustc  : $rustcText",
        "link.exe: $linkerText",
        "状态   : $ready"
    ) -join "`r`n"
}

$scanButton.Add_Click({
    $dialog = New-Object System.Windows.Forms.FolderBrowserDialog
    $dialog.Description = '选择要扫描的文件夹'
    $dialog.ShowNewFolderButton = $false
    if ($dialog.ShowDialog() -ne [System.Windows.Forms.DialogResult]::OK) {
        return
    }

    $scanScript = Join-Path $script:GuiDir 'scan.ps1'
    if (-not (Test-Path -LiteralPath $scanScript)) {
        [System.Windows.MessageBox]::Show("缺少脚本：$scanScript", '错误', 'OK', 'Error') | Out-Null
        return
    }
    $arguments = '-NoExit -ExecutionPolicy Bypass -File "{0}"' -f $scanScript
    try {
        # 路径走环境变量继承，避免引号/尾随反斜杠导致的参数拼接问题。
        $env:AGENTGUARD_SCAN_PATH = $dialog.SelectedPath
        Start-Process -FilePath 'powershell.exe' -ArgumentList $arguments | Out-Null
        Remove-Item Env:\AGENTGUARD_SCAN_PATH -ErrorAction SilentlyContinue
    } catch {
        Remove-Item Env:\AGENTGUARD_SCAN_PATH -ErrorAction SilentlyContinue
        [System.Windows.MessageBox]::Show("无法打开 PowerShell：$($_.Exception.Message)", '错误', 'OK', 'Error') | Out-Null
    }
})

$envButton.Add_Click({
    $confirm = [System.Windows.MessageBox]::Show(
        "即将检查并在需要时自动安装：`r`n`r`n- Rust（rustup，当前用户）`r`n- Visual Studio Build Tools（MSVC，可能弹出 UAC）`r`n`r`n该操作会修改本机开发环境。继续吗？",
        '确认安装环境',
        [System.Windows.MessageBoxButton]::YesNo,
        [System.Windows.MessageBoxImage]::Question)
    if ($confirm -ne [System.Windows.MessageBoxResult]::Yes) {
        return
    }

    $installScript = Join-Path $script:GuiDir 'install-env.ps1'
    if (-not (Test-Path -LiteralPath $installScript)) {
        [System.Windows.MessageBox]::Show("缺少脚本：$installScript", '错误', 'OK', 'Error') | Out-Null
        return
    }
    $arguments = '-NoExit -ExecutionPolicy Bypass -File "{0}"' -f $installScript
    try {
        Start-Process -FilePath 'powershell.exe' -ArgumentList $arguments | Out-Null
    } catch {
        [System.Windows.MessageBox]::Show("无法打开 PowerShell：$($_.Exception.Message)", '错误', 'OK', 'Error') | Out-Null
    }
})

Update-Status

if ($SelfTest) {
    $root = $window.Content
    $window.Width = 820
    $window.Height = 620
    $root.Measure([System.Windows.Size]::new(820, 620))
    $root.Arrange([System.Windows.Rect]::new(0, 0, 820, 620))
    $root.UpdateLayout()

    Write-Host "self-test: title=$($window.Title)"
    Write-Host "self-test: scanButton=$($scanButton.Content)"
    Write-Host "self-test: envButton=$($envButton.Content)"
    Write-Host "self-test: status=$($statusText.Text -replace "`r?`n", ' | ')"
    Write-Host "self-test: project=$script:ProjectRoot"

    if ($Screenshot) {
        $bitmap = New-Object System.Windows.Media.Imaging.RenderTargetBitmap(
            820, 620, 96, 96, [System.Windows.Media.PixelFormats]::Pbgra32)
        $bitmap.Render($root)
        $encoder = New-Object System.Windows.Media.Imaging.PngBitmapEncoder
        $encoder.Frames.Add([System.Windows.Media.Imaging.BitmapFrame]::Create($bitmap))
        $stream = [System.IO.File]::Create($Screenshot)
        try { $encoder.Save($stream) } finally { $stream.Dispose() }
        Write-Host "self-test: screenshot=$Screenshot"
    }

    Write-Host 'self-test: OK'
    exit 0
}

if ($AutoCloseMs -gt 0) {
    $timer = New-Object System.Windows.Threading.DispatcherTimer
    $timer.Interval = [System.TimeSpan]::FromMilliseconds($AutoCloseMs)
    $timer.Add_Tick({
        $timer.Stop()
        $window.Close()
    })
    $timer.Start()
}

$window.ShowDialog() | Out-Null
