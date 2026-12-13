//! CLI 入口：参数解析、输入模式校验、退出码映射。

pub mod args;

pub use args::{Cli, Command, FailOn, OutputFormat, ScanArgs};

use crate::error::AppError;
use crate::exit::ExitCode;
use crate::findings::{
    Finding, IncompleteReason, Report, ScanError, ScanErrorKind, ScanMode, ScanSummary, Severity,
    SkipReason, SkippedCount,
};
use crate::reporting::{render_html, render_json, render_text};
use crate::rules::{self, RULE_SET_VERSION};
use crate::safety::{escape_terminal, guard, win};
use crate::scanner::{
    read_text, scan_directory, scan_single_file, ExcludeSet, FileBody, ReadError, ScanConfig,
    ScanLimits, ScanOutcome,
};
use clap::Parser;
use std::collections::BTreeMap;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;
use std::time::{Duration, Instant};

/// 解析命令行并执行，返回进程退出码。
///
/// - `--help` / `--version`：输出到 stdout，退出码 0；
/// - 参数错误：输出到 stderr，退出码 2；
/// - clap 的输出在写出前统一做终端转义，防止参数值中的控制字符污染终端
///   （例如把 ESC 序列注入错误消息）。
pub fn run() -> ExitCode {
    match Cli::try_parse() {
        Ok(cli) => execute(cli),
        Err(error) => {
            let to_stderr = error.use_stderr();
            let mut rendered = escape_terminal(&error.to_string());
            if !rendered.ends_with('\n') {
                rendered.push('\n');
            }
            if to_stderr {
                eprint!("{rendered}");
                ExitCode::Usage
            } else {
                print!("{rendered}");
                ExitCode::Success
            }
        }
    }
}

/// 执行已解析的命令。
pub fn execute(cli: Cli) -> ExitCode {
    let Cli { command } = cli;
    match command {
        Command::Scan(args) => {
            if args.allow_broad_root {
                eprintln!(
                    "警告：已启用 --allow-broad-root：盘符根、家目录及其祖先将不再被拒绝。\
                     设备路径、UNC 与网络驱动器仍然一律拒绝。"
                );
            }
            if args.force {
                eprintln!(
                    "警告：--force 会覆盖已有报告文件；在共享/多用户目录中请谨慎使用，\
                     写入前会重新校验但仍有极窄的竞态窗口。"
                );
            }

            // 第一阶段：规范化前拒绝设备路径与 UNC（避免触发网络访问）。
            if let Err(reason) = check_hard_raw_paths(&args) {
                eprintln!("错误：{reason}");
                return ExitCode::Usage;
            }

            // 唯一一次根解析：解析结果同时用于类型校验与危险根检查，
            // 避免同一输入被反复解析导致多个 TOCTOU 窗口。
            let prepared = match prepare_scan(&args) {
                Ok(prepared) => prepared,
                Err(error) => {
                    eprintln!("错误：{error}");
                    return ExitCode::Usage;
                }
            };

            // 输出参数校验（HTML 必须配合 --output；不在扫描根内写文件）。
            let output_target = match validate_output_args(&args, &prepared) {
                Ok(target) => target,
                Err(reason) => {
                    eprintln!("错误：{reason}");
                    return ExitCode::Usage;
                }
            };

            match check_prepared_roots(&prepared, args.allow_broad_root) {
                Ok(()) => match run_scan(&prepared, &args, output_target.as_deref()) {
                    Ok(code) => code,
                    Err(reason) => {
                        eprintln!("错误：{reason}");
                        ExitCode::ScanError
                    }
                },
                Err(RootCheck::Rejected(reason)) => {
                    eprintln!("错误：{reason}");
                    ExitCode::Usage
                }
                Err(RootCheck::Unreadable(reason)) => {
                    eprintln!("错误：{reason}");
                    ExitCode::ScanError
                }
            }
        }
    }
}

/// 根检查失败的类别，决定退出码（2 vs 3）。
#[derive(Debug)]
enum RootCheck {
    /// 被安全策略拒绝 → 退出码 2。
    Rejected(String),
    /// 无法验证 → 退出码 3（fail-closed）。
    Unreadable(String),
}

/// 已完成"逐组件解析 + 类型校验"的输入。
#[derive(Debug, Clone)]
struct PreparedInput {
    path: std::path::PathBuf,
    kind: crate::safety::guard::RootKind,
    /// 用户传入的原始显示形式（不用于文件系统访问）。
    display: String,
}

/// 一次性解析与校验的结果。
#[derive(Debug, Clone)]
struct PreparedScan {
    mode: ScanMode,
    inputs: Vec<PreparedInput>,
}

/// 规范化前检查：设备路径与 UNC（含 `\\?\UNC\`）一律拒绝，不可被覆盖。
fn check_hard_raw_paths(args: &ScanArgs) -> Result<(), String> {
    use crate::safety::guard;
    if let Some(path) = &args.path {
        return guard::check_hard_raw(path);
    }
    for file in &args.config {
        guard::check_hard_raw(file)?;
    }
    Ok(())
}

/// 解析并校验输入：每项只解析一次，返回解析后的路径供后续检查复用。
///
/// 顺序保证：先字符串级硬拒绝与逐组件重解析链解析（不跟随链接），
/// 之后才允许 `symlink_metadata`（不跟随最终组件）。
fn prepare_scan(args: &ScanArgs) -> Result<PreparedScan, AppError> {
    use crate::safety::guard::RootKind;

    if let Some(path) = &args.path {
        let display = user_display(path);
        let resolved = resolve_input(path, &display, "路径")?;
        let metadata = std::fs::symlink_metadata(&resolved)
            .map_err(|_| AppError::Usage(format!("路径不存在或不可访问：{display}")))?;
        if crate::safety::path::is_reparse_point(&metadata) {
            return Err(AppError::Usage(format!(
                "路径在检查期间发生变化，已拒绝：{display}"
            )));
        }
        if metadata.is_dir() {
            return Ok(PreparedScan {
                mode: ScanMode::Directory,
                inputs: vec![PreparedInput {
                    path: resolved,
                    kind: RootKind::Directory,
                    display: display.clone(),
                }],
            });
        }
        if metadata.is_file() {
            return Ok(PreparedScan {
                mode: ScanMode::File,
                inputs: vec![PreparedInput {
                    path: resolved,
                    kind: RootKind::File,
                    display: display.clone(),
                }],
            });
        }
        return Err(AppError::Usage(format!(
            "路径既不是目录也不是常规文件：{display}"
        )));
    }

    if args.config.is_empty() {
        return Err(AppError::Usage(
            "必须提供 PATH 或至少一个 --config".to_string(),
        ));
    }

    // 先整体校验，全部合法才进入扫描（不做部分扫描）。
    let mut inputs = Vec::new();
    for file in &args.config {
        let display = user_display(file);
        let resolved = resolve_input(file, &display, "配置文件")?;
        let metadata = std::fs::symlink_metadata(&resolved)
            .map_err(|_| AppError::Usage(format!("配置文件不存在或不可访问：{display}")))?;
        if crate::safety::path::is_reparse_point(&metadata) {
            return Err(AppError::Usage(format!(
                "配置文件在检查期间发生变化，已拒绝：{display}"
            )));
        }
        if !metadata.is_file() {
            return Err(AppError::Usage(format!("配置文件不是常规文件：{display}")));
        }
        inputs.push(PreparedInput {
            path: resolved,
            kind: RootKind::File,
            display: display.clone(),
        });
    }

    Ok(PreparedScan {
        mode: ScanMode::ConfigList,
        inputs,
    })
}

/// 解析单个输入路径；任何失败都映射为退出码 2 的可读错误。
fn resolve_input(
    path: &std::path::Path,
    display: &str,
    missing_label: &str,
) -> Result<std::path::PathBuf, AppError> {
    use crate::safety::guard::{self, RootResolveError};
    match guard::resolve_root(path) {
        Ok(resolved) => Ok(resolved),
        Err(RootResolveError::Rejected(reason)) => Err(AppError::Usage(escape_terminal(&format!(
            "{reason}：{display}"
        )))),
        Err(RootResolveError::NotFound(_)) => Err(AppError::Usage(format!(
            "{missing_label}不存在或不可访问：{display}"
        ))),
        Err(RootResolveError::Unreadable(reason)) => Err(AppError::Usage(escape_terminal(
            &format!("{reason}：{display}"),
        ))),
    }
}

/// 对已解析输入做最终硬拒绝与危险根检查（不再重新解析）。
///
/// - 网络驱动器/设备路径/UNC：**始终**拒绝（`--allow-broad-root` 不能覆盖）；
/// - 盘符根、家目录及祖先：仅在未启用覆盖时拒绝；
/// - 句柄最终路径无法取得：视为不可验证（退出码 3）。
fn check_prepared_roots(prepared: &PreparedScan, allow_broad_root: bool) -> Result<(), RootCheck> {
    use crate::safety::guard;
    use crate::safety::win;

    for input in &prepared.inputs {
        guard::check_hard_raw(&input.path).map_err(RootCheck::Rejected)?;
        guard::check_hard_drive(&input.path).map_err(RootCheck::Rejected)?;

        // 不用 canonicalize（它会跟随重解析点）：用句柄取最终路径，
        // 且打开时不跟随最终组件。
        let display = user_display(&input.path);
        let final_path =
            final_path_or_unreadable(win::final_path_of_path_no_follow(&input.path), &display)?;

        guard::check_hard_canonical(&final_path).map_err(RootCheck::Rejected)?;
        if !allow_broad_root {
            guard::check_dangerous(&final_path, input.kind).map_err(RootCheck::Rejected)?;
        }
    }
    Ok(())
}

/// 句柄最终路径失败/不可用时统一映射为"不可验证"（退出码 3，fail-closed）。
fn final_path_or_unreadable(
    result: std::io::Result<Option<std::path::PathBuf>>,
    display: &str,
) -> Result<std::path::PathBuf, RootCheck> {
    match result {
        Ok(Some(path)) => Ok(path),
        Ok(None) => Err(RootCheck::Unreadable(
            "当前平台不支持句柄级路径验证，按 fail-closed 策略拒绝".to_string(),
        )),
        Err(error) => Err(RootCheck::Unreadable(format!(
            "无法验证路径身份 {display}：{error}"
        ))),
    }
}

/// 校验 `scan` 的输入模式，返回判定结果。
///
/// 规则见 `specs/CLI_SPEC.md` §2.4：
/// - `PATH` 必须存在，且是目录或常规文件；
/// - `--config` 每个文件都必须存在且是常规文件；
/// - `PATH` 与 `--config` 互斥（由 clap 在解析阶段拒绝）。
///
/// 本函数执行**一次**解析（`prepare_scan`），不负责危险根检查。
/// 任一项不满足即返回 [`AppError::Usage`]（退出码 2），不启动扫描。
pub fn validate_scan(args: &ScanArgs) -> Result<ScanMode, AppError> {
    prepare_scan(args).map(|prepared| prepared.mode)
}

fn build_config(args: &ScanArgs) -> ScanConfig {
    ScanConfig {
        limits: ScanLimits::new(
            args.max_file_size,
            args.max_files,
            args.max_depth,
            Duration::from_secs(args.timeout),
        ),
        excludes: ExcludeSet::new(!args.no_default_excludes, &args.exclude),
        extensions: None,
        allow_broad_root: args.allow_broad_root,
    }
}

fn fail_on_threshold(fail_on: FailOn) -> Option<Severity> {
    match fail_on {
        FailOn::Critical => Some(Severity::Critical),
        FailOn::High => Some(Severity::High),
        FailOn::Medium => Some(Severity::Medium),
        FailOn::Low => Some(Severity::Low),
        FailOn::Info => Some(Severity::Info),
        FailOn::Never => None,
    }
}

fn run_scan(
    prepared: &PreparedScan,
    args: &ScanArgs,
    output_target: Option<&Path>,
) -> Result<ExitCode, String> {
    let started = Instant::now();
    let config = build_config(args);
    let mut findings: Vec<Finding> = Vec::new();
    let mut errors: Vec<ScanError> = Vec::new();
    let mut skipped: BTreeMap<SkipReason, u64> = BTreeMap::new();
    let mut parse_errors: u64 = 0;
    let mut scanned: u64 = 0;
    let mut incomplete = false;
    let mut reasons: Vec<IncompleteReason> = Vec::new();
    let root_display: String;

    if prepared.mode == ScanMode::ConfigList {
        let mut displays = Vec::new();
        for input in &prepared.inputs {
            displays.push(display_for_input(input));
            let mut outcome = scan_single_file(&input.path, &config)
                .map_err(|error| describe_start_error(&error))?;
            let display = display_for_input(input);
            for file in &mut outcome.files {
                file.relative_path = display.clone();
            }
            incomplete |= outcome.summary.incomplete;
            for reason in &outcome.summary.incomplete_reasons {
                if !reasons.contains(reason) {
                    reasons.push(*reason);
                }
            }
            merge_skipped(&mut skipped, &outcome.summary.skipped);
            errors.extend(outcome.errors.iter().cloned());
            analyze_outcome(
                &outcome,
                &config,
                &mut findings,
                &mut errors,
                &mut skipped,
                &mut parse_errors,
                &mut scanned,
                &mut incomplete,
                &mut reasons,
            );
        }
        root_display = if displays.len() <= 3 {
            displays.join(", ")
        } else {
            format!("{}, 等 {} 个", displays[..3].join(", "), displays.len())
        };
    } else {
        let input = &prepared.inputs[0];
        let mut outcome = if prepared.mode == ScanMode::Directory {
            scan_directory(&input.path, &config)
        } else {
            scan_single_file(&input.path, &config)
        }
        .map_err(|error| describe_start_error(&error))?;
        if prepared.mode == ScanMode::File {
            let display = display_for_input(input);
            for file in &mut outcome.files {
                file.relative_path = display.clone();
            }
        }
        root_display = outcome.summary.root_display.clone();
        incomplete = outcome.summary.incomplete;
        reasons = outcome.summary.incomplete_reasons.clone();
        merge_skipped(&mut skipped, &outcome.summary.skipped);
        errors.extend(outcome.errors.iter().cloned());
        analyze_outcome(
            &outcome,
            &config,
            &mut findings,
            &mut errors,
            &mut skipped,
            &mut parse_errors,
            &mut scanned,
            &mut incomplete,
            &mut reasons,
        );
    }

    reasons.sort_by(|left, right| left.as_str().cmp(right.as_str()));
    reasons.dedup();

    let mut summary = ScanSummary::empty(prepared.mode, root_display);
    summary.scanned_files = scanned;
    summary.skipped = skipped
        .into_iter()
        .map(|(reason, count)| SkippedCount { reason, count })
        .collect();
    summary.parse_errors = parse_errors;
    summary.incomplete = incomplete;
    summary.incomplete_reasons = reasons;

    let report = Report::new(
        env!("CARGO_PKG_VERSION"),
        RULE_SET_VERSION,
        summary,
        findings,
        errors,
    );

    match args.format {
        OutputFormat::Json => {
            let rendered =
                render_json(&report).map_err(|error| format!("JSON 渲染失败：{error}"))?;
            print!("{rendered}");
        }
        OutputFormat::Text => {
            print!(
                "{}",
                render_text(&report, config.excludes.patterns(), started.elapsed())
            );
        }
        OutputFormat::Html => {
            let output = output_target.ok_or("内部错误：HTML 输出缺少 --output")?;
            let rendered = render_html(&report);
            write_report_atomic(output, &rendered, args.force, prepared)
                .map_err(|error| format!("写入 HTML 报告失败：{error}"))?;
        }
    }

    Ok(crate::exit::resolve(
        &report.findings,
        fail_on_threshold(args.fail_on),
        report.scan.incomplete,
    ))
}

fn merge_skipped(target: &mut BTreeMap<SkipReason, u64>, source: &[SkippedCount]) {
    for item in source {
        *target.entry(item.reason).or_insert(0) += item.count;
    }
}

#[allow(clippy::too_many_arguments)]
fn analyze_outcome(
    outcome: &ScanOutcome,
    config: &ScanConfig,
    findings: &mut Vec<Finding>,
    errors: &mut Vec<ScanError>,
    skipped: &mut BTreeMap<SkipReason, u64>,
    parse_errors: &mut u64,
    scanned: &mut u64,
    incomplete: &mut bool,
    reasons: &mut Vec<IncompleteReason>,
) {
    for file in &outcome.files {
        // 扩展名判定必须在读取之前：不支持的类型不读取、不计入 scanned_files，
        // 只计入 unsupported_ext，避免“读取 + 跳过”重叠计数。
        if !rules::is_supported(file.relative_path()) {
            *skipped.entry(SkipReason::UnsupportedExt).or_insert(0) += 1;
            continue;
        }
        match read_text(&outcome.scope, file, config) {
            Ok(FileBody::Skipped(reason)) => {
                *skipped.entry(reason).or_insert(0) += 1;
            }
            Ok(FileBody::Text(text)) => {
                *scanned += 1;
                let analysis = rules::analyze(file.relative_path(), &text);
                if let Some(message) = analysis.parse_error {
                    *parse_errors += 1;
                    errors.push(ScanError {
                        kind: ScanErrorKind::ParseFailure,
                        path: file.relative_path().to_string(),
                        message,
                    });
                }
                findings.extend(analysis.findings);
            }
            Err(error) => {
                if matches!(error, ReadError::Security(_)) {
                    *incomplete = true;
                    if !reasons.contains(&IncompleteReason::SecurityCheck) {
                        reasons.push(IncompleteReason::SecurityCheck);
                    }
                }
                let (kind, message) = describe_read_error(&error);
                errors.push(ScanError {
                    kind,
                    path: file.relative_path().to_string(),
                    message,
                });
            }
        }
    }
}

fn describe_start_error(error: &crate::scanner::ScanStartError) -> String {
    match error {
        crate::scanner::ScanStartError::RootRejected(reason) => {
            format!("扫描根被拒绝：{}", escape_terminal(reason))
        }
        crate::scanner::ScanStartError::RootUnreadable(reason) => {
            format!("扫描根不可读：{}", escape_terminal(reason))
        }
    }
}

fn describe_read_error(error: &ReadError) -> (ScanErrorKind, String) {
    match error {
        ReadError::NotFound => (ScanErrorKind::Internal, "文件在扫描期间消失".to_string()),
        ReadError::PermissionDenied => (ScanErrorKind::Internal, "无读取权限".to_string()),
        ReadError::Timeout => (ScanErrorKind::Timeout, "读取超过扫描截止时间".to_string()),
        ReadError::Security(_) => (
            ScanErrorKind::SecurityCheck,
            "句柄最终路径安全校验失败（fail-closed）".to_string(),
        ),
        ReadError::Io(_) => (ScanErrorKind::Internal, "读取失败".to_string()),
    }
}

/// 输出参数校验：HTML 必须配合 --output；输出文件不得在扫描根内或为重解析点。
fn validate_output_args(
    args: &ScanArgs,
    prepared: &PreparedScan,
) -> Result<Option<std::path::PathBuf>, String> {
    if args.force && args.output.is_none() {
        return Err("--force 仅与 --output 一起使用".to_string());
    }
    match (args.format, args.output.as_deref()) {
        (OutputFormat::Html, None) => Err("--format html 必须配合 --output <FILE>".to_string()),
        (OutputFormat::Html, Some(path)) => {
            validate_output_path(path, prepared, args.force).map(Some)
        }
        (_, Some(_)) => Err("--output 仅与 --format html 一起使用".to_string()),
        (_, None) => Ok(None),
    }
}

fn final_path_of(path: &Path) -> Result<std::path::PathBuf, String> {
    match win::final_path_of_path_no_follow(path) {
        Ok(Some(path)) => Ok(path),
        Ok(None) => Err("当前平台不支持句柄级路径验证，拒绝写入".to_string()),
        Err(error) => Err(format!("无法验证路径身份：{error}")),
    }
}

fn display_for_input(input: &PreparedInput) -> String {
    user_display(Path::new(&input.display))
}

/// 错误/显示用路径：绝对路径只显示末级名，相对路径保留用户形态；统一转义。
fn user_display(path: &Path) -> String {
    if path.is_absolute() {
        path.file_name()
            .map(|name| escape_terminal(&name.to_string_lossy()))
            .unwrap_or_else(|| ".".to_string())
    } else {
        escape_terminal(&crate::safety::path::to_slash_path(path))
    }
}

fn validate_output_path(
    path: &Path,
    prepared: &PreparedScan,
    force: bool,
) -> Result<std::path::PathBuf, String> {
    let absolute =
        std::path::absolute(path).map_err(|error| format!("无法解析输出路径：{error}"))?;
    let parent = absolute
        .parent()
        .ok_or_else(|| "输出路径缺少父目录".to_string())?;
    let metadata =
        std::fs::symlink_metadata(parent).map_err(|_| "输出目录不存在或不可访问".to_string())?;
    if !metadata.is_dir() {
        return Err("输出路径的父级不是目录".to_string());
    }

    // 逐组件解析祖先链：拒绝任何重解析点（junction/symlink），并展开 8.3 短名。
    let resolved_parent = guard::resolve_root(parent).map_err(|error| match error {
        guard::RootResolveError::Rejected(reason) => format!("输出路径被拒绝：{reason}"),
        guard::RootResolveError::NotFound(_) => "输出目录不存在或不可访问".to_string(),
        guard::RootResolveError::Unreadable(reason) => format!("输出目录不可访问：{reason}"),
    })?;
    if !crate::safety::path::same_path(&resolved_parent, parent) {
        return Err("输出路径的祖先包含重解析点，拒绝写入".to_string());
    }
    let parent_final = final_path_of(&resolved_parent)?;
    let name = absolute
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| "输出文件名无效".to_string())?;
    // 已存在的输出文件：用句柄最终路径展开 8.3 文件名别名，防止绕过“覆盖扫描目标”保护。
    let final_output = match std::fs::symlink_metadata(&absolute) {
        Ok(existing) => {
            if crate::safety::path::is_reparse_point(&existing) {
                return Err("输出文件是重解析点，拒绝写入".to_string());
            }
            if existing.is_dir() {
                return Err("输出路径是一个目录，拒绝写入".to_string());
            }
            if !force {
                return Err("输出文件已存在；如需覆盖请加 --force".to_string());
            }
            final_path_of(&absolute)?
        }
        Err(_) => parent_final.join(name),
    };

    match prepared.mode {
        ScanMode::Directory => {
            if let Some(input) = prepared.inputs.first() {
                let root = final_path_of(&input.path)?;
                if crate::safety::path::is_within(&root, &final_output) {
                    return Err("不允许把报告写入扫描根内部".to_string());
                }
            }
        }
        _ => {
            for input in &prepared.inputs {
                let target = final_path_of(&input.path)?;
                if crate::safety::path::same_path(&target, &final_output) {
                    return Err("不允许覆盖扫描目标文件".to_string());
                }
            }
        }
    }
    Ok(final_output)
}

/// 原子写：同目录临时文件 + 原子替换；拒绝覆盖除非 `force`。
///
/// 写入前后都会重新执行输出路径校验，尽量缩小校验与替换之间的 TOCTOU 窗口；
/// 但 Windows 没有“句柄相对 rename”，极小竞态仍无法彻底消除（README 已披露）。
fn write_report_atomic(
    path: &Path,
    content: &str,
    force: bool,
    prepared: &PreparedScan,
) -> Result<(), String> {
    let revalidated = validate_output_path(path, prepared, force)?;
    if !crate::safety::path::same_path(&revalidated, path) {
        return Err("输出目标在写入前发生变化，已拒绝写入".to_string());
    }
    let absolute =
        std::path::absolute(path).map_err(|error| format!("无法解析输出路径：{error}"))?;
    let parent = absolute
        .parent()
        .ok_or_else(|| "输出路径缺少父目录".to_string())?;
    let name = absolute
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| "输出文件名无效".to_string())?;
    let temporary = parent.join(format!(".{name}.agentguard-tmp-{}", std::process::id()));

    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temporary)
        .map_err(|error| format!("无法创建临时文件：{error}"))?;
    let write_result = (|| -> std::io::Result<()> {
        file.write_all(content.as_bytes())?;
        file.sync_all()
    })();
    drop(file);
    if let Err(error) = write_result {
        let _ = std::fs::remove_file(&temporary);
        return Err(format!("写入临时文件失败：{error}"));
    }

    if absolute.exists() && !force {
        let _ = std::fs::remove_file(&temporary);
        return Err("输出文件已存在；如需覆盖请加 --force".to_string());
    }

    // 替换前再次校验：目标被换成扫描目标/重解析点时拒绝（窗口仍存在，但已收窄）。
    let rechecked = validate_output_path(path, prepared, force)?;
    if !crate::safety::path::same_path(&rechecked, path) {
        let _ = std::fs::remove_file(&temporary);
        return Err("输出目标在写入前发生变化，已拒绝写入".to_string());
    }

    win::replace_file(&temporary, &absolute).map_err(|error| {
        let _ = std::fs::remove_file(&temporary);
        format!("无法写入报告文件：{error}")
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::error::ErrorKind;

    fn parse(argv: &[&str]) -> Result<Cli, clap::Error> {
        let mut full = vec!["agentguard", "scan"];
        full.extend_from_slice(argv);
        Cli::try_parse_from(full)
    }

    fn scan_args(argv: &[&str]) -> ScanArgs {
        match parse(argv).expect("参数应可解析").command {
            Command::Scan(args) => args,
        }
    }

    #[test]
    fn defaults_match_cli_spec() {
        let args = scan_args(&["."]);
        assert_eq!(args.format, OutputFormat::Text);
        assert_eq!(args.fail_on, FailOn::High);
        assert_eq!(args.max_file_size, 1_048_576);
        assert_eq!(args.max_files, 50_000);
        assert_eq!(args.max_depth, 32);
        assert_eq!(args.timeout, 60);
        assert!(!args.allow_broad_root);
        assert!(!args.no_default_excludes);
        assert!(args.exclude.is_empty());
        assert!(args.config.is_empty());
        assert!(args.output.is_none());
        assert!(!args.force);
    }

    #[test]
    fn path_and_config_are_mutually_exclusive() {
        let error = parse(&[".", "--config", "Cargo.toml"]).expect_err("应拒绝互斥参数");
        assert_eq!(error.kind(), ErrorKind::ArgumentConflict);
    }

    #[test]
    fn missing_path_and_config_is_rejected() {
        let error = parse(&[]).expect_err("应要求 PATH 或 --config");
        assert_eq!(error.kind(), ErrorKind::MissingRequiredArgument);
    }

    #[test]
    fn html_format_parses_with_output() {
        let args = scan_args(&[".", "--format", "html", "--output", "report.html"]);
        assert_eq!(args.format, OutputFormat::Html);
        assert_eq!(
            args.output
                .as_ref()
                .map(|path| path.to_string_lossy().into_owned()),
            Some("report.html".to_string())
        );
        assert!(!args.force);
    }

    #[test]
    fn fail_on_accepts_all_documented_values() {
        for value in ["critical", "high", "medium", "low", "info", "never"] {
            let args = scan_args(&[".", "--fail-on", value]);
            let _ = args.fail_on;
        }
    }

    #[test]
    fn validates_directory_file_and_config_list() {
        assert_eq!(
            validate_scan(&scan_args(&["."])).unwrap(),
            ScanMode::Directory
        );
        assert_eq!(
            validate_scan(&scan_args(&["Cargo.toml"])).unwrap(),
            ScanMode::File
        );
        assert_eq!(
            validate_scan(&scan_args(&["--config", "Cargo.toml"])).unwrap(),
            ScanMode::ConfigList
        );
    }

    #[test]
    fn rejects_missing_path_and_invalid_config() {
        assert!(matches!(
            validate_scan(&scan_args(&["definitely-not-here"])),
            Err(AppError::Usage(_))
        ));
        assert!(matches!(
            validate_scan(&scan_args(&["--config", "definitely-not-here.json"])),
            Err(AppError::Usage(_))
        ));
        assert!(matches!(
            validate_scan(&scan_args(&["--config", "src"])),
            Err(AppError::Usage(_))
        ));
    }

    #[test]
    fn prepare_scan_is_fail_closed_for_missing_path() {
        assert!(matches!(
            prepare_scan(&scan_args(&["definitely-missing-root-xyz"])),
            Err(AppError::Usage(_))
        ));
        assert!(matches!(
            prepare_scan(&scan_args(&["--config", "definitely-missing.json"])),
            Err(AppError::Usage(_))
        ));
    }

    #[test]
    fn allow_broad_root_cannot_bypass_unc_rejection() {
        let args = scan_args(&[r"\\?\UNC\server\share", "--allow-broad-root"]);
        assert!(check_hard_raw_paths(&args).is_err());
    }

    #[test]
    fn allow_broad_root_cannot_bypass_extended_unc_in_config_mode() {
        let args = scan_args(&["--config", r"\\?\unc\server\share", "--allow-broad-root"]);
        assert!(check_hard_raw_paths(&args).is_err());
    }

    #[test]
    #[cfg(windows)]
    fn drive_root_is_rejected_by_canonical_guard() {
        let prepared = prepare_scan(&scan_args(&[r"C:\"])).expect("C:\\ 应可解析与校验");
        let result = check_prepared_roots(&prepared, false);
        assert!(
            matches!(result, Err(RootCheck::Rejected(_))),
            "result={result:?}"
        );
    }

    #[test]
    fn final_path_failure_maps_to_unreadable() {
        use std::io::ErrorKind;
        use std::path::PathBuf;

        assert!(matches!(
            final_path_or_unreadable(Ok(None), "probe"),
            Err(RootCheck::Unreadable(_))
        ));
        assert!(matches!(
            final_path_or_unreadable(
                Err(std::io::Error::from(ErrorKind::PermissionDenied)),
                "probe"
            ),
            Err(RootCheck::Unreadable(_))
        ));
        assert!(matches!(
            final_path_or_unreadable(Ok(Some(PathBuf::from(r"C:\work"))), "probe"),
            Ok(path) if path.as_path() == std::path::Path::new(r"C:\work")
        ));
    }
}
