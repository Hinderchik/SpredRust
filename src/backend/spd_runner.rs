//! Поиск `spd_dump`/FDL, сборка команд и запуск внешнего процесса с живым
//! выводом и возможностью остановки.

use crate::backend;
use crate::backend::udev::UNISOC_VID;
use crate::models::template::{DEFAULT_FDL1_ADDR, DEFAULT_FDL2_ADDR, DeviceTemplate};
use anyhow::{Context, Result, bail};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::ffi::OsString;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::Command;
use tokio::sync::{mpsc, oneshot};

/// Имя исполняемого файла загрузчика.
pub const SPD_DUMP_NAME: &str = "spd_dump";

/// Поток, из которого пришла строка журнала.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogStream {
    Stdout,
    Stderr,
}

/// События запущенного процесса `spd_dump`.
#[derive(Debug, Clone)]
pub enum SpdEvent {
    Started {
        label: String,
        command: String,
    },
    Log {
        stream: LogStream,
        text: String,
    },
    Finished {
        label: String,
        code: Option<i32>,
        success: bool,
        stopped: bool,
    },
}

/// Описание подготовленной команды запуска.
#[derive(Debug, Clone)]
pub struct SpdPlan {
    pub program: PathBuf,
    pub args: Vec<OsString>,
    pub cwd: PathBuf,
    pub label: String,
}

fn quote_arg(value: &str) -> String {
    if value.is_empty() || value.chars().any(|ch| ch.is_whitespace() || ch == '"' || ch == '\'') {
        format!("\"{}\"", value.replace('"', "\\\""))
    } else {
        value.to_string()
    }
}

impl SpdPlan {
    /// Команда в виде строки для журнала.
    pub fn command_display(&self) -> String {
        let mut parts = Vec::with_capacity(self.args.len() + 1);
        parts.push(quote_arg(&self.program.to_string_lossy()));
        for arg in &self.args {
            parts.push(quote_arg(&arg.to_string_lossy()));
        }
        parts.join(" ")
    }

    /// Аргументы как строки (для журнала и тестов).
    #[cfg(test)]
    pub fn args_lossy(&self) -> Vec<String> {
        self.args
            .iter()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect()
    }
}

/// Ручной выбор файлов FDL/exploit в интерфейсе.
#[derive(Debug, Clone, Default)]
pub struct FdlOverrides {
    pub fdl1: Option<PathBuf>,
    pub fdl2: Option<PathBuf>,
    pub exec: Option<PathBuf>,
}

/// Найденные файлы FDL/exploit и предупреждения проверки SHA-256.
#[derive(Debug, Clone)]
pub struct ResolvedFdl {
    pub fdl1: PathBuf,
    pub fdl2: PathBuf,
    pub exec: Option<PathBuf>,
    pub cwd: PathBuf,
    pub warnings: Vec<String>,
}

fn absolutize(path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map(|cwd| cwd.join(path))
            .unwrap_or_else(|_| path.to_path_buf())
    }
}

#[cfg(unix)]
fn is_executable_file(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    match std::fs::metadata(path) {
        Ok(meta) => meta.is_file() && meta.permissions().mode() & 0o111 != 0,
        Err(_) => false,
    }
}

#[cfg(not(unix))]
fn is_executable_file(path: &Path) -> bool {
    path.is_file()
}

/// Каталоги для поиска `spd_dump`: явный env, рядом с exe, данные
/// приложения, текущий каталог, известные локальные сборки и `$PATH`.
pub fn spd_dump_candidates() -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut push = |path: PathBuf| {
        if !out.iter().any(|existing: &PathBuf| existing == &path) {
            out.push(path);
        }
    };

    if let Some(explicit) = backend::env_non_empty("SPREDRUST_SPD_DUMP") {
        push(PathBuf::from(explicit));
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            push(dir.join(SPD_DUMP_NAME));
        }
    }
    push(backend::bin_dir().join(SPD_DUMP_NAME));
    if let Ok(cwd) = std::env::current_dir() {
        push(cwd.join(SPD_DUMP_NAME));
    }
    if let Some(home) = backend::env_non_empty("HOME") {
        let home = PathBuf::from(home);
        push(home.join("spd_tk").join(SPD_DUMP_NAME));
        push(
            home.join("tecno_bg6_unlock_pack")
                .join(SPD_DUMP_NAME),
        );
        push(
            home.join("spd_rar_out")
                .join(SPD_DUMP_NAME)
                .join(SPD_DUMP_NAME),
        );
    }
    if let Some(path_var) = backend::env_non_empty("PATH") {
        for dir in std::env::split_paths(&path_var) {
            push(dir.join(SPD_DUMP_NAME));
        }
    }
    out
}

/// Ищет исполняемый `spd_dump`.
pub fn find_spd_dump() -> Result<PathBuf> {
    let candidates = spd_dump_candidates();
    for candidate in &candidates {
        if is_executable_file(candidate) {
            return Ok(absolutize(candidate));
        }
    }
    let shown: Vec<String> = candidates
        .iter()
        .take(8)
        .map(|path| backend::display_path(path))
        .collect();
    bail!(
        "spd_dump не найден. Соберите его из исходников spd_dump и положите в {} \
         или укажите путь в переменной SPREDRUST_SPD_DUMP. Проверенные места: {}",
        backend::display_path(&backend::bin_dir().join(SPD_DUMP_NAME)),
        shown.join(", ")
    );
}

/// Каталоги для поиска FDL/exploit по имени файла.
pub fn fdl_search_dirs(template_id: &str) -> Vec<PathBuf> {
    let id = crate::models::template::sanitize_id(template_id);
    let mut out = Vec::new();
    let mut push = |path: PathBuf| {
        if !out.iter().any(|existing: &PathBuf| existing == &path) {
            out.push(path);
        }
    };

    let templates = backend::templates_dir();
    push(templates.join("fdl"));
    if !id.is_empty() {
        push(templates.join("fdl").join(&id));
    }
    let data_fdl = backend::fdl_dir();
    push(data_fdl.clone());
    if !id.is_empty() {
        push(data_fdl.join(&id));
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            push(dir.join("fdl"));
            if !id.is_empty() {
                push(dir.join("fdl").join(&id));
            }
        }
    }
    if let Some(home) = backend::env_non_empty("HOME") {
        let home = PathBuf::from(home);
        push(home.clone());
        push(home.join("fdl"));
        if !id.is_empty() {
            push(home.join(&id));
        }
        push(home.join("tecno_bg6_unlock_pack"));
        push(home.join("spd_rar_out").join("spd_dump"));
    }
    if let Ok(cwd) = std::env::current_dir() {
        push(cwd);
    }
    out
}

fn validate_template_file_name(name: &str, label: &str) -> Result<()> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        bail!("в шаблоне не задано имя файла для {label}");
    }
    if trimmed.contains('/') || trimmed.contains('\\') || trimmed == "." || trimmed == ".." {
        bail!(
            "недопустимое имя файла {label} в шаблоне: «{trimmed}» (укажите файл вручную)"
        );
    }
    Ok(())
}

/// Ищет FDL/exploit по имени в списке каталогов (для тестов).
pub fn find_fdl_in(name: &str, dirs: &[PathBuf]) -> Option<PathBuf> {
    if validate_template_file_name(name, "FDL").is_err() {
        return None;
    }
    let trimmed = name.trim();
    for dir in dirs {
        let candidate = dir.join(trimmed);
        if candidate.is_file() {
            return Some(absolutize(&candidate));
        }
    }
    None
}

/// Ищет FDL/exploit по имени в стандартных каталогах без выдачи ошибок.
pub fn find_fdl(template_id: &str, name: &str) -> Option<PathBuf> {
    let dirs = fdl_search_dirs(template_id);
    find_fdl_in(name, &dirs)
}

fn locate_fdl_file(
    override_path: Option<&Path>,
    name: &str,
    dirs: &[PathBuf],
    label: &str,
) -> Result<PathBuf> {
    if let Some(path) = override_path {
        if !path.is_file() {
            bail!("выбранный файл {label} не найден: {}", path.display());
        }
        return Ok(absolutize(path));
    }
    validate_template_file_name(name, label)?;
    for dir in dirs {
        let candidate = dir.join(name);
        if candidate.is_file() {
            return Ok(absolutize(&candidate));
        }
    }
    let shown: Vec<String> = dirs
        .iter()
        .take(10)
        .map(|dir| backend::display_path(dir))
        .collect();
    bail!(
        "{label} «{name}» не найден. Положите файл в один из каталогов: {} — \
         или выберите его вручную в карточке модели.",
        shown.join(", ")
    )
}

/// SHA-256 файла в виде hex-строки в нижнем регистре.
pub fn sha256_file(path: &Path) -> Result<String> {
    let mut file = File::open(path).with_context(|| format!("открытие {}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let read = file
            .read(&mut buf)
            .with_context(|| format!("чтение {}", path.display()))?;
        if read == 0 {
            break;
        }
        hasher.update(&buf[..read]);
    }
    Ok(hex::encode(hasher.finalize()))
}

fn normalize_sha(value: &str) -> String {
    value
        .trim()
        .trim_start_matches("0x")
        .trim_start_matches("0X")
        .to_ascii_lowercase()
}

fn check_sha(
    path: &Path,
    expected: &Option<String>,
    label: &str,
    warnings: &mut Vec<String>,
) -> Result<()> {
    let Some(expected) = expected.as_deref().map(str::trim).filter(|v| !v.is_empty()) else {
        return Ok(());
    };
    let actual = sha256_file(path)?;
    let expected_norm = normalize_sha(expected);
    if actual != expected_norm {
        warnings.push(format!(
            "SHA-256 {label} не совпадает с шаблоном: ожидалось {expected_norm}, получено {actual} ({})",
            path.display()
        ));
    }
    Ok(())
}

/// Ищет FDL1, FDL2 и (если нужен) файл обхода подписи для шаблона.
pub fn resolve_fdl(template: &DeviceTemplate, overrides: &FdlOverrides) -> Result<ResolvedFdl> {
    let dirs = fdl_search_dirs(&template.id);
    resolve_fdl_in(template, overrides, &dirs)
}

/// Вариант [`resolve_fdl`] с явным списком каталогов поиска (для тестов).
pub fn resolve_fdl_in(
    template: &DeviceTemplate,
    overrides: &FdlOverrides,
    dirs: &[PathBuf],
) -> Result<ResolvedFdl> {
    let fdl1 = locate_fdl_file(
        overrides.fdl1.as_deref(),
        &template.fdl.fdl1,
        dirs,
        "FDL1",
    )?;
    let fdl2 = locate_fdl_file(
        overrides.fdl2.as_deref(),
        &template.fdl.fdl2,
        dirs,
        "FDL2",
    )?;

    let mut warnings = Vec::new();
    check_sha(&fdl1, &template.fdl.fdl1_sha256, "FDL1", &mut warnings)?;
    check_sha(&fdl2, &template.fdl.fdl2_sha256, "FDL2", &mut warnings)?;

    let exec = match (template.fdl.exec_addr, template.fdl.exec_file_name()) {
        (Some(_), Some(name)) => {
            let path = locate_fdl_file(overrides.exec.as_deref(), &name, dirs, "exploit (exec)")?;
            Some(path)
        }
        _ => None,
    };

    let cwd = match exec.as_deref().and_then(Path::parent) {
        Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
        _ => std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")),
    };

    Ok(ResolvedFdl {
        fdl1,
        fdl2,
        exec,
        cwd,
        warnings,
    })
}

fn validate_partition_name(name: &str) -> Result<String> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        bail!("имя раздела не может быть пустым");
    }
    if trimmed.len() > 40 {
        bail!("слишком длинное имя раздела: {trimmed}");
    }
    if !trimmed
        .chars()
        .next()
        .is_some_and(|ch| ch.is_ascii_alphanumeric())
    {
        bail!("имя раздела должно начинаться с латинской буквы или цифры: «{trimmed}»");
    }
    if !trimmed
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || ch == '_' || ch == '-')
    {
        bail!(
            "недопустимые символы в имени раздела «{trimmed}» (разрешены латиница, цифры, _ и -)"
        );
    }
    Ok(trimmed.to_string())
}

fn push_hex_addr(args: &mut Vec<OsString>, addr: u64) {
    args.push(OsString::from(format!("0x{addr:x}")));
}

/// Общая часть команды: ожидание USB, подробный лог, при необходимости
/// `exec_addr`, загрузка FDL1/FDL2 и выполнение FDL2 (`exec`).
fn push_boot_args(
    args: &mut Vec<OsString>,
    template: &DeviceTemplate,
    fdl: &ResolvedFdl,
) -> Result<()> {
    args.push(OsString::from("--wait"));
    args.push(OsString::from("300"));
    args.push(OsString::from("--verbose"));
    args.push(OsString::from("1"));

    if let Some(addr) = template.fdl.exec_addr {
        if fdl.exec.is_none() {
            bail!("для шаблона задан exec_addr 0x{addr:x}, но файл обхода подписи не найден");
        }
        args.push(OsString::from("exec_addr"));
        push_hex_addr(args, addr);
    }

    let fdl1_addr = if template.fdl.fdl1_addr != 0 {
        template.fdl.fdl1_addr
    } else {
        DEFAULT_FDL1_ADDR
    };
    let fdl2_addr = if template.fdl.fdl2_addr != 0 {
        template.fdl.fdl2_addr
    } else {
        DEFAULT_FDL2_ADDR
    };

    args.push(OsString::from("fdl"));
    args.push(fdl.fdl1.clone().into_os_string());
    push_hex_addr(args, fdl1_addr);
    args.push(OsString::from("fdl"));
    args.push(fdl.fdl2.clone().into_os_string());
    push_hex_addr(args, fdl2_addr);
    args.push(OsString::from("exec"));
    Ok(())
}

fn plan_cwd(program: &Path, fdl: &ResolvedFdl) -> PathBuf {
    if fdl.exec.is_some() {
        fdl.cwd.clone()
    } else {
        program
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .map(Path::to_path_buf)
            .unwrap_or_else(|| fdl.cwd.clone())
    }
}

/// Собирает команду резервного копирования разделов:
/// `--wait 300 --verbose 1 [exec_addr 0x...] fdl ... fdl ... exec path <dir> r <part>... reset`.
pub fn build_backup_plan(
    program: &Path,
    template: &DeviceTemplate,
    fdl: &ResolvedFdl,
    partitions: &[String],
    backup_dir: &Path,
) -> Result<SpdPlan> {
    if partitions.is_empty() {
        bail!("не выбран ни один раздел для бэкапа");
    }
    let mut seen = HashSet::new();
    let mut names = Vec::with_capacity(partitions.len());
    for raw in partitions {
        let name = validate_partition_name(raw)?;
        if !seen.insert(name.to_ascii_lowercase()) {
            bail!("раздел «{name}» указан дважды");
        }
        names.push(name);
    }

    let mut args: Vec<OsString> = Vec::new();
    push_boot_args(&mut args, template, fdl)?;
    args.push(OsString::from("path"));
    args.push(absolutize(backup_dir).into_os_string());
    for name in &names {
        args.push(OsString::from("r"));
        args.push(OsString::from(name));
    }
    args.push(OsString::from("reset"));

    Ok(SpdPlan {
        program: absolutize(program),
        args,
        cwd: plan_cwd(program, fdl),
        label: "Бэкап NVRAM".to_string(),
    })
}

/// Собирает команду прошивки разделов:
/// `--wait 300 --verbose 1 [exec_addr 0x...] fdl ... fdl ... exec w <part> <file>... reset`.
pub fn build_flash_plan(
    program: &Path,
    template: &DeviceTemplate,
    fdl: &ResolvedFdl,
    writes: &[(String, PathBuf)],
    label: &str,
) -> Result<SpdPlan> {
    if writes.is_empty() {
        bail!("не выбрано ни одного файла для прошивки");
    }
    let mut seen = HashSet::new();
    let mut ops = Vec::with_capacity(writes.len());
    for (raw_part, file) in writes {
        let part = validate_partition_name(raw_part)?;
        if !seen.insert(part.to_ascii_lowercase()) {
            bail!("раздел «{part}» указан для прошивки дважды");
        }
        let abs_file = absolutize(file);
        if !abs_file.is_file() {
            bail!(
                "файл для раздела «{part}» не найден: {}",
                abs_file.display()
            );
        }
        ops.push((part, abs_file));
    }

    let mut args: Vec<OsString> = Vec::new();
    push_boot_args(&mut args, template, fdl)?;
    for (part, file) in &ops {
        args.push(OsString::from("w"));
        args.push(OsString::from(part));
        args.push(file.clone().into_os_string());
    }
    args.push(OsString::from("reset"));

    Ok(SpdPlan {
        program: absolutize(program),
        args,
        cwd: plan_cwd(program, fdl),
        label: if label.trim().is_empty() {
            "Прошивка".to_string()
        } else {
            label.trim().to_string()
        },
    })
}

/// Запущенный процесс `spd_dump` с очередью событий.
pub struct RunningProcess {
    stop_tx: Option<oneshot::Sender<()>>,
    events_rx: mpsc::UnboundedReceiver<SpdEvent>,
    finished: bool,
}

impl RunningProcess {
    /// Запускает процесс. Требует активного Tokio-рантайма.
    pub fn spawn(plan: SpdPlan) -> Result<Self> {
        let mut command = Command::new(&plan.program);
        command
            .args(&plan.args)
            .current_dir(&plan.cwd)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

        let mut child = command.spawn().with_context(|| {
            format!(
                "не удалось запустить «{}» ({})",
                plan.program.display(),
                plan.label
            )
        })?;

        let stdout = child.stdout.take();
        let stderr = child.stderr.take();
        let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
        let (events_tx, events_rx) = mpsc::unbounded_channel::<SpdEvent>();

        let _ = events_tx.send(SpdEvent::Started {
            label: plan.label.clone(),
            command: plan.command_display(),
        });

        let label = plan.label.clone();
        tokio::spawn(async move {
            let stdout_task = stdout.map(|reader| {
                tokio::spawn(pump_reader(reader, LogStream::Stdout, events_tx.clone()))
            });
            let stderr_task = stderr.map(|reader| {
                tokio::spawn(pump_reader(reader, LogStream::Stderr, events_tx.clone()))
            });

            let mut stopped = false;
            let wait_result: std::io::Result<std::process::ExitStatus> = tokio::select! {
                result = child.wait() => result,
                _ = &mut stop_rx => {
                    stopped = true;
                    let _ = child.start_kill();
                    child.wait().await
                }
            };

            if let Some(task) = stdout_task {
                let _ = task.await;
            }
            if let Some(task) = stderr_task {
                let _ = task.await;
            }

            let (code, success) = match wait_result {
                Ok(status) => (status.code(), status.success() && !stopped),
                Err(_) => (None, false),
            };
            let _ = events_tx.send(SpdEvent::Finished {
                label,
                code,
                success,
                stopped,
            });
        });

        Ok(Self {
            stop_tx: Some(stop_tx),
            events_rx,
            finished: false,
        })
    }

    /// Забирает накопившиеся события без ожидания.
    pub fn poll_events(&mut self) -> Vec<SpdEvent> {
        let mut out = Vec::new();
        loop {
            match self.events_rx.try_recv() {
                Ok(event) => {
                    if matches!(event, SpdEvent::Finished { .. }) {
                        self.finished = true;
                    }
                    out.push(event);
                }
                Err(mpsc::error::TryRecvError::Empty) => break,
                Err(mpsc::error::TryRecvError::Disconnected) => {
                    self.finished = true;
                    break;
                }
            }
        }
        out
    }

    pub fn is_finished(&self) -> bool {
        self.finished
    }

    /// Просит процесс завершиться (SIGKILL через `start_kill`).
    pub fn stop(&mut self) {
        if let Some(tx) = self.stop_tx.take() {
            let _ = tx.send(());
        }
    }
}

impl Drop for RunningProcess {
    fn drop(&mut self) {
        if let Some(tx) = self.stop_tx.take() {
            let _ = tx.send(());
        }
    }
}

/// Читает поток построчно, разделяя по `\n` и `\r` (прогресс `spd_dump`
/// обновляется через `\r`).
async fn pump_reader<R: AsyncRead + Unpin>(
    mut reader: R,
    stream: LogStream,
    tx: mpsc::UnboundedSender<SpdEvent>,
) {
    let mut buf = [0u8; 4096];
    let mut pending: Vec<u8> = Vec::new();
    const MAX_LINE: usize = 16 * 1024;

    loop {
        match reader.read(&mut buf).await {
            Ok(0) => break,
            Ok(n) => {
                pending.extend_from_slice(&buf[..n]);
                let mut start = 0usize;
                let mut i = 0usize;
                while i < pending.len() {
                    let byte = pending[i];
                    if byte == b'\n' || byte == b'\r' {
                        if i > start {
                            send_line(&pending[start..i], stream, &tx);
                        }
                        start = i + 1;
                    }
                    i += 1;
                }
                if start > 0 {
                    pending.drain(..start);
                }
                if pending.len() > MAX_LINE {
                    let cut = pending.len() - MAX_LINE;
                    // Режем по границе UTF-8, чтобы не плодить мусор.
                    let mut boundary = cut;
                    while boundary < pending.len() && (pending[boundary] & 0b1100_0000) == 0b1000_0000 {
                        boundary += 1;
                    }
                    send_line(&pending[..boundary], stream, &tx);
                    pending.drain(..boundary);
                }
            }
            Err(_) => break,
        }
    }
    if !pending.is_empty() {
        send_line(&pending, stream, &tx);
    }
}

fn send_line(bytes: &[u8], stream: LogStream, tx: &mpsc::UnboundedSender<SpdEvent>) {
    let text = String::from_utf8_lossy(bytes).trim().to_string();
    if text.is_empty() {
        return;
    }
    let _ = tx.send(SpdEvent::Log { stream, text });
}

/// Разбор строки прогресса `spd_dump`: возвращает `(доля 0..=1, скорость МБ/с)`.
pub fn parse_progress_line(line: &str) -> Option<(f32, Option<f64>)> {
    let percent_index = line.find('%')?;
    let before = &line[..percent_index];
    let number_start = before
        .rfind(|ch: char| !(ch.is_ascii_digit() || ch == '.'))
        .map(|idx| idx + 1)
        .unwrap_or(0);
    let percent: f32 = before[number_start..].trim().parse().ok()?;
    if !percent.is_finite() || !(0.0..=100.0).contains(&percent) {
        return None;
    }
    let speed = line.find("Speed:").and_then(|idx| {
        let rest = line[idx + "Speed:".len()..].trim_start();
        let end = rest
            .find(|ch: char| !(ch.is_ascii_digit() || ch == '.'))
            .unwrap_or(rest.len());
        rest[..end].parse::<f64>().ok()
    });
    Some(((percent / 100.0).clamp(0.0, 1.0), speed))
}

/// Отслеживает прогресс выполнения операций чтения/записи `spd_dump`.
#[derive(Debug, Clone, Default)]
pub struct ProgressTracker {
    pub total_ops: usize,
    pub completed_ops: usize,
    pub current_op: Option<String>,
    pub current_fraction: f32,
    pub speed_mbps: Option<f64>,
    pub last_line: Option<String>,
}

impl ProgressTracker {
    pub fn new(total_ops: usize) -> Self {
        Self {
            total_ops,
            ..Self::default()
        }
    }

    pub fn reset(&mut self, total_ops: usize) {
        *self = Self::new(total_ops);
    }

    /// Общая доля выполнения 0..=1.
    pub fn overall(&self) -> f32 {
        if self.total_ops == 0 {
            return 0.0;
        }
        let current = if self.completed_ops >= self.total_ops {
            0.0
        } else {
            self.current_fraction.clamp(0.0, 1.0)
        };
        ((self.completed_ops as f32 + current) / self.total_ops as f32).clamp(0.0, 1.0)
    }

    /// Обрабатывает строку вывода `spd_dump`.
    pub fn feed_line(&mut self, raw_line: &str) {
        let line = raw_line.trim();
        if line.is_empty() {
            return;
        }
        self.last_line = Some(line.to_string());

        for (marker, verb) in [
            ("Start to read partition ", "read"),
            ("Start to write partition ", "write"),
        ] {
            if let Some(idx) = line.find(marker) {
                let rest = &line[idx + marker.len()..];
                let name: String = rest
                    .chars()
                    .take_while(|ch| !ch.is_whitespace() && *ch != ',')
                    .collect();
                if !name.is_empty() {
                    self.current_op = Some(name);
                    self.current_fraction = 0.0;
                    self.speed_mbps = None;
                    let _ = verb;
                }
                return;
            }
        }

        if let Some(idx) = line.find("Read Part Done: ") {
            let rest = &line[idx + "Read Part Done: ".len()..];
            let name: String = rest.chars().take_while(|ch| *ch != '+').collect();
            self.complete_op(Some(name.trim()));
            return;
        }
        if let Some(idx) = line.find("Write Part Done: ") {
            let rest = &line[idx + "Write Part Done: ".len()..];
            let name: String = rest.chars().take_while(|ch| *ch != ',').collect();
            self.complete_op(Some(name.trim()));
            return;
        }
        if let Some(idx) = line.find("Erase Part Done: ") {
            let rest = &line[idx + "Erase Part Done: ".len()..];
            let name: String = rest
                .chars()
                .take_while(|ch| !ch.is_whitespace() && *ch != ',')
                .collect();
            self.complete_op(Some(name.trim()));
            return;
        }

        if let Some((fraction, speed)) = parse_progress_line(line) {
            self.current_fraction = fraction;
            if speed.is_some() {
                self.speed_mbps = speed;
            }
        }
    }

    fn complete_op(&mut self, _name: Option<&str>) {
        if self.total_ops > 0 && self.completed_ops < self.total_ops {
            self.completed_ops += 1;
        }
        self.current_op = None;
        self.current_fraction = 0.0;
        self.speed_mbps = None;
    }

    /// Помечает операцию завершённой (например, по коду возврата).
    pub fn finish(&mut self) {
        self.completed_ops = self.total_ops;
        self.current_op = None;
        self.current_fraction = 0.0;
        self.speed_mbps = None;
    }
}

/// Короткая подсказка по подключению устройства для журнала.
pub fn usb_hint() -> String {
    format!(
        "Подсказка: выключите телефон, зажмите Vol+ и Vol− и подключите USB; \
         в lsusb должен появиться {UNISOC_VID}:xxxx."
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::template::{FdlInfo, fallback_templates};
    use std::time::Duration;

    fn temp_dir(label: &str) -> PathBuf {
        use std::sync::atomic::{AtomicU32, Ordering};
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "spredrust_spd_test_{}_{}_{}",
            std::process::id(),
            label,
            n
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    fn tecno_template() -> DeviceTemplate {
        fallback_templates()
            .into_iter()
            .find(|tpl| tpl.id == "tecno-bg6")
            .expect("tecno fallback")
    }

    fn setup_fdl(dir: &Path) -> (DeviceTemplate, ResolvedFdl) {
        let fdl1 = dir.join("fdl1-dl.bin");
        let fdl2 = dir.join("fdl2-dl.bin");
        let exec = dir.join("custom_exec_no_verify_65015f08.bin");
        std::fs::write(&fdl1, b"fdl1").expect("write fdl1");
        std::fs::write(&fdl2, b"fdl2").expect("write fdl2");
        std::fs::write(&exec, b"exec").expect("write exec");
        let tpl = tecno_template();
        let resolved = resolve_fdl_in(&tpl, &FdlOverrides::default(), &[dir.to_path_buf()])
            .expect("resolve fdl");
        (tpl, resolved)
    }

    #[test]
    fn resolves_fdl_and_sets_cwd_to_exec_parent() {
        let dir = temp_dir("resolve");
        let (tpl, fdl) = setup_fdl(&dir);
        assert_eq!(fdl.fdl1, dir.join("fdl1-dl.bin"));
        assert_eq!(fdl.fdl2, dir.join("fdl2-dl.bin"));
        assert_eq!(fdl.exec, Some(dir.join("custom_exec_no_verify_65015f08.bin")));
        assert_eq!(fdl.cwd, dir);
        assert!(fdl.warnings.is_empty(), "{:?}", fdl.warnings);

        // Без exec_addr файл обхода не требуется.
        let mut plain = tpl.clone();
        plain.fdl.exec_addr = None;
        let resolved =
            resolve_fdl_in(&plain, &FdlOverrides::default(), std::slice::from_ref(&dir)).expect("ok");
        assert!(resolved.exec.is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sha_mismatch_adds_warning_and_missing_reports_dirs() {
        let dir = temp_dir("sha");
        let (mut tpl, _) = setup_fdl(&dir);
        tpl.fdl.fdl1_sha256 = Some("00".repeat(32));
        let fdl = resolve_fdl_in(&tpl, &FdlOverrides::default(), std::slice::from_ref(&dir)).expect("ok");
        assert_eq!(fdl.warnings.len(), 1);
        assert!(fdl.warnings[0].contains("SHA-256 FDL1"));

        let actual = sha256_file(&dir.join("fdl1-dl.bin")).expect("sha");
        tpl.fdl.fdl1_sha256 = Some(actual.to_uppercase());
        let fdl = resolve_fdl_in(&tpl, &FdlOverrides::default(), std::slice::from_ref(&dir)).expect("ok");
        assert!(fdl.warnings.is_empty());

        let err = resolve_fdl_in(&tpl, &FdlOverrides::default(), &[dir.join("nowhere")])
            .unwrap_err()
            .to_string();
        assert!(err.contains("FDL1"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sha256_known_vector() {
        let dir = temp_dir("shaabc");
        let path = dir.join("abc.bin");
        std::fs::write(&path, b"abc").expect("write");
        assert_eq!(
            sha256_file(&path).expect("sha"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn reject_unsafe_template_file_name() {
        let dir = temp_dir("unsafe");
        let (mut tpl, _) = setup_fdl(&dir);
        tpl.fdl.fdl1 = "../etc/passwd".to_string();
        let err = resolve_fdl_in(&tpl, &FdlOverrides::default(), std::slice::from_ref(&dir))
            .unwrap_err()
            .to_string();
        assert!(err.contains("недопустимое имя файла"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn backup_plan_has_expected_args() {
        let dir = temp_dir("backup_plan");
        let (tpl, fdl) = setup_fdl(&dir);
        let program = PathBuf::from("/usr/bin/spd_dump");
        let backup_dir = dir.join("backups").join("run1");
        let parts = vec!["nvitem".to_string(), "prodnv".to_string(), "persist".to_string()];
        let plan = build_backup_plan(&program, &tpl, &fdl, &parts, &backup_dir).expect("plan");
        let args = plan.args_lossy();
        let expected = vec![
            "--wait".to_string(),
            "300".to_string(),
            "--verbose".to_string(),
            "1".to_string(),
            "exec_addr".to_string(),
            "0x65015f08".to_string(),
            "fdl".to_string(),
            dir.join("fdl1-dl.bin").display().to_string(),
            "0x65000800".to_string(),
            "fdl".to_string(),
            dir.join("fdl2-dl.bin").display().to_string(),
            "0x9efffe00".to_string(),
            "exec".to_string(),
            "path".to_string(),
            backup_dir.display().to_string(),
            "r".to_string(),
            "nvitem".to_string(),
            "r".to_string(),
            "prodnv".to_string(),
            "r".to_string(),
            "persist".to_string(),
            "reset".to_string(),
        ];
        assert_eq!(args, expected);
        assert_eq!(plan.cwd, dir);
        assert_eq!(plan.label, "Бэкап NVRAM");
        assert!(plan.command_display().contains("exec_addr 0x65015f08"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn plan_without_exec_addr_omits_it() {
        let dir = temp_dir("no_exec");
        let (mut tpl, fdl) = setup_fdl(&dir);
        tpl.fdl.exec_addr = None;
        let mut resolved = fdl.clone();
        resolved.exec = None;
        let plan = build_flash_plan(
            Path::new("/usr/bin/spd_dump"),
            &tpl,
            &resolved,
            &[("boot_a".to_string(), dir.join("fdl1-dl.bin"))],
            "Прошивка",
        )
        .expect("plan");
        let args = plan.args_lossy();
        assert!(!args.iter().any(|a| a == "exec_addr"));
        let exec_pos = args.iter().position(|a| a == "exec").expect("exec");
        assert_eq!(args[exec_pos + 1], "w");
        assert_eq!(args[exec_pos + 2], "boot_a");
        assert_eq!(args.last().map(String::as_str), Some("reset"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn flash_plan_validates_inputs() {
        let dir = temp_dir("flash_plan");
        let (tpl, fdl) = setup_fdl(&dir);
        let img = dir.join("boot.img");
        std::fs::write(&img, b"bootimg").expect("write");
        let program = Path::new("/usr/bin/spd_dump");

        let writes = vec![
            ("boot_a".to_string(), img.clone()),
            ("vendor_boot_a".to_string(), img.clone()),
        ];
        let plan = build_flash_plan(program, &tpl, &fdl, &writes, "Прошивка").expect("plan");
        let args = plan.args_lossy();
        let w_positions: Vec<usize> = args
            .iter()
            .enumerate()
            .filter(|(_, a)| a.as_str() == "w")
            .map(|(i, _)| i)
            .collect();
        assert_eq!(w_positions.len(), 2);
        assert_eq!(args[w_positions[0] + 1], "boot_a");
        assert_eq!(args[w_positions[0] + 2], img.display().to_string());

        // Дубликат раздела.
        let dup = vec![
            ("boot_a".to_string(), img.clone()),
            ("boot_a".to_string(), img.clone()),
        ];
        let err = build_flash_plan(program, &tpl, &fdl, &dup, "x")
            .unwrap_err()
            .to_string();
        assert!(err.contains("дважды"), "{err}");

        // Пустой/некорректный раздел.
        for bad in ["", "boot a", "boot;rm", "-rf"] {
            let res = build_flash_plan(
                program,
                &tpl,
                &fdl,
                &[(bad.to_string(), img.clone())],
                "x",
            );
            assert!(res.is_err(), "должно отклоняться: {bad:?}");
        }

        // Отсутствующий файл.
        let missing = build_flash_plan(
            program,
            &tpl,
            &fdl,
            &[("boot".to_string(), dir.join("nope.img"))],
            "x",
        );
        assert!(missing.is_err());

        // Пустой список.
        assert!(build_flash_plan(program, &tpl, &fdl, &[], "x").is_err());

        // Бэкап без разделов и с дублями.
        assert!(build_backup_plan(program, &tpl, &fdl, &[], &dir).is_err());
        let dup_parts = vec!["nvitem".to_string(), "NVITEM".to_string()];
        assert!(build_backup_plan(program, &tpl, &fdl, &dup_parts, &dir).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn parse_progress_line_extracts_percent_and_speed() {
        assert_eq!(
            parse_progress_line("]  45.0% Speed: 12.34Mb/s"),
            Some((0.45, Some(12.34)))
        );
        assert_eq!(parse_progress_line("] 100.0% "), Some((1.0, None)));
        assert_eq!(parse_progress_line("просто текст"), None);
        assert_eq!(parse_progress_line("] 150% Speed: 1"), None);
    }

    #[test]
    fn progress_tracker_counts_ops_and_overall() {
        let mut tracker = ProgressTracker::new(2);
        assert_eq!(tracker.overall(), 0.0);
        tracker.feed_line("Start to read partition nvitem, type CTRL + C to cancel...");
        assert_eq!(tracker.current_op.as_deref(), Some("nvitem"));
        tracker.feed_line("]  50.0% Speed: 10.00Mb/s");
        assert!((tracker.current_fraction - 0.5).abs() < 1e-4);
        assert_eq!(tracker.speed_mbps, Some(10.0));
        assert!((tracker.overall() - 0.25).abs() < 1e-4);
        tracker.feed_line("Read Part Done: nvitem+0x0, target: 0x10, read: 0x10");
        assert_eq!(tracker.completed_ops, 1);
        assert!((tracker.overall() - 0.5).abs() < 1e-4);
        tracker.feed_line("Start to write partition boot,");
        tracker.feed_line("] 100.0% Speed: 20.00Mb/s");
        tracker.feed_line("Write Part Done: boot, target: 0x10, written: 0x10");
        assert_eq!(tracker.completed_ops, 2);
        assert!((tracker.overall() - 1.0).abs() < 1e-4);
        tracker.finish();
        assert_eq!(tracker.completed_ops, 2);
    }

    #[tokio::test]
    async fn runs_process_and_streams_events() {
        let dir = temp_dir("proc");
        let plan = SpdPlan {
            program: PathBuf::from("/bin/sh"),
            args: vec![
                OsString::from("-c"),
                OsString::from(
                    "printf 'Start to read partition nvitem, '; printf '\\r] 50.0%% Speed: 5.00Mb/s\\r'; printf '\\nRead Part Done: nvitem+0x0, ok\\n'; echo 'ошибка во stderr' >&2; echo tail",
                ),
            ],
            cwd: dir.clone(),
            label: "Тест".to_string(),
        };
        let mut proc = RunningProcess::spawn(plan).expect("spawn");
        let mut logs = Vec::new();
        let mut saw_finished = false;
        let mut saw_started = false;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while !proc.is_finished() {
            for event in proc.poll_events() {
                match event {
                    SpdEvent::Started { .. } => saw_started = true,
                    SpdEvent::Log { stream, text } => logs.push((stream, text)),
                    SpdEvent::Finished {
                        code,
                        success,
                        stopped,
                        ..
                    } => {
                        saw_finished = true;
                        assert_eq!(code, Some(0));
                        assert!(success);
                        assert!(!stopped);
                    }
                }
            }
            if tokio::time::Instant::now() > deadline {
                proc.stop();
                panic!("процесс не завершился вовремя; логи: {logs:?}");
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        // Добираем события, пришедшие вместе с Finished.
        for event in proc.poll_events() {
            if let SpdEvent::Log { stream, text } = event {
                logs.push((stream, text));
            }
        }
        assert!(saw_started);
        assert!(saw_finished);
        assert!(logs.iter().any(|(s, t)| *s == LogStream::Stdout && t.contains("Start to read partition nvitem")));
        assert!(logs.iter().any(|(s, t)| *s == LogStream::Stdout && t.contains("50.0%")));
        assert!(logs.iter().any(|(s, t)| *s == LogStream::Stdout && t.contains("Read Part Done")));
        assert!(logs.iter().any(|(s, t)| *s == LogStream::Stderr && t.contains("ошибка во stderr")));

        let mut tracker = ProgressTracker::new(1);
        for (_, text) in &logs {
            tracker.feed_line(text);
        }
        assert!((tracker.overall() - 1.0).abs() < 1e-4, "{tracker:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn failing_process_reports_nonzero_code() {
        let dir = temp_dir("fail");
        let plan = SpdPlan {
            program: PathBuf::from("/bin/sh"),
            args: vec![OsString::from("-c"), OsString::from("echo boom >&2; exit 7")],
            cwd: dir.clone(),
            label: "Ошибка".to_string(),
        };
        let mut proc = RunningProcess::spawn(plan).expect("spawn");
        let mut finished = None;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while finished.is_none() && tokio::time::Instant::now() < deadline {
            for event in proc.poll_events() {
                if let SpdEvent::Finished {
                    code,
                    success,
                    stopped,
                    ..
                } = event
                {
                    finished = Some((code, success, stopped));
                }
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(finished, Some((Some(7), false, false)));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn stop_kills_running_process() {
        let dir = temp_dir("stop");
        let plan = SpdPlan {
            program: PathBuf::from("/bin/sh"),
            args: vec![
                OsString::from("-c"),
                OsString::from("echo started; exec sleep 30"),
            ],
            cwd: dir.clone(),
            label: "Стоп".to_string(),
        };
        let mut proc = RunningProcess::spawn(plan).expect("spawn");
        tokio::time::sleep(Duration::from_millis(150)).await;
        let _ = proc.poll_events();
        proc.stop();
        let mut stopped = None;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while stopped.is_none() && tokio::time::Instant::now() < deadline {
            for event in proc.poll_events() {
                if let SpdEvent::Finished {
                    success, stopped: was_stopped, ..
                } = event
                {
                    stopped = Some((success, was_stopped));
                }
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(stopped, Some((false, true)));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn plan_args_default_fdl_addrs_when_zero() {
        let dir = temp_dir("zero_addr");
        let (mut tpl, fdl) = setup_fdl(&dir);
        tpl.fdl.fdl1_addr = 0;
        tpl.fdl.fdl2_addr = 0;
        tpl.fdl.exec_addr = None;
        let mut resolved = fdl.clone();
        resolved.exec = None;
        let plan = build_backup_plan(
            Path::new("/usr/bin/spd_dump"),
            &tpl,
            &resolved,
            &["nvitem".to_string()],
            &dir,
        )
        .expect("plan");
        let args = plan.args_lossy();
        assert!(args.contains(&"0x65000800".to_string()));
        assert!(args.contains(&"0x9efffe00".to_string()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn fdl_info_exec_file_default_name() {
        let mut fdl = FdlInfo::default();
        assert_eq!(fdl.exec_file_name(), None);
        fdl.exec_addr = Some(0x6501_5f08);
        assert_eq!(
            fdl.exec_file_name().as_deref(),
            Some("custom_exec_no_verify_65015f08.bin")
        );
    }
}
