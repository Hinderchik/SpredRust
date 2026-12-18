use crate::backend::{
    self,
    downloads::{self, AssetSyncOutcome},
    pac_parser::{self, PacCrcReport, PacEntry, PacInfo},
    spd_runner::{
        self, FdlOverrides, LogStream, ProgressTracker, ResolvedFdl, RunningProcess, SpdEvent,
        SpdPlan,
    },
    templates_sync::{self, TemplateSource},
    udev,
};
use crate::models::template::{
    BromStatus, DeviceTemplate, fallback_templates, is_critical_partition, sanitize_id,
};
use eframe::egui;
use egui::{
    Align, Button, Checkbox, Color32, CornerRadius, FontId, Frame, Grid, Label, Layout, Margin,
    ProgressBar, RichText, ScrollArea, Sense, Stroke, TextEdit, TextStyle, Ui, Vec2,
};
use egui_extras::{Column, TableBuilder};
use std::collections::{HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::runtime::Handle;
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};

// ---------------------------------------------------------------------------
// Палитра: суровая тёмно-графитовая тема без неона и мультяшности.
// ---------------------------------------------------------------------------

const COL_BG: Color32 = Color32::from_rgb(0x12, 0x14, 0x17);
const COL_PANEL: Color32 = Color32::from_rgb(0x0e, 0x10, 0x13);
const COL_CARD: Color32 = Color32::from_rgb(0x17, 0x1a, 0x1f);
const COL_TERMINAL: Color32 = Color32::from_rgb(0x0a, 0x0c, 0x0e);
const COL_WIDGET: Color32 = Color32::from_rgb(0x1c, 0x20, 0x26);
const COL_WIDGET_HOVER: Color32 = Color32::from_rgb(0x27, 0x2d, 0x35);
const COL_WIDGET_ACTIVE: Color32 = Color32::from_rgb(0x31, 0x3a, 0x45);
const COL_INPUT_BG: Color32 = Color32::from_rgb(0x0b, 0x0d, 0x10);
const COL_BORDER: Color32 = Color32::from_rgb(0x2a, 0x30, 0x38);
const COL_BORDER_STRONG: Color32 = Color32::from_rgb(0x3a, 0x43, 0x4e);
const COL_SELECTION: Color32 = Color32::from_rgb(0x2f, 0x5d, 0x8a);
const COL_SELECTED_ROW: Color32 = Color32::from_rgb(0x1c, 0x2a, 0x3a);
const COL_SELECTED_BORDER: Color32 = Color32::from_rgb(0x4f, 0x7e, 0xad);
const COL_TEXT: Color32 = Color32::from_rgb(0xd6, 0xdb, 0xe1);
const COL_TEXT_DIM: Color32 = Color32::from_rgb(0x8a, 0x93, 0x9e);
const COL_ACCENT: Color32 = Color32::from_rgb(0x4f, 0x9a, 0xd8);
const COL_ACCENT_DIM: Color32 = Color32::from_rgb(0x7f, 0xa7, 0xc9);
const COL_OK: Color32 = Color32::from_rgb(0x5c, 0xb8, 0x6a);
const COL_WARN: Color32 = Color32::from_rgb(0xd9, 0xa4, 0x41);
const COL_ERR: Color32 = Color32::from_rgb(0xd9, 0x53, 0x4f);

const MAX_LOG_LINES: usize = 1500;

// ---------------------------------------------------------------------------
// Вспомогательные типы состояния интерфейса.
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FlashMode {
    Pac,
    Images,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LogKind {
    Stdout,
    Stderr,
    System,
    Success,
    Warn,
    Error,
}

impl LogKind {
    fn color(self) -> Color32 {
        match self {
            Self::Stdout => COL_TEXT,
            Self::Stderr => COL_WARN,
            Self::System => COL_ACCENT_DIM,
            Self::Success => COL_OK,
            Self::Warn => COL_WARN,
            Self::Error => COL_ERR,
        }
    }
}

struct LogEntry {
    kind: LogKind,
    text: String,
}

#[derive(Debug, Clone)]
struct PacRow {
    /// Позиция записи в `PacInfo::entries`.
    entry_pos: usize,
    selectable: bool,
    selected: bool,
    partition: String,
    display: String,
    full_name: String,
    details: String,
    type_label: &'static str,
    size_label: String,
}

#[derive(Debug, Clone)]
struct ImgRow {
    path: PathBuf,
    partition: String,
    selected: bool,
    size_label: String,
}

#[derive(Debug, Clone)]
struct PartitionRow {
    name: String,
    selected: bool,
    critical: bool,
}

struct ModelListEntry {
    id: String,
    name: String,
    subtitle: String,
    brom: BromStatus,
    hint: String,
}

/// Готовый источник образов для фоновой подготовки прошивки.
enum PreparedSource {
    Pac {
        path: PathBuf,
        items: Vec<(PacEntry, String, String)>,
    },
    Img {
        items: Vec<(PathBuf, String)>,
    },
}

/// События фоновых задач (сеть, разбор PAC, подготовка и установка правила).
enum BgEvent {
    TemplatesLoaded {
        templates: Vec<DeviceTemplate>,
        source: TemplateSource,
        messages: Vec<String>,
    },
    PacParsed {
        path: PathBuf,
        result: Result<(PacInfo, Result<PacCrcReport, String>), String>,
    },
    FlashProgress {
        text: String,
        fraction: f32,
    },
    FlashPrepared {
        plan: SpdPlan,
        label: String,
        total_ops: usize,
    },
    FlashFailed(String),
    RulesInstalled(Result<String, String>),
    UsbChecked(udev::UsbAccessReport),
    AssetsSynced {
        template_id: Option<String>,
        outcome: AssetSyncOutcome,
    },
    LogLines(Vec<(LogKind, String)>),
}

// ---------------------------------------------------------------------------
// Приложение.
// ---------------------------------------------------------------------------

pub struct SpredRustApp {
    handle: Handle,
    client: reqwest::Client,
    bg_tx: UnboundedSender<BgEvent>,
    bg_rx: UnboundedReceiver<BgEvent>,

    templates: Vec<DeviceTemplate>,
    template_source: Option<TemplateSource>,
    templates_loading: bool,
    assets_syncing: bool,
    search: String,
    selected_template: Option<String>,

    fdl_overrides: FdlOverrides,
    fdl_resolved: Option<ResolvedFdl>,
    fdl_error: Option<String>,

    log: VecDeque<LogEntry>,
    terminal_collapsed: bool,
    running: Option<RunningProcess>,
    progress: ProgressTracker,
    active_job: Option<String>,

    flash_mode: FlashMode,
    pac_path: Option<PathBuf>,
    pac_info: Option<PacInfo>,
    pac_crc: Option<Result<PacCrcReport, String>>,
    pac_parsing: bool,
    pac_error: Option<String>,
    pac_rows: Vec<PacRow>,

    img_rows: Vec<ImgRow>,

    backup_dir: Option<PathBuf>,
    backup_rows: Vec<PartitionRow>,
    allow_critical: bool,

    preparing_flash: bool,
    prepare_progress: Option<(String, f32)>,
    prepare_cancel: Option<Arc<AtomicBool>>,

    usb_report: Option<udev::UsbAccessReport>,
    usb_checking: bool,
    rules_installing: bool,
    rules_status: Option<(bool, String)>,
}

impl SpredRustApp {
    pub fn new(cc: &eframe::CreationContext<'_>, handle: Handle) -> Self {
        install_theme(&cc.egui_ctx);
        let (bg_tx, bg_rx) = unbounded_channel();
        let client = templates_sync::build_http_client();

        let (templates, source) = match templates_sync::load_cached_templates() {
            Some(cached) => (cached, Some(TemplateSource::Cache)),
            None => (fallback_templates(), None),
        };

        let mut app = Self {
            handle,
            client,
            bg_tx,
            bg_rx,
            templates,
            template_source: source,
            templates_loading: false,
            assets_syncing: false,
            search: String::new(),
            selected_template: None,
            fdl_overrides: FdlOverrides::default(),
            fdl_resolved: None,
            fdl_error: None,
            log: VecDeque::new(),
            terminal_collapsed: false,
            running: None,
            progress: ProgressTracker::new(0),
            active_job: None,
            flash_mode: FlashMode::Pac,
            pac_path: None,
            pac_info: None,
            pac_crc: None,
            pac_parsing: false,
            pac_error: None,
            pac_rows: Vec::new(),
            img_rows: Vec::new(),
            backup_dir: None,
            backup_rows: Vec::new(),
            allow_critical: false,
            preparing_flash: false,
            prepare_progress: None,
            prepare_cancel: None,
            usb_report: None,
            usb_checking: false,
            rules_installing: false,
            rules_status: None,
        };

        app.push_log(
            LogKind::System,
            format!("SpredRust {} запущен.", env!("CARGO_PKG_VERSION")),
        );
        app.push_log(
            LogKind::System,
            format!(
                "Каталог данных: {}",
                backend::display_path(&backend::data_dir())
            ),
        );
        app.push_log(
            LogKind::System,
            format!(
                "Источник шаблонов: {} ({} моделей).",
                app.template_source
                    .map(|s| s.label())
                    .unwrap_or("встроенные шаблоны"),
                app.templates.len()
            ),
        );

        app.selected_template = app.templates.first().map(|t| t.id.clone());
        app.on_template_changed();

        // Фоновая загрузка актуальной базы из репозитория и первичная проверка USB.
        app.start_templates_sync();
        app.start_usb_check();
        app
    }

    // -----------------------------------------------------------------------
    // Состояние и загрузка данных.
    // -----------------------------------------------------------------------

    fn current_template(&self) -> Option<&DeviceTemplate> {
        let selected = self.selected_template.as_deref()?;
        self.templates.iter().find(|t| t.id == selected)
    }

    fn filtered_models(&self) -> Vec<ModelListEntry> {
        let query = self.search.trim().to_lowercase();
        let tokens: Vec<&str> = query.split_whitespace().collect();
        self.templates
            .iter()
            .filter(|t| {
                if tokens.is_empty() {
                    return true;
                }
                let haystack = format!(
                    "{} {} {} {} {}",
                    t.id,
                    t.name,
                    t.brand,
                    t.soc,
                    t.hwcode.as_deref().unwrap_or("")
                )
                .to_lowercase();
                tokens.iter().all(|token| haystack.contains(token))
            })
            .map(|t| {
                let mut subtitle = String::new();
                if !t.brand.is_empty() {
                    subtitle.push_str(&t.brand);
                    subtitle.push_str(" · ");
                }
                subtitle.push_str(&t.soc);
                ModelListEntry {
                    id: t.id.clone(),
                    name: t.name.clone(),
                    subtitle,
                    brom: t.brom,
                    hint: format!("{} — {}", t.brom.label(), t.brom.hint()),
                }
            })
            .collect()
    }

    fn select_template(&mut self, id: String) {
        if self.selected_template.as_deref() == Some(id.as_str()) {
            return;
        }
        self.selected_template = Some(id);
        self.on_template_changed();
        self.start_assets_sync_for_current();
    }

    fn on_template_changed(&mut self) {
        self.fdl_overrides = FdlOverrides::default();
        self.fdl_resolved = None;
        self.fdl_error = None;
        self.backup_rows.clear();
        self.backup_dir = None;
        self.allow_critical = false;

        let Some(template) = self.current_template().cloned() else {
            return;
        };
        self.rebuild_backup_rows(&template);
        self.backup_dir = Some(default_backup_dir(&template));
        self.refresh_fdl();
    }

    fn rebuild_backup_rows(&mut self, template: &DeviceTemplate) {
        let mut rows = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();
        for name in template.backup_partition_names() {
            let critical = is_critical_partition(&name);
            seen.insert(name.to_ascii_lowercase());
            rows.push(PartitionRow {
                name,
                selected: true,
                critical,
            });
        }
        for name in &template.flash_partitions {
            let lower = name.to_ascii_lowercase();
            if is_critical_partition(name) || !seen.insert(lower) {
                continue;
            }
            rows.push(PartitionRow {
                name: name.clone(),
                selected: false,
                critical: false,
            });
        }
        self.backup_rows = rows;
    }

    fn refresh_fdl(&mut self) {
        self.fdl_resolved = None;
        self.fdl_error = None;
        let Some(template) = self.current_template().cloned() else {
            return;
        };
        match spd_runner::resolve_fdl(&template, &self.fdl_overrides) {
            Ok(resolved) => {
                for warning in &resolved.warnings {
                    self.push_log(LogKind::Warn, format!("FDL: {warning}"));
                }
                self.fdl_resolved = Some(resolved);
            }
            Err(err) => {
                self.fdl_error = Some(format!("{err:#}"));
            }
        }
    }

    fn push_log(&mut self, kind: LogKind, text: impl Into<String>) {
        let text = text.into();
        for line in text.lines() {
            let line = line.trim_end();
            if line.is_empty() {
                continue;
            }
            while self.log.len() >= MAX_LOG_LINES {
                self.log.pop_front();
            }
            self.log.push_back(LogEntry {
                kind,
                text: line.to_string(),
            });
        }
    }

    // -----------------------------------------------------------------------
    // Фоновые задачи.
    // -----------------------------------------------------------------------

    fn start_templates_sync(&mut self) {
        if self.templates_loading {
            return;
        }
        self.templates_loading = true;
        let tx = self.bg_tx.clone();
        let client = self.client.clone();
        let base_url = templates_sync::repo_base_url();
        self.handle.spawn(async move {
            let outcome = templates_sync::refresh_templates(&client, &base_url).await;
            let _ = tx.send(BgEvent::TemplatesLoaded {
                templates: outcome.templates,
                source: outcome.source,
                messages: outcome.messages,
            });
        });
    }

    fn start_assets_sync_for_all(&mut self) {
        if self.assets_syncing {
            return;
        }
        let templates = self.templates.clone();
        if templates.is_empty() {
            return;
        }
        self.assets_syncing = true;
        let tx = self.bg_tx.clone();
        let client = self.client.clone();
        let base_url = templates_sync::repo_base_url();
        self.handle.spawn(async move {
            let outcome = downloads::ensure_assets_for_templates(&client, &base_url, &templates).await;
            let _ = tx.send(BgEvent::AssetsSynced {
                template_id: None,
                outcome,
            });
        });
    }

    /// Запускает загрузку недостающих `spd_dump`/FDL для выбранной модели.
    /// Возвращает `true`, если фоновая задача действительно запущена.
    fn start_assets_sync_for_current(&mut self) -> bool {
        if self.assets_syncing {
            return false;
        }
        let Some(template) = self.current_template().cloned() else {
            return false;
        };
        let already_ready =
            self.fdl_resolved.is_some() && spd_runner::find_spd_dump().is_ok();
        if already_ready {
            return false;
        }
        self.assets_syncing = true;
        let overrides = self.fdl_overrides.clone();
        let tx = self.bg_tx.clone();
        let client = self.client.clone();
        let base_url = templates_sync::repo_base_url();
        let template_id = template.id.clone();
        self.handle.spawn(async move {
            let outcome =
                downloads::ensure_assets_for_template(&client, &base_url, &template, &overrides)
                    .await;
            let _ = tx.send(BgEvent::AssetsSynced {
                template_id: Some(template_id),
                outcome,
            });
        });
        true
    }

    fn log_asset_outcome(&mut self, outcome: &AssetSyncOutcome) {
        for message in &outcome.messages {
            self.push_log(LogKind::System, message.clone());
        }
        for error in &outcome.errors {
            self.push_log(LogKind::Warn, format!("Автозагрузка: {error}"));
        }
    }

    fn start_usb_check(&mut self) {
        if self.usb_checking {
            return;
        }
        self.usb_checking = true;
        let tx = self.bg_tx.clone();
        self.handle.spawn(async move {
            let report: udev::UsbAccessReport =
                tokio::task::spawn_blocking(udev::check_usb_access)
                    .await
                    .unwrap_or_default();
            let _ = tx.send(BgEvent::UsbChecked(report));
        });
    }

    fn start_install_rules(&mut self) {
        if self.rules_installing {
            return;
        }
        self.rules_installing = true;
        let tx = self.bg_tx.clone();
        self.handle.spawn(async move {
            let result = match tokio::task::spawn_blocking(udev::install_rules).await {
                Ok(Ok(message)) => Ok(message),
                Ok(Err(err)) => Err(format!("{err:#}")),
                Err(err) => Err(format!("фоновый вызов установки правила прерван: {err}")),
            };
            let _ = tx.send(BgEvent::RulesInstalled(result));
        });
    }

    fn start_pac_parse(&mut self, path: PathBuf) {
        self.pac_path = Some(path.clone());
        self.pac_info = None;
        self.pac_crc = None;
        self.pac_error = None;
        self.pac_rows.clear();
        self.pac_parsing = true;

        let tx = self.bg_tx.clone();
        self.handle.spawn(async move {
            let p = path.clone();
            let joined = tokio::task::spawn_blocking(
                move || -> Result<(PacInfo, Result<PacCrcReport, String>), String> {
                    let info = pac_parser::parse_pac(&p).map_err(|e| format!("{e:#}"))?;
                    let crc = pac_parser::verify_crcs(&p, &info).map_err(|e| format!("{e:#}"));
                    Ok((info, crc))
                },
            )
            .await;
            let result = match joined {
                Ok(inner) => inner,
                Err(err) => Err(format!("фоновый разбор PAC прерван: {err}")),
            };
            let _ = tx.send(BgEvent::PacParsed { path, result });
        });
    }

    fn clear_pac(&mut self) {
        self.pac_path = None;
        self.pac_info = None;
        self.pac_crc = None;
        self.pac_error = None;
        self.pac_rows.clear();
        self.pac_parsing = false;
    }

    fn add_img_row(&mut self, path: PathBuf) {
        if self.img_rows.iter().any(|row| row.path == path) {
            return;
        }
        let partition = partition_from_filename(&path);
        let size_label = std::fs::metadata(&path)
            .map(|meta| pac_parser::human_bytes(meta.len()))
            .unwrap_or_else(|_| "?".to_string());
        self.img_rows.push(ImgRow {
            path,
            partition,
            selected: true,
            size_label,
        });
    }

    fn poll_bg(&mut self) {
        while let Ok(event) = self.bg_rx.try_recv() {
            self.handle_bg_event(event);
        }
    }

    fn handle_bg_event(&mut self, event: BgEvent) {
        match event {
            BgEvent::TemplatesLoaded {
                templates,
                source,
                messages,
            } => {
                self.templates_loading = false;
                self.template_source = Some(source);
                for message in messages {
                    let kind = if message.contains("Не удалось") || message.contains("Пропущена")
                    {
                        LogKind::Warn
                    } else {
                        LogKind::System
                    };
                    self.push_log(kind, message);
                }
                let selection_survives = self
                    .selected_template
                    .as_ref()
                    .map(|id| templates.iter().any(|t| &t.id == id))
                    .unwrap_or(false);
                self.templates = templates;
                if selection_survives {
                    self.refresh_fdl();
                } else {
                    self.selected_template = self.templates.first().map(|t| t.id.clone());
                    self.on_template_changed();
                }
                self.start_assets_sync_for_all();
            }
            BgEvent::AssetsSynced {
                template_id,
                outcome,
            } => {
                self.assets_syncing = false;
                self.log_asset_outcome(&outcome);
                let applies = template_id
                    .as_deref()
                    .map(|id| self.selected_template.as_deref() == Some(id))
                    .unwrap_or(true);
                if applies {
                    self.refresh_fdl();
                }
                if self.fdl_resolved.is_none() && outcome.is_ok() {
                    self.push_log(
                        LogKind::Warn,
                        "После автозагрузки FDL всё ещё не найдены.".to_string(),
                    );
                }
            }
            BgEvent::LogLines(lines) => {
                for (kind, text) in lines {
                    self.push_log(kind, text);
                }
            }
            BgEvent::PacParsed { path, result } => {
                if self.pac_path.as_deref() != Some(path.as_path()) {
                    return;
                }
                self.pac_parsing = false;
                match result {
                    Ok((info, crc)) => {
                        let mut rows = Vec::new();
                        for (pos, entry) in info.entries.iter().enumerate() {
                            if !entry.has_payload {
                                continue;
                            }
                            let suggested = pac_parser::suggested_partition(entry);
                            let selectable = suggested.is_some();
                            let full_name = entry.display_name();
                            let addrs: Vec<String> = entry
                                .addrs
                                .iter()
                                .map(|addr| format!("0x{addr:x}"))
                                .collect();
                            let details = format!(
                                "{full_name}\nзапись #{}, id {}, flash_use {}, omit {}, адресов {} [{}], смещение 0x{:x}",
                                entry.index,
                                entry.id,
                                entry.flash_use,
                                entry.omit_flag,
                                entry.addr_num,
                                addrs.join(", "),
                                entry.offset
                            );
                            rows.push(PacRow {
                                entry_pos: pos,
                                selectable,
                                selected: selectable,
                                partition: suggested.unwrap_or_default(),
                                display: truncate_chars(&full_name, 44),
                                full_name,
                                details,
                                type_label: entry.type_label(),
                                size_label: entry.human_size(),
                            });
                        }
                        self.pac_rows = rows;

                        let path_label = backend::display_path(&path);
                        let count = info.payload_count();
                        let total = pac_parser::human_bytes(info.payload_total());
                        self.push_log(
                            LogKind::System,
                            format!("PAC разобран: {path_label} (записей с данными: {count}, объём: {total})"),
                        );
                        if let Some(fdl) = info.first_fdl() {
                            self.push_log(
                                LogKind::System,
                                format!(
                                    "FDL в PAC: {} ({} , {})",
                                    fdl.display_name(),
                                    fdl.type_label(),
                                    fdl.human_size()
                                ),
                            );
                        }
                        match &crc {
                            Ok(report) if report.all_ok() => self.push_log(
                                LogKind::Success,
                                "CRC заголовка и данных PAC совпадают.".to_string(),
                            ),
                            Ok(report) => self.push_log(
                                LogKind::Warn,
                                format!(
                                    "CRC PAC не совпадает: заголовок 0x{:04x} (расчёт 0x{:04x}), данные 0x{:04x} (расчёт 0x{:04x}).",
                                    report.header_stored,
                                    report.header_calculated,
                                    report.data_stored,
                                    report.data_calculated
                                ),
                            ),
                            Err(err) => self.push_log(
                                LogKind::Warn,
                                format!("Не удалось проверить CRC PAC: {err}"),
                            ),
                        }
                        self.pac_info = Some(info);
                        self.pac_crc = Some(crc);
                    }
                    Err(message) => {
                        self.pac_error = Some(message.clone());
                        self.push_log(LogKind::Error, format!("Ошибка разбора PAC: {message}"));
                    }
                }
            }
            BgEvent::FlashProgress { text, fraction } => {
                if self.preparing_flash {
                    self.prepare_progress = Some((text, fraction.clamp(0.0, 1.0)));
                }
            }
            BgEvent::FlashPrepared {
                plan,
                label,
                total_ops,
            } => {
                let cancelled = self
                    .prepare_cancel
                    .take()
                    .map(|flag| flag.load(Ordering::Relaxed))
                    .unwrap_or(false);
                self.preparing_flash = false;
                self.prepare_progress = None;
                if cancelled {
                    self.push_log(
                        LogKind::Warn,
                        "Подготовка прошивки отменена пользователем.".to_string(),
                    );
                    return;
                }
                self.push_log(
                    LogKind::System,
                    format!("Прошивка подготовлена: {label}, разделов: {total_ops}"),
                );
                self.start_process(plan, total_ops);
            }
            BgEvent::FlashFailed(message) => {
                self.prepare_cancel.take();
                self.preparing_flash = false;
                self.prepare_progress = None;
                if message.contains("отменена") {
                    self.push_log(LogKind::Warn, message);
                } else {
                    self.push_log(
                        LogKind::Error,
                        format!("Прошивка не подготовлена: {message}"),
                    );
                }
            }
            BgEvent::RulesInstalled(result) => {
                self.rules_installing = false;
                match result {
                    Ok(message) => {
                        self.push_log(LogKind::Success, message.clone());
                        self.rules_status = Some((true, message));
                        self.start_usb_check();
                    }
                    Err(message) => {
                        self.push_log(LogKind::Error, format!("udev-правило не установлено: {message}"));
                        self.rules_status = Some((false, message));
                    }
                }
            }
            BgEvent::UsbChecked(report) => {
                self.usb_checking = false;
                if report.devices.is_empty() {
                    self.push_log(
                        LogKind::System,
                        format!(
                            "USB: устройств Unisoc (VID {}) не найдено. udev-правило: {}.",
                            udev::UNISOC_VID,
                            if report.rules_installed {
                                "установлено"
                            } else {
                                "не установлено"
                            }
                        ),
                    );
                } else {
                    let accessible = report.devices.iter().filter(|d| d.accessible).count();
                    let kind = if accessible == report.devices.len() {
                        LogKind::Success
                    } else {
                        LogKind::Warn
                    };
                    self.push_log(
                        kind,
                        format!(
                            "USB: найдено устройств Unisoc: {} (доступно: {}).",
                            report.devices.len(),
                            accessible
                        ),
                    );
                    for device in &report.devices {
                        if let Some(err) = &device.error {
                            self.push_log(LogKind::Warn, format!("{}: {err}", device.node));
                        }
                    }
                }
                self.usb_report = Some(report);
            }
        }
    }

    // -----------------------------------------------------------------------
    // Запуск и остановка spd_dump.
    // -----------------------------------------------------------------------

    fn start_process(&mut self, plan: SpdPlan, total_ops: usize) {
        let label = plan.label.clone();
        self.push_log(
            LogKind::System,
            format!("Запуск задачи «{label}» (операций: {total_ops})"),
        );
        let spawned = {
            let _guard = self.handle.enter();
            RunningProcess::spawn(plan)
        };
        match spawned {
            Ok(process) => {
                self.running = Some(process);
                self.active_job = Some(label);
                self.progress.reset(total_ops);
            }
            Err(err) => {
                self.push_log(
                    LogKind::Error,
                    format!("Не удалось запустить spd_dump: {err:#}"),
                );
                self.push_log(LogKind::System, spd_runner::usb_hint());
            }
        }
    }

    fn stop_current(&mut self) {
        if let Some(process) = self.running.as_mut() {
            process.stop();
            self.push_log(LogKind::Warn, "Запрошена остановка spd_dump…".to_string());
        } else if self.preparing_flash {
            if let Some(cancel) = &self.prepare_cancel {
                cancel.store(true, Ordering::Relaxed);
            }
            self.push_log(LogKind::Warn, "Отмена подготовки прошивки…".to_string());
        }
    }

    fn poll_process(&mut self) {
        let events = match self.running.as_mut() {
            Some(process) => process.poll_events(),
            None => return,
        };
        let finished_flag = self
            .running
            .as_ref()
            .map(|process| process.is_finished())
            .unwrap_or(false);
        let mut handled_finish = false;

        for event in events {
            match event {
                SpdEvent::Started { label, command } => {
                    self.push_log(LogKind::System, format!("[{label}] > {command}"));
                }
                SpdEvent::Log { stream, text } => {
                    self.progress.feed_line(&text);
                    let kind = match stream {
                        LogStream::Stdout => LogKind::Stdout,
                        LogStream::Stderr => LogKind::Stderr,
                    };
                    self.push_log(kind, text);
                }
                SpdEvent::Finished {
                    label,
                    code,
                    success,
                    stopped,
                } => {
                    handled_finish = true;
                    if stopped {
                        self.push_log(
                            LogKind::Warn,
                            format!("Операция остановлена пользователем: {label}"),
                        );
                    } else if success {
                        self.progress.finish();
                        self.push_log(
                            LogKind::Success,
                            format!("Операция завершена успешно: {label}"),
                        );
                    } else {
                        let code_text = code
                            .map(|value| value.to_string())
                            .unwrap_or_else(|| "нет кода".to_string());
                        self.push_log(
                            LogKind::Error,
                            format!("Ошибка выполнения «{label}» (код: {code_text})"),
                        );
                    }
                    self.running = None;
                    self.active_job = None;
                }
            }
        }

        if !handled_finish && finished_flag {
            self.running = None;
            self.active_job = None;
            self.push_log(
                LogKind::Warn,
                "Процесс spd_dump завершился без итогового события.".to_string(),
            );
        }
    }

    fn start_backup(&mut self, template: &DeviceTemplate) {
        if self.running.is_some() || self.preparing_flash {
            return;
        }

        let mut names = Vec::new();
        let mut seen = HashSet::new();
        for row in &self.backup_rows {
            if !(row.critical || row.selected) {
                continue;
            }
            let name = row.name.trim().to_string();
            if name.is_empty() || !seen.insert(name.to_ascii_lowercase()) {
                continue;
            }
            names.push(name);
        }
        if names.is_empty() {
            self.push_log(
                LogKind::Error,
                "Не выбран ни один раздел для резервного копирования.".to_string(),
            );
            return;
        }

        if self.fdl_resolved.is_none() {
            self.refresh_fdl();
        }
        let fdl_opt = self.fdl_resolved.clone();
        let program_res = spd_runner::find_spd_dump();
        if fdl_opt.is_none() || program_res.is_err() {
            if fdl_opt.is_none() {
                let reason = self
                    .fdl_error
                    .clone()
                    .unwrap_or_else(|| "файлы FDL не найдены".to_string());
                self.push_log(LogKind::Warn, format!("FDL не готовы: {reason}"));
            }
            if let Err(err) = &program_res {
                self.push_log(LogKind::Warn, format!("{err:#}"));
            }
            let started = self.start_assets_sync_for_current();
            if started {
                self.push_log(
                    LogKind::System,
                    "Недостающие spd_dump/FDL скачиваются из SpredRust-repository. После загрузки нажмите «Бэкап NVRAM» ещё раз.".to_string(),
                );
            } else if self.assets_syncing {
                self.push_log(
                    LogKind::System,
                    "spd_dump/FDL уже скачиваются из SpredRust-repository, подождите.".to_string(),
                );
            } else {
                self.push_log(
                    LogKind::Error,
                    "Не удалось запустить автозагрузку spd_dump/FDL.".to_string(),
                );
            }
            return;
        }
        let Some(fdl) = fdl_opt else { return };
        let Ok(program) = program_res else { return };
        let Some(dir) = self.backup_dir.clone() else {
            self.push_log(
                LogKind::Error,
                "Не задана папка для резервного копирования.".to_string(),
            );
            return;
        };
        if let Err(err) = std::fs::create_dir_all(&dir) {
            self.push_log(
                LogKind::Error,
                format!(
                    "Не удалось создать папку бэкапа {}: {err}",
                    backend::display_path(&dir)
                ),
            );
            return;
        }

        match spd_runner::build_backup_plan(&program, template, &fdl, &names, &dir) {
            Ok(plan) => {
                self.push_log(
                    LogKind::System,
                    format!(
                        "Бэкап разделов [{}] в {}",
                        names.join(", "),
                        backend::display_path(&dir)
                    ),
                );
                self.start_process(plan, names.len());
            }
            Err(err) => self.push_log(
                LogKind::Error,
                format!("Ошибка сборки команды бэкапа: {err:#}"),
            ),
        }
    }

    fn start_flash(&mut self, template: &DeviceTemplate) {
        if self.running.is_some() || self.preparing_flash {
            return;
        }

        let mut errors: Vec<String> = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();

        let source: PreparedSource = match self.flash_mode {
            FlashMode::Pac => {
                if self.pac_parsing {
                    self.push_log(
                        LogKind::Warn,
                        "PAC ещё разбирается, подождите завершения.".to_string(),
                    );
                    return;
                }
                let Some(path) = self.pac_path.clone() else {
                    self.push_log(LogKind::Error, "Не выбран файл .pac.".to_string());
                    return;
                };
                let Some(info) = self.pac_info.clone() else {
                    let reason = self
                        .pac_error
                        .clone()
                        .unwrap_or_else(|| "выберите корректный .pac".to_string());
                    self.push_log(LogKind::Error, format!("PAC не разобран: {reason}"));
                    return;
                };
                let mut items = Vec::new();
                for row in &self.pac_rows {
                    if !row.selectable || !row.selected {
                        continue;
                    }
                    let Some(entry) = info.entries.get(row.entry_pos).cloned() else {
                        errors.push(format!(
                            "внутренняя ошибка: запись {} не найдена в PAC",
                            row.entry_pos
                        ));
                        continue;
                    };
                    if let Some(partition) = validate_target(
                        &row.partition,
                        &mut seen,
                        &mut errors,
                        self.allow_critical,
                        &row.full_name,
                    ) {
                        items.push((entry, partition, row.full_name.clone()));
                    }
                }
                if items.is_empty() && errors.is_empty() {
                    self.push_log(
                        LogKind::Error,
                        "В PAC не выбрано ни одной записи для прошивки.".to_string(),
                    );
                    return;
                }
                PreparedSource::Pac { path, items }
            }
            FlashMode::Images => {
                let mut items = Vec::new();
                for row in &self.img_rows {
                    if !row.selected {
                        continue;
                    }
                    let file_name = row
                        .path
                        .file_name()
                        .map(|name| name.to_string_lossy().into_owned())
                        .unwrap_or_else(|| backend::display_path(&row.path));
                    if let Some(partition) = validate_target(
                        &row.partition,
                        &mut seen,
                        &mut errors,
                        self.allow_critical,
                        &file_name,
                    ) {
                        if !row.path.is_file() {
                            errors.push(format!(
                                "файл не найден: {}",
                                backend::display_path(&row.path)
                            ));
                            continue;
                        }
                        items.push((row.path.clone(), partition));
                    }
                }
                if items.is_empty() && errors.is_empty() {
                    self.push_log(
                        LogKind::Error,
                        "Не выбрано ни одного файла для прошивки.".to_string(),
                    );
                    return;
                }
                PreparedSource::Img { items }
            }
        };

        if !errors.is_empty() {
            for error in errors {
                self.push_log(LogKind::Error, error);
            }
            return;
        }

        let dest_dir = backend::extracted_dir().join(sanitize_id(&template.id));
        let template_bg = template.clone();
        let overrides = self.fdl_overrides.clone();
        let label = format!("Прошивка: {}", template.name);
        let cancel = Arc::new(AtomicBool::new(false));
        self.prepare_cancel = Some(cancel.clone());
        self.preparing_flash = true;
        self.prepare_progress = Some(("Подготовка прошивки…".to_string(), 0.0));

        let tx = self.bg_tx.clone();
        let handle = self.handle.clone();
        let client = self.client.clone();
        let base_url = templates_sync::repo_base_url();
        handle.spawn(async move {
            let _ = tx.send(BgEvent::FlashProgress {
                text: "Проверка spd_dump и FDL в репозитории…".to_string(),
                fraction: 0.0,
            });
            let assets =
                downloads::ensure_assets_for_template(&client, &base_url, &template_bg, &overrides)
                    .await;
            if !assets.messages.is_empty() || !assets.errors.is_empty() {
                let mut lines: Vec<(LogKind, String)> = Vec::new();
                for message in assets.messages {
                    lines.push((LogKind::System, message));
                }
                for error in assets.errors {
                    lines.push((LogKind::Warn, format!("Автозагрузка: {error}")));
                }
                let _ = tx.send(BgEvent::LogLines(lines));
            }
            let tx_progress = tx.clone();
            let cancel_bg = cancel.clone();
            let label_bg = label.clone();
            let joined = tokio::task::spawn_blocking(
                move || -> Result<(SpdPlan, String, usize), String> {
                    let writes: Vec<(String, PathBuf)> = match source {
                        PreparedSource::Pac { path, items } => {
                            let count = items.len().max(1);
                            let mut writes = Vec::with_capacity(items.len());
                            for (index, (entry, partition, reference)) in
                                items.iter().enumerate()
                            {
                                if cancel_bg.load(Ordering::Relaxed) {
                                    return Err("Подготовка прошивки отменена".to_string());
                                }
                                let _ = tx_progress.send(BgEvent::FlashProgress {
                                    text: format!("Извлечение из PAC: {reference}"),
                                    fraction: index as f32 / count as f32,
                                });
                                let extracted = pac_parser::extract_entry_with_progress(
                                    &path,
                                    entry,
                                    &dest_dir,
                                    |_, _| {},
                                )
                                .map_err(|err| {
                                    format!("извлечение «{reference}»: {err:#}")
                                })?;
                                writes.push((partition.clone(), extracted));
                                let _ = tx_progress.send(BgEvent::FlashProgress {
                                    text: format!("Извлечение из PAC: {reference}"),
                                    fraction: (index + 1) as f32 / count as f32,
                                });
                            }
                            writes
                        }
                        PreparedSource::Img { items } => items
                            .into_iter()
                            .map(|(path, partition)| (partition, path))
                            .collect(),
                    };

                    if cancel_bg.load(Ordering::Relaxed) {
                        return Err("Подготовка прошивки отменена".to_string());
                    }
                    let _ = tx_progress.send(BgEvent::FlashProgress {
                        text: "Поиск spd_dump и проверка FDL…".to_string(),
                        fraction: 0.9,
                    });

                    let program =
                        spd_runner::find_spd_dump().map_err(|err| format!("{err:#}"))?;
                    let fdl = spd_runner::resolve_fdl(&template_bg, &overrides)
                        .map_err(|err| format!("FDL: {err:#}"))?;
                    let plan =
                        spd_runner::build_flash_plan(&program, &template_bg, &fdl, &writes, &label_bg)
                            .map_err(|err| format!("{err:#}"))?;
                    let ops = writes.len();
                    Ok((plan, label_bg, ops))
                },
            )
            .await;

            match joined {
                Ok(Ok((plan, label, total_ops))) => {
                    let _ = tx.send(BgEvent::FlashPrepared {
                        plan,
                        label,
                        total_ops,
                    });
                }
                Ok(Err(message)) => {
                    let _ = tx.send(BgEvent::FlashFailed(message));
                }
                Err(err) => {
                    let _ = tx.send(BgEvent::FlashFailed(format!(
                        "фоновая подготовка прошивки прервана: {err}"
                    )));
                }
            }
        });
    }

    fn critical_targets(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();
        let mut push = |partition: &str| {
            let trimmed = partition.trim();
            if is_critical_partition(trimmed) {
                let lower = trimmed.to_ascii_lowercase();
                if seen.insert(lower) {
                    out.push(trimmed.to_string());
                }
            }
        };
        match self.flash_mode {
            FlashMode::Pac => {
                for row in &self.pac_rows {
                    if row.selectable && row.selected {
                        push(&row.partition);
                    }
                }
            }
            FlashMode::Images => {
                for row in &self.img_rows {
                    if row.selected {
                        push(&row.partition);
                    }
                }
            }
        }
        out
    }

    // -----------------------------------------------------------------------
    // Отрисовка.
    // -----------------------------------------------------------------------

    fn header_ui(&mut self, ui: &mut Ui) {
        let source_label = self
            .template_source
            .map(|source| source.label())
            .unwrap_or("встроенные шаблоны");
        let templates_count = self.templates.len();

        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.label(
                    RichText::new("SPREDRUST")
                        .strong()
                        .size(20.0)
                        .color(COL_TEXT),
                );
                ui.label(
                    RichText::new("Unisoc / Spreadtrum Flasher · Linux")
                        .small()
                        .color(COL_TEXT_DIM),
                );
            });
            ui.add_space(18.0);
            ui.label(
                RichText::new(format!("База: {source_label} · {templates_count} моделей"))
                    .small()
                    .color(COL_TEXT_DIM),
            );

            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let usb_busy = self.usb_checking || self.rules_installing;
                if ui
                    .add_enabled(!usb_busy, Button::new("Проверить USB"))
                    .on_hover_text(
                        "Найти устройства Unisoc (VID 1782) и проверить доступ к /dev/bus/usb",
                    )
                    .clicked()
                {
                    self.start_usb_check();
                }
                let rules_label = if self.rules_installing {
                    "Установка правила…"
                } else {
                    "Установить udev-правило"
                };
                if ui
                    .add_enabled(!self.rules_installing, Button::new(rules_label))
                    .on_hover_text(
                        "Создать /etc/udev/rules.d/99-spredrust-unisoc.rules (потребуется pkexec)",
                    )
                    .clicked()
                {
                    self.start_install_rules();
                }
                if usb_busy {
                    ui.spinner();
                }
                if let Some(report) = &self.usb_report {
                    let (color, text) = if report.devices.is_empty() {
                        (COL_TEXT_DIM, "USB: устройство не найдено".to_string())
                    } else {
                        let all_ok = report.devices.iter().all(|d| d.accessible);
                        (
                            if all_ok { COL_OK } else { COL_WARN },
                            format!("USB: устройств Unisoc — {}", report.devices.len()),
                        )
                    };
                    ui.label(RichText::new(text).small().color(color));
                }
            });
        });
    }

    fn sidebar_ui(&mut self, ui: &mut Ui) {
        ui.horizontal(|ui| {
            ui.label(RichText::new("Модели").strong().size(16.0));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let label = if self.templates_loading {
                    "Обновление…"
                } else {
                    "Обновить базу"
                };
                if ui
                    .add_enabled(!self.templates_loading, Button::new(label))
                    .on_hover_text(
                        "Скачать index.json и профили моделей из репозитория SpredRust-repository",
                    )
                    .clicked()
                {
                    self.start_templates_sync();
                }
                if self.templates_loading {
                    ui.spinner();
                }
            });
        });
        let source_label = self
            .template_source
            .map(|source| source.label())
            .unwrap_or("встроенные шаблоны");
        ui.label(
            RichText::new(format!(
                "Источник: {source_label} · {} шт.",
                self.templates.len()
            ))
            .small()
            .color(COL_TEXT_DIM),
        );
        ui.hyperlink_to("Репозиторий шаблонов ↗", templates_sync::REPOSITORY_PAGE);
        ui.add_space(4.0);
        ui.add(
            TextEdit::singleline(&mut self.search)
                .hint_text("Поиск: модель, бренд, SoC…")
                .desired_width(f32::INFINITY),
        );
        ui.add_space(2.0);

        let entries = self.filtered_models();
        if entries.is_empty() {
            ui.add_space(12.0);
            ui.label(RichText::new("Ничего не найдено").color(COL_TEXT_DIM));
            return;
        }
        ui.label(
            RichText::new(format!("Показано: {}", entries.len()))
                .small()
                .color(COL_TEXT_DIM),
        );
        ui.add_space(2.0);

        let mut clicked: Option<String> = None;
        ScrollArea::vertical()
            .id_salt("models_scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                for entry in entries {
                    let selected = self.selected_template.as_deref() == Some(entry.id.as_str());
                    let fill = if selected { COL_SELECTED_ROW } else { COL_CARD };
                    let stroke_color = if selected {
                        COL_SELECTED_BORDER
                    } else {
                        COL_BORDER
                    };
                    let brom_color = brom_color(entry.brom);
                    let response = Frame::new()
                        .fill(fill)
                        .stroke(Stroke::new(1.0, stroke_color))
                        .corner_radius(CornerRadius::same(5))
                        .inner_margin(Margin::symmetric(8, 6))
                        .show(ui, |ui| {
                            ui.set_min_width(ui.available_width());
                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new("●")
                                        .size(13.0)
                                        .color(brom_color),
                                );
                                ui.vertical(|ui| {
                                    ui.label(
                                        RichText::new(&entry.name)
                                            .strong()
                                            .size(14.0)
                                            .color(COL_TEXT),
                                    );
                                    ui.label(
                                        RichText::new(&entry.subtitle)
                                            .small()
                                            .color(COL_TEXT_DIM),
                                    );
                                    ui.label(
                                        RichText::new(entry.brom.label())
                                            .small()
                                            .color(brom_color),
                                    );
                                });
                            });
                        })
                        .response;
                    let response = response
                        .interact(Sense::click())
                        .on_hover_text(&entry.hint);
                    if response.hovered() {
                        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                    }
                    if response.clicked() {
                        clicked = Some(entry.id);
                    }
                    ui.add_space(4.0);
                }
            });

        if let Some(id) = clicked {
            self.select_template(id);
        }
    }

    fn main_ui(&mut self, ui: &mut Ui) {
        let Some(template) = self.current_template().cloned() else {
            ui.add_space(48.0);
            ui.vertical_centered(|ui| {
                ui.label(
                    RichText::new("Выберите модель устройства в списке слева")
                        .size(16.0)
                        .color(COL_TEXT_DIM),
                );
                ui.add_space(6.0);
                if ui.button("Обновить базу шаблонов").clicked() {
                    self.start_templates_sync();
                }
            });
            return;
        };

        self.model_card_ui(ui, &template);
        ui.add_space(10.0);
        self.flash_source_ui(ui);
        ui.add_space(10.0);
        self.backup_ui(ui, &template);
        ui.add_space(10.0);
        self.actions_ui(ui, &template);
        ui.add_space(10.0);
        self.device_hint_ui(ui);
    }

    fn model_card_ui(&mut self, ui: &mut Ui, template: &DeviceTemplate) {
        section_frame().show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new(&template.name)
                        .strong()
                        .size(20.0)
                        .color(COL_TEXT),
                );
                ui.label(
                    RichText::new(format!("ID: {}", template.id))
                        .monospace()
                        .small()
                        .color(COL_TEXT_DIM),
                );
            });
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                if !template.brand.is_empty() {
                    badge(ui, &template.brand, COL_ACCENT_DIM);
                }
                badge(ui, &template.soc, COL_TEXT_DIM);
                if let Some(hwcode) = &template.hwcode {
                    badge(ui, &format!("HW: {hwcode}"), COL_TEXT_DIM);
                }
                badge(ui, template.brom.label(), brom_color(template.brom));
            });
            ui.add_space(6.0);
            ui.add(
                Label::new(RichText::new(template.brom.hint()).color(COL_TEXT_DIM)).wrap(),
            );

            if !template.instructions.is_empty() {
                ui.add_space(8.0);
                ui.label(RichText::new("Инструкция по входу в BROM").strong());
                for (index, line) in template.instructions.iter().enumerate() {
                    ui.add(
                        Label::new(
                            RichText::new(format!("{}. {line}", index + 1)).color(COL_TEXT),
                        )
                        .wrap(),
                    );
                }
            }

            ui.add_space(8.0);
            ui.label(RichText::new("Параметры загрузчиков (FDL)").strong());
            Grid::new("fdl_params_grid")
                .num_columns(2)
                .spacing([18.0, 4.0])
                .striped(true)
                .show(ui, |ui| {
                    ui.label(RichText::new("FDL1").color(COL_TEXT_DIM));
                    ui.label(
                        RichText::new(format!(
                            "{} → 0x{:x}",
                            template.fdl.fdl1, template.fdl.fdl1_addr
                        ))
                        .monospace(),
                    );
                    ui.end_row();
                    ui.label(RichText::new("FDL2").color(COL_TEXT_DIM));
                    ui.label(
                        RichText::new(format!(
                            "{} → 0x{:x}",
                            template.fdl.fdl2, template.fdl.fdl2_addr
                        ))
                        .monospace(),
                    );
                    ui.end_row();
                    if let Some(addr) = template.fdl.exec_addr {
                        ui.label(RichText::new("exec_addr").color(COL_TEXT_DIM));
                        let mut text = format!("0x{addr:x}");
                        if let Some(file) = template.fdl.exec_file_name() {
                            text.push_str(" · ");
                            text.push_str(&file);
                        }
                        ui.label(RichText::new(text).monospace().color(COL_WARN));
                        ui.end_row();
                    }
                });

            // Найденные файлы FDL и результат проверки SHA-256.
            ui.add_space(6.0);
            match self.fdl_resolved.clone() {
                Some(resolved) => {
                    Grid::new("fdl_resolved_grid")
                        .num_columns(2)
                        .spacing([18.0, 4.0])
                        .show(ui, |ui| {
                            ui.label(RichText::new("FDL1 найден").color(COL_TEXT_DIM));
                            ui.label(
                                RichText::new(backend::display_path(&resolved.fdl1))
                                    .monospace()
                                    .color(COL_OK),
                            );
                            ui.end_row();
                            ui.label(RichText::new("FDL2 найден").color(COL_TEXT_DIM));
                            ui.label(
                                RichText::new(backend::display_path(&resolved.fdl2))
                                    .monospace()
                                    .color(COL_OK),
                            );
                            ui.end_row();
                            if let Some(exec) = &resolved.exec {
                                ui.label(RichText::new("exploit найден").color(COL_TEXT_DIM));
                                ui.label(
                                    RichText::new(backend::display_path(exec))
                                        .monospace()
                                        .color(COL_OK),
                                );
                                ui.end_row();
                            }
                        });
                    for warning in &resolved.warnings {
                        ui.add(
                            Label::new(
                                RichText::new(format!("Предупреждение FDL: {warning}"))
                                    .color(COL_WARN),
                            )
                            .wrap(),
                        );
                    }
                }
                None => {
                    if let Some(err) = self.fdl_error.clone() {
                        Frame::new()
                            .fill(COL_INPUT_BG)
                            .stroke(Stroke::new(1.0, COL_ERR))
                            .corner_radius(CornerRadius::same(4))
                            .inner_margin(Margin::same(8))
                            .show(ui, |ui| {
                                ui.set_min_width(ui.available_width());
                                ui.add(
                                    Label::new(
                                        RichText::new(format!(
                                            "FDL не найдены: {err}\nФайлы скачиваются из SpredRust-repository в {}; можно также выбрать их вручную ниже.",
                                            backend::display_path(&backend::fdl_dir())
                                        ))
                                        .color(COL_ERR),
                                    )
                                    .wrap(),
                                );
                            });
                    }
                }
            }

            ui.add_space(6.0);
            ui.label(
                RichText::new("Ручной выбор файлов FDL и обхода подписи")
                    .small()
                    .color(COL_TEXT_DIM),
            );
            ui.horizontal_wrapped(|ui| {
                if ui.button("Выбрать FDL1…").clicked() {
                    if let Some(path) = rfd::FileDialog::new()
                        .set_title("Выберите FDL1 (.bin)")
                        .add_filter("Образы .bin", &["bin"])
                        .pick_file()
                    {
                        self.fdl_overrides.fdl1 = Some(path);
                        self.refresh_fdl();
                    }
                }
                if self.fdl_overrides.fdl1.is_some() && ui.small_button("Сбросить FDL1").clicked() {
                    self.fdl_overrides.fdl1 = None;
                    self.refresh_fdl();
                }
                if ui.button("Выбрать FDL2…").clicked() {
                    if let Some(path) = rfd::FileDialog::new()
                        .set_title("Выберите FDL2 (.bin)")
                        .add_filter("Образы .bin", &["bin"])
                        .pick_file()
                    {
                        self.fdl_overrides.fdl2 = Some(path);
                        self.refresh_fdl();
                    }
                }
                if self.fdl_overrides.fdl2.is_some() && ui.small_button("Сбросить FDL2").clicked() {
                    self.fdl_overrides.fdl2 = None;
                    self.refresh_fdl();
                }
                if template.fdl.exec_addr.is_some() {
                    if ui.button("Выбрать exploit…").clicked() {
                        if let Some(path) = rfd::FileDialog::new()
                            .set_title("Выберите custom_exec_no_verify (.bin)")
                            .add_filter("Образы .bin", &["bin"])
                            .pick_file()
                        {
                            self.fdl_overrides.exec = Some(path);
                            self.refresh_fdl();
                        }
                    }
                    if self.fdl_overrides.exec.is_some()
                        && ui.small_button("Сбросить exploit").clicked()
                    {
                        self.fdl_overrides.exec = None;
                        self.refresh_fdl();
                    }
                }
                if ui.button("Перепроверить FDL").clicked() {
                    self.refresh_fdl();
                    if self.fdl_resolved.is_some() {
                        self.push_log(LogKind::Success, "FDL найдены и проверены.".to_string());
                    } else if let Some(err) = self.fdl_error.clone() {
                        self.push_log(LogKind::Error, format!("FDL не готовы: {err}"));
                    }
                }
                if ui
                    .add_enabled(!self.assets_syncing, Button::new("Скачать spd_dump и FDL"))
                    .on_hover_text(
                        "Скачать недостающие spd_dump и FDL из SpredRust-repository (второй репозиторий)",
                    )
                    .clicked()
                {
                    if self.start_assets_sync_for_current() {
                        self.push_log(
                            LogKind::System,
                            "Скачиваю недостающие spd_dump/FDL из SpredRust-repository…".to_string(),
                        );
                    } else if self.assets_syncing {
                        self.push_log(
                            LogKind::System,
                            "Загрузка spd_dump/FDL уже идёт.".to_string(),
                        );
                    } else {
                        self.push_log(
                            LogKind::Success,
                            "spd_dump и FDL для этой модели уже на месте.".to_string(),
                        );
                    }
                }
            });

            ui.add_space(4.0);
            match spd_runner::find_spd_dump() {
                Ok(program) => {
                    ui.label(
                        RichText::new(format!(
                            "spd_dump: {}",
                            backend::display_path(&program)
                        ))
                        .small()
                        .color(COL_OK),
                    );
                }
                Err(err) => {
                    ui.add(
                        Label::new(
                            RichText::new(format!("spd_dump не найден: {err:#}"))
                                .small()
                                .color(COL_ERR),
                        )
                        .wrap(),
                    );
                }
            }

            if !template.notes.is_empty() {
                ui.add_space(8.0);
                ui.label(RichText::new("Примечания").strong());
                for note in &template.notes {
                    ui.add(
                        Label::new(RichText::new(format!("— {note}")).color(COL_TEXT_DIM)).wrap(),
                    );
                }
            }
            if let Some(url) = &template.source_url {
                ui.add_space(4.0);
                ui.hyperlink_to("Профиль устройства в репозитории", url);
            }
        });
    }

    fn flash_source_ui(&mut self, ui: &mut Ui) {
        section_frame().show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new("Источник прошивки").strong().size(16.0));
                ui.selectable_value(&mut self.flash_mode, FlashMode::Pac, "Образ .pac");
                ui.selectable_value(&mut self.flash_mode, FlashMode::Images, "Отдельные .img");
            });
            ui.add_space(4.0);
            match self.flash_mode {
                FlashMode::Pac => self.pac_ui(ui),
                FlashMode::Images => self.images_ui(ui),
            }

            ui.add_space(8.0);
            ui.add(Checkbox::new(
                &mut self.allow_critical,
                RichText::new(
                    "Разрешить запись в критические разделы (nvitem, prodnv)",
                )
                .color(COL_WARN),
            ))
            .on_hover_text(
                "По умолчанию запись в nvitem и prodnv запрещена: их повреждение ведёт к потере IMEI и NVRAM. Бэкап этих разделов выполняется всегда.",
            );
        });
    }

    fn pac_ui(&mut self, ui: &mut Ui) {
        ui.horizontal_wrapped(|ui| {
            if let Some(path) = &self.pac_path {
                ui.label(
                    RichText::new(backend::display_path(path))
                        .monospace()
                        .color(COL_TEXT),
                );
            } else {
                ui.label(RichText::new("Файл .pac не выбран").color(COL_TEXT_DIM));
            }
            if ui
                .button("Выбрать .pac…")
                .on_hover_text("Открыть образ прошивки Spreadtrum .pac")
                .clicked()
            {
                if let Some(path) = rfd::FileDialog::new()
                    .set_title("Выберите образ .pac")
                    .add_filter("PAC прошивка", &["pac"])
                    .pick_file()
                {
                    self.start_pac_parse(path);
                }
            }
            if self.pac_path.is_some() && !self.pac_parsing && ui.button("Очистить").clicked() {
                self.clear_pac();
            }
            if self.pac_parsing {
                ui.spinner();
                ui.label(RichText::new("Разбор PAC…").color(COL_TEXT_DIM));
            }
        });

        if let Some(err) = self.pac_error.clone() {
            ui.add_space(4.0);
            ui.add(
                Label::new(RichText::new(format!("Ошибка PAC: {err}")).color(COL_ERR)).wrap(),
            );
        }

        let Some(info) = self.pac_info.clone() else {
            return;
        };

        ui.add_space(6.0);
        let header = &info.header;
        let fw_name = if header.fw_name.trim().is_empty() {
            "—"
        } else {
            header.fw_name.trim()
        };
        let fw_version = if header.fw_version.trim().is_empty() {
            "—"
        } else {
            header.fw_version.trim()
        };
        ui.add(
            Label::new(
                RichText::new(format!(
                    "Прошивка: {fw_name} · версия {fw_version} · записей с данными: {} · объём: {} · формат {} · файлов в таблице {} · dir_offset 0x{:x}",
                    info.payload_count(),
                    pac_parser::human_bytes(info.payload_total()),
                    if header.version.trim().is_empty() { "—" } else { header.version.trim() },
                    header.file_count,
                    header.dir_offset
                ))
                .color(COL_TEXT),
            )
            .wrap(),
        );

        match self.pac_crc.clone() {
            Some(Ok(report)) if report.all_ok() => {
                ui.label(
                    RichText::new("CRC заголовка и данных совпадают").color(COL_OK),
                );
            }
            Some(Ok(report)) => {
                ui.add(
                    Label::new(
                        RichText::new(format!(
                            "Внимание: CRC не совпадают (заголовок 0x{:04x}/0x{:04x}, данные 0x{:04x}/0x{:04x})",
                            report.header_stored,
                            report.header_calculated,
                            report.data_stored,
                            report.data_calculated
                        ))
                        .color(COL_WARN),
                    )
                    .wrap(),
                );
            }
            Some(Err(err)) => {
                ui.add(
                    Label::new(
                        RichText::new(format!("Не удалось проверить CRC: {err}")).color(COL_WARN),
                    )
                    .wrap(),
                );
            }
            None => {}
        }

        ui.add_space(6.0);
        let mut select_all = false;
        let mut deselect_all = false;
        ui.horizontal_wrapped(|ui| {
            if ui.button("Выбрать все").clicked() {
                select_all = true;
            }
            if ui.button("Снять все").clicked() {
                deselect_all = true;
            }
            let selected = self
                .pac_rows
                .iter()
                .filter(|row| row.selectable && row.selected)
                .count();
            ui.label(
                RichText::new(format!("Выбрано записей: {selected} из {}", self.pac_rows.len()))
                    .small()
                    .color(COL_TEXT_DIM),
            );
        });
        if select_all {
            for row in &mut self.pac_rows {
                if row.selectable {
                    row.selected = true;
                }
            }
        }
        if deselect_all {
            for row in &mut self.pac_rows {
                row.selected = false;
            }
        }

        if self.pac_rows.is_empty() {
            ui.label(
                RichText::new("В PAC нет записей с полезными данными.").color(COL_TEXT_DIM),
            );
            return;
        }

        ui.add_space(4.0);
        let mut row_index = 0usize;
        TableBuilder::new(ui)
            .id_salt("pac_rows_table")
            .striped(true)
            .max_scroll_height(300.0)
            .auto_shrink([false, true])
            .cell_layout(Layout::left_to_right(Align::Center))
            .column(Column::exact(26.0))
            .column(Column::remainder().clip(true))
            .column(Column::exact(84.0))
            .column(Column::exact(74.0))
            .column(Column::exact(210.0))
            .header(24.0, |mut header| {
                header.col(|_ui| {});
                header.col(|ui| {
                    ui.label(RichText::new("Запись в PAC").small().strong().color(COL_TEXT_DIM));
                });
                header.col(|ui| {
                    ui.label(RichText::new("Тип").small().strong().color(COL_TEXT_DIM));
                });
                header.col(|ui| {
                    ui.label(RichText::new("Размер").small().strong().color(COL_TEXT_DIM));
                });
                header.col(|ui| {
                    ui.label(RichText::new("Раздел назначения").small().strong().color(COL_TEXT_DIM));
                });
            })
            .body(|body| {
                body.rows(28.0, self.pac_rows.len(), |mut row| {
                    let index = row_index;
                    row_index += 1;
                    let Some(item) = self.pac_rows.get_mut(index) else {
                        return;
                    };
                    row.col(|ui| {
                        if item.selectable {
                            ui.add(Checkbox::new(&mut item.selected, ""));
                        } else {
                            let mut off = false;
                            ui.add_enabled(false, Checkbox::new(&mut off, ""));
                        }
                    });
                    row.col(|ui| {
                        let text = RichText::new(&item.display).monospace().color(if item.selectable {
                            COL_TEXT
                        } else {
                            COL_TEXT_DIM
                        });
                        ui.add(Label::new(text).truncate())
                            .on_hover_text(&item.details);
                    });
                    row.col(|ui| {
                        ui.label(RichText::new(item.type_label).small().color(COL_TEXT_DIM));
                    });
                    row.col(|ui| {
                        ui.label(RichText::new(&item.size_label).small().color(COL_TEXT_DIM));
                    });
                    row.col(|ui| {
                        if item.selectable {
                            ui.add(
                                TextEdit::singleline(&mut item.partition)
                                    .desired_width(118.0)
                                    .hint_text("раздел"),
                            );
                            if is_critical_partition(&item.partition) {
                                ui.label(RichText::new("⚠ крит.").small().color(COL_WARN))
                                    .on_hover_text(
                                        "Критический раздел: его запись требует отдельного разрешения",
                                    );
                            }
                        } else {
                            ui.label(
                                RichText::new("служебная (FDL/XML/операция)")
                                    .small()
                                    .color(COL_TEXT_DIM),
                            );
                        }
                    });
                });
            });
    }

    fn images_ui(&mut self, ui: &mut Ui) {
        ui.horizontal_wrapped(|ui| {
            if ui
                .button("Добавить .img…")
                .on_hover_text("Добавить образы разделов (.img/.bin) для прошивки")
                .clicked()
            {
                if let Some(files) = rfd::FileDialog::new()
                    .set_title("Выберите образы разделов")
                    .add_filter("Образы разделов", &["img", "bin"])
                    .pick_files()
                {
                    for path in files {
                        self.add_img_row(path);
                    }
                }
            }
            if !self.img_rows.is_empty() && ui.button("Очистить список").clicked() {
                self.img_rows.clear();
            }
            ui.label(
                RichText::new("Раздел можно изменить вручную; по умолчанию — имя файла.")
                    .small()
                    .color(COL_TEXT_DIM),
            );
        });

        if self.img_rows.is_empty() {
            ui.add_space(4.0);
            ui.label(RichText::new("Файлы не добавлены").color(COL_TEXT_DIM));
            return;
        }

        ui.add_space(4.0);
        let mut remove: Option<usize> = None;
        ScrollArea::vertical()
            .id_salt("img_rows_scroll")
            .max_height(300.0)
            .auto_shrink([false, true])
            .show(ui, |ui| {
                for (index, row) in self.img_rows.iter_mut().enumerate() {
                    ui.horizontal(|ui| {
                        ui.add(Checkbox::new(&mut row.selected, ""));
                        let file_name = row
                            .path
                            .file_name()
                            .map(|name| name.to_string_lossy().into_owned())
                            .unwrap_or_else(|| backend::display_path(&row.path));
                        ui.label(
                            RichText::new(truncate_chars(&file_name, 38))
                                .monospace()
                                .color(COL_TEXT),
                        )
                        .on_hover_text(backend::display_path(&row.path));
                        ui.label(
                            RichText::new(&row.size_label).small().color(COL_TEXT_DIM),
                        );
                        ui.label(RichText::new("→").color(COL_TEXT_DIM));
                        ui.add(
                            TextEdit::singleline(&mut row.partition)
                                .desired_width(150.0)
                                .hint_text("раздел"),
                        );
                        if is_critical_partition(&row.partition) {
                            ui.label(RichText::new("критический").small().color(COL_WARN));
                        }
                        if ui.small_button("Удалить").clicked() {
                            remove = Some(index);
                        }
                    });
                }
            });
        if let Some(index) = remove {
            self.img_rows.remove(index);
        }
    }

    fn backup_ui(&mut self, ui: &mut Ui, template: &DeviceTemplate) {
        section_frame().show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.label(
                RichText::new("Резервная копия разделов (NVRAM)")
                    .strong()
                    .size(16.0),
            );
            ui.label(
                RichText::new(
                    "Критические разделы (nvitem, prodnv) защищены от снятия отметки и сохраняются всегда.",
                )
                .small()
                .color(COL_TEXT_DIM),
            );
            ui.add_space(4.0);

            let mut checked = 0usize;
            if self.backup_rows.is_empty() {
                ui.label(RichText::new("Нет разделов для бэкапа").color(COL_TEXT_DIM));
            }
            for row in self.backup_rows.iter_mut() {
                if row.critical {
                    row.selected = true;
                }
                ui.horizontal(|ui| {
                    if row.critical {
                        let mut forced = true;
                        ui.add_enabled(false, Checkbox::new(&mut forced, ""));
                        ui.label(
                            RichText::new(&row.name)
                                .monospace()
                                .color(COL_TEXT),
                        );
                        ui.label(
                            RichText::new("критический · только чтение")
                                .small()
                                .color(COL_WARN),
                        );
                    } else {
                        ui.add(Checkbox::new(&mut row.selected, ""));
                        ui.label(
                            RichText::new(&row.name)
                                .monospace()
                                .color(COL_TEXT),
                        );
                    }
                });
                if row.selected {
                    checked += 1;
                }
            }

            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new("Папка бэкапа:").color(COL_TEXT_DIM));
                let dir_text = self
                    .backup_dir
                    .as_ref()
                    .map(|dir| backend::display_path(dir))
                    .unwrap_or_else(|| "—".to_string());
                ui.label(RichText::new(dir_text).monospace().color(COL_TEXT));
            });
            ui.horizontal_wrapped(|ui| {
                if ui.button("Изменить папку…").clicked() {
                    if let Some(dir) = rfd::FileDialog::new()
                        .set_title("Папка для резервной копии")
                        .pick_folder()
                    {
                        self.backup_dir = Some(dir);
                    }
                }
                if ui.button("Папка по умолчанию").clicked() {
                    self.backup_dir = Some(default_backup_dir(template));
                }
                ui.label(
                    RichText::new(format!("Будет прочитано разделов: {checked}"))
                        .small()
                        .color(COL_TEXT_DIM),
                );
            });
        });
    }

    fn actions_ui(&mut self, ui: &mut Ui, template: &DeviceTemplate) {
        let busy = self.running.is_some() || self.preparing_flash;
        let pac_ready = self.flash_mode != FlashMode::Pac || self.pac_info.is_some();
        let critical = self.critical_targets();

        section_frame().show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                let backup_button =
                    Button::new(RichText::new("Бэкап NVRAM").strong()).min_size(Vec2::new(150.0, 36.0));
                if ui
                    .add_enabled(!busy, backup_button)
                    .on_hover_text("Прочитать выбранные разделы в папку бэкапа через spd_dump")
                    .clicked()
                {
                    self.start_backup(template);
                }

                let flash_button = Button::new(
                    RichText::new("Прошить выбранное")
                        .strong()
                        .color(Color32::WHITE),
                )
                .fill(COL_SELECTION)
                .min_size(Vec2::new(190.0, 36.0));
                if ui
                    .add_enabled(!busy && !self.pac_parsing && pac_ready, flash_button)
                    .on_hover_text("Записать выбранные образы в разделы через spd_dump")
                    .clicked()
                {
                    self.start_flash(template);
                }

                let stop_button = Button::new(
                    RichText::new("Стоп").strong().color(Color32::WHITE),
                )
                .fill(COL_ERR)
                .min_size(Vec2::new(96.0, 36.0));
                if ui
                    .add_enabled(busy, stop_button)
                    .on_hover_text("Прервать spd_dump или подготовку прошивки")
                    .clicked()
                {
                    self.stop_current();
                }

                if self.preparing_flash {
                    ui.spinner();
                    ui.label(RichText::new("Подготовка…").color(COL_TEXT_DIM));
                } else if self.assets_syncing {
                    ui.spinner();
                    ui.label(RichText::new("Загрузка spd_dump/FDL…").color(COL_TEXT_DIM));
                } else if self.running.is_some() {
                    ui.spinner();
                    ui.label(
                        RichText::new(
                            self.active_job
                                .clone()
                                .unwrap_or_else(|| "Выполняется…".to_string()),
                        )
                        .color(COL_TEXT_DIM),
                    );
                }
            });

            if !critical.is_empty() && !self.allow_critical {
                ui.add_space(4.0);
                ui.add(
                    Label::new(
                        RichText::new(format!(
                            "Внимание: среди выбранных разделов есть критические ({}). Для прошивки включите разрешение выше.",
                            critical.join(", ")
                        ))
                        .color(COL_WARN),
                    )
                    .wrap(),
                );
            }
        });
    }

    fn device_hint_ui(&mut self, ui: &mut Ui) {
        section_frame().show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.label(RichText::new("Подключение устройства").strong().size(16.0));
            ui.add(Label::new(RichText::new(spd_runner::usb_hint()).color(COL_TEXT_DIM)).wrap());

            if let Some((ok, text)) = self.rules_status.clone() {
                ui.add(
                    Label::new(RichText::new(text).color(if ok { COL_OK } else { COL_ERR })).wrap(),
                );
            }

            match self.usb_report.clone() {
                Some(report) => {
                    if report.devices.is_empty() {
                        ui.label(
                            RichText::new(format!(
                                "Устройства Unisoc (VID {}) не найдены. {}",
                                udev::UNISOC_VID,
                                report.summary
                            ))
                            .color(COL_TEXT_DIM),
                        );
                    } else {
                        for device in &report.devices {
                            let color = if device.accessible { COL_OK } else { COL_ERR };
                            ui.horizontal_wrapped(|ui| {
                                ui.label(RichText::new("●").color(color));
                                ui.label(
                                    RichText::new(format!(
                                        "{} [{:03}:{:03}] {}",
                                        device.node, device.bus, device.dev, device.name
                                    ))
                                    .monospace()
                                    .color(COL_TEXT),
                                );
                                ui.label(
                                    RichText::new(if device.accessible {
                                        "доступ есть"
                                    } else {
                                        "нет доступа"
                                    })
                                    .small()
                                    .color(color),
                                );
                                if let Some(err) = &device.error {
                                    ui.label(RichText::new(err).small().color(COL_ERR));
                                }
                            });
                        }
                    }
                    ui.label(
                        RichText::new(if report.rules_installed {
                            "udev-правило установлено"
                        } else {
                            "udev-правило не установлено — нажмите «Установить udev-правило» вверху"
                        })
                        .small()
                        .color(if report.rules_installed { COL_OK } else { COL_WARN }),
                    );
                }
                None => {
                    ui.label(
                        RichText::new(if self.usb_checking {
                            "Проверка USB…"
                        } else {
                            "Проверка USB ещё не выполнялась"
                        })
                        .small()
                        .color(COL_TEXT_DIM),
                    );
                }
            }
        });
    }

    fn terminal_ui(&mut self, ui: &mut Ui) {
        ui.horizontal(|ui| {
            let arrow = if self.terminal_collapsed { "▸" } else { "▾" };
            if ui
                .small_button(format!("{arrow} Журнал"))
                .on_hover_text("Свернуть или развернуть журнал")
                .clicked()
            {
                self.terminal_collapsed = !self.terminal_collapsed;
            }
            ui.label(
                RichText::new(format!("{} строк", self.log.len()))
                    .small()
                    .color(COL_TEXT_DIM),
            );
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if ui
                    .add_enabled(!self.log.is_empty(), Button::new("Очистить"))
                    .clicked()
                {
                    self.log.clear();
                }
            });
        });

        if self.terminal_collapsed {
            return;
        }
        ui.separator();
        let row_height = ui.text_style_height(&TextStyle::Monospace);
        let total = self.log.len();
        ScrollArea::vertical()
            .id_salt("log_scroll")
            .auto_shrink([false, false])
            .stick_to_bottom(true)
            .show_rows(ui, row_height, total, |ui, range| {
                for index in range {
                    if let Some(entry) = self.log.get(index) {
                        ui.add(
                            Label::new(
                                RichText::new(&entry.text)
                                    .monospace()
                                    .color(entry.kind.color()),
                            )
                            .truncate(),
                        );
                    }
                }
            });
    }

    fn status_ui(&mut self, ui: &mut Ui) {
        let busy = self.running.is_some()
            || self.preparing_flash
            || self.pac_parsing
            || self.templates_loading
            || self.usb_checking
            || self.rules_installing;

        let (fraction, text) = if self.preparing_flash {
            let (label, fraction) = self
                .prepare_progress
                .clone()
                .unwrap_or_else(|| ("Подготовка прошивки…".to_string(), 0.0));
            (fraction, label)
        } else if self.running.is_some() {
            let mut label = self
                .active_job
                .clone()
                .unwrap_or_else(|| "Выполняется".to_string());
            if let Some(op) = &self.progress.current_op {
                label.push_str(" · ");
                label.push_str(op);
            }
            if self.progress.current_fraction > 0.0 {
                label.push_str(&format!(" · {:.0}%", self.progress.current_fraction * 100.0));
            }
            if let Some(speed) = self.progress.speed_mbps {
                label.push_str(&format!(" · {speed:.2} МБ/с"));
            }
            (self.progress.overall(), label)
        } else if self.pac_parsing {
            (self.progress.overall(), "Разбор PAC…".to_string())
        } else if self.templates_loading {
            (
                self.progress.overall(),
                "Обновление базы шаблонов…".to_string(),
            )
        } else if self.rules_installing {
            (
                self.progress.overall(),
                "Установка udev-правила…".to_string(),
            )
        } else if self.usb_checking {
            (self.progress.overall(), "Проверка USB…".to_string())
        } else {
            (self.progress.overall(), "Готов к работе".to_string())
        };

        ui.horizontal(|ui| {
            ui.add(
                ProgressBar::new(fraction.clamp(0.0, 1.0))
                    .desired_width(300.0)
                    .show_percentage()
                    .animate(busy),
            );
            ui.add(
                Label::new(RichText::new(text).color(COL_TEXT)).truncate(),
            );
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if busy {
                    ui.spinner();
                }
            });
        });
    }
}

impl eframe::App for SpredRustApp {
    fn ui(&mut self, ui: &mut Ui, _frame: &mut eframe::Frame) {
        self.poll_bg();
        self.poll_process();

        let ctx = ui.ctx().clone();

        let busy = self.running.is_some()
            || self.preparing_flash
            || self.pac_parsing
            || self.templates_loading
            || self.usb_checking
            || self.rules_installing;
        if busy {
            ctx.request_repaint_after(Duration::from_millis(80));
        }

        egui::Panel::top("spredrust_header")
            .frame(
                Frame::new()
                    .fill(COL_PANEL)
                    .inner_margin(Margin::symmetric(14, 8))
                    .stroke(Stroke::new(1.0, COL_BORDER)),
            )
            .show(ui, |ui| self.header_ui(ui));

        egui::Panel::bottom("spredrust_status")
            .exact_size(44.0)
            .frame(
                Frame::new()
                    .fill(COL_PANEL)
                    .inner_margin(Margin::symmetric(14, 6))
                    .stroke(Stroke::new(1.0, COL_BORDER)),
            )
            .show(ui, |ui| self.status_ui(ui));

        let terminal_frame = Frame::new()
            .fill(COL_TERMINAL)
            .inner_margin(Margin::same(8))
            .stroke(Stroke::new(1.0, COL_BORDER));
        if self.terminal_collapsed {
            egui::Panel::bottom("spredrust_terminal")
                .resizable(false)
                .exact_size(38.0)
                .frame(terminal_frame)
                .show(ui, |ui| self.terminal_ui(ui));
        } else {
            egui::Panel::bottom("spredrust_terminal")
                .resizable(true)
                .default_size(230.0)
                .min_size(150.0)
                .max_size(480.0)
                .frame(terminal_frame)
                .show(ui, |ui| self.terminal_ui(ui));
        }

        egui::Panel::left("spredrust_sidebar")
            .resizable(true)
            .default_size(310.0)
            .min_size(250.0)
            .max_size(430.0)
            .frame(
                Frame::new()
                    .fill(COL_BG)
                    .inner_margin(Margin::same(10))
                    .stroke(Stroke::new(1.0, COL_BORDER)),
            )
            .show(ui, |ui| self.sidebar_ui(ui));

        egui::CentralPanel::default()
            .frame(Frame::new().fill(COL_BG).inner_margin(Margin::same(14)))
            .show(ui, |ui| {
                ScrollArea::vertical()
                    .id_salt("main_scroll")
                    .auto_shrink([false, false])
                    .show(ui, |ui| self.main_ui(ui));
            });
    }
}

// ---------------------------------------------------------------------------
// Оформление и мелкие помощники.
// ---------------------------------------------------------------------------

fn install_theme(ctx: &egui::Context) {
    ctx.set_theme(egui::ThemePreference::Dark);

    let mut visuals = egui::Visuals::dark();
    visuals.dark_mode = true;
    visuals.panel_fill = COL_BG;
    visuals.window_fill = COL_PANEL;
    visuals.extreme_bg_color = COL_INPUT_BG;
    visuals.faint_bg_color = COL_CARD;
    visuals.override_text_color = Some(COL_TEXT);
    visuals.selection.bg_fill = COL_SELECTION;
    visuals.selection.stroke = Stroke::new(1.0, Color32::from_rgb(0x9d, 0xc4, 0xea));
    visuals.hyperlink_color = COL_ACCENT;
    visuals.warn_fg_color = COL_WARN;
    visuals.error_fg_color = COL_ERR;
    visuals.window_stroke = Stroke::new(1.0, COL_BORDER);
    visuals.window_corner_radius = CornerRadius::same(6);
    visuals.menu_corner_radius = CornerRadius::same(4);

    visuals.widgets.noninteractive.bg_fill = COL_BG;
    visuals.widgets.noninteractive.weak_bg_fill = COL_BG;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0, COL_BORDER);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0, COL_TEXT_DIM);
    visuals.widgets.noninteractive.corner_radius = CornerRadius::same(4);

    visuals.widgets.inactive.bg_fill = COL_WIDGET;
    visuals.widgets.inactive.weak_bg_fill = COL_WIDGET;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0, COL_BORDER);
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0, COL_TEXT);
    visuals.widgets.inactive.corner_radius = CornerRadius::same(4);

    visuals.widgets.hovered.bg_fill = COL_WIDGET_HOVER;
    visuals.widgets.hovered.weak_bg_fill = COL_WIDGET_HOVER;
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0, COL_BORDER_STRONG);
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.5, Color32::WHITE);
    visuals.widgets.hovered.corner_radius = CornerRadius::same(4);

    visuals.widgets.active.bg_fill = COL_WIDGET_ACTIVE;
    visuals.widgets.active.weak_bg_fill = COL_WIDGET_ACTIVE;
    visuals.widgets.active.bg_stroke = Stroke::new(1.0, COL_ACCENT_DIM);
    visuals.widgets.active.fg_stroke = Stroke::new(1.5, Color32::WHITE);
    visuals.widgets.active.corner_radius = CornerRadius::same(4);

    visuals.widgets.open.bg_fill = COL_WIDGET_HOVER;
    visuals.widgets.open.weak_bg_fill = COL_WIDGET_HOVER;
    visuals.widgets.open.bg_stroke = Stroke::new(1.0, COL_BORDER_STRONG);
    visuals.widgets.open.fg_stroke = Stroke::new(1.0, COL_TEXT);
    visuals.widgets.open.corner_radius = CornerRadius::same(4);

    ctx.set_visuals_of(egui::Theme::Dark, visuals);
    ctx.all_styles_mut(|style| {
        style.spacing.item_spacing = Vec2::new(8.0, 6.0);
        style.spacing.button_padding = Vec2::new(10.0, 5.0);
        style.text_styles.insert(
            TextStyle::Heading,
            FontId::proportional(19.0),
        );
        style
            .text_styles
            .insert(TextStyle::Body, FontId::proportional(14.0));
        style
            .text_styles
            .insert(TextStyle::Button, FontId::proportional(14.0));
        style
            .text_styles
            .insert(TextStyle::Small, FontId::proportional(12.0));
        style
            .text_styles
            .insert(TextStyle::Monospace, FontId::monospace(12.5));
    });
}

fn section_frame() -> Frame {
    Frame::new()
        .fill(COL_CARD)
        .stroke(Stroke::new(1.0, COL_BORDER))
        .corner_radius(CornerRadius::same(6))
        .inner_margin(Margin::same(12))
}

fn brom_color(status: BromStatus) -> Color32 {
    match status {
        BromStatus::Guaranteed => COL_OK,
        BromStatus::ExploitNeeded => COL_ACCENT,
        BromStatus::TestPoint => COL_WARN,
    }
}

fn badge(ui: &mut Ui, text: &str, color: Color32) {
    Frame::new()
        .fill(COL_WIDGET)
        .stroke(Stroke::new(1.0, COL_BORDER))
        .corner_radius(CornerRadius::same(3))
        .inner_margin(Margin::symmetric(6, 2))
        .show(ui, |ui| {
            ui.label(RichText::new(text).small().color(color));
        });
}

fn truncate_chars(text: &str, max_chars: usize) -> String {
    let count = text.chars().count();
    if count <= max_chars {
        return text.to_string();
    }
    let keep = max_chars.saturating_sub(1);
    let mut out: String = text.chars().take(keep).collect();
    out.push('…');
    out
}

fn unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

fn default_backup_dir(template: &DeviceTemplate) -> PathBuf {
    backend::backups_dir().join(format!("backup-{}-{}", template.id, unix_secs()))
}

fn partition_from_filename(path: &std::path::Path) -> String {
    let stem = path
        .file_stem()
        .map(|stem| stem.to_string_lossy().into_owned())
        .unwrap_or_default();
    let mut cleaned = String::new();
    for ch in stem.chars() {
        let lower = ch.to_ascii_lowercase();
        if lower.is_ascii_alphanumeric() || lower == '_' || lower == '-' {
            cleaned.push(lower);
        } else {
            cleaned.push('_');
        }
    }
    let trimmed = cleaned.trim_matches('_');
    trimmed.chars().take(40).collect()
}

fn validate_target(
    partition: &str,
    seen: &mut HashSet<String>,
    errors: &mut Vec<String>,
    allow_critical: bool,
    source_label: &str,
) -> Option<String> {
    let trimmed = partition.trim();
    if trimmed.is_empty() {
        errors.push(format!("не указан раздел для «{source_label}»"));
        return None;
    }
    if trimmed.len() > 40
        || !trimmed
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '_' || ch == '-')
        || !trimmed.chars().any(|ch| ch.is_ascii_alphabetic())
    {
        errors.push(format!(
            "недопустимое имя раздела «{trimmed}» для «{source_label}» (латиница, цифры, _ и -, до 40 символов, хотя бы одна буква)"
        ));
        return None;
    }
    if !seen.insert(trimmed.to_ascii_lowercase()) {
        errors.push(format!("раздел «{trimmed}» выбран дважды"));
        return None;
    }
    if is_critical_partition(trimmed) && !allow_critical {
        errors.push(format!(
            "раздел «{trimmed}» критический: включите «Разрешить запись в критические разделы» или снимите выбор"
        ));
        return None;
    }
    Some(trimmed.to_string())
}
