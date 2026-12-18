use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use std::fmt;
use std::str::FromStr;

/// Разделы, без которых бэкап NVRAM не считается полноценным.
pub const CRITICAL_PARTITIONS: [&str; 2] = ["nvitem", "prodnv"];

/// Проверенные на UMS9230 (T606/T612) адреса загрузки FDL1/FDL2.
pub const DEFAULT_FDL1_ADDR: u64 = 0x6500_0800;
pub const DEFAULT_FDL2_ADDR: u64 = 0x9eff_fe00;
/// Адрес обхода проверки подписи BROM (CVE-2022-38694) для Tecno BG6.
pub const DEFAULT_EXEC_ADDR: u64 = 0x6501_5f08;

fn default_fdl1_addr() -> u64 {
    DEFAULT_FDL1_ADDR
}

fn default_fdl2_addr() -> u64 {
    DEFAULT_FDL2_ADDR
}

/// Статус входа устройства в BROM-режим.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BromStatus {
    /// Гарантированный вход по кнопкам (Vol+/Vol− при подключении USB).
    Guaranteed,
    /// Нужен обход проверки подписи (`exec_addr`, CVE-2022-38694).
    #[default]
    ExploitNeeded,
    /// Может потребоваться тестпоинт на плате.
    TestPoint,
}

impl BromStatus {
    pub fn label(self) -> &'static str {
        match self {
            Self::Guaranteed => "BROM по кнопкам",
            Self::ExploitNeeded => "нужен эксплойт",
            Self::TestPoint => "тестпоинт",
        }
    }

    pub fn hint(self) -> &'static str {
        match self {
            Self::Guaranteed => {
                "Устройство штатно входит в BROM по кнопкам (Vol+ и Vol− при подключении USB)."
            }
            Self::ExploitNeeded => {
                "Для входа в BROM нужен обход проверки подписи: spd_dump отправит custom_exec_no_verify_<addr>.bin перед FDL1."
            }
            Self::TestPoint => {
                "Если комбинация кнопок не переводит устройство в BROM, может потребоваться тестпоинт на плате."
            }
        }
    }

    pub fn from_str_loose(value: &str) -> Option<Self> {
        let normalized = value.trim().to_ascii_lowercase().replace(['-', ' '], "_");
        match normalized.as_str() {
            "guaranteed" | "by_buttons" | "buttons" | "brom" | "guaranteed_by_buttons" => {
                Some(Self::Guaranteed)
            }
            "exploit_needed" | "exploit" | "needs_exploit" | "need_exploit" | "cve" => {
                Some(Self::ExploitNeeded)
            }
            "test_point" | "testpoint" | "tp" => Some(Self::TestPoint),
            _ => None,
        }
    }
}

impl FromStr for BromStatus {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::from_str_loose(value)
            .ok_or_else(|| format!("неизвестный статус BROM: {value:?}"))
    }
}

impl<'de> Deserialize<'de> for BromStatus {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct BromVisitor;

        impl de::Visitor<'_> for BromVisitor {
            type Value = BromStatus;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("guaranteed | exploit_needed | test_point")
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                BromStatus::from_str_loose(value)
                    .ok_or_else(|| E::custom(format!("неизвестный статус BROM: {value:?}")))
            }
        }

        deserializer.deserialize_str(BromVisitor)
    }
}

/// Параметры загрузчиков FDL для конкретной модели.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FdlInfo {
    #[serde(default = "default_fdl1_name")]
    pub fdl1: String,
    #[serde(default = "default_fdl2_name")]
    pub fdl2: String,
    #[serde(
        default = "default_fdl1_addr",
        deserialize_with = "de_hex_u64",
        serialize_with = "ser_hex_u64"
    )]
    pub fdl1_addr: u64,
    #[serde(
        default = "default_fdl2_addr",
        deserialize_with = "de_hex_u64",
        serialize_with = "ser_hex_u64"
    )]
    pub fdl2_addr: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fdl1_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fdl2_sha256: Option<String>,
    /// Адрес для `exec_addr` (обход подписи BROM). `None` — не требуется.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "de_opt_hex_u64",
        serialize_with = "ser_opt_hex_u64"
    )]
    pub exec_addr: Option<u64>,
    /// Имя файла `custom_exec_no_verify_<addr>.bin` (необязательно).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom_exec: Option<String>,
}

fn default_fdl1_name() -> String {
    "fdl1-dl.bin".to_string()
}

fn default_fdl2_name() -> String {
    "fdl2-dl.bin".to_string()
}

impl Default for FdlInfo {
    fn default() -> Self {
        Self {
            fdl1: default_fdl1_name(),
            fdl2: default_fdl2_name(),
            fdl1_addr: DEFAULT_FDL1_ADDR,
            fdl2_addr: DEFAULT_FDL2_ADDR,
            fdl1_sha256: None,
            fdl2_sha256: None,
            exec_addr: None,
            custom_exec: None,
        }
    }
}

impl FdlInfo {
    /// Имя файла обхода подписи для `exec_addr`: `custom_exec_no_verify_<hex>.bin`.
    pub fn exec_file_name(&self) -> Option<String> {
        let addr = self.exec_addr?;
        Some(
            self.custom_exec
                .clone()
                .filter(|name| !name.trim().is_empty())
                .unwrap_or_else(|| format!("custom_exec_no_verify_{addr:x}.bin")),
        )
    }
}

/// Профиль устройства из базы шаблонов.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceTemplate {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub brand: String,
    #[serde(default)]
    pub soc: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hwcode: Option<String>,
    #[serde(default)]
    pub brom: BromStatus,
    #[serde(default)]
    pub fdl: FdlInfo,
    #[serde(default)]
    pub instructions: Vec<String>,
    #[serde(default)]
    pub notes: Vec<String>,
    #[serde(default)]
    pub backup_partitions: Vec<String>,
    #[serde(default)]
    pub flash_partitions: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_url: Option<String>,
}

impl DeviceTemplate {
    /// Приводит шаблон к безопасному виду. Возвращает `None`, если нет
    /// обязательных полей (`id`/`name`/имена FDL).
    pub fn normalized(mut self) -> Option<Self> {
        self.id = sanitize_id(&self.id);
        if self.id.is_empty() {
            self.id = sanitize_id(&self.name);
        }
        if self.id.is_empty() {
            return None;
        }
        self.name = self.name.trim().to_string();
        if self.name.is_empty() {
            return None;
        }
        self.brand = self.brand.trim().to_string();
        self.soc = self.soc.trim().to_string();
        if self.soc.is_empty() {
            self.soc = "Unisoc".to_string();
        }
        self.hwcode = self
            .hwcode
            .take()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty());
        self.fdl.fdl1 = self.fdl.fdl1.trim().to_string();
        self.fdl.fdl2 = self.fdl.fdl2.trim().to_string();
        if self.fdl.fdl1.is_empty() || self.fdl.fdl2.is_empty() {
            return None;
        }
        self.fdl.custom_exec = self
            .fdl
            .custom_exec
            .take()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty());
        self.instructions = clean_strings(self.instructions);
        self.notes = clean_strings(self.notes);
        self.backup_partitions = clean_partition_list(self.backup_partitions);
        self.flash_partitions = clean_partition_list(self.flash_partitions);
        Some(self)
    }

    /// Итоговый список разделов для бэкапа: критические всегда первыми,
    /// затем разделы из шаблона без дублей.
    pub fn backup_partition_names(&self) -> Vec<String> {
        let mut out: Vec<String> = CRITICAL_PARTITIONS
            .iter()
            .map(|name| (*name).to_string())
            .collect();
        for name in &self.backup_partitions {
            let name = name.trim();
            if name.is_empty() || is_critical_partition(name) {
                continue;
            }
            if !out.iter().any(|existing| existing == name) {
                out.push(name.to_string());
            }
        }
        out
    }
}

/// Ссылка на модель в `index.json` репозитория.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TemplateRef {
    pub id: String,
    #[serde(default)]
    pub name: String,
    /// Относительный путь к профилю. По умолчанию `models/<id>.json`.
    #[serde(default)]
    pub file: Option<String>,
}

impl TemplateRef {
    pub fn profile_file(&self) -> String {
        if let Some(file) = &self.file {
            let trimmed = file.trim().trim_start_matches('/');
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
        format!("models/{}.json", sanitize_id(&self.id))
    }

    pub fn display_name(&self) -> String {
        if self.name.trim().is_empty() {
            self.id.clone()
        } else {
            self.name.clone()
        }
    }
}

/// Корневой индекс базы шаблонов.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TemplateIndex {
    #[serde(default)]
    pub version: u32,
    #[serde(default)]
    pub updated: Option<String>,
    #[serde(default)]
    pub models: Vec<TemplateRef>,
}

/// Кэшированный снимок базы шаблонов.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CachedTemplates {
    #[serde(default)]
    pub fetched_at: Option<String>,
    #[serde(default)]
    pub repo_base: Option<String>,
    #[serde(default)]
    pub templates: Vec<DeviceTemplate>,
}

pub fn is_critical_partition(name: &str) -> bool {
    let lowered = name.trim().to_ascii_lowercase();
    CRITICAL_PARTITIONS.contains(&lowered.as_str())
}

/// Оставляет только безопасные символы для id/имён каталогов.
pub fn sanitize_id(raw: &str) -> String {
    let mut out = String::new();
    for ch in raw.trim().chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
            out.push(ch.to_ascii_lowercase());
        } else if (ch == ' ' || ch == '.') && !out.ends_with('-') && !out.is_empty() {
            out.push('-');
        }
    }
    let out = out.trim_matches('-').to_string();
    if out == "." || out == ".." {
        String::new()
    } else {
        out
    }
}

fn clean_strings(items: Vec<String>) -> Vec<String> {
    items
        .into_iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

fn clean_partition_list(items: Vec<String>) -> Vec<String> {
    let mut out = Vec::new();
    for item in items {
        let name = item.trim();
        if name.is_empty() {
            continue;
        }
        if !out.iter().any(|existing: &String| existing == name) {
            out.push(name.to_string());
        }
    }
    out
}

/// Встроенные шаблоны на случай отсутствия сети и кэша.
pub fn fallback_templates() -> Vec<DeviceTemplate> {
    let common_unisoc_backup = vec![
        "persist".to_string(),
        "misc".to_string(),
        "miscdata".to_string(),
        "l_fixnv1".to_string(),
        "l_fixnv2".to_string(),
        "l_runtimenv1".to_string(),
        "l_runtimenv2".to_string(),
        "l_modem".to_string(),
        "l_deltanv".to_string(),
    ];

    let tecno = DeviceTemplate {
        id: "tecno-bg6".to_string(),
        name: "Tecno BG6 (Spark 8C)".to_string(),
        brand: "Tecno".to_string(),
        soc: "T606".to_string(),
        hwcode: Some("0x1208".to_string()),
        brom: BromStatus::ExploitNeeded,
        fdl: FdlInfo {
            fdl1: "fdl1-dl.bin".to_string(),
            fdl2: "fdl2-dl.bin".to_string(),
            fdl1_addr: DEFAULT_FDL1_ADDR,
            fdl2_addr: DEFAULT_FDL2_ADDR,
            fdl1_sha256: None,
            fdl2_sha256: None,
            exec_addr: Some(DEFAULT_EXEC_ADDR),
            custom_exec: Some("custom_exec_no_verify_65015f08.bin".to_string()),
        },
        instructions: vec![
            "Полностью выключите телефон (не fastboot и не recovery).".to_string(),
            "Зажмите Vol+ и Vol− и подключите USB-кабель к ПК.".to_string(),
            "Для T606/T612 в BROM нужен обход проверки подписи: spd_dump отправит custom_exec_no_verify_65015f08.bin (CVE-2022-38694).".to_string(),
            "Убедитесь, что устройство видно в lsusb с VID 1782, затем нажмите «Бэкап NVRAM» или «Прошить».".to_string(),
        ],
        notes: vec![
            "FDL (fdl1-dl.bin, fdl2-dl.bin) и custom_exec_no_verify_65015f08.bin ищутся в ~/.local/share/spredrust/fdl/, ~/tecno_bg6_unlock_pack/ и текущем каталоге.".to_string(),
            "Адреса FDL 0x65000800 / 0x9efffe00 проверены на UMS9230; уточняйте по версии загрузчика вашего ПО.".to_string(),
            "Перед первой прошивкой обязательно сделайте бэкап nvitem и prodnv.".to_string(),
        ],
        backup_partitions: common_unisoc_backup.clone(),
        flash_partitions: vec![
            "boot".to_string(),
            "vendor_boot".to_string(),
            "recovery".to_string(),
            "vbmeta".to_string(),
        ],
        source_url: Some("https://github.com/Hinderchik/SpredRust-repository".to_string()),
    };

    let samsung = DeviceTemplate {
        id: "samsung-a03".to_string(),
        name: "Samsung Galaxy A03 (SM-A035F)".to_string(),
        brand: "Samsung".to_string(),
        soc: "T606".to_string(),
        hwcode: None,
        brom: BromStatus::TestPoint,
        fdl: FdlInfo {
            fdl1: "fdl1-sign.bin".to_string(),
            fdl2: "fdl2-sign.bin".to_string(),
            fdl1_addr: DEFAULT_FDL1_ADDR,
            fdl2_addr: DEFAULT_FDL2_ADDR,
            fdl1_sha256: None,
            fdl2_sha256: None,
            exec_addr: None,
            custom_exec: None,
        },
        instructions: vec![
            "Выключите телефон полностью.".to_string(),
            "Попробуйте зажать Vol+ и Vol− и подключить USB — устройство должно появиться как VID 1782.".to_string(),
            "Если BROM не появляется, может потребоваться тестпоинт на плате (уточните для вашей ревизии).".to_string(),
        ],
        notes: vec![
            "Используйте подписанные FDL: fdl1-sign.bin и fdl2-sign.bin.".to_string(),
            "Адреса 0x65000800 / 0x9efffe00 проверены на UMS9230; сверяйте с версией загрузчика.".to_string(),
            "После прошивки может потребоваться сброс данных (wipe).".to_string(),
        ],
        backup_partitions: vec![
            "persist".to_string(),
            "misc".to_string(),
            "miscdata".to_string(),
            "proinfo".to_string(),
            "nvdata".to_string(),
            "l_fixnv1".to_string(),
            "l_fixnv2".to_string(),
            "l_runtimenv1".to_string(),
            "l_runtimenv2".to_string(),
        ],
        flash_partitions: vec![
            "boot".to_string(),
            "vendor_boot".to_string(),
            "recovery".to_string(),
            "vbmeta".to_string(),
        ],
        source_url: Some("https://github.com/Hinderchik/SpredRust-repository".to_string()),
    };

    let realme = DeviceTemplate {
        id: "realme-note-50".to_string(),
        name: "Realme Note 50 (RMX3834)".to_string(),
        brand: "Realme".to_string(),
        soc: "T612".to_string(),
        hwcode: None,
        brom: BromStatus::Guaranteed,
        fdl: FdlInfo {
            fdl1: "fdl1-sign.bin".to_string(),
            fdl2: "fdl2-sign.bin".to_string(),
            fdl1_addr: DEFAULT_FDL1_ADDR,
            fdl2_addr: DEFAULT_FDL2_ADDR,
            fdl1_sha256: None,
            fdl2_sha256: None,
            exec_addr: None,
            custom_exec: None,
        },
        instructions: vec![
            "Полностью выключите телефон.".to_string(),
            "Зажмите Vol+ и Vol− и подключите USB-кабель к ПК — устройство появится как Unisoc (VID 1782).".to_string(),
            "Используются подписанные FDL fdl1-sign.bin и fdl2-sign.bin (без обхода подписи и exec_addr).".to_string(),
            "Перед прошивкой сделайте бэкап NVRAM, затем выбирайте образы разделов и прошивайте.".to_string(),
        ],
        notes: vec![
            "FDL (fdl1-sign.bin, fdl2-sign.bin) ищутся в ~/.local/share/spredrust/fdl/, ~/fdl/ и домашнем каталоге.".to_string(),
            "Адреса FDL 0x65000800 / 0x9efffe00 проверены на Realme Note 50 (RMX3834, UMS9230/T612).".to_string(),
            "Прошивка vendor_boot/boot проверена на RMX3834; перед прошивкой обязательно сохраните nvitem, prodnv и l_*nv разделы.".to_string(),
        ],
        backup_partitions: vec![
            "miscdata".to_string(),
            "misc".to_string(),
            "persist".to_string(),
            "calinv".to_string(),
            "ocdt_a".to_string(),
            "ocdt_b".to_string(),
            "l_fixnv1_a".to_string(),
            "l_fixnv2_a".to_string(),
            "l_fixnv1_b".to_string(),
            "l_fixnv2_b".to_string(),
            "l_runtimenv1".to_string(),
            "l_runtimenv2".to_string(),
            "l_modem_a".to_string(),
            "l_modem_b".to_string(),
            "l_deltanv_a".to_string(),
            "l_deltanv_b".to_string(),
        ],
        flash_partitions: vec![
            "boot_a".to_string(),
            "boot_b".to_string(),
            "vendor_boot_a".to_string(),
            "vendor_boot_b".to_string(),
            "init_boot_a".to_string(),
            "init_boot_b".to_string(),
            "dtbo_a".to_string(),
            "dtbo_b".to_string(),
            "vbmeta_a".to_string(),
            "vbmeta_b".to_string(),
        ],
        source_url: Some("https://github.com/Hinderchik/SpredRust-repository".to_string()),
    };

    let nokia = DeviceTemplate {
        id: "nokia-g21".to_string(),
        name: "Nokia G21 (TA-1418)".to_string(),
        brand: "Nokia".to_string(),
        soc: "T612".to_string(),
        hwcode: None,
        brom: BromStatus::ExploitNeeded,
        fdl: FdlInfo {
            fdl1: "fdl1-dl.bin".to_string(),
            fdl2: "fdl2-dl.bin".to_string(),
            fdl1_addr: DEFAULT_FDL1_ADDR,
            fdl2_addr: DEFAULT_FDL2_ADDR,
            fdl1_sha256: None,
            fdl2_sha256: None,
            exec_addr: Some(DEFAULT_EXEC_ADDR),
            custom_exec: Some("custom_exec_no_verify_65015f08.bin".to_string()),
        },
        instructions: vec![
            "Выключите телефон полностью.".to_string(),
            "Зажмите Vol+ и Vol− и подключите USB-кабель.".to_string(),
            "Для T612 нужен обход проверки подписи BROM через exec_addr 0x65015f08 и файл custom_exec_no_verify_65015f08.bin.".to_string(),
        ],
        notes: vec![
            "Адреса FDL и exec_addr уточняйте по версии загрузчика конкретного ПО.".to_string(),
            "Перед прошивкой сохраните nvitem и prodnv.".to_string(),
        ],
        backup_partitions: common_unisoc_backup,
        flash_partitions: vec![
            "boot".to_string(),
            "vendor_boot".to_string(),
            "recovery".to_string(),
            "vbmeta".to_string(),
        ],
        source_url: Some("https://github.com/Hinderchik/SpredRust-repository".to_string()),
    };

    [tecno, samsung, realme, nokia]
        .into_iter()
        .filter_map(DeviceTemplate::normalized)
        .collect()
}

// ---------------------------------------------------------------------------
// Сериализация адресов в hex-строки и обратно
// ---------------------------------------------------------------------------

fn parse_u64_text(value: &str) -> Option<u64> {
    let s = value.trim();
    if s.is_empty() {
        return None;
    }
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else {
        s.parse::<u64>().ok()
    }
}

fn ser_hex_u64<S: Serializer>(value: &u64, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(&format!("0x{value:08x}"))
}

fn ser_opt_hex_u64<S: Serializer>(value: &Option<u64>, serializer: S) -> Result<S::Ok, S::Error> {
    match value {
        Some(addr) => serializer.serialize_str(&format!("0x{addr:08x}")),
        None => serializer.serialize_none(),
    }
}

fn de_hex_u64<'de, D>(deserializer: D) -> Result<u64, D::Error>
where
    D: Deserializer<'de>,
{
    struct HexVisitor;

    impl de::Visitor<'_> for HexVisitor {
        type Value = u64;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("число или hex-строка вида \"0x65000800\"")
        }

        fn visit_u64<E: de::Error>(self, value: u64) -> Result<Self::Value, E> {
            Ok(value)
        }

        fn visit_i64<E: de::Error>(self, value: i64) -> Result<Self::Value, E> {
            u64::try_from(value).map_err(|_| E::custom("отрицательный адрес"))
        }

        fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
            parse_u64_text(value).ok_or_else(|| E::custom(format!("некорректный адрес: {value:?}")))
        }
    }

    deserializer.deserialize_any(HexVisitor)
}

fn de_opt_hex_u64<'de, D>(deserializer: D) -> Result<Option<u64>, D::Error>
where
    D: Deserializer<'de>,
{
    struct OptHexVisitor;

    impl<'de> de::Visitor<'de> for OptHexVisitor {
        type Value = Option<u64>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("null, число или hex-строка вида \"0x65015f08\"")
        }

        fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_some<D2>(self, deserializer: D2) -> Result<Self::Value, D2::Error>
        where
            D2: Deserializer<'de>,
        {
            de_hex_u64(deserializer).map(Some)
        }

        fn visit_u64<E: de::Error>(self, value: u64) -> Result<Self::Value, E> {
            Ok(Some(value))
        }

        fn visit_i64<E: de::Error>(self, value: i64) -> Result<Self::Value, E> {
            u64::try_from(value)
                .map(Some)
                .map_err(|_| E::custom("отрицательный адрес"))
        }

        fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
            if value.trim().is_empty() {
                Ok(None)
            } else {
                parse_u64_text(value)
                    .map(Some)
                    .ok_or_else(|| E::custom(format!("некорректный адрес: {value:?}")))
            }
        }
    }

    deserializer.deserialize_any(OptHexVisitor)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_hex_and_numeric_addresses() {
        let json = r#"{
            "id": "demo-phone",
            "name": "Demo Phone",
            "soc": "T606",
            "brom": "exploit_needed",
            "fdl": {
                "fdl1": "fdl1-dl.bin",
                "fdl2": "fdl2-dl.bin",
                "fdl1_addr": "0x65000800",
                "fdl2_addr": 2667576832,
                "exec_addr": "0x65015f08"
            }
        }"#;
        let template: DeviceTemplate = serde_json::from_str(json).expect("шаблон должен парситься");
        let template = template.normalized().expect("шаблон валиден");
        assert_eq!(template.id, "demo-phone");
        assert_eq!(template.brom, BromStatus::ExploitNeeded);
        assert_eq!(template.fdl.fdl1_addr, DEFAULT_FDL1_ADDR);
        assert_eq!(template.fdl.fdl2_addr, DEFAULT_FDL2_ADDR);
        assert_eq!(template.fdl.exec_addr, Some(DEFAULT_EXEC_ADDR));
        assert_eq!(
            template.fdl.exec_file_name().as_deref(),
            Some("custom_exec_no_verify_65015f08.bin")
        );
    }

    #[test]
    fn parses_brom_aliases() {
        for (text, expected) in [
            ("guaranteed", BromStatus::Guaranteed),
            ("by_buttons", BromStatus::Guaranteed),
            ("exploit_needed", BromStatus::ExploitNeeded),
            ("exploit", BromStatus::ExploitNeeded),
            ("test_point", BromStatus::TestPoint),
            ("testpoint", BromStatus::TestPoint),
        ] {
            let parsed: BromStatus = serde_json::from_value(serde_json::Value::String(text.into()))
                .unwrap_or_else(|e| panic!("не разобрано {text}: {e}"));
            assert_eq!(parsed, expected);
        }
    }

    #[test]
    fn serializes_addresses_as_hex_strings() {
        let template = fallback_templates().into_iter().next().expect("fallback не пуст");
        let value = serde_json::to_value(&template).expect("сериализация");
        assert_eq!(value["fdl"]["fdl1_addr"], "0x65000800");
        assert_eq!(value["fdl"]["fdl2_addr"], "0x9efffe00");
        let roundtrip: DeviceTemplate =
            serde_json::from_value(value).expect("обратный разбор");
        assert_eq!(roundtrip.fdl.fdl1_addr, template.fdl.fdl1_addr);
        assert_eq!(roundtrip.fdl.exec_addr, template.fdl.exec_addr);
    }

    #[test]
    fn realme_note_50_uses_signed_fdl_without_exploit() {
        let templates = fallback_templates();
        let realme = templates
            .iter()
            .find(|t| t.id == "realme-note-50")
            .expect("шаблон realme-note-50");
        assert_eq!(realme.brom, BromStatus::Guaranteed);
        assert_eq!(realme.fdl.fdl1, "fdl1-sign.bin");
        assert_eq!(realme.fdl.fdl2, "fdl2-sign.bin");
        assert!(realme.fdl.exec_addr.is_none());
        assert!(realme.fdl.custom_exec.is_none());
        assert!(realme.backup_partition_names().contains(&"prodnv".to_string()));
        assert!(realme.flash_partitions.iter().any(|p| p == "vendor_boot_a"));
    }

    #[test]
    fn fallback_is_valid_and_contains_critical_partitions() {
        let templates = fallback_templates();
        assert_eq!(templates.len(), 4);
        for template in &templates {
            let parts = template.backup_partition_names();
            assert_eq!(&parts[0], "nvitem");
            assert_eq!(&parts[1], "prodnv");
            assert!(template.fdl.fdl1_addr >= DEFAULT_FDL1_ADDR);
        }
    }

    #[test]
    fn sanitize_id_strips_unsafe_chars() {
        assert_eq!(sanitize_id("Tecno BG6 / ../x"), "tecno-bg6-x");
        assert_eq!(sanitize_id(".."), "");
        assert_eq!(sanitize_id("My_Model-1"), "my_model-1");
    }
}
