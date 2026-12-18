use directories::ProjectDirs;
use std::path::PathBuf;

pub mod downloads;
pub mod pac_parser;
pub mod spd_runner;
pub mod templates_sync;
pub mod udev;

/// Каталог данных приложения. По умолчанию `~/.local/share/spredrust`.
/// Может быть переопределён переменной `SPREDRUST_DATA_DIR` (удобно для
/// тестов и переносимых сборок).
pub fn data_dir() -> PathBuf {
    if let Some(dir) = env_non_empty("SPREDRUST_DATA_DIR") {
        return PathBuf::from(dir);
    }
    if let Some(dirs) = ProjectDirs::from("", "", "spredrust") {
        return dirs.data_dir().to_path_buf();
    }
    if let Some(home) = env_non_empty("HOME") {
        return PathBuf::from(home).join(".local/share/spredrust");
    }
    PathBuf::from(".spredrust")
}

pub fn templates_dir() -> PathBuf {
    data_dir().join("templates")
}

pub fn backups_dir() -> PathBuf {
    data_dir().join("backups")
}

pub fn extracted_dir() -> PathBuf {
    data_dir().join("extracted")
}

pub fn fdl_dir() -> PathBuf {
    data_dir().join("fdl")
}

pub fn bin_dir() -> PathBuf {
    data_dir().join("bin")
}

pub fn env_non_empty(name: &str) -> Option<String> {
    std::env::var(name).ok().and_then(|value| {
        let trimmed = value.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        }
    })
}

/// Строка с путём в виде, пригодном для показа пользователю.
pub fn display_path(path: &std::path::Path) -> String {
    path.to_string_lossy().into_owned()
}
