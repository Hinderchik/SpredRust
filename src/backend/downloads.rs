//! Автоматическая загрузка `spd_dump` и FDL из репозитория
//! `SpredRust-repository` по raw-ссылкам ветки main.
//!
//! В репозитории лежит манифест `downloads.json` с относительными путями и
//! SHA-256 файлов. Если манифеста нет, используются прямые пути
//! `bin/linux-x86_64/spd_dump` и `fdl/<имя файла>`.

use crate::backend;
use crate::backend::spd_runner::{self, FdlOverrides, SPD_DUMP_NAME};
use crate::models::template::DeviceTemplate;
use anyhow::{Context, Result, anyhow, bail};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

/// Манифест ресурсов в репозитории.
pub const ASSETS_MANIFEST: &str = "downloads.json";
/// Путь к Linux-сборке `spd_dump` в репозитории (если манифест недоступен).
pub const SPD_DUMP_REMOTE_PATH: &str = "bin/linux-x86_64/spd_dump";
/// Каталог FDL в репозитории (если манифест недоступен).
pub const FDL_REMOTE_DIR: &str = "fdl";
/// Ключ сборки `spd_dump` в манифесте.
pub const SPD_DUMP_KEY: &str = "linux-x86_64";
/// Максимальный размер скачиваемого файла.
const MAX_ASSET_SIZE: usize = 64 * 1024 * 1024;

/// Описание одного файла в `downloads.json`.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct ManifestFile {
    pub path: String,
    #[serde(default)]
    pub sha256: Option<String>,
}

/// Манифест `downloads.json` из репозитория шаблонов.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct DownloadsManifest {
    #[serde(default)]
    pub version: u32,
    #[serde(default)]
    pub spd_dump: HashMap<String, ManifestFile>,
    #[serde(default)]
    pub fdl: HashMap<String, ManifestFile>,
}

impl DownloadsManifest {
    pub fn parse(text: &str) -> Result<Self> {
        serde_json::from_str(text).context("downloads.json не является корректным JSON")
    }

    /// Файл `spd_dump` для Linux x86_64 либо прямой путь по умолчанию.
    pub fn spd_dump_asset(&self) -> ManifestFile {
        self.spd_dump
            .get(SPD_DUMP_KEY)
            .cloned()
            .unwrap_or_else(|| ManifestFile {
                path: SPD_DUMP_REMOTE_PATH.to_string(),
                sha256: None,
            })
    }

    /// FDL-файл по имени либо прямой путь `fdl/<имя>`.
    pub fn fdl_asset(&self, name: &str) -> ManifestFile {
        self.fdl
            .get(name)
            .cloned()
            .unwrap_or_else(|| ManifestFile {
                path: format!("{FDL_REMOTE_DIR}/{name}"),
                sha256: None,
            })
    }
}

/// Итог попытки скачать недостающие ресурсы. Ошибки не прерывают приложение,
/// а показываются в журнале и позволяют работать с локальными файлами.
#[derive(Debug, Clone, Default)]
pub struct AssetSyncOutcome {
    pub messages: Vec<String>,
    pub errors: Vec<String>,
}

impl AssetSyncOutcome {
    pub fn is_ok(&self) -> bool {
        self.errors.is_empty()
    }
}

/// Имена FDL/exploit, которые нужны шаблону.
pub fn required_fdl_names(template: &DeviceTemplate) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    let mut push = |name: &str| {
        let trimmed = name.trim();
        if !trimmed.is_empty() && !names.iter().any(|existing| existing == trimmed) {
            names.push(trimmed.to_string());
        }
    };
    push(&template.fdl.fdl1);
    push(&template.fdl.fdl2);
    if template.fdl.exec_addr.is_some() {
        if let Some(exec) = template.fdl.exec_file_name() {
            push(&exec);
        }
    }
    names
}

/// Какие файлы шаблона отсутствуют локально и ещё не переопределены вручную.
pub fn missing_fdl_for_template(
    template: &DeviceTemplate,
    overrides: &FdlOverrides,
) -> Vec<String> {
    let mut missing: Vec<String> = Vec::new();
    let mut check = |name: &str, override_path: Option<&Path>| {
        let trimmed = name.trim();
        if trimmed.is_empty() || override_path.is_some() {
            return;
        }
        if spd_runner::find_fdl(&template.id, trimmed).is_none() {
            missing.push(trimmed.to_string());
        }
    };
    check(&template.fdl.fdl1, overrides.fdl1.as_deref());
    check(&template.fdl.fdl2, overrides.fdl2.as_deref());
    if template.fdl.exec_addr.is_some() {
        if let Some(exec) = template.fdl.exec_file_name() {
            check(&exec, overrides.exec.as_deref());
        }
    }
    missing
}

fn validate_remote_path(path: &str) -> Result<()> {
    let trimmed = path.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('/')
        || trimmed.contains('\\')
        || trimmed.contains(':')
        || trimmed.contains('?')
        || trimmed.contains('#')
    {
        bail!("недопустимый путь ресурса в репозитории: «{path}»");
    }
    for segment in trimmed.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            bail!("недопустимый путь ресурса в репозитории: «{path}»");
        }
    }
    Ok(())
}

fn validate_fdl_name(name: &str) -> Result<String> {
    let trimmed = name.trim();
    if trimmed.is_empty()
        || trimmed == "."
        || trimmed == ".."
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains(':')
    {
        bail!("недопустимое имя FDL-файла: «{name}»");
    }
    Ok(trimmed.to_string())
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

fn normalize_sha(value: &str) -> String {
    value
        .trim()
        .trim_start_matches("0x")
        .trim_start_matches("0X")
        .to_ascii_lowercase()
}

fn write_atomic(dest: &Path, bytes: &[u8], executable: bool) -> Result<()> {
    let parent = dest
        .parent()
        .ok_or_else(|| anyhow!("не удалось определить каталог для {}", dest.display()))?;
    std::fs::create_dir_all(parent)
        .with_context(|| format!("создание каталога {}", parent.display()))?;
    let file_name = dest
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("asset");
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    let temp = parent.join(format!(".{file_name}.{}.{nonce}.tmp", std::process::id()));
    std::fs::write(&temp, bytes).with_context(|| format!("запись {}", temp.display()))?;

    #[cfg(unix)]
    if executable {
        use std::os::unix::fs::PermissionsExt;
        if let Err(err) = std::fs::set_permissions(&temp, std::fs::Permissions::from_mode(0o755)) {
            let _ = std::fs::remove_file(&temp);
            return Err(err).with_context(|| format!("chmod {}", temp.display()));
        }
    }
    #[cfg(not(unix))]
    let _ = executable;

    if let Err(err) = std::fs::rename(&temp, dest) {
        let _ = std::fs::remove_file(&temp);
        return Err(err).with_context(|| {
            format!(
                "переименование {} в {}",
                temp.display(),
                dest.display()
            )
        });
    }
    Ok(())
}

async fn load_manifest(client: &reqwest::Client, base_url: &str) -> Result<DownloadsManifest> {
    let base = base_url.trim_end_matches('/');
    if base.is_empty() {
        bail!("не задан URL репозитория ресурсов");
    }
    let url = format!("{base}/{ASSETS_MANIFEST}");
    let response = client
        .get(&url)
        .send()
        .await
        .with_context(|| format!("сетевой запрос {url}"))?;
    let status = response.status();
    if status == reqwest::StatusCode::NOT_FOUND {
        return Ok(DownloadsManifest::default());
    }
    if !status.is_success() {
        bail!("сервер вернул {status} для {url}");
    }
    let text = response
        .text()
        .await
        .with_context(|| format!("чтение ответа {url}"))?;
    let manifest = DownloadsManifest::parse(&text).with_context(|| format!("разбор {url}"))?;
    if manifest.version > 1 {
        bail!(
            "неподдерживаемая версия манифеста ресурсов: {} (ожидается 1)",
            manifest.version
        );
    }
    Ok(manifest)
}

async fn download_asset(
    client: &reqwest::Client,
    base_url: &str,
    remote: &ManifestFile,
    dest: &Path,
    executable: bool,
) -> Result<()> {
    validate_remote_path(&remote.path)?;
    let base = base_url.trim_end_matches('/');
    if base.is_empty() {
        bail!("не задан URL репозитория ресурсов");
    }
    let url = format!("{base}/{}", remote.path.trim());
    let response = client
        .get(&url)
        .send()
        .await
        .with_context(|| format!("сетевой запрос {url}"))?;
    let status = response.status();
    if status == reqwest::StatusCode::NOT_FOUND {
        bail!("файл не найден в репозитории (404): {url}");
    }
    if !status.is_success() {
        bail!("сервер вернул {status} для {url}");
    }
    let bytes = response
        .bytes()
        .await
        .with_context(|| format!("чтение ответа {url}"))?;
    if bytes.len() > MAX_ASSET_SIZE {
        bail!("файл {url} слишком большой ({} байт)", bytes.len());
    }
    if let Some(expected) = remote
        .sha256
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        let expected = normalize_sha(expected);
        let actual = sha256_hex(&bytes);
        if actual != expected {
            bail!("SHA-256 не совпадает для {url}: ожидалось {expected}, получено {actual}");
        }
    }
    write_atomic(dest, &bytes, executable)?;
    Ok(())
}

async fn download_missing(
    client: &reqwest::Client,
    base_url: &str,
    need_spd_dump: bool,
    fdl_names: &[String],
) -> AssetSyncOutcome {
    let mut outcome = AssetSyncOutcome::default();
    if !need_spd_dump && fdl_names.is_empty() {
        return outcome;
    }
    let manifest = match load_manifest(client, base_url).await {
        Ok(manifest) => manifest,
        Err(err) => {
            outcome.errors.push(format!("{err:#}"));
            return outcome;
        }
    };

    if need_spd_dump {
        let dest = backend::bin_dir().join(SPD_DUMP_NAME);
        let asset = manifest.spd_dump_asset();
        match download_asset(client, base_url, &asset, &dest, true).await {
            Ok(()) => outcome.messages.push(format!(
                "Скачан spd_dump из репозитория: {}",
                backend::display_path(&dest)
            )),
            Err(err) => outcome.errors.push(format!("spd_dump: {err:#}")),
        }
    }

    for name in fdl_names {
        let safe_name = match validate_fdl_name(name) {
            Ok(name) => name,
            Err(err) => {
                outcome.errors.push(format!("{err:#}"));
                continue;
            }
        };
        let dest = backend::fdl_dir().join(&safe_name);
        let asset = manifest.fdl_asset(&safe_name);
        match download_asset(client, base_url, &asset, &dest, false).await {
            Ok(()) => outcome.messages.push(format!(
                "Скачан FDL из репозитория: {}",
                backend::display_path(&dest)
            )),
            Err(err) => outcome.errors.push(format!("FDL {safe_name}: {err:#}")),
        }
    }
    outcome
}

/// Скачивает недостающие `spd_dump` и FDL для одного шаблона и проверяет,
/// что после загрузки всё находится.
pub async fn ensure_assets_for_template(
    client: &reqwest::Client,
    base_url: &str,
    template: &DeviceTemplate,
    overrides: &FdlOverrides,
) -> AssetSyncOutcome {
    let need_spd_dump = spd_runner::find_spd_dump().is_err();
    let missing = missing_fdl_for_template(template, overrides);
    let mut outcome = download_missing(client, base_url, need_spd_dump, &missing).await;

    if outcome.errors.is_empty() {
        if let Err(err) = spd_runner::find_spd_dump() {
            outcome.errors.push(format!("spd_dump не найден: {err:#}"));
        }
    }
    if outcome.errors.is_empty() {
        if let Err(err) = spd_runner::resolve_fdl(template, overrides) {
            outcome.errors.push(format!("FDL не готовы: {err:#}"));
        }
    }
    outcome
}

/// Скачивает недостающие `spd_dump` и FDL, нужные всем шаблонам базы.
pub async fn ensure_assets_for_templates(
    client: &reqwest::Client,
    base_url: &str,
    templates: &[DeviceTemplate],
) -> AssetSyncOutcome {
    let need_spd_dump = spd_runner::find_spd_dump().is_err();
    let mut missing: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for template in templates {
        for name in required_fdl_names(template) {
            if spd_runner::find_fdl(&template.id, &name).is_none() && seen.insert(name.clone()) {
                missing.push(name);
            }
        }
    }
    download_missing(client, base_url, need_spd_dump, &missing).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn temp_dir(name: &str) -> PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "spredrust-downloads-{name}-{}-{nonce}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("временный каталог");
        dir
    }

    async fn serve_once(
        status_line: &'static str,
        body: &'static [u8],
    ) -> (String, tokio::task::JoinHandle<()>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let handle = tokio::spawn(async move {
            if let Ok((mut socket, _)) = listener.accept().await {
                let mut buf = [0u8; 2048];
                let _ = socket.read(&mut buf).await;
                let header = format!(
                    "HTTP/1.1 {status_line}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = socket.write_all(header.as_bytes()).await;
                let _ = socket.write_all(body).await;
            }
        });
        (format!("http://{addr}"), handle)
    }

    #[test]
    fn manifest_parses_and_has_direct_fallbacks() {
        let manifest = DownloadsManifest::parse(
            r#"{
              "version": 1,
              "spd_dump": {
                "linux-x86_64": {"path": "bin/linux-x86_64/spd_dump", "sha256": "AB"}
              },
              "fdl": {
                "fdl1-dl.bin": {"path": "fdl/fdl1-dl.bin", "sha256": "cd"}
              }
            }"#,
        )
        .expect("manifest");
        assert_eq!(manifest.version, 1);
        assert_eq!(
            manifest.spd_dump_asset().path,
            "bin/linux-x86_64/spd_dump"
        );
        assert_eq!(
            manifest.fdl_asset("fdl1-dl.bin").sha256.as_deref(),
            Some("cd")
        );
        assert_eq!(manifest.fdl_asset("other.bin").path, "fdl/other.bin");

        let fallback = DownloadsManifest::parse("{}").expect("пустой манифест");
        assert_eq!(fallback.spd_dump_asset().path, SPD_DUMP_REMOTE_PATH);
        assert!(DownloadsManifest::parse("не json").is_err());
    }

    #[test]
    fn rejects_unsafe_remote_paths_and_fdl_names() {
        for bad in [
            "",
            "/etc/passwd",
            "../x",
            "a/../b",
            "fdl//x",
            "a\\b",
            "c:foo",
            "fdl/x?y",
        ] {
            assert!(validate_remote_path(bad).is_err(), "{bad:?}");
        }
        assert!(validate_remote_path("fdl/fdl1-dl.bin").is_ok());

        for bad in ["", ".", "..", "../fdl1.bin", "a/b", "a\\b", "c:x"] {
            assert!(validate_fdl_name(bad).is_err(), "{bad:?}");
        }
        assert_eq!(
            validate_fdl_name("fdl1-dl.bin").expect("имя"),
            "fdl1-dl.bin"
        );
    }

    #[test]
    fn required_fdl_names_include_exec_file() {
        let templates = crate::models::template::fallback_templates();
        let tecno = templates
            .iter()
            .find(|template| template.id == "tecno-bg6")
            .expect("tecno-bg6");
        let names = required_fdl_names(tecno);
        assert!(names.contains(&"fdl1-dl.bin".to_string()));
        assert!(names.contains(&"fdl2-dl.bin".to_string()));
        assert!(names.contains(&"custom_exec_no_verify_65015f08.bin".to_string()));
    }

    #[tokio::test]
    async fn downloads_asset_checks_sha256_and_sets_mode() {
        let dir = temp_dir("asset");
        let bytes = b"#!/bin/sh\necho ok\n";
        let sha = sha256_hex(bytes);
        let (base, handle) = serve_once("200 OK", bytes).await;
        let client = reqwest::Client::builder().no_proxy().build().expect("client");
        let remote = ManifestFile {
            path: "bin/linux-x86_64/spd_dump".to_string(),
            sha256: Some(sha),
        };
        let dest = dir.join("spd_dump");
        download_asset(&client, &base, &remote, &dest, true)
            .await
            .expect("download");
        assert_eq!(std::fs::read(&dest).expect("read"), bytes);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&dest)
                .expect("meta")
                .permissions()
                .mode();
            assert_eq!(mode & 0o111, 0o111);
        }
        handle.await.expect("server");

        let (base, handle) = serve_once("200 OK", b"corrupted").await;
        let remote = ManifestFile {
            path: "fdl/fdl1-dl.bin".to_string(),
            sha256: Some("00".repeat(32)),
        };
        let bad_dest = dir.join("fdl1-dl.bin");
        let err = download_asset(&client, &base, &remote, &bad_dest, false)
            .await
            .expect_err("SHA-256 должен не совпасть")
            .to_string();
        assert!(err.contains("SHA-256"), "{err}");
        assert!(!bad_dest.exists());
        handle.await.expect("server");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn missing_remote_file_reports_404() {
        let dir = temp_dir("404");
        let (base, handle) = serve_once("404 Not Found", b"").await;
        let client = reqwest::Client::builder().no_proxy().build().expect("client");
        let remote = ManifestFile {
            path: "fdl/missing.bin".to_string(),
            sha256: None,
        };
        let err = download_asset(&client, &base, &remote, &dir.join("missing.bin"), false)
            .await
            .expect_err("404")
            .to_string();
        assert!(err.contains("404"), "{err}");
        handle.await.expect("server");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
