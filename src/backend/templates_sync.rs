use crate::backend;
use crate::models::template::{
    CachedTemplates, DeviceTemplate, TemplateIndex, TemplateRef, fallback_templates, sanitize_id,
};
use anyhow::{Context, Result, anyhow, bail};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Базовый URL базы шаблонов (raw-файлы ветки main).
pub const DEFAULT_REPOSITORY_BASE: &str =
    "https://raw.githubusercontent.com/Hinderchik/SpredRust-repository/main";

/// Публичная страница репозитория шаблонов.
pub const REPOSITORY_PAGE: &str = "https://github.com/Hinderchik/SpredRust-repository";

pub fn repo_base_url() -> String {
    backend::env_non_empty("SPREDRUST_REPO_URL")
        .map(|url| url.trim_end_matches('/').to_string())
        .unwrap_or_else(|| DEFAULT_REPOSITORY_BASE.to_string())
}

/// Откуда взята текущая база шаблонов.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TemplateSource {
    Remote,
    Cache,
    Builtin,
}

impl TemplateSource {
    pub fn label(self) -> &'static str {
        match self {
            Self::Remote => "репозиторий GitHub",
            Self::Cache => "локальный кэш",
            Self::Builtin => "встроенные шаблоны",
        }
    }
}

/// Итог загрузки базы шаблонов (никогда не завершается ошибкой).
#[derive(Debug, Clone)]
pub struct LoadOutcome {
    pub templates: Vec<DeviceTemplate>,
    pub source: TemplateSource,
    pub messages: Vec<String>,
}

/// Результат успешной синхронизации с репозиторием.
#[derive(Debug, Clone)]
pub struct RemoteSync {
    pub templates: Vec<DeviceTemplate>,
    pub warnings: Vec<String>,
}

pub fn build_http_client() -> reqwest::Client {
    let user_agent = format!("spredrust/{}", env!("CARGO_PKG_VERSION"));
    reqwest::Client::builder()
        .user_agent(user_agent)
        .connect_timeout(Duration::from_secs(8))
        .timeout(Duration::from_secs(25))
        .build()
        .unwrap_or_else(|_| reqwest::Client::new())
}

fn cache_dir() -> PathBuf {
    backend::templates_dir()
}

/// Загружает базу из репозитория, при неудаче — из кэша, при неудаче — встроенные
/// шаблоны. Возвращает понятные сообщения для журнала.
pub async fn refresh_templates(client: &reqwest::Client, base_url: &str) -> LoadOutcome {
    refresh_templates_in(client, base_url, &cache_dir()).await
}

async fn refresh_templates_in(
    client: &reqwest::Client,
    base_url: &str,
    cache_root: &Path,
) -> LoadOutcome {
    let mut messages = Vec::new();

    match sync_repository(client, base_url).await {
        Ok(remote) => {
            messages.extend(remote.warnings.iter().cloned());
            if !remote.templates.is_empty() {
                match save_cache_to(cache_root, &remote.templates, base_url) {
                    Ok(()) => {}
                    Err(err) => messages.push(format!(
                        "Не удалось сохранить кэш шаблонов: {err:#}"
                    )),
                }
                messages.push(format!(
                    "База шаблонов обновлена из репозитория: {} моделей.",
                    remote.templates.len()
                ));
                return LoadOutcome {
                    templates: remote.templates,
                    source: TemplateSource::Remote,
                    messages,
                };
            }
            messages.push("Репозиторий шаблонов пуст — используется локальная копия.".to_string());
        }
        Err(err) => {
            messages.push(format!(
                "Не удалось обновить базу из репозитория: {err:#}"
            ));
        }
    }

    if let Some(cached) = load_cache_from(cache_root) {
        messages.push(format!(
            "Загружен локальный кэш шаблонов: {} моделей.",
            cached.len()
        ));
        return LoadOutcome {
            templates: cached,
            source: TemplateSource::Cache,
            messages,
        };
    }

    let builtin = fallback_templates();
    messages.push(format!(
        "Используются встроенные шаблоны: {} моделей.",
        builtin.len()
    ));
    LoadOutcome {
        templates: builtin,
        source: TemplateSource::Builtin,
        messages,
    }
}

/// Скачивает и разбирает `index.json` и все профили моделей.
pub async fn sync_repository(
    client: &reqwest::Client,
    base_url: &str,
) -> Result<RemoteSync> {
    let base = base_url.trim_end_matches('/');
    if base.is_empty() {
        bail!("не задан URL репозитория шаблонов");
    }

    let index_url = format!("{base}/index.json");
    let index_text = fetch_text(client, &index_url).await?;
    let index = parse_index(&index_text).with_context(|| format!("разбор {index_url}"))?;
    if index.models.is_empty() {
        bail!("в index.json нет ни одной модели");
    }
    if index.models.len() > 512 {
        bail!("слишком много моделей в index.json: {}", index.models.len());
    }

    let mut templates: Vec<DeviceTemplate> = Vec::new();
    let mut seen_ids: HashSet<String> = HashSet::new();
    let mut warnings = Vec::new();

    for model in &index.models {
        let profile_file = model.profile_file();
        match fetch_profile(client, base, &profile_file).await {
            Ok(template) => {
                if seen_ids.insert(template.id.clone()) {
                    templates.push(template);
                }
            }
            Err(err) => {
                warnings.push(format!(
                    "Пропущена модель «{}»: {err:#}",
                    model.display_name()
                ));
            }
        }
    }

    if templates.is_empty() {
        bail!(
            "не удалось загрузить ни один профиль моделей ({})",
            warnings.join("; ")
        );
    }

    Ok(RemoteSync {
        templates,
        warnings,
    })
}

async fn fetch_text(client: &reqwest::Client, url: &str) -> Result<String> {
    let response = client
        .get(url)
        .send()
        .await
        .with_context(|| format!("сетевой запрос {url}"))?;
    let status = response.status();
    if status == reqwest::StatusCode::NOT_FOUND {
        bail!("файл не найден (404): {url}");
    }
    if !status.is_success() {
        bail!("сервер вернул {status} для {url}");
    }
    response
        .text()
        .await
        .with_context(|| format!("чтение ответа {url}"))
}

async fn fetch_profile(
    client: &reqwest::Client,
    base: &str,
    profile_file: &str,
) -> Result<DeviceTemplate> {
    let file = profile_file.trim();
    if file.is_empty()
        || file.contains("..")
        || file.contains('\\')
        || file.contains(':')
        || file.starts_with('/')
    {
        bail!("недопустимый путь профиля: {profile_file:?}");
    }
    let url = format!("{base}/{file}");
    let text = fetch_text(client, &url).await?;
    let template: DeviceTemplate =
        serde_json::from_str(&text).with_context(|| format!("разбор профиля {url}"))?;
    template
        .normalized()
        .ok_or_else(|| anyhow!("профиль {url} не содержит обязательных полей"))
}

/// Разбирает `index.json`: объект `TemplateIndex`, массив `TemplateRef` или
/// массив строк с id моделей.
pub fn parse_index(text: &str) -> Result<TemplateIndex> {
    if let Ok(index) = serde_json::from_str::<TemplateIndex>(text) {
        return Ok(index);
    }
    if let Ok(models) = serde_json::from_str::<Vec<TemplateRef>>(text) {
        return Ok(TemplateIndex {
            version: 1,
            updated: None,
            models,
        });
    }
    let value: serde_json::Value =
        serde_json::from_str(text).context("index.json не является корректным JSON")?;
    if let Some(array) = value.get("models").and_then(|v| v.as_array()) {
        let mut models = Vec::new();
        for item in array {
            if let Some(id) = item.as_str() {
                let id = sanitize_id(id);
                if !id.is_empty() {
                    models.push(TemplateRef {
                        name: id.clone(),
                        id,
                        file: None,
                    });
                }
            } else if item.is_object() {
                let model: TemplateRef = serde_json::from_value(item.clone())
                    .context("элемент models в index.json имеет неверный формат")?;
                models.push(model);
            } else {
                bail!("элемент models в index.json должен быть строкой или объектом");
            }
        }
        return Ok(TemplateIndex {
            version: value
                .get("version")
                .and_then(|v| v.as_u64())
                .unwrap_or(0) as u32,
            updated: value
                .get("updated")
                .and_then(|v| v.as_str())
                .map(str::to_string),
            models,
        });
    }
    bail!("index.json не содержит поля models")
}

fn unix_timestamp() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn write_json<T: serde::Serialize>(path: &Path, value: &T) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("создание каталога {}", parent.display()))?;
    }
    let mut data = serde_json::to_vec_pretty(value).context("сериализация JSON")?;
    data.push(b'\n');
    std::fs::write(path, data).with_context(|| format!("запись {}", path.display()))
}

/// Сохраняет базу шаблонов в кэш: `index.json`, `models/<id>.json`, `cache.json`.
pub fn save_cache_to(cache_root: &Path, templates: &[DeviceTemplate], repo_base: &str) -> Result<()> {
    std::fs::create_dir_all(cache_root)
        .with_context(|| format!("создание каталога {}", cache_root.display()))?;
    let models_dir = cache_root.join("models");
    std::fs::create_dir_all(&models_dir)
        .with_context(|| format!("создание каталога {}", models_dir.display()))?;

    let mut refs = Vec::new();
    for template in templates {
        let file_id = if template.id.is_empty() {
            sanitize_id(&template.name)
        } else {
            template.id.clone()
        };
        if file_id.is_empty() {
            continue;
        }
        let relative = format!("models/{file_id}.json");
        write_json(&models_dir.join(format!("{file_id}.json")), template)?;
        refs.push(TemplateRef {
            id: file_id,
            name: template.name.clone(),
            file: Some(relative),
        });
    }

    let index = TemplateIndex {
        version: 1,
        updated: Some(unix_timestamp().to_string()),
        models: refs,
    };
    write_json(&cache_root.join("index.json"), &index)?;

    let snapshot = CachedTemplates {
        fetched_at: Some(unix_timestamp().to_string()),
        repo_base: Some(repo_base.to_string()),
        templates: templates.to_vec(),
    };
    write_json(&cache_root.join("cache.json"), &snapshot)?;
    Ok(())
}

/// Читает кэш шаблонов. Сначала пробует `cache.json`, затем `index.json` +
/// `models/*.json`. Любые ошибки чтения приводят к `None`.
pub fn load_cache_from(cache_root: &Path) -> Option<Vec<DeviceTemplate>> {
    let cache_path = cache_root.join("cache.json");
    if let Ok(text) = std::fs::read_to_string(&cache_path)
        && let Ok(cached) = serde_json::from_str::<CachedTemplates>(&text)
    {
        let templates: Vec<DeviceTemplate> = cached
            .templates
            .into_iter()
            .filter_map(DeviceTemplate::normalized)
            .collect();
        if !templates.is_empty() {
            return Some(templates);
        }
    }

    let index_text = std::fs::read_to_string(cache_root.join("index.json")).ok()?;
    let index = parse_index(&index_text).ok()?;
    let mut templates = Vec::new();
    for model in &index.models {
        let profile_file = model.profile_file();
        if profile_file.contains("..")
            || profile_file.contains('\\')
            || profile_file.contains(':')
            || profile_file.starts_with('/')
        {
            continue;
        }
        let path = cache_root.join(&profile_file);
        let Ok(text) = std::fs::read_to_string(&path) else {
            continue;
        };
        let Ok(template) = serde_json::from_str::<DeviceTemplate>(&text) else {
            continue;
        };
        if let Some(template) = template.normalized() {
            templates.push(template);
        }
    }
    if templates.is_empty() {
        None
    } else {
        Some(templates)
    }
}

/// Публичная обёртка: читает кэш из каталога данных приложения.
pub fn load_cached_templates() -> Option<Vec<DeviceTemplate>> {
    load_cache_from(&cache_dir())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::template::BromStatus;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "spredrust-test-{name}-{}",
            unix_timestamp()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("временный каталог");
        dir
    }

    #[test]
    fn parse_index_accepts_object_and_array() {
        let object = r#"{"version": 1, "models": [{"id": "a", "name": "A"}]}"#;
        let index = parse_index(object).expect("объект");
        assert_eq!(index.models.len(), 1);
        assert_eq!(index.models[0].profile_file(), "models/a.json");

        let array = r#"[{"id": "b", "name": "B", "file": "custom/b.json"}]"#;
        let index = parse_index(array).expect("массив");
        assert_eq!(index.models[0].profile_file(), "custom/b.json");

        let strings = r#"{"models": ["tecno-bg6", "samsung-a03"]}"#;
        let index = parse_index(strings).expect("строки");
        assert_eq!(index.models.len(), 2);
        assert_eq!(index.models[0].id, "tecno-bg6");

        assert!(parse_index("not json").is_err());
        assert!(parse_index("{\"models\": 5}").is_err());
    }

    #[test]
    fn cache_roundtrip_keeps_templates() {
        let dir = temp_dir("cache");
        let templates = fallback_templates();
        save_cache_to(&dir, &templates, DEFAULT_REPOSITORY_BASE).expect("сохранение кэша");
        let loaded = load_cache_from(&dir).expect("загрузка кэша");
        assert_eq!(loaded.len(), templates.len());
        assert_eq!(loaded[0].id, templates[0].id);
        assert!(dir.join("index.json").is_file());
        assert!(dir.join("cache.json").is_file());
        assert!(dir.join("models").join("tecno-bg6.json").is_file());

        // Без cache.json кэш должен собираться из index.json + models/*.json.
        std::fs::remove_file(dir.join("cache.json")).expect("удаление cache.json");
        let loaded = load_cache_from(&dir).expect("загрузка из index.json");
        assert_eq!(loaded.len(), templates.len());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn refresh_falls_back_to_builtin_without_network_and_cache() {
        let client = build_http_client();
        let dir = temp_dir("fallback");
        let outcome = refresh_templates_in(&client, "http://127.0.0.1:9/nope", &dir).await;
        assert_eq!(outcome.source, TemplateSource::Builtin);
        assert_eq!(outcome.templates.len(), fallback_templates().len());
        assert!(outcome.templates.iter().any(|t| t.brom == BromStatus::ExploitNeeded));
        assert!(outcome.messages.iter().any(|m| m.contains("встроенные")));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn refresh_uses_cache_when_network_fails() {
        let client = build_http_client();
        let dir = temp_dir("cache-fallback");
        let templates = fallback_templates();
        save_cache_to(&dir, &templates[..1], DEFAULT_REPOSITORY_BASE).expect("кэш");
        let outcome = refresh_templates_in(&client, "http://127.0.0.1:9/nope", &dir).await;
        assert_eq!(outcome.source, TemplateSource::Cache);
        assert_eq!(outcome.templates.len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
