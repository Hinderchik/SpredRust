use anyhow::{Context, Result, bail};
use std::fs::{self, OpenOptions};
use std::io::ErrorKind;
use std::path::Path;

/// USB VID контроллеров Unisoc/Spreadtrum в режиме BROM/FDL.
pub const UNISOC_VID: &str = "1782";
/// Каталог системных udev-правил.
pub const RULES_DIR: &str = "/etc/udev/rules.d";
/// Полный путь к устанавливаемому udev-правилу.
pub const RULES_PATH: &str = "/etc/udev/rules.d/99-spredrust-unisoc.rules";

/// Содержимое udev-правила: даёт пользователю сессии доступ к USB-устройствам
/// Unisoc (VID 1782) без запуска утилиты от root.
pub fn rules_content() -> String {
    format!(
        "# SpredRust: доступ к устройствам Unisoc/Spreadtrum (BROM/FDL) для обычного пользователя\n\
         SUBSYSTEM==\"usb\", ATTR{{idVendor}}==\"{UNISOC_VID}\", TAG+=\"uaccess\", MODE=\"0666\"\n"
    )
}

/// Shell-скрипт для установки правила через `pkexec sh -c <script>`.
pub fn rules_script() -> String {
    let content = rules_content();
    format!(
        "set -e\n\
         umask 022\n\
         mkdir -p {RULES_DIR}\n\
         cat > {RULES_PATH} <<'SPREDRUST_EOF'\n\
         {content}SPREDRUST_EOF\n\
         chmod 0644 {RULES_PATH}\n\
         if command -v udevadm >/dev/null 2>&1; then\n\
             udevadm control --reload-rules || true\n\
             udevadm trigger --subsystem-match=usb --attr-match=idVendor={UNISOC_VID} || true\n\
         fi\n"
    )
}

/// Устанавливает udev-правило. Если процесс уже запущен от root — пишет файл
/// напрямую, иначе поднимает права через `pkexec`. Возвращает описание итога
/// для журнала.
pub fn install_rules() -> Result<String> {
    match write_rules_direct() {
        Ok(()) => {
            reload_udev();
            return Ok(format!("Правило установлено: {RULES_PATH}"));
        }
        Err(err) if err.kind() == ErrorKind::PermissionDenied => {}
        Err(err) => return Err(err).context("запись udev-правила"),
    }

    let script = rules_script();
    let output = std::process::Command::new("pkexec")
        .arg("sh")
        .arg("-c")
        .arg(&script)
        .output();

    let output = match output {
        Ok(output) => output,
        Err(err) if err.kind() == ErrorKind::NotFound => {
            bail!(
                "pkexec не найден. Установите правило вручную:\n\
                 sudo sh -c 'cat > {RULES_PATH} <<\"EOF\"\n{}EOF'",
                rules_content()
            );
        }
        Err(err) => return Err(err).context("запуск pkexec"),
    };

    if output.status.success() {
        return Ok(format!("Правило установлено: {RULES_PATH}"));
    }

    let stderr = String::from_utf8_lossy(&output.stderr);
    let stderr = stderr.trim();
    match output.status.code() {
        Some(126) => bail!("Установка udev-правила отменена: запрос прав не подтверждён."),
        Some(127) => bail!(
            "Не удалось получить права администратора. Установите правило вручную:\n\
             sudo sh -c 'cat > {RULES_PATH} <<\"EOF\"\n{}EOF'",
            rules_content()
        ),
        code => {
            let detail = if stderr.is_empty() {
                String::new()
            } else {
                format!(": {stderr}")
            };
            match code {
                Some(code) => bail!("Установка udev-правила завершилась с кодом {code}{detail}"),
                None => bail!("Установка udev-правила прервана сигналом{detail}"),
            }
        }
    }
}

fn write_rules_direct() -> std::io::Result<()> {
    fs::create_dir_all(RULES_DIR)?;
    fs::write(RULES_PATH, rules_content())
}

fn reload_udev() {
    for args in [
        vec!["control", "--reload-rules"],
        vec![
            "trigger",
            "--subsystem-match=usb",
            "--attr-match=idVendor=1782",
        ],
    ] {
        let _ = std::process::Command::new("udevadm").args(args).status();
    }
}

/// Найденное в sysfs USB-устройство Unisoc.
#[derive(Debug, Clone)]
pub struct UsbDevice {
    pub bus: u32,
    pub dev: u32,
    pub node: String,
    pub name: String,
    /// Удалось ли открыть устройство на чтение и запись.
    pub accessible: bool,
    pub error: Option<String>,
}

/// Итог проверки доступа к USB-устройствам Unisoc.
#[derive(Debug, Clone, Default)]
pub struct UsbAccessReport {
    pub devices: Vec<UsbDevice>,
    pub rules_installed: bool,
    pub summary: String,
}

/// Проверяет наличие устройств Unisoc в `/sys/bus/usb/devices` и доступ к их
/// узлам `/dev/bus/usb/BBB/DDD`.
pub fn check_usb_access() -> UsbAccessReport {
    let rules_installed = Path::new(RULES_PATH).exists();
    let mut devices = Vec::new();
    let mut sys_entries: Vec<_> = match fs::read_dir("/sys/bus/usb/devices") {
        Ok(iter) => iter.filter_map(|entry| entry.ok()).collect(),
        Err(_) => Vec::new(),
    };
    sys_entries.sort_by_key(|entry| entry.file_name());

    for entry in sys_entries {
        let path = entry.path();
        let vendor = match fs::read_to_string(path.join("idVendor")) {
            Ok(value) => value.trim().to_ascii_lowercase(),
            Err(_) => continue,
        };
        if vendor != UNISOC_VID {
            continue;
        }
        let bus = fs::read_to_string(path.join("busnum"))
            .ok()
            .and_then(|v| v.trim().parse::<u32>().ok());
        let dev = fs::read_to_string(path.join("devnum"))
            .ok()
            .and_then(|v| v.trim().parse::<u32>().ok());
        let (bus, dev) = match (bus, dev) {
            (Some(bus), Some(dev)) => (bus, dev),
            _ => continue,
        };
        let node = format!("/dev/bus/usb/{bus:03}/{dev:03}");
        let product = fs::read_to_string(path.join("product"))
            .map(|v| v.trim().to_string())
            .ok()
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| {
                let pid = fs::read_to_string(path.join("idProduct"))
                    .map(|v| v.trim().to_string())
                    .unwrap_or_else(|_| "????".to_string());
                format!("Unisoc (1782:{pid})")
            });

        let (accessible, error) = match OpenOptions::new().read(true).write(true).open(&node) {
            Ok(_) => (true, None),
            Err(err) => {
                let kind = err.kind();
                let text = err.to_string();
                // Устройство может быть занято запущенным spd_dump — это не
                // проблема прав доступа.
                if kind == ErrorKind::WouldBlock || kind == ErrorKind::ResourceBusy {
                    (true, None)
                } else {
                    (false, Some(text))
                }
            }
        };

        devices.push(UsbDevice {
            bus,
            dev,
            node,
            name: product,
            accessible,
            error,
        });
    }

    let summary = if devices.is_empty() {
        "Устройства Unisoc (VID 1782) не обнаружены. Переведите телефон в BROM и подключите USB.".to_string()
    } else if devices.iter().all(|d| d.accessible) {
        format!(
            "Найдено устройств Unisoc: {}. Доступ есть.",
            devices.len()
        )
    } else {
        format!(
            "Найдено устройств Unisoc: {}. Нет доступа к узлу — установите udev-правило.",
            devices.len()
        )
    };

    UsbAccessReport {
        devices,
        rules_installed,
        summary,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rules_contain_vendor_and_uaccess() {
        let content = rules_content();
        assert!(content.contains("ATTR{idVendor}==\"1782\""));
        assert!(content.contains("TAG+=\"uaccess\""));
        assert!(content.contains("SUBSYSTEM==\"usb\""));
    }

    #[test]
    fn script_writes_rule_and_reloads() {
        let script = rules_script();
        assert!(script.contains(RULES_PATH));
        assert!(script.contains("udevadm control --reload-rules"));
        assert!(script.contains("udevadm trigger"));
        assert!(script.contains("SPREDRUST_EOF"));
    }

    #[test]
    fn check_does_not_panic() {
        let report = check_usb_access();
        assert!(!report.summary.is_empty());
    }
}
