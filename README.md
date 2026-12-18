# SpredRust — Unisoc Flasher

[![Build](https://github.com/Hinderchik/SpredRust/actions/workflows/build.yml/badge.svg)](https://github.com/Hinderchik/SpredRust/actions/workflows/build.yml)

GUI-утилита для Linux (Rust + `eframe`/`egui` + `tokio`), которая помогает
делать резервные копии NVRAM и прошивать смартфоны на чипах **Unisoc /
Spreadtrum** (T606, T612 и другие) через BROM-режим и внешний загрузчик
[`spd_dump`](https://github.com/TomKing062/spd_dump).

Проект состоит из двух репозиториев:

- **Приложение:** <https://github.com/Hinderchik/SpredRust>
- **База шаблонов устройств (JSON):** <https://github.com/Hinderchik/SpredRust-repository>

> ⚠️ **Внимание.** Прошивка телефона — рискованная операция. Неверно выбранный
> раздел, битый образ или несовместимый FDL могут превратить устройство в
> «кирпич». Всегда делайте бэкап `nvitem`/`prodnv` перед прошивкой и
> используйте только образы от своей модели и версии ПО.

---

## Возможности

- **Тёмный тактический интерфейс на русском** в духе инженерной утилиты:
  список моделей, карточка устройства, рабочая область, живой терминал и
  прогресс-бар.
- **База шаблонов из GitHub.** При запуске и по кнопке «Обновить базу» приложение
  загружает `index.json` и JSON-профили моделей из
  `Hinderchik/SpredRust-repository` и кэширует их в
  `~/.local/share/spredrust/templates/`. Если сети нет или репозиторий пуст —
  используется кэш, а затем встроенные шаблоны (Tecno BG6, Samsung Galaxy A03,
  Nokia G21).
- **Индикатор способа входа в BROM** для каждой модели:
  - «Гарантирован по кнопкам» — устройство само входит в BROM;
  - «Нужен эксплойт» — требуется `exec_addr` (CVE-2022-38694) и файл
    `custom_exec_no_verify_<addr>.bin`;
  - «Тестпоинт» — может потребоваться замыкание тестпоинта на плате.
- **Бэкап NVRAM** через `spd_dump ... r <раздел> ... reset` с защитой
  критических разделов: `nvitem` и `prodnv` всегда включены и отмечены как
  обязательные. Дополнительные разделы берутся из шаблона и добавляются
  пользователем вручную.
- **Прошивка из `.pac`** (разбор заголовка/таблицы Unisoc PAC, проверка CRC-16/ARC,
  извлечение выбранных образов) **или из отдельных `.img`** с ручным выбором
  `fdl1`/`fdl2`.
- **Живой терминал**: вывод `stdout`/`stderr` `spd_dump` построчно, прогресс
  чтения/записи, безопасная остановка процесса («Стоп»).
- **Окружение**: поиск `spd_dump` рядом с бинарником, в
  `~/.local/share/spredrust/bin/`, в `$PATH` и в известных локальных папках;
  проверка доступа к USB-устройствам Unisoc (VID `1782`) и установка
  udev-правила `/etc/udev/rules.d/99-spredrust-unisoc.rules` через `pkexec`.

## Требования

- Linux (X11 или Wayland) с открытым OpenGL (рендерер `glow`).
- Rust stable **1.85+** (edition 2024).
- Внешний бинарник **`spd_dump`** (собранный с libusb). Смотрите:
  - <https://github.com/TomKing062/spd_dump>
  - <https://github.com/ilyakurdyukov/spreadtrum_flash>
- Для установки udev-правила — `pkexec` (polkit) и `udevadm`.
- Для диалогов выбора файлов используется `rfd` (XDG portal / GTK).

> SpredRust **не скачивает и не содержит** FDL-образы, прошивки или бинарник
> `spd_dump`. Пользователь предоставляет их сам.

## Сборка и запуск

```bash
git clone https://github.com/Hinderchik/SpredRust.git
cd SpredRust
cargo build --release
./target/release/spredrust
```

Для отладки:

```bash
cargo run
cargo test
```

## Куда положить `spd_dump` и FDL

`spd_dump` ищется в таком порядке:

1. `$SPREDRUST_SPD_DUMP` (если задан и указывает на файл);
2. каталог рядом с исполняемым файлом `spredrust`;
3. `~/.local/share/spredrust/bin/spd_dump`;
4. текущий каталог;
5. известные локальные пути: `~/spd_tk/spd_dump`,
   `~/tecno_bg6_unlock_pack/spd_dump`, `~/spd_rar_out/spd_dump/spd_dump`;
6. `$PATH`.

FDL-файлы (`fdl1`, `fdl2`, `custom_exec_no_verify_<addr>.bin`) ищутся по
имени из шаблона в каталогах:

1. `~/.local/share/spredrust/templates/fdl/` и подпапка `<id-модели>`;
2. `~/.local/share/spredrust/fdl/` и подпапка `<id-модели>`;
3. каталог бинарника `spredrust` и его подпапки `fdl/`, `fdl/<id>`;
4. `~/`, `~/fdl/`, `~/<id>/`, а также локальные каталоги
   `~/tecno_bg6_unlock_pack/` и `~/spd_rar_out/spd_dump/`;
5. текущий каталог.

Также в карточке модели можно вручную выбрать `fdl1`, `fdl2` и файл обхода
подписи кнопками «Выбрать FDL1…» / «Выбрать FDL2…» / «Выбрать exploit…».

## Установка udev-правила

Чтобы работать с телефоном без `sudo`, нажмите в шапке
«Установить udev-правило». Приложение через `pkexec` создаст
`/etc/udev/rules.d/99-spredrust-unisoc.rules`:

```udev
# SpredRust: Unisoc/Spreadtrum (VID 1782) — BROM/FDL/diagnostic
SUBSYSTEM=="usb", ATTR{idVendor}=="1782", TAG+="uaccess", MODE="0666"
```

После установки правила переподключите телефон.

## Порядок работы

1. Подключите интернет (по желанию) и нажмите «Обновить базу» — загрузится база
   моделей из репозитория.
2. Выберите модель в левом списке. Проверьте инструкцию по входу в BROM и
   статус FDL (адреса `0x65000800` / `0x9efffe00`, при необходимости
   `exec_addr 0x65015f08`).
3. Выключите телефон и переведите его в BROM (обычно: зажать Vol+ и Vol− и
   подключить USB).
4. **Сделайте бэкап NVRAM.** Файлы разделов сохраняются в
   `~/.local/share/spredrust/backups/backup-<id-модели>-<unix-время>/` (или в
   выбранную папку). Критические разделы `nvitem` и `prodnv` включены всегда.
5. Для прошивки выберите режим «Образ .pac» или «Отдельные .img», отметьте
   нужные записи, проверьте имена целевых разделов и нажмите «Прошить выбранное».
   Образы из PAC предварительно извлекаются в
   `~/.local/share/spredrust/extracted/<id-модели>/`.

Команды, которые формирует приложение (пример):

```text
spd_dump --wait 300 --verbose 1 \
  fdl fdl1-dl.bin 0x65000800 \
  fdl fdl2-dl.bin 0x9efffe00 \
  exec path /home/user/.local/share/spredrust/backups/tecno-bg6/20261218-120000 \
  r nvitem r prodnv r persist reset
```

Для модели с эксплойтом добавляется `exec_addr 0x65015f08` перед `fdl`, а
`spd_dump` запускается из каталога, где лежит
`custom_exec_no_verify_65015f08.bin`.

## Формат репозитория шаблонов

Репозиторий <https://github.com/Hinderchik/SpredRust-repository>:

```text
index.json
models/<id>.json
```

`index.json`:

```json
{
  "version": 1,
  "updated": "2026-12-18",
  "models": [
    {
      "id": "tecno-bg6",
      "name": "Tecno BG6 (Spark 8C)",
      "file": "models/tecno-bg6.json"
    }
  ]
}
```

Профиль модели `models/tecno-bg6.json`:

```json
{
  "id": "tecno-bg6",
  "name": "Tecno BG6 (Spark 8C)",
  "brand": "Tecno",
  "soc": "T606",
  "hwcode": "0x1208",
  "brom": "exploit_needed",
  "fdl": {
    "fdl1": "fdl1-dl.bin",
    "fdl2": "fdl2-dl.bin",
    "fdl1_addr": "0x65000800",
    "fdl2_addr": "0x9efffe00",
    "exec_addr": "0x65015f08",
    "custom_exec": "custom_exec_no_verify_65015f08.bin"
  },
  "instructions": [
    "Выключите телефон, зажмите Vol+ и Vol− и подключите USB."
  ],
  "notes": [
    "Адреса FDL проверяйте по версии загрузчика."
  ],
  "backup_partitions": [
    "persist", "misc", "l_fixnv1", "l_runtimenv1"
  ],
  "flash_partitions": ["boot", "vendor_boot"]
}
```

- `brom`: `guaranteed` (по кнопкам), `exploit_needed` (нужен эксплойт) или
  `test_point` (тестпоинт).
- Адреса можно указывать hex-строками (`"0x65000800"`) или числами.
- `file` в `index.json` необязателен — по умолчанию берётся
  `models/<id>.json`.
- Кэш приложения:
  `~/.local/share/spredrust/templates/index.json`,
  `~/.local/share/spredrust/templates/models/*.json` и
  `~/.local/share/spredrust/templates/cache.json`.

Переменные окружения для отладки:

- `SPREDRUST_REPO_URL` — заменить базовый URL
  `https://raw.githubusercontent.com/Hinderchik/SpredRust-repository/main`;
- `SPREDRUST_DATA_DIR` — заменить каталог данных (`~/.local/share/spredrust`);
- `SPREDRUST_SPD_DUMP` — явный путь к `spd_dump`.

## Структура проекта

```text
src/
  main.rs                     запуск Tokio runtime и окна eframe
  models/
    mod.rs
    template.rs               DeviceTemplate, FdlInfo, BromStatus, fallback-шаблоны
  backend/
    mod.rs                    пути данных, XDG-каталоги
    templates_sync.rs         загрузка index.json и профилей, кэш, fallback
    spd_runner.rs             поиск spd_dump/FDL, запуск и остановка, прогресс
    udev.rs                   проверка USB VID 1782, udev-правило через pkexec
    pac_parser.rs             парсер Unisoc .pac (заголовок, таблица, CRC, извлечение)
  ui/
    mod.rs
    app.rs                    egui-интерфейс: список моделей, карточка, PAC/IMG, терминал
```

## Проверка

```bash
cargo check
cargo test
cargo clippy --all-targets
```

## Лицензия

MIT — см. [LICENSE](LICENSE).

## Ссылки

- Приложение: <https://github.com/Hinderchik/SpredRust>
- Репозиторий шаблонов: <https://github.com/Hinderchik/SpredRust-repository>
- `spd_dump` (TomKing062): <https://github.com/TomKing062/spd_dump>
- `spreadtrum_flash` (ilyakurdyukov): <https://github.com/ilyakurdyukov/spreadtrum_flash>
