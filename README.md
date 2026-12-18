# SpredRust: прошивка смартфонов Unisoc

[![Build](https://github.com/Hinderchik/SpredRust/actions/workflows/build.yml/badge.svg)](https://github.com/Hinderchik/SpredRust/actions/workflows/build.yml)

SpredRust это графическая утилита для Linux, написанная на Rust (eframe/egui и
tokio). Она помогает делать резервные копии NVRAM и прошивать смартфоны на
чипах Unisoc/Spreadtrum (T606, T612 и другие). Работа идёт через BROM-режим и
внешний загрузчик [`spd_dump`](https://github.com/TomKing062/spd_dump). Если
`spd_dump` или FDL-файлов нет на диске, приложение скачает их из второго
репозитория со шаблонами.

![Интерфейс SpredRust](docs/screenshot.jpg)

Проект живёт в двух репозиториях:

- Приложение: <https://github.com/Hinderchik/SpredRust>
- База шаблонов устройств в JSON: <https://github.com/Hinderchik/SpredRust-repository>

> **Осторожно!** Прошивка телефона это рискованное дело. Неверный раздел, битый
> образ или неподходящий FDL легко превращают аппарат в «кирпич». Всегда
> сохраняйте бэкап `nvitem` и `prodnv` перед прошивкой и берите образы только от
> своей модели и своей версии ПО.

## Что умеет

- **Понятный интерфейс на русском.** Тёмная тема в духе инженерной утилиты:
  список моделей слева, карточка устройства, рабочая область, живой терминал и
  полоса прогресса.
- **База шаблонов из GitHub.** При старте и по кнопке «Обновить базу»
  приложение скачивает `index.json` и профили моделей из
  `Hinderchik/SpredRust-repository`, а потом хранит их в
  `~/.local/share/spredrust/templates/`. Если интернета нет или репозиторий
  пуст, берётся локальный кэш, а если нет и его, встроенные шаблоны (Tecno BG6,
  Samsung Galaxy A03, Realme Note 50 и Nokia G21).
- **Автозагрузка `spd_dump` и FDL.** Если `spd_dump` или FDL-файлы для модели
  не найдены локально, приложение качает их напрямую из
  `Hinderchik/SpredRust-repository` (ветка `main`, raw-ссылки), проверяет
  SHA-256 по `downloads.json` и кладёт в `~/.local/share/spredrust/bin/` и
  `~/.local/share/spredrust/fdl/`. То же можно сделать кнопкой «Скачать
  spd_dump и FDL» в карточке модели. Перед прошивкой недостающие файлы
  докачиваются автоматически, а перед бэкапом приложение попросит нажать
  кнопку ещё раз после загрузки.
- **Подсказка по входу в BROM** для каждой модели:
  - «BROM по кнопкам»: телефон штатно входит в BROM комбинацией кнопок;
  - «нужен эксплойт»: нужен `exec_addr` (CVE-2022-38694) и файл
    `custom_exec_no_verify_<addr>.bin`;
  - «тестпоинт»: возможно, придётся замкнуть тестпоинт на плате.
- **Бэкап NVRAM** командой `spd_dump ... r <раздел> ... reset`. Разделы
  `nvitem` и `prodnv` считаются критическими: они всегда включены в список и
  отмечены как обязательные. Остальные разделы приходят из шаблона, их можно
  добавить или убрать вручную.
- **Прошивка из `.pac` или из отдельных `.img`.** Для `.pac` разбираются
  заголовок и таблица Unisoc, проверяются CRC-16/ARC, нужные образы
  извлекаются на диск. Для отдельных `.img` можно вручную указать `fdl1`,
  `fdl2` и файл обхода подписи.
- **Живой терминал.** Вывод `stdout`/`stderr` от `spd_dump` идёт построчно,
  виден прогресс чтения и записи, процесс можно аккуратно остановить кнопкой
  «Стоп».
- **Подготовка окружения.** Приложение ищет `spd_dump` рядом с собой, в
  `~/.local/share/spredrust/bin/`, в `$PATH` и в известных домашних папках, а
  отсутствующие файлы скачивает из репозитория шаблонов. Ещё оно проверяет
  доступ к USB-устройствам Unisoc (VID `1782`) и умеет поставить udev-правило
  `/etc/udev/rules.d/99-spredrust-unisoc.rules` через `pkexec`.

## Что понадобится

- Linux с X11 или Wayland и рабочим OpenGL (используется рендерер `glow`).
- Rust stable 1.85 или новее (edition 2024).
- `spd_dump` с libusb. Если его нет, приложение скачает готовую сборку для
  Linux x86_64 из `Hinderchik/SpredRust-repository`. Исходники:
  - <https://github.com/TomKing062/spd_dump>
  - <https://github.com/ilyakurdyukov/spreadtrum_flash>
- `pkexec` (polkit) и `udevadm`, если хотите ставить udev-правило прямо из
  приложения.
- Для диалогов выбора файлов используется `rfd` (XDG portal или GTK).

SpredRust скачивает `spd_dump` и FDL-образы только из
`Hinderchik/SpredRust-repository`, если их нет на диске. Прошивки (`.pac` и
`.img`), резервные копии и выбранные вручную файлы приложение не загружает из
сети.

## Сборка и запуск

```bash
git clone https://github.com/Hinderchik/SpredRust.git
cd SpredRust
cargo build --release
./target/release/spredrust
```

Для разработки хватит `cargo run` и `cargo test`.

Сборка идёт автоматически на GitHub Actions при каждом пуше и пулл-реквесте:
запускаются clippy, тесты, релизная сборка, а готовый архив
`spredrust-linux-x86_64.tar.gz` складывается в артефакты запуска. Если
поставить тег вида `v0.1.0`, тот же архив приложится к GitHub Release.

## Куда положить `spd_dump` и FDL

Если `spd_dump` или нужные шаблону FDL-файлы не найдены, приложение само
скачает их из `Hinderchik/SpredRust-repository` в
`~/.local/share/spredrust/bin/spd_dump` (с правами на запуск) и
`~/.local/share/spredrust/fdl/`. Ссылки на raw-файлы строятся от ветки `main`
второго репозитория, а не репозитория приложения. Пути и SHA-256 берутся из
`downloads.json`; если манифеста нет, используются
`bin/linux-x86_64/spd_dump` и `fdl/<имя файла>`. Скачивание запускается при
старте и обновлении базы, при выборе модели, кнопкой «Скачать spd_dump и FDL»,
а также автоматически перед прошивкой.

`spd_dump` ищется в таком порядке:

1. `$SPREDRUST_SPD_DUMP`, если переменная задана и указывает на файл;
2. каталог рядом с исполняемым файлом `spredrust`;
3. `~/.local/share/spredrust/bin/spd_dump`;
4. текущий каталог;
5. известные домашние папки: `~/spd_tk/spd_dump`,
   `~/tecno_bg6_unlock_pack/spd_dump`, `~/spd_rar_out/spd_dump/spd_dump`;
6. `$PATH`.

FDL-файлы (`fdl1`, `fdl2`, `custom_exec_no_verify_<addr>.bin`) ищутся по имени
из шаблона в таких местах:

1. `~/.local/share/spredrust/templates/fdl/` и подпапка с id модели;
2. `~/.local/share/spredrust/fdl/` и подпапка с id модели;
3. каталог бинарника `spredrust`, а также `fdl/` и `fdl/<id>` внутри него;
4. `~/`, `~/fdl/`, `~/<id>/`, плюс локальные папки `~/tecno_bg6_unlock_pack/`
   и `~/spd_rar_out/spd_dump/`;
5. текущий каталог.

Если файл лежит где-то ещё, его можно выбрать вручную в карточке модели
кнопками «Выбрать FDL1…», «Выбрать FDL2…» и «Выбрать exploit…».

## Установка udev-правила

Чтобы работать с телефоном без `sudo`, нажмите в шапке «Установить
udev-правило». Приложение попросит права через `pkexec` и создаст файл
`/etc/udev/rules.d/99-spredrust-unisoc.rules`:

```udev
# SpredRust: Unisoc/Spreadtrum (VID 1782), режимы BROM/FDL/diagnostic
SUBSYSTEM=="usb", ATTR{idVendor}=="1782", TAG+="uaccess", MODE="0666"
```

После этого переподключите телефон к USB.

## Как пользоваться

1. Если есть интернет, нажмите «Обновить базу», чтобы подтянуть свежие
   шаблоны моделей. Недостающие `spd_dump` и FDL приложение скачает из
   `Hinderchik/SpredRust-repository` само.
2. Выберите модель в списке слева. Посмотрите инструкцию по входу в BROM и
   параметры FDL (обычно адреса `0x65000800` и `0x9efffe00`, а для моделей с
   эксплойтом ещё `exec_addr 0x65015f08`). Если файлов нет, нажмите «Скачать
   spd_dump и FDL» и дождитесь записи в журнале.
3. Выключите телефон и переведите его в BROM. Чаще всего нужно зажать Vol+ и
   Vol− и подключить USB-кабель.
4. Сделайте бэкап NVRAM. Файлы разделов сохранятся в папку
   `~/.local/share/spredrust/backups/backup-<id-модели>-<unix-время>/` или туда,
   что вы выберете сами. Разделы `nvitem` и `prodnv` всегда включены.
5. Для прошивки выберите режим «Образ .pac» или «Отдельные .img», отметьте
   нужные записи, проверьте целевые разделы и нажмите «Прошить выбранное».
   Образы из `.pac` сначала извлекаются в
   `~/.local/share/spredrust/extracted/<id-модели>/`.

Пример команды, которую собирает приложение для бэкапа:

```text
spd_dump --wait 300 --verbose 1 \
  fdl fdl1-dl.bin 0x65000800 \
  fdl fdl2-dl.bin 0x9efffe00 \
  exec path /home/user/.local/share/spredrust/backups/tecno-bg6/20261218-120000 \
  r nvitem r prodnv r persist reset
```

Если модели нужен обход проверки подписи, перед `fdl` добавляется
`exec_addr 0x65015f08`, а сам `spd_dump` запускается из папки, где лежит
`custom_exec_no_verify_65015f08.bin`.

## Как устроен репозиторий шаблонов

Репозиторий <https://github.com/Hinderchik/SpredRust-repository> устроен просто:

```text
index.json
models/<id>.json
downloads.json
bin/linux-x86_64/spd_dump
fdl/<имя файла>.bin
```

Пример `index.json`:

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

Пример профиля `models/tecno-bg6.json`:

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

Несколько деталей по полям:

- `brom` бывает `guaranteed` (вход по кнопкам), `exploit_needed` (нужен
  эксплойт) или `test_point` (тестпоинт).
- Адреса можно писать hex-строкой (`"0x65000800"`) или обычным числом.
- Поле `file` в `index.json` необязательное. Если его не указать, профиль
  берётся из `models/<id>.json`.
- `downloads.json` описывает `spd_dump` (`spd_dump.linux-x86_64`) и FDL
  (`fdl.<имя>`) с полями `path` и `sha256`. Если манифеста нет, приложение
  использует прямые пути `bin/linux-x86_64/spd_dump` и `fdl/<имя>` без
  проверки хеша.
- Кэш приложения лежит в `~/.local/share/spredrust/templates/index.json`,
  `~/.local/share/spredrust/templates/models/*.json` и
  `~/.local/share/spredrust/templates/cache.json`.

## Переменные окружения

Пригодятся, если хочется отладить загрузку или запуск:

- `SPREDRUST_REPO_URL` заменяет базовый URL
  `https://raw.githubusercontent.com/Hinderchik/SpredRust-repository/main` для
  шаблонов, `downloads.json`, `spd_dump` и FDL;
- `SPREDRUST_DATA_DIR` заменяет каталог данных (`~/.local/share/spredrust`);
- `SPREDRUST_SPD_DUMP` задаёт явный путь к `spd_dump`.

## Структура проекта

```text
src/
  main.rs                     запуск Tokio runtime и окна eframe
  models/
    mod.rs
    template.rs               DeviceTemplate, FdlInfo, BromStatus, встроенные шаблоны
  backend/
    mod.rs                    пути данных, XDG-каталоги
    templates_sync.rs         загрузка index.json и профилей, кэш, fallback
    downloads.rs              автозагрузка spd_dump и FDL из репозитория шаблонов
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

MIT, подробности в файле [LICENSE](LICENSE).

## Ссылки

- Приложение: <https://github.com/Hinderchik/SpredRust>
- Репозиторий шаблонов: <https://github.com/Hinderchik/SpredRust-repository>
- `spd_dump` (TomKing062): <https://github.com/TomKing062/spd_dump>
- `spreadtrum_flash` (ilyakurdyukov): <https://github.com/ilyakurdyukov/spreadtrum_flash>
