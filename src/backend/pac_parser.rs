//! Разбор и извлечение образов прошивки Unisoc/Spreadtrum в формате `.pac`.
//!
//! Структура файла (little-endian), совместимая с открытым `unpac`:
//!
//! ```text
//! header, 2124 байта
//!   0x000  u16[24]   pac_version  UTF-16LE
//!   0x030  u32       pac_size     полный размер файла
//!   0x034  u16[256]  fw_name      UTF-16LE
//!   0x234  u16[256]  fw_version   UTF-16LE
//!   0x434  u32       file_count
//!   0x438  u32       dir_offset   всегда 2124
//!   0x844  u32       magic        0xFFFAFFFA
//!   0x848  u16       head_crc     CRC-16/ARC над header[0:0x848]
//!   0x84A  u16       data_crc     CRC-16/ARC над file[2124:pac_size]
//!
//! таблица файлов: file_count записей по 2580 байт с dir_offset
//!   0x000  u32       struct_size  2580
//!   0x004  u16[256]  id           идентификатор (FDL, BOOT1, ...)
//!   0x204  u16[256]  name         имя файла внутри пакета
//!   0x5FC  u32       size_hi
//!   0x600  u32       offset_hi
//!   0x604  u32       size
//!   0x608  u32       type         0 операция, 1 файл, 2 XML, 0x101 FDL
//!   0x60C  u32       flash_use
//!   0x610  u32       offset        смещение данных от начала файла
//!   0x614  u32       omit_flag
//!   0x618  u32       addr_num
//!   0x61C  u32[5]    addr
//! ```

use anyhow::{Context, Result, bail};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

pub const PAC_MAGIC: u32 = 0xFFFA_FFFA;
pub const PAC_HEADER_SIZE: usize = 2124;
pub const PAC_ENTRY_SIZE: usize = 2580;
pub const PAC_MAX_FILES: usize = 1 << 10;
/// Тип записи «FDL» (загрузчик).
pub const PAC_TYPE_FDL: u32 = 0x101;
/// Тип записи «операция» (без полезной нагрузки).
pub const PAC_TYPE_OPERATION: u32 = 0;
/// Тип записи «файл».
pub const PAC_TYPE_FILE: u32 = 1;
/// Тип записи «XML».
pub const PAC_TYPE_XML: u32 = 2;

const OFF_PAC_SIZE: usize = 0x30;
const OFF_FW_NAME: usize = 0x34;
const OFF_FW_VERSION: usize = 0x234;
const OFF_FILE_COUNT: usize = 0x434;
const OFF_DIR_OFFSET: usize = 0x438;
const OFF_MAGIC: usize = 0x844;
const OFF_HEAD_CRC: usize = 0x848;
const OFF_DATA_CRC: usize = 0x84A;
const COPY_CHUNK: usize = 256 * 1024;

const fn make_crc_table() -> [u16; 256] {
    let mut table = [0u16; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut c = i as u16;
        let mut bit = 0;
        while bit < 8 {
            c = if c & 1 != 0 {
                (c >> 1) ^ 0xA001
            } else {
                c >> 1
            };
            bit += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
}

const CRC16_TABLE: [u16; 256] = make_crc_table();

/// Продолжает вычисление CRC-16/ARC (отражённый полином 0xA001, init 0).
pub fn crc16_arc_update(crc: u16, data: &[u8]) -> u16 {
    let mut state = crc;
    for &byte in data {
        state = (state >> 8) ^ CRC16_TABLE[((state ^ u16::from(byte)) & 0xFF) as usize];
    }
    state
}

/// CRC-16/ARC от буфера.
pub fn crc16_arc(data: &[u8]) -> u16 {
    crc16_arc_update(0, data)
}

fn read_u32(buf: &[u8], offset: usize) -> Option<u32> {
    let bytes: [u8; 4] = buf.get(offset..offset + 4)?.try_into().ok()?;
    Some(u32::from_le_bytes(bytes))
}

fn read_u16(buf: &[u8], offset: usize) -> Option<u16> {
    let bytes: [u8; 2] = buf.get(offset..offset + 2)?.try_into().ok()?;
    Some(u16::from_le_bytes(bytes))
}

/// Декодирует UTF-16LE строку фиксированной длины до первого NUL.
fn decode_utf16le(buf: &[u8]) -> String {
    let mut units = Vec::with_capacity(buf.len() / 2);
    for pair in buf.chunks_exact(2) {
        let unit = u16::from_le_bytes([pair[0], pair[1]]);
        if unit == 0 {
            break;
        }
        units.push(unit);
    }
    String::from_utf16_lossy(&units).trim().to_string()
}

/// Разобранный заголовок PAC-файла.
#[derive(Debug, Clone)]
pub struct PacHeader {
    pub version: String,
    pub pac_size: u64,
    pub fw_name: String,
    pub fw_version: String,
    pub file_count: u32,
    pub dir_offset: u32,
    pub head_crc: u16,
    pub data_crc: u16,
}

/// Одна запись таблицы файлов PAC.
#[derive(Debug, Clone)]
pub struct PacEntry {
    pub index: usize,
    pub id: String,
    pub name: String,
    pub size: u64,
    pub offset: u64,
    pub entry_type: u32,
    pub flash_use: u32,
    pub omit_flag: u32,
    pub addr_num: u32,
    pub addrs: Vec<u32>,
    pub has_payload: bool,
}

impl PacEntry {
    pub fn type_label(&self) -> &'static str {
        match self.entry_type {
            PAC_TYPE_OPERATION => "операция",
            PAC_TYPE_FILE => "файл",
            PAC_TYPE_XML => "XML",
            PAC_TYPE_FDL => "FDL",
            _ => "прочее",
        }
    }

    pub fn is_fdl(&self) -> bool {
        self.entry_type == PAC_TYPE_FDL
    }

    /// Отображаемое имя: `id` + `name` (или что-то одно).
    pub fn display_name(&self) -> String {
        match (self.id.trim().is_empty(), self.name.trim().is_empty()) {
            (false, false) => format!("{} — {}", self.id.trim(), self.name.trim()),
            (false, true) => self.id.trim().to_string(),
            (true, false) => self.name.trim().to_string(),
            (true, true) => format!("entry{}", self.index),
        }
    }

    /// Человекочитаемый размер полезной нагрузки.
    pub fn human_size(&self) -> String {
        human_bytes(self.size)
    }
}

/// Результат полного разбора PAC-файла.
#[derive(Debug, Clone)]
pub struct PacInfo {
    pub file_size: u64,
    pub header: PacHeader,
    pub entries: Vec<PacEntry>,
}

impl PacInfo {
    /// Записи с реальными данными (пригодные для извлечения/прошивки).
    pub fn payload_entries(&self) -> impl Iterator<Item = &PacEntry> {
        self.entries.iter().filter(|entry| entry.has_payload)
    }

    /// Количество записей с данными.
    pub fn payload_count(&self) -> usize {
        self.payload_entries().count()
    }

    /// Первая запись типа FDL (обычно FDL1) — кандидат для автоподстановки.
    pub fn first_fdl(&self) -> Option<&PacEntry> {
        self.entries.iter().find(|entry| entry.is_fdl() && entry.has_payload)
    }

    /// Суммарный размер полезной нагрузки всех записей.
    pub fn payload_total(&self) -> u64 {
        self.payload_entries().map(|entry| entry.size).sum()
    }
}

/// Итог проверки контрольных сумм PAC.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PacCrcReport {
    pub header_stored: u16,
    pub header_calculated: u16,
    pub header_ok: bool,
    pub data_stored: u16,
    pub data_calculated: u16,
    pub data_ok: bool,
}

impl PacCrcReport {
    pub fn all_ok(&self) -> bool {
        self.header_ok && self.data_ok
    }
}

fn parse_entry(index: usize, raw: &[u8; PAC_ENTRY_SIZE]) -> Result<PacEntry> {
    let struct_size = read_u32(raw, 0).unwrap_or(0);
    if struct_size as usize != PAC_ENTRY_SIZE {
        bail!(
            "запись {index}: неожиданный размер структуры {struct_size} (ожидалось {PAC_ENTRY_SIZE})"
        );
    }
    let id = decode_utf16le(&raw[0x04..0x204]);
    let name = decode_utf16le(&raw[0x204..0x404]);
    let size_hi = read_u32(raw, 0x5FC).unwrap_or(0);
    let offset_hi = read_u32(raw, 0x600).unwrap_or(0);
    let size = (u64::from(size_hi) << 32) | u64::from(read_u32(raw, 0x604).unwrap_or(0));
    let entry_type = read_u32(raw, 0x608).unwrap_or(0);
    let flash_use = read_u32(raw, 0x60C).unwrap_or(0);
    let offset = (u64::from(offset_hi) << 32) | u64::from(read_u32(raw, 0x610).unwrap_or(0));
    let omit_flag = read_u32(raw, 0x614).unwrap_or(0);
    let addr_num = read_u32(raw, 0x618).unwrap_or(0);
    let mut addrs = Vec::new();
    for slot in 0..5usize {
        let addr = read_u32(raw, 0x61C + slot * 4).unwrap_or(0);
        if slot < addr_num as usize {
            addrs.push(addr);
        }
    }

    Ok(PacEntry {
        index,
        id,
        name,
        size,
        offset,
        entry_type,
        flash_use,
        omit_flag,
        addr_num,
        addrs,
        has_payload: size > 0 && offset > 0,
    })
}

/// Полностью разбирает PAC-файл: заголовок и таблицу записей.
pub fn parse_pac(path: &Path) -> Result<PacInfo> {
    let mut file =
        File::open(path).with_context(|| format!("открытие PAC {}", path.display()))?;
    let file_size = file
        .metadata()
        .with_context(|| format!("чтение размера PAC {}", path.display()))?
        .len();
    if file_size < PAC_HEADER_SIZE as u64 {
        bail!(
            "файл короче заголовка PAC ({} байт, нужно минимум {PAC_HEADER_SIZE})",
            file_size
        );
    }

    let mut head = [0u8; PAC_HEADER_SIZE];
    file.read_exact(&mut head)
        .with_context(|| format!("чтение заголовка PAC {}", path.display()))?;

    let magic = read_u32(&head, OFF_MAGIC).unwrap_or(0);
    if magic != PAC_MAGIC {
        bail!(
            "неверная сигнатура PAC 0x{magic:08x} (ожидалась 0x{PAC_MAGIC:08x}) — это не образ Spreadtrum/Unisoc"
        );
    }

    let file_count = read_u32(&head, OFF_FILE_COUNT).unwrap_or(0);
    if file_count as usize >= PAC_MAX_FILES {
        bail!("слишком много файлов в PAC: {file_count}");
    }
    let dir_offset = read_u32(&head, OFF_DIR_OFFSET).unwrap_or(0);
    if dir_offset as usize != PAC_HEADER_SIZE {
        bail!(
            "неожиданное смещение таблицы файлов {dir_offset} (ожидалось {PAC_HEADER_SIZE})"
        );
    }

    let table_len = file_count as u64 * PAC_ENTRY_SIZE as u64;
    let table_end = (PAC_HEADER_SIZE as u64)
        .checked_add(table_len)
        .context("переполнение при расчёте таблицы PAC")?;
    if table_end > file_size {
        bail!(
            "таблица файлов PAC обрезана: {file_count} записей требуют {table_end} байт, файл — {file_size}"
        );
    }

    file.seek(SeekFrom::Start(PAC_HEADER_SIZE as u64))
        .context("переход к таблице PAC")?;
    let mut table = vec![0u8; table_len as usize];
    file.read_exact(&mut table)
        .with_context(|| format!("чтение таблицы PAC {}", path.display()))?;

    let mut entries = Vec::with_capacity(file_count as usize);
    for (index, chunk) in table.chunks_exact(PAC_ENTRY_SIZE).enumerate() {
        let raw: &[u8; PAC_ENTRY_SIZE] = chunk
            .try_into()
            .map_err(|_| anyhow::anyhow!("внутренняя ошибка размера записи PAC"))?;
        let entry = parse_entry(index, raw)?;
        if entry.has_payload {
            let end = entry
                .offset
                .checked_add(entry.size)
                .context("переполнение смещения записи PAC")?;
            if end > file_size {
                bail!(
                    "запись {} ({}) выходит за пределы файла: {} + {} > {}",
                    entry.index,
                    entry.display_name(),
                    entry.offset,
                    entry.size,
                    file_size
                );
            }
        }
        entries.push(entry);
    }

    let header = PacHeader {
        version: decode_utf16le(&head[0..0x30]),
        pac_size: u64::from(read_u32(&head, OFF_PAC_SIZE).unwrap_or(0)),
        fw_name: decode_utf16le(&head[OFF_FW_NAME..OFF_FW_VERSION]),
        fw_version: decode_utf16le(&head[OFF_FW_VERSION..OFF_FILE_COUNT]),
        file_count,
        dir_offset,
        head_crc: read_u16(&head, OFF_HEAD_CRC).unwrap_or(0),
        data_crc: read_u16(&head, OFF_DATA_CRC).unwrap_or(0),
    };

    Ok(PacInfo {
        file_size,
        header,
        entries,
    })
}

/// Пересчитывает и сверяет CRC заголовка и полезных данных PAC.
pub fn verify_crcs(path: &Path, info: &PacInfo) -> Result<PacCrcReport> {
    let mut file =
        File::open(path).with_context(|| format!("открытие PAC {}", path.display()))?;
    let mut head = [0u8; PAC_HEADER_SIZE];
    file.read_exact(&mut head)
        .with_context(|| format!("чтение заголовка PAC {}", path.display()))?;

    let header_calculated = crc16_arc(&head[..OFF_HEAD_CRC]);

    let data_start = PAC_HEADER_SIZE as u64;
    let data_end = info.header.pac_size.clamp(data_start, info.file_size);
    let mut remaining = data_end - data_start;
    let mut data_calculated = 0u16;
    let mut buf = vec![0u8; COPY_CHUNK];
    while remaining > 0 {
        let want = remaining.min(buf.len() as u64) as usize;
        let read = file
            .read(&mut buf[..want])
            .with_context(|| format!("чтение данных PAC {}", path.display()))?;
        if read == 0 {
            break;
        }
        data_calculated = crc16_arc_update(data_calculated, &buf[..read]);
        remaining -= read as u64;
    }

    Ok(PacCrcReport {
        header_stored: info.header.head_crc,
        header_calculated,
        header_ok: header_calculated == info.header.head_crc,
        data_stored: info.header.data_crc,
        data_calculated,
        data_ok: data_calculated == info.header.data_crc,
    })
}

/// Безопасное имя файла для извлечённой записи: `<id>_<name>` с заменой
/// разделителей пути и управляющих символов.
pub fn extracted_name(entry: &PacEntry) -> String {
    let base = if entry.name.trim().is_empty() {
        format!("entry{}", entry.index)
    } else {
        entry.name.trim().to_string()
    };
    let id = entry.id.trim();
    let combined = if id.is_empty() {
        base
    } else {
        format!("{id}_{base}")
    };
    let mut cleaned = String::with_capacity(combined.len());
    for ch in combined.chars() {
        if ch == '\\' || ch == '/' || ch == ':' || (ch as u32) < 0x20 {
            cleaned.push('_');
        } else {
            cleaned.push(ch);
        }
    }
    let trimmed = cleaned.trim_start_matches('.');
    if trimmed.is_empty() {
        format!("entry{}", entry.index)
    } else {
        trimmed.to_string()
    }
}

/// Подсказка имени раздела для прошивки записи PAC через `spd_dump w <part> <file>`.
/// Для FDL/XML/операций возвращает `None`.
pub fn suggested_partition(entry: &PacEntry) -> Option<String> {
    if !entry.has_payload || entry.is_fdl() || entry.entry_type == PAC_TYPE_XML {
        return None;
    }
    let id_lower = entry.id.trim().to_ascii_lowercase();
    let name_lower = entry.name.trim().to_ascii_lowercase();
    if id_lower.contains("fdl") || name_lower.contains("fdl1") || name_lower.contains("fdl2") {
        return None;
    }

    let stem = entry
        .name
        .trim()
        .rsplit_once('.')
        .map(|(stem, _)| stem)
        .unwrap_or(entry.name.trim());
    let candidate = if looks_like_partition(stem) {
        stem
    } else if looks_like_partition(entry.id.trim()) {
        entry.id.trim()
    } else {
        return None;
    };
    sanitize_partition(candidate)
}

fn looks_like_partition(value: &str) -> bool {
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed.len() > 40 {
        return false;
    }
    let mut has_letter = false;
    for ch in trimmed.chars() {
        if ch.is_ascii_alphabetic() {
            has_letter = true;
        } else if !ch.is_ascii_digit() && ch != '_' && ch != '-' {
            return false;
        }
    }
    has_letter
}

fn sanitize_partition(value: &str) -> Option<String> {
    let cleaned: String = value
        .trim()
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
                ch.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .collect();
    let cleaned = cleaned.trim_matches('_').to_string();
    if cleaned.is_empty() || cleaned.len() > 40 || cleaned.chars().all(|ch| ch.is_ascii_digit()) {
        None
    } else {
        Some(cleaned)
    }
}

/// Извлекает полезную нагрузку записи в `dest_dir/<extracted_name>`,
/// с атомарной записью через временный файл `.part`. `on_progress` получает
/// `(записано, всего)` байт.
pub fn extract_entry_with_progress(
    path: &Path,
    entry: &PacEntry,
    dest_dir: &Path,
    mut on_progress: impl FnMut(u64, u64),
) -> Result<PathBuf> {
    if !entry.has_payload {
        bail!("запись {} ({}) не содержит данных", entry.index, entry.display_name());
    }
    fs::create_dir_all(dest_dir)
        .with_context(|| format!("создание каталога {}", dest_dir.display()))?;
    let dest = dest_dir.join(extracted_name(entry));
    let tmp = dest.with_extension(format!(
        "{}.part",
        dest.extension().and_then(|ext| ext.to_str()).unwrap_or("bin")
    ));

    let result = (|| -> Result<()> {
        let mut src =
            File::open(path).with_context(|| format!("открытие PAC {}", path.display()))?;
        src.seek(SeekFrom::Start(entry.offset))
            .with_context(|| format!("переход к данным записи {}", entry.index))?;
        let mut dst = File::create(&tmp)
            .with_context(|| format!("создание файла {}", tmp.display()))?;

        let mut remaining = entry.size;
        let mut written = 0u64;
        let mut buf = vec![0u8; COPY_CHUNK];
        while remaining > 0 {
            let want = remaining.min(buf.len() as u64) as usize;
            let read = src
                .read(&mut buf[..want])
                .with_context(|| format!("чтение данных записи {}", entry.index))?;
            if read == 0 {
                bail!(
                    "неожиданный конец PAC при чтении записи {} (прочитано {written} из {})",
                    entry.index,
                    entry.size
                );
            }
            dst.write_all(&buf[..read])
                .with_context(|| format!("запись файла {}", tmp.display()))?;
            remaining -= read as u64;
            written += read as u64;
            on_progress(written, entry.size);
        }
        dst.flush()
            .with_context(|| format!("сброс файла {}", tmp.display()))?;
        drop(dst);
        fs::rename(&tmp, &dest)
            .with_context(|| format!("переименование {} в {}", tmp.display(), dest.display()))?;
        Ok(())
    })();

    if let Err(err) = result {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    Ok(dest)
}

/// Форматирует размер в человекочитаемый вид (КиБ/МиБ/ГиБ).
pub fn human_bytes(bytes: u64) -> String {
    const UNITS: [&str; 4] = ["Б", "КиБ", "МиБ", "ГиБ"];
    let mut value = bytes as f64;
    let mut unit = 0usize;
    while value >= 1024.0 && unit + 1 < UNITS.len() {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} {}", UNITS[0])
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn extract_entry(path: &Path, entry: &PacEntry, dest_dir: &Path) -> Result<PathBuf> {
        extract_entry_with_progress(path, entry, dest_dir, |_, _| {})
    }
    use std::sync::atomic::{AtomicU32, Ordering};

    fn temp_dir(label: &str) -> PathBuf {
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "spredrust_pac_test_{}_{}_{}",
            std::process::id(),
            label,
            n
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    fn put_utf16(buf: &mut [u8], text: &str) {
        for (i, unit) in text.encode_utf16().enumerate() {
            let off = i * 2;
            if off + 2 > buf.len() {
                break;
            }
            buf[off..off + 2].copy_from_slice(&unit.to_le_bytes());
        }
    }

    fn build_entry(id: &str, name: &str, size: u64, offset: u64, entry_type: u32) -> [u8; PAC_ENTRY_SIZE] {
        let mut raw = [0u8; PAC_ENTRY_SIZE];
        raw[0..4].copy_from_slice(&(PAC_ENTRY_SIZE as u32).to_le_bytes());
        put_utf16(&mut raw[0x04..0x204], id);
        put_utf16(&mut raw[0x204..0x404], name);
        raw[0x5FC..0x600].copy_from_slice(&((size >> 32) as u32).to_le_bytes());
        raw[0x600..0x604].copy_from_slice(&((offset >> 32) as u32).to_le_bytes());
        raw[0x604..0x608].copy_from_slice(&(size as u32).to_le_bytes());
        raw[0x608..0x60C].copy_from_slice(&entry_type.to_le_bytes());
        raw[0x610..0x614].copy_from_slice(&(offset as u32).to_le_bytes());
        raw[0x618..0x61C].copy_from_slice(&2u32.to_le_bytes());
        raw[0x61C..0x620].copy_from_slice(&7u32.to_le_bytes());
        raw[0x620..0x624].copy_from_slice(&9u32.to_le_bytes());
        raw
    }

    /// Строит синтетический PAC: FDL + boot.img + операция без данных.
    fn build_pac(path: &Path) -> (Vec<u8>, u64) {
        let entries = [
            build_entry("FDL", "fdl1-dl.bin", 5, 0, PAC_TYPE_FDL),
            build_entry("BOOT", "boot.img", 5, 0, PAC_TYPE_FILE),
            build_entry("OP", "erase", 0, 0, PAC_TYPE_OPERATION),
        ];
        let table_len = entries.len() * PAC_ENTRY_SIZE;
        let payload_start = PAC_HEADER_SIZE + table_len;
        let payloads: &[u8] = b"HELLOWORLD";
        let total = payload_start + payloads.len();

        let mut data = vec![0u8; total];
        {
            let head = &mut data[..PAC_HEADER_SIZE];
            put_utf16(&mut head[0..0x30], "BP_R1.0");
            head[OFF_PAC_SIZE..OFF_PAC_SIZE + 4].copy_from_slice(&(total as u32).to_le_bytes());
            put_utf16(&mut head[OFF_FW_NAME..OFF_FW_VERSION], "T606_TEST");
            put_utf16(&mut head[OFF_FW_VERSION..OFF_FILE_COUNT], "SPREDRUST_1.0");
            head[OFF_FILE_COUNT..OFF_FILE_COUNT + 4]
                .copy_from_slice(&(entries.len() as u32).to_le_bytes());
            head[OFF_DIR_OFFSET..OFF_DIR_OFFSET + 4]
                .copy_from_slice(&(PAC_HEADER_SIZE as u32).to_le_bytes());
            head[OFF_MAGIC..OFF_MAGIC + 4].copy_from_slice(&PAC_MAGIC.to_le_bytes());
        }

        let mut fdl = entries[0];
        fdl[0x610..0x614].copy_from_slice(&(payload_start as u32).to_le_bytes());
        let mut boot = entries[1];
        boot[0x610..0x614]
            .copy_from_slice(&((payload_start + 5) as u32).to_le_bytes());
        for (i, entry) in [fdl, boot, entries[2]].iter().enumerate() {
            let start = PAC_HEADER_SIZE + i * PAC_ENTRY_SIZE;
            data[start..start + PAC_ENTRY_SIZE].copy_from_slice(entry);
        }
        data[payload_start..payload_start + payloads.len()].copy_from_slice(payloads);

        let head_crc = crc16_arc(&data[..OFF_HEAD_CRC]);
        data[OFF_HEAD_CRC..OFF_HEAD_CRC + 2].copy_from_slice(&head_crc.to_le_bytes());
        let data_crc = crc16_arc(&data[PAC_HEADER_SIZE..total]);
        data[OFF_DATA_CRC..OFF_DATA_CRC + 2].copy_from_slice(&data_crc.to_le_bytes());

        fs::write(path, &data).expect("write pac");
        (data, total as u64)
    }

    #[test]
    fn crc16_arc_matches_check_value() {
        assert_eq!(crc16_arc(b"123456789"), 0xBB3D);
        assert_eq!(crc16_arc_update(crc16_arc(b"1234"), b"56789"), 0xBB3D);
    }

    #[test]
    fn parses_synthetic_pac() {
        let dir = temp_dir("parse");
        let path = dir.join("test.pac");
        build_pac(&path);
        let info = parse_pac(&path).expect("parse");
        assert_eq!(info.header.version, "BP_R1.0");
        assert_eq!(info.header.fw_name, "T606_TEST");
        assert_eq!(info.header.fw_version, "SPREDRUST_1.0");
        assert_eq!(info.entries.len(), 3);
        assert_eq!(info.payload_count(), 2);
        assert_eq!(info.header.pac_size, info.file_size);
        let fdl = &info.entries[0];
        assert!(fdl.is_fdl());
        assert_eq!(fdl.id, "FDL");
        assert_eq!(fdl.name, "fdl1-dl.bin");
        assert!(fdl.has_payload);
        assert_eq!(fdl.addrs, vec![7, 9]);
        let boot = &info.entries[1];
        assert_eq!(boot.offset, (PAC_HEADER_SIZE + 3 * PAC_ENTRY_SIZE + 5) as u64);
        assert_eq!(boot.size, 5);
        assert!(!info.entries[2].has_payload);
        assert!(info.first_fdl().is_some());
        assert_eq!(info.payload_total(), 10);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn verifies_crcs_and_detects_corruption() {
        let dir = temp_dir("crc");
        let path = dir.join("test.pac");
        build_pac(&path);
        let info = parse_pac(&path).expect("parse");
        let report = verify_crcs(&path, &info).expect("crc");
        assert!(report.all_ok(), "{report:?}");

        // Портим один байт данных.
        let mut bytes = fs::read(&path).expect("read");
        let last = bytes.len() - 1;
        bytes[last] ^= 0xFF;
        fs::write(&path, bytes).expect("write");
        let report = verify_crcs(&path, &info).expect("crc");
        assert!(report.header_ok);
        assert!(!report.data_ok);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_non_pac_and_truncated() {
        let dir = temp_dir("bad");
        let junk = dir.join("junk.pac");
        fs::write(&junk, b"not a pac file at all").expect("write");
        assert!(parse_pac(&junk).is_err());

        let short = dir.join("short.pac");
        fs::write(&short, b"short").expect("write");
        assert!(parse_pac(&short).is_err());

        // Валидный заголовок, но обрезанная таблица.
        let (mut data, _) = build_pac(&dir.join("good.pac"));
        data.truncate(PAC_HEADER_SIZE + 100);
        fs::write(&short, &data).expect("write");
        assert!(parse_pac(&short).is_err());

        // Неверная сигнатура при достаточном размере.
        let (mut data, _) = build_pac(&dir.join("good2.pac"));
        data[OFF_MAGIC] ^= 0xFF;
        fs::write(&short, &data).expect("write");
        let err = parse_pac(&short).unwrap_err().to_string();
        assert!(err.contains("сигнатура"), "{err}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_out_of_bounds_payload() {
        let dir = temp_dir("bounds");
        let path = dir.join("test.pac");
        let (mut data, _) = build_pac(&path);
        // Раздуваем размер записи boot.img далеко за пределы файла.
        let entry_off = PAC_HEADER_SIZE + PAC_ENTRY_SIZE + 0x604;
        data[entry_off..entry_off + 4].copy_from_slice(&0x7FFF_FFFFu32.to_le_bytes());
        fs::write(&path, &data).expect("write");
        let err = parse_pac(&path).unwrap_err().to_string();
        assert!(err.contains("выходит за пределы"), "{err}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn extracts_entry_and_names() {
        let dir = temp_dir("extract");
        let path = dir.join("test.pac");
        build_pac(&path);
        let info = parse_pac(&path).expect("parse");
        let out_dir = dir.join("out");
        let fdl_out = extract_entry(&path, &info.entries[0], &out_dir).expect("extract fdl");
        assert_eq!(fs::read(&fdl_out).expect("read"), b"HELLO");
        assert!(fdl_out.ends_with("FDL_fdl1-dl.bin"));
        let boot_out = extract_entry(&path, &info.entries[1], &out_dir).expect("extract boot");
        assert_eq!(fs::read(&boot_out).expect("read"), b"WORLD");
        assert!(boot_out.ends_with("BOOT_boot.img"));
        assert!(extract_entry(&path, &info.entries[2], &out_dir).is_err());

        // Проверка санитизации имени.
        let mut tricky = info.entries[1].clone();
        tricky.id = "../evil".to_string();
        tricky.name = "a/b:c\u{0001}.img".to_string();
        let name = extracted_name(&tricky);
        assert!(!name.contains('/') && !name.contains('\\') && !name.contains(':'));
        assert!(!name.starts_with('.'));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn suggests_partitions_and_skips_fdl() {
        let dir = temp_dir("suggest");
        let path = dir.join("test.pac");
        build_pac(&path);
        let info = parse_pac(&path).expect("parse");
        assert_eq!(suggested_partition(&info.entries[0]), None);
        assert_eq!(
            suggested_partition(&info.entries[1]).as_deref(),
            Some("boot")
        );
        assert_eq!(
            sanitize_partition("Boot_A "),
            Some("boot_a".to_string())
        );
        assert_eq!(sanitize_partition("123"), None);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn human_bytes_formats() {
        assert_eq!(human_bytes(512), "512 Б");
        assert_eq!(human_bytes(2048), "2.0 КиБ");
        assert_eq!(human_bytes(5 * 1024 * 1024), "5.0 МиБ");
    }
}
