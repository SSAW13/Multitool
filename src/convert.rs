//! Local byte conversions. Text is always UTF-8, HEX and Base64 preserve arbitrary bytes.
use crate::dialog::{Dialogs, Request};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use chrono::{DateTime, Local, LocalResult, NaiveDateTime, TimeZone, Utc};
use eframe::egui;
use std::fmt::Write as _;
use std::io::Read;

const BYTE_LIMIT: usize = 16 * 1024;
const CHAR_LIMIT: usize = 3 * BYTE_LIMIT;
const DATE_FORMAT: &str = "%Y-%m-%d %H:%M:%S";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Format {
    Text,
    Hex,
    Base64,
    Url,
}

impl Format {
    fn choose(ui: &mut egui::Ui, value: &mut Self) {
        for (f, s) in [
            (Self::Text, "UTF-8"),
            (Self::Hex, "HEX"),
            (Self::Base64, "Base64"),
            (Self::Url, "URL"),
        ] {
            ui.selectable_value(value, f, s);
        }
    }

    fn decode(self, text: &str) -> Result<Vec<u8>, &'static str> {
        if text.chars().count() > CHAR_LIMIT {
            return Err("Входная строка длиннее 49 152 символов");
        }
        let data = match self {
            Self::Text => text.as_bytes().to_vec(),
            Self::Base64 => {
                let encoded: Vec<_> = text.bytes().filter(|c| !c.is_ascii_whitespace()).collect();
                STANDARD
                    .decode(encoded)
                    .map_err(|_| "Проверьте алфавит Base64, длину и завершающие знаки =")?
            }
            Self::Hex => {
                let mut out = Vec::new();
                let mut digits = text.bytes().filter(|c| !c.is_ascii_whitespace());
                while let Some(a) = digits.next() {
                    let b = digits.next().ok_or("HEX требует чётное количество цифр")?;
                    out.push(pair(a, b).ok_or("В HEX допустимы только 0–9, A–F и пробелы")?);
                }
                out
            }
            Self::Url => {
                let mut out = Vec::new();
                let mut bytes = text.bytes();
                while let Some(b) = bytes.next() {
                    if b == b'%' {
                        let escaped = bytes.next().zip(bytes.next()).and_then(|(a, b)| pair(a, b));
                        out.push(escaped.ok_or("После % нужны две шестнадцатеричные цифры")?);
                    } else {
                        out.push(b);
                    }
                }
                out
            }
        };
        if data.len() > BYTE_LIMIT {
            return Err("После декодирования допускается до 16 КиБ");
        }
        Ok(data)
    }

    fn encode(self, data: &[u8]) -> Result<String, &'static str> {
        match self {
            Self::Text => std::str::from_utf8(data)
                .map(str::to_owned)
                .map_err(|_| "Байты не образуют текст UTF-8. Выберите HEX или Base64."),
            Self::Base64 => Ok(STANDARD.encode(data)),
            Self::Hex | Self::Url => {
                let mut out = String::new();
                for &b in data {
                    if self == Self::Url
                        && (b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~'))
                    {
                        out.push(b as char);
                    } else {
                        if self == Self::Url {
                            out.push('%');
                        }
                        write!(out, "{b:02X}").unwrap();
                    }
                }
                Ok(out)
            }
        }
    }
}

fn pair(a: u8, b: u8) -> Option<u8> {
    Some((((a as char).to_digit(16)? << 4) | (b as char).to_digit(16)?) as u8)
}

fn load(path: &std::path::Path) -> Result<String, String> {
    let metadata = std::fs::metadata(path).map_err(|e| e.to_string())?;
    if !metadata.is_file() || metadata.len() > BYTE_LIMIT as u64 {
        return Err("Выберите обычный файл до 16 КиБ".into());
    }
    let mut data = Vec::new();
    std::fs::File::open(path)
        .map_err(|e| e.to_string())?
        .take(BYTE_LIMIT as u64 + 1)
        .read_to_end(&mut data)
        .map_err(|e| e.to_string())?;
    if data.len() > BYTE_LIMIT {
        return Err("Файл вырос во время чтения".into());
    }
    Format::Hex.encode(&data).map_err(str::to_owned)
}

fn to_date(text: &str, local: bool) -> Result<String, &'static str> {
    let seconds = text
        .trim()
        .parse::<i64>()
        .map_err(|_| "Введите целое число секунд Unix")?;
    let time = DateTime::<Utc>::from_timestamp(seconds, 0).ok_or("Метка времени вне диапазона")?;
    // Keep both UTC and the local representation inside the supported four-digit years.
    if !(0..=9999).contains(&chrono::Datelike::year(&time)) {
        return Err("Поддерживаются годы от 0000 до 9999");
    }
    if local {
        let shifted = time.with_timezone(&Local);
        if !(0..=9999).contains(&chrono::Datelike::year(&shifted)) {
            return Err("Местная дата вне диапазона");
        }
        Ok(shifted.format(DATE_FORMAT).to_string())
    } else {
        Ok(time.format(DATE_FORMAT).to_string())
    }
}

fn to_seconds(text: &str, local: bool) -> Result<i64, &'static str> {
    let input = text.trim();
    let date = NaiveDateTime::parse_from_str(input, DATE_FORMAT)
        .map_err(|_| "Нужна дата вида 2026-01-31 16:45:00")?;
    if date.format(DATE_FORMAT).to_string() != input || input.len() != 19 || input.ends_with(":60")
    {
        return Err("Проверьте формат даты и времени. Секунды от 00 до 59.");
    }
    if !local {
        return Ok(date.and_utc().timestamp());
    }
    match Local.from_local_datetime(&date) {
        LocalResult::Single(t) => Ok(t.timestamp()),
        LocalResult::Ambiguous(_, _) => {
            Err("Из-за перевода часов время неоднозначно. Введите дату в UTC.")
        }
        LocalResult::None => Err("Такое местное время не существует или недоступно в системе"),
    }
}

pub struct Tool {
    time: bool,
    input: String,
    output: String,
    from: Format,
    to: Format,
    local: bool,
    unix: String,
    date: String,
    error: Option<String>,
}
impl Default for Tool {
    fn default() -> Self {
        Self {
            time: false,
            input: String::new(),
            output: String::new(),
            from: Format::Text,
            to: Format::Base64,
            local: false,
            unix: String::new(),
            date: String::new(),
            error: None,
        }
    }
}
impl Tool {
    fn convert(&mut self) {
        match self
            .from
            .decode(&self.input)
            .and_then(|bytes| self.to.encode(&bytes))
        {
            Ok(out) => {
                self.output = out;
                self.error = None;
            }
            Err(e) => {
                self.output.clear();
                self.error = Some(e.into());
            }
        }
    }

    fn bytes_ui(&mut self, ui: &mut egui::Ui, dialogs: &mut Dialogs) {
        let old = (self.from, self.to);
        ui.horizontal_wrapped(|ui| {
            ui.label("Исходный формат");
            Format::choose(ui, &mut self.from);
            if let Some(path) = dialogs.one(ui, "Файл в HEX…", Request::File(0)) {
                match load(&path) {
                    Ok(hex) => {
                        self.input = hex;
                        self.from = Format::Hex;
                        if self.to == Format::Hex {
                            self.to = Format::Base64;
                        }
                        self.output.clear();
                        self.error = None;
                    }
                    Err(e) => {
                        self.error = Some(e);
                    }
                }
            }
        });
        let changed = egui::ScrollArea::vertical()
            .id_salt("codec-source")
            .max_height(125.)
            .show(ui, |ui| {
                ui.add(
                    egui::TextEdit::multiline(&mut self.input)
                        .char_limit(CHAR_LIMIT + 1)
                        .font(egui::TextStyle::Monospace)
                        .desired_width(f32::INFINITY)
                        .desired_rows(5)
                        .hint_text("Введите текст или закодированные байты"),
                )
                .changed()
            })
            .inner;
        ui.horizontal_wrapped(|ui| {
            ui.label("Результат");
            Format::choose(ui, &mut self.to);
        });
        if old != (self.from, self.to) || changed {
            self.output.clear();
            self.error = None;
            if self.input.chars().count() > CHAR_LIMIT {
                self.input.clear();
                self.error =
                    Some("Ввод превышает 49 152 символа. Вставьте меньший фрагмент.".into());
            }
        }
        ui.horizontal_wrapped(|ui| {
            if ui.button("Преобразовать").clicked() {
                self.convert();
            }
            if ui
                .add_enabled(!self.output.is_empty(), egui::Button::new("Обратно"))
                .clicked()
            {
                self.input = std::mem::take(&mut self.output);
                std::mem::swap(&mut self.from, &mut self.to);
                self.convert();
            }
            if ui
                .add_enabled(!self.output.is_empty(), egui::Button::new("Копировать"))
                .clicked()
            {
                ui.ctx().copy_text(self.output.clone());
            }
            if ui.button("Очистить").clicked() {
                self.input.clear();
                self.output.clear();
                self.error = None;
            }
        });
        egui::ScrollArea::vertical()
            .id_salt("codec-target")
            .max_height(125.)
            .show(ui, |ui| {
                ui.add(
                    egui::TextEdit::multiline(&mut self.output.as_str())
                        .font(egui::TextStyle::Monospace)
                        .desired_width(f32::INFINITY)
                        .desired_rows(5)
                        .hint_text("Здесь появится результат"),
                );
            });
        ui.small("Локальная обработка до 16 КиБ данных. Для двоичных данных используйте HEX или Base64. Буфер обмена доступен другим программам.");
        if self.from == Format::Url || self.to == Format::Url {
            ui.small("URL кодирует один компонент. Пробел — %20, плюс — %2B. При чтении + остаётся плюсом.");
        }
    }

    fn display_time(&mut self) {
        match to_date(&self.unix, self.local) {
            Ok(s) => {
                self.date = s;
                self.error = None;
            }
            Err(e) => {
                self.date.clear();
                self.error = Some(e.into());
            }
        }
    }

    fn time_ui(&mut self, ui: &mut egui::Ui) {
        let previous = self.local;
        ui.horizontal_wrapped(|ui| {
            ui.selectable_value(&mut self.local, false, "UTC");
            ui.selectable_value(&mut self.local, true, "Часовой пояс системы");
            if ui.button("Сейчас").clicked() {
                self.unix = Utc::now().timestamp().to_string();
                self.display_time();
            }
        });
        if previous != self.local {
            self.error = None;
            if !self.unix.trim().is_empty() {
                self.display_time();
            }
        }
        ui.label("Секунды с 1 января 1970 года, 00:00 UTC");
        ui.horizontal_wrapped(|ui| {
            if ui
                .add(egui::TextEdit::singleline(&mut self.unix).hint_text("Например, 0"))
                .changed()
            {
                self.date.clear();
                self.error = None;
            }
            if ui.button("В дату").clicked() {
                self.display_time();
            }
            if ui
                .add_enabled(
                    !self.unix.is_empty(),
                    egui::Button::new("Копировать секунды"),
                )
                .clicked()
            {
                ui.ctx().copy_text(self.unix.clone());
            }
        });
        ui.label("Дата и время");
        ui.horizontal_wrapped(|ui| {
            if ui
                .add(egui::TextEdit::singleline(&mut self.date).hint_text("ГГГГ-ММ-ДД ЧЧ:ММ:СС"))
                .changed()
            {
                self.unix.clear();
                self.error = None;
            }
            if ui.button("В Unix").clicked() {
                match to_seconds(&self.date, self.local) {
                    Ok(t) => {
                        self.unix = t.to_string();
                        self.error = None;
                    }
                    Err(e) => {
                        self.unix.clear();
                        self.error = Some(e.into());
                    }
                }
            }
            if ui
                .add_enabled(!self.date.is_empty(), egui::Button::new("Копировать дату"))
                .clicked()
            {
                ui.ctx().copy_text(self.date.clone());
            }
        });
    }

    pub fn show(&mut self, ui: &mut egui::Ui, dialogs: &mut Dialogs) {
        let old = self.time;
        ui.horizontal_wrapped(|ui| {
            ui.selectable_value(&mut self.time, false, "Текст и байты");
            ui.selectable_value(&mut self.time, true, "Unix-время");
        });
        if old != self.time {
            self.error = None;
        }
        ui.separator();
        if self.time {
            self.time_ui(ui);
        } else {
            self.bytes_ui(ui, dialogs);
        }
        if let Some(e) = &self.error {
            ui.colored_label(egui::Color32::LIGHT_RED, e);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bytes_round_trip() {
        let bytes: Vec<_> = (0..=255).collect();
        for f in [Format::Hex, Format::Base64, Format::Url] {
            assert_eq!(f.decode(&f.encode(&bytes).unwrap()).unwrap(), bytes);
        }
        assert!(Format::Text.encode(&bytes).is_err());
        assert_eq!(Format::Base64.encode(b"Hello!").unwrap(), "SGVsbG8h");
        assert_eq!(Format::Hex.decode("00 ff\nAb").unwrap(), [0, 255, 171]);
        let text = "Ё +/😃";
        assert_eq!(
            Format::Url.encode(text.as_bytes()).unwrap(),
            "%D0%81%20%2B%2F%F0%9F%98%83"
        );
        assert_eq!(Format::Url.decode("a+b").unwrap(), b"a+b");
    }
    #[test]
    fn rejects_bad_encodings() {
        for (f, text) in [
            (Format::Url, "%"),
            (Format::Url, "%2Z"),
            (Format::Hex, "ABC"),
            (Format::Hex, "XX"),
            (Format::Base64, "A==="),
            (Format::Base64, "AA/"),
        ] {
            assert!(f.decode(text).is_err());
        }
        assert!(Format::Text.decode(&"a".repeat(BYTE_LIMIT + 1)).is_err());
    }
    #[test]
    fn file_input_preserves_binary_and_limit() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bytes.bin");
        std::fs::write(&path, [0, 255, 13, 10]).unwrap();
        assert_eq!(load(&path).unwrap(), "00FF0D0A");
        std::fs::write(&path, vec![0; BYTE_LIMIT + 1]).unwrap();
        assert!(load(&path).is_err());
    }
    #[test]
    fn unix_boundaries_and_errors() {
        assert_eq!(to_date("0", false).unwrap(), "1970-01-01 00:00:00");
        assert_eq!(to_seconds("1969-12-31 23:59:59", false).unwrap(), -1);
        assert!(to_date("9223372036854775807", false).is_err());
        assert!(to_seconds("2026-02-29 12:00:00", false).is_err());
        assert!(to_seconds("2016-12-31 23:59:60", false).is_err());
        let today = to_date("1704110400", true).unwrap();
        assert_eq!(to_seconds(&today, true).unwrap(), 1704110400);
    }
}
