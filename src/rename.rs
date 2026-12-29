mod platform;
#[cfg(test)]
mod tests;

use crate::dialog::{Dialogs, Request};
use eframe::egui::{self, RichText};
use platform::Selection;
use std::{
    collections::HashSet,
    fs, io,
    path::{Path, PathBuf},
};

const LIMIT: usize = 512;

struct Entry {
    dir: PathBuf,
    from: String,
    to: String,
    selection: Selection,
    issue: Option<String>,
}

impl Entry {
    fn new(path: PathBuf) -> Result<Self, String> {
        let dir = path
            .parent()
            .ok_or("Нет родительской папки")?
            .canonicalize()
            .map_err(|e| e.to_string())?;
        let from = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or("Имя файла должно быть в Unicode")?
            .to_owned();
        // An undo must be able to restore the original using the same rules.
        validate_name(&from).map_err(|e| format!("{} — {e}", path.display()))?;
        let selection =
            Selection::new(&dir.join(&from)).map_err(|e| format!("{} — {e}", path.display()))?;
        Ok(Self {
            dir,
            from,
            to: String::new(),
            selection,
            issue: None,
        })
    }

    fn validate(&self) -> Result<(), String> {
        validate_name(&self.to)?;
        if self.from == self.to {
            return Ok(());
        }
        self.selection
            .verify(&self.dir.join(&self.from))
            .map_err(|e| e.to_string())?;
        match self.dir.join(&self.to).symlink_metadata() {
            Ok(_) => Err("Имя занято".into()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.to_string()),
        }
    }
}

fn validate_name(name: &str) -> Result<(), String> {
    if name.trim().is_empty()
        || name.ends_with(['.', ' '])
        || name.contains(['<', '>', ':', '"', '/', '\\', '|', '?', '*'])
        || name.chars().any(char::is_control)
    {
        return Err("Пустое или недопустимое имя файла".into());
    }
    if name.len() > 255 || name.encode_utf16().count() > 255 {
        return Err("Слишком длинное имя".into());
    }
    let base = name
        .split('.')
        .next()
        .unwrap_or("")
        .trim_end()
        .to_ascii_uppercase();
    if matches!(
        base.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) || ["COM", "LPT"].iter().any(|prefix| {
        base.strip_prefix(prefix).is_some_and(|n| {
            matches!(
                n,
                "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
            )
        })
    }) {
        return Err("Имя зарезервировано системой".into());
    }
    Ok(())
}

struct Pattern {
    template: String,
    find: String,
    replacement: String,
    start: u32,
}

impl Default for Pattern {
    fn default() -> Self {
        Self {
            template: "{имя}_{номер}".into(),
            find: String::new(),
            replacement: String::new(),
            start: 1,
        }
    }
}
impl Pattern {
    fn render(&self, file: &str, i: usize) -> Result<String, String> {
        let path = Path::new(file);
        let mut stem = path
            .file_stem()
            .and_then(|s| s.to_str())
            .ok_or("Не удалось прочитать имя")?
            .to_string();
        if !self.find.is_empty() {
            stem = stem.replace(&self.find, &self.replacement);
        }
        let mut name = String::new();
        let mut rest = self.template.as_str();
        while !rest.is_empty() {
            if let Some(after) = rest.strip_prefix("{имя}") {
                name.push_str(&stem);
                rest = after;
            } else if let Some(after) = rest.strip_prefix("{номер}") {
                name.push_str(&format!("{:03}", u64::from(self.start) + i as u64));
                rest = after;
            } else {
                let c = rest.chars().next().unwrap();
                if matches!(c, '{' | '}') {
                    return Err("Неизвестный параметр в шаблоне".into());
                }
                name.push(c);
                rest = &rest[c.len_utf8()..];
            }
            if name.len() > 255 {
                return Err("Слишком длинное имя".into());
            }
        }
        if name.trim().is_empty() {
            return Err("Имя не может быть пустым".into());
        }
        if let Some(ext) = path.extension().and_then(|s| s.to_str()) {
            name.push('.');
            name.push_str(ext);
        }
        Ok(name)
    }
}

fn folder(dir: &Path) -> Result<Vec<PathBuf>, String> {
    let mut paths = Vec::new();
    for entry in fs::read_dir(dir).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        if entry.file_type().map_err(|e| e.to_string())?.is_file() {
            paths.push(entry.path());
            if paths.len() > LIMIT {
                return Err(format!("Выберите до {LIMIT} файлов за один раз"));
            }
        }
    }
    Ok(paths)
}

fn select(mut paths: Vec<PathBuf>) -> Result<Vec<Entry>, String> {
    if paths.is_empty() {
        return Err("В этой папке нет обычных файлов".into());
    }
    if paths.len() > LIMIT {
        return Err(format!("Выберите до {LIMIT} файлов за один раз"));
    }
    paths.sort_unstable();
    paths.dedup();
    paths.into_iter().map(Entry::new).collect()
}

fn preview(rows: &mut [Entry], pattern: Option<&Pattern>) {
    let mut names = HashSet::new();
    let mut sources = HashSet::new();
    for (i, row) in rows.iter_mut().enumerate() {
        row.issue = None;
        if let Some(pat) = pattern {
            match pat.render(&row.from, i) {
                Ok(name) => row.to = name,
                Err(e) => {
                    row.issue = Some(e);
                    row.to.clear();
                    continue;
                }
            }
        }
        row.issue = if !sources.insert((&row.dir, row.from.clone())) {
            Some("Файл выбран дважды".into())
        } else if !names.insert((&row.dir, row.to.to_lowercase())) {
            Some("Повтор нового имени".into())
        } else {
            row.validate().err()
        };
    }
}

#[derive(Default)]
struct Outcome {
    reversed: Vec<Entry>,
    remaining: Vec<Entry>,
    failure: Option<String>,
}

// Re-check every target before the first change. If something changes during
// execution, stop on the first failure and retain exactly the successful prefix.
fn execute(rows: Vec<Entry>) -> Outcome {
    execute_with(rows, |row| {
        platform::apply(&row.dir, &row.from, &row.to, &row.selection)
    })
}

fn execute_with(mut rows: Vec<Entry>, mut apply: impl FnMut(&Entry) -> io::Result<()>) -> Outcome {
    preview(&mut rows, None);
    if let Some(row) = rows.iter().find(|row| row.issue.is_some()) {
        let failure = Some(format!(
            "{} — {}",
            row.from,
            row.issue.as_deref().unwrap_or_default()
        ));
        return Outcome {
            failure,
            remaining: rows,
            ..Default::default()
        };
    }
    let mut result = Outcome::default();
    let mut iter = rows.into_iter().filter(|row| row.from != row.to);
    while let Some(mut row) = iter.next() {
        match apply(&row) {
            Ok(()) => {
                std::mem::swap(&mut row.from, &mut row.to);
                result.reversed.push(row);
            }
            Err(e) => {
                result.failure = Some(format!("{} — {e}", row.from));
                result.remaining.push(row);
                result.remaining.extend(iter);
                break;
            }
        }
    }
    result
}

#[derive(Default)]
pub struct Tool {
    pattern: Pattern,
    rows: Vec<Entry>,
    undo: Vec<Entry>,
    undo_mode: bool,
    confirm: bool,
    message: String,
}

impl Tool {
    fn load(&mut self, paths: Result<Vec<PathBuf>, String>) {
        self.confirm = false;
        self.undo_mode = false;
        self.rows.clear();
        match paths.and_then(select) {
            Ok(mut rows) => {
                preview(&mut rows, Some(&self.pattern));
                self.rows = rows;
                self.message.clear();
            }
            Err(e) => self.message = e,
        }
    }

    fn commit(&mut self) {
        if !self.confirm {
            return;
        }
        let result = execute(std::mem::take(if self.undo_mode {
            &mut self.undo
        } else {
            &mut self.rows
        }));
        let count = result.reversed.len();
        self.message = format!(
            "{} файлов — {count}.",
            if self.undo_mode {
                "Возвращено"
            } else {
                "Переименовано"
            }
        );
        if let Some(e) = result.failure {
            self.message.push_str(&format!(
                " Остановлено. Осталось {}. {e}",
                result.remaining.len()
            ));
        }
        if self.undo_mode {
            self.undo = result.remaining;
            self.undo_mode = !self.undo.is_empty();
            preview(&mut self.rows, Some(&self.pattern));
        } else if count > 0 {
            self.undo = result.reversed;
            if !result.remaining.is_empty() {
                self.undo_mode = true;
                preview(&mut self.undo, None);
            }
        } else {
            self.rows = result.remaining;
        }
        self.confirm = false;
    }

    pub fn show(&mut self, ui: &mut egui::Ui, dialogs: &mut Dialogs) {
        ui.horizontal_wrapped(|ui| {
            if let Some(paths) = dialogs.pick(ui, "Выбрать файлы", Request::Files) {
                self.load(Ok(paths));
            }
            if let Some(dir) = dialogs.one(ui, "Выбрать папку", Request::Folder) {
                self.load(folder(&dir));
            }
            if ui
                .add_enabled(
                    !self.undo.is_empty(),
                    egui::Button::new(if self.undo_mode {
                        "Назад к шаблону"
                    } else {
                        "Отменить последнее…"
                    }),
                )
                .clicked()
            {
                self.undo_mode = !self.undo_mode;
                self.confirm = false;
                preview(&mut self.undo, None);
            }
            if !self.rows.is_empty() && !self.undo_mode && ui.button("Снять выбор").clicked()
            {
                self.rows.clear();
                self.confirm = false;
                self.message.clear();
            }
        });
        ui.small("До 512 обычных файлов. Содержимое подпапок и символьные ссылки пропускаются.");
        if self.undo_mode {
            ui.label(RichText::new("Возврат предыдущих имён").strong());
        } else {
            let mut changed = false;
            ui.horizontal_wrapped(|ui| {
                ui.label("Шаблон");
                changed |= ui
                    .add(
                        egui::TextEdit::singleline(&mut self.pattern.template)
                            .desired_width(225.)
                            .char_limit(255),
                    )
                    .changed();
                ui.label("Первый номер");
                changed |= ui
                    .add(egui::DragValue::new(&mut self.pattern.start).range(0..=999999))
                    .changed();
            });
            ui.horizontal_wrapped(|ui| {
                ui.label("Заменить");
                changed |= ui
                    .add(
                        egui::TextEdit::singleline(&mut self.pattern.find)
                            .desired_width(160.)
                            .char_limit(255)
                            .hint_text("Найти в имени"),
                    )
                    .changed();
                ui.label("на");
                changed |= ui
                    .add(
                        egui::TextEdit::singleline(&mut self.pattern.replacement)
                            .desired_width(160.)
                            .char_limit(255)
                            .hint_text("Новый текст"),
                    )
                    .changed();
            });
            ui.small("В шаблоне {имя} — имя после замены, {номер} — 001, 002, … Расширение сохраняется автоматически. Для одной замены оставьте {имя}.");
            if changed {
                self.confirm = false;
                preview(&mut self.rows, Some(&self.pattern));
            }
        }
        if !self.message.is_empty() {
            ui.label(&self.message);
        }
        let rows = if self.undo_mode {
            &mut self.undo
        } else {
            &mut self.rows
        };
        if rows.is_empty() {
            return;
        }
        ui.separator();
        if ui.button("Проверить заново").clicked() {
            self.confirm = false;
            preview(
                rows,
                if self.undo_mode {
                    None
                } else {
                    Some(&self.pattern)
                },
            );
        }
        let count = rows.iter().filter(|r| r.from != r.to).count();
        let errors = rows.iter().filter(|r| r.issue.is_some()).count();
        ui.label(format!(
            "Выбрано {}   •   Изменений {count}   •   Ошибок {errors}",
            rows.len()
        ));
        egui::ScrollArea::vertical()
            .id_salt("rename-preview")
            .max_height(280.)
            .auto_shrink([false, true])
            .show(ui, |ui| {
                for row in rows.iter() {
                    ui.small(row.dir.display().to_string());
                    ui.horizontal_wrapped(|ui| {
                        ui.label(&row.from);
                        ui.label("→");
                        ui.strong(&row.to);
                        if let Some(e) = &row.issue {
                            ui.colored_label(egui::Color32::LIGHT_RED, e);
                        } else if row.to == row.from {
                            ui.small("Без изменений");
                        }
                    });
                }
            });
        if self.confirm {
            ui.label(format!(
                "Подтвердите изменение имён {count} файлов по списку выше."
            ));
            if !self.undo_mode && !self.undo.is_empty() {
                ui.small("После новой операции отменить предыдущую уже не получится.");
            }
            ui.horizontal_wrapped(|ui| {
                if ui.button("Подтверждаю").clicked() {
                    self.commit();
                }
                if ui.button("Отказаться").clicked() {
                    self.confirm = false;
                }
            });
        } else if ui
            .add_enabled(
                count > 0 && errors == 0,
                egui::Button::new(if self.undo_mode {
                    "Вернуть имена…"
                } else {
                    "Переименовать…"
                }),
            )
            .clicked()
        {
            self.confirm = true;
        }
    }
}
