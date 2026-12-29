//! A bounded exact line alignment for UTF-8 documents, with streaming fallback.
use super::hashing::{self, ERROR, Fingerprint, Job, Progress};
use crate::dialog::Dialogs;
use eframe::egui::{self, Color32, RichText};
use std::{collections::HashMap, path::PathBuf};

const MAX_BYTES: usize = 2 * 1024 * 1024;
const MAX_LINES: usize = 3000;
const LIMIT: &str = "Построчно — UTF-8 до 2 МиБ и 3 000 строк на сторону. Остальные файлы сравниваются по размеру и SHA-256.";

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
enum Kind {
    Same,
    Added,
    Removed,
    Changed,
}
struct Line {
    left: Option<usize>,
    right: Option<usize>,
    kind: Kind,
}
struct Comparison {
    a: Vec<String>,
    b: Vec<String>,
    lines: Vec<Line>,
    counts: [usize; 3],
}

fn align(a: &str, b: &str, p: &Progress) -> Result<Comparison, String> {
    if a.len() > MAX_BYTES || b.len() > MAX_BYTES {
        return Err(LIMIT.into());
    }
    let split = |s: &str| {
        s.split_inclusive('\n')
            .take(MAX_LINES + 1)
            .map(str::to_owned)
            .collect::<Vec<_>>()
    };
    let a = split(a);
    let b = split(b);
    if a.len() > MAX_LINES || b.len() > MAX_LINES {
        return Err(LIMIT.into());
    }
    // Intern once so the LCS loop compares integers even for repeated long lines.
    let mut ids = HashMap::new();
    let ids: Vec<_> = a
        .iter()
        .chain(&b)
        .map(|s| {
            let next = ids.len();
            *ids.entry(s.as_str()).or_insert(next)
        })
        .collect();
    let (left, right) = ids.split_at(a.len());
    let stride = right.len() + 1;
    let mut lengths = vec![0u16; stride * (left.len() + 1)];
    for i in (0..left.len()).rev() {
        p.check()?;
        for j in (0..right.len()).rev() {
            let at = i * stride + j;
            lengths[at] = if left[i] == right[j] {
                1 + lengths[at + stride + 1]
            } else {
                lengths[at + 1].max(lengths[at + stride])
            };
        }
    }
    let (mut i, mut j) = (0, 0);
    let mut lines = Vec::new();
    let mut counts = [0; 3];
    while i < left.len() || j < right.len() {
        p.check()?;
        if i < left.len() && j < right.len() && left[i] == right[j] {
            lines.push(Line {
                left: Some(i),
                right: Some(j),
                kind: Kind::Same,
            });
            i += 1;
            j += 1;
            continue;
        }
        let (start_a, start_b) = (i, j);
        while i < left.len() || j < right.len() {
            if i < left.len() && j < right.len() && left[i] == right[j] {
                break;
            }
            let at = i * stride + j;
            if j == right.len() || (i < left.len() && lengths[at + stride] >= lengths[at + 1]) {
                i += 1;
            } else {
                j += 1;
            }
        }
        for k in 0..(i - start_a).max(j - start_b) {
            let old = (start_a + k < i).then_some(start_a + k);
            let new = (start_b + k < j).then_some(start_b + k);
            let kind = match (old, new) {
                (Some(_), Some(_)) => {
                    counts[2] += 1;
                    Kind::Changed
                }
                (Some(_), None) => {
                    counts[1] += 1;
                    Kind::Removed
                }
                _ => {
                    counts[0] += 1;
                    Kind::Added
                }
            };
            lines.push(Line {
                left: old,
                right: new,
                kind,
            });
        }
    }
    Ok(Comparison {
        a,
        b,
        lines,
        counts,
    })
}

struct ResultView {
    files: Vec<Fingerprint>,
    diff: Result<Comparison, String>,
}
fn compare_files(paths: &[PathBuf], p: &Progress) -> Result<ResultView, String> {
    let mut files = hashing::read_files(paths, MAX_BYTES, p)?;
    let mut text = |i: usize| {
        let data = files[i].data.take().ok_or_else(|| LIMIT.to_string())?;
        if data.contains(&0) {
            return Err(
                "В файле обнаружены нулевые байты. Использовано бинарное сравнение.".to_owned(),
            );
        }
        String::from_utf8(data).map_err(|_| {
            "Файл содержит данные вне UTF-8. Использовано бинарное сравнение.".to_owned()
        })
    };
    let diff = text(0).and_then(|a| text(1).and_then(|b| align(&a, &b, p)));
    p.check()?;
    Ok(ResultView { files, diff })
}

fn visible(line: &str) -> String {
    let (content, suffix) = if let Some(s) = line.strip_suffix("\r\n") {
        (s, "  ↵ CRLF")
    } else if let Some(s) = line.strip_suffix('\n') {
        (s, "  ↵")
    } else {
        (line, "  [конец]")
    };
    let mut result = content.chars().take(500).collect::<String>();
    if result.len() < content.len() {
        result.push('…');
    }
    result.push_str(suffix);
    result
}

impl Comparison {
    fn show(&self, ui: &mut egui::Ui, changes_only: &mut bool) {
        let [added, removed, changed] = self.counts;
        if self.counts == [0; 3] {
            ui.colored_label(super::ACCENT, "Тексты совпадают");
            return;
        }
        ui.horizontal_wrapped(|ui| {
            ui.colored_label(super::ACCENT, format!("+ Добавлено {added}"));
            ui.colored_label(Color32::LIGHT_RED, format!("− Удалено {removed}"));
            ui.colored_label(ERROR, format!("~ Изменено {changed}"));
            ui.checkbox(changes_only, "Только различия");
        });
        ui.small(
            "Слева исходный текст, справа новый. Нажмите строку, чтобы скопировать её целиком.",
        );
        let rows: Vec<_> = self
            .lines
            .iter()
            .filter(|l| !*changes_only || l.kind != Kind::Same)
            .collect();
        egui::ScrollArea::vertical()
            .id_salt("aligned")
            .max_height(380.)
            .show_rows(ui, 23., rows.len(), |ui, range| {
                for row in &rows[range] {
                    let (mark, color) = match row.kind {
                        Kind::Changed => ("~", ERROR),
                        Kind::Added => ("+", super::ACCENT),
                        Kind::Removed => ("−", Color32::LIGHT_RED),
                        Kind::Same => (" ", super::MUTED),
                    };
                    ui.columns(2, |cols| {
                        if let Some(i) = row.left {
                            cell(&mut cols[0], mark, color, i, &self.a[i]);
                        }
                        if let Some(i) = row.right {
                            cell(&mut cols[1], mark, color, i, &self.b[i]);
                        }
                    });
                }
            });
    }
}
fn cell(ui: &mut egui::Ui, mark: &str, color: Color32, i: usize, line: &str) {
    let shown = visible(line);
    let text = RichText::new(format!("{mark} {:4}  {shown}", i + 1))
        .monospace()
        .color(color);
    if ui
        .add(
            egui::Label::new(text)
                .truncate()
                .sense(egui::Sense::click()),
        )
        .on_hover_text(shown)
        .clicked()
    {
        ui.ctx().copy_text(line.to_owned());
    }
}

#[derive(Default)]
pub struct Tool {
    files: bool,
    paths: [Option<PathBuf>; 2],
    text: [String; 2],
    job: Option<Job<ResultView>>,
    result: Option<Result<ResultView, String>>,
    changes_only: bool,
}

impl Tool {
    pub fn show(&mut self, ui: &mut egui::Ui, dialogs: &mut Dialogs) {
        ui.add_enabled_ui(self.job.is_none(), |ui| {
            ui.horizontal_wrapped(|ui| {
                let previous = self.files;
                ui.selectable_value(&mut self.files, false, "Два текста");
                ui.selectable_value(&mut self.files, true, "Два файла");
                if previous != self.files {
                    self.result = None;
                }
                if ui.button("Очистить").clicked() {
                    self.paths = Default::default();
                    self.text = Default::default();
                    self.result = None;
                }
            });
            ui.small(LIMIT);
            if self.files {
                if hashing::choose(ui, dialogs, 0, &mut self.paths[0], "Исходный файл")
                {
                    self.result = None;
                }
                if hashing::choose(ui, dialogs, 1, &mut self.paths[1], "Новый файл") {
                    self.result = None;
                }
            } else {
                ui.columns(2, |cols| {
                    for (i, col) in cols.iter_mut().enumerate() {
                        col.label(if i == 0 {
                            "Исходный текст"
                        } else {
                            "Новый текст"
                        });
                        egui::ScrollArea::vertical()
                            .id_salt(("editor", i))
                            .max_height(170.)
                            .show(col, |ui| {
                                if ui
                                    .add(
                                        egui::TextEdit::multiline(&mut self.text[i])
                                            .code_editor()
                                            .desired_rows(7)
                                            .desired_width(f32::INFINITY),
                                    )
                                    .changed()
                                {
                                    self.result = None;
                                }
                            });
                    }
                });
            }
            if ui
                .add_enabled(
                    !self.files || self.paths.iter().all(Option::is_some),
                    egui::Button::new("Сравнить"),
                )
                .clicked()
            {
                self.result = None;
                self.job = Some(if self.files {
                    let paths: Vec<_> = self.paths.iter().flatten().cloned().collect();
                    Job::start(move |p| compare_files(&paths, p))
                } else {
                    let [a, b] = self.text.clone();
                    Job::start(move |p| {
                        Ok(ResultView {
                            files: vec![],
                            diff: align(&a, &b, p),
                        })
                    })
                });
            }
        });
        if let Some(job) = &self.job
            && let Some(result) = job.poll(ui)
        {
            self.result = Some(result);
            self.job = None;
        }
        if let Some(result) = &self.result {
            ui.separator();
            match result {
                Err(e) => {
                    ui.colored_label(ERROR, e);
                }
                Ok(view) => {
                    if let [a, b] = view.files.as_slice() {
                        hashing::verdict(ui, a.same(b));
                        ui.collapsing("Размеры и SHA-256", |ui| {
                            a.show(ui);
                            b.show(ui);
                        });
                    }
                    match &view.diff {
                        Ok(diff) => diff.show(ui, &mut self.changes_only),
                        Err(e) => {
                            ui.colored_label(ERROR, e);
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn unicode_edits_and_alignment() {
        let diff = align(
            "ёлка\n山\nминус\nконец\n",
            "🎉\nёлка\nлес\nконец\n",
            &Progress::default(),
        )
        .unwrap();
        assert_eq!(diff.counts, [1, 1, 1]);
        assert_eq!(
            diff.lines.iter().map(|l| l.kind).collect::<Vec<_>>(),
            [
                Kind::Added,
                Kind::Same,
                Kind::Changed,
                Kind::Removed,
                Kind::Same
            ]
        );
    }
    #[test]
    fn empty_repeats_and_terminators() {
        for (left, right, expected) in [
            ("", "", [0, 0, 0]),
            ("", "x\n", [1, 0, 0]),
            ("a\na\n", "a\n", [0, 1, 0]),
            ("a\r\n", "a\n", [0, 0, 1]),
            ("a", "a\n", [0, 0, 1]),
        ] {
            assert_eq!(
                align(left, right, &Progress::default()).unwrap().counts,
                expected
            );
        }
    }
    #[test]
    fn files_text_binary_and_large_fallback() {
        let dir = tempfile::tempdir().unwrap();
        let paths = [dir.path().join("a"), dir.path().join("b")];
        for (i, s) in ["строка", "строка!"].iter().enumerate() {
            std::fs::write(&paths[i], s).unwrap();
        }
        assert_eq!(
            compare_files(&paths, &Progress::default())
                .unwrap()
                .diff
                .unwrap()
                .counts,
            [0, 0, 1]
        );
        for bytes in [
            vec![0, 255],
            vec![b'a'; MAX_BYTES + 1],
            vec![b'\n'; MAX_LINES + 1],
        ] {
            std::fs::write(&paths[1], bytes).unwrap();
            let view = compare_files(&paths, &Progress::default()).unwrap();
            assert!(view.diff.is_err());
            assert!(!view.files[0].same(&view.files[1]));
        }
    }
}
