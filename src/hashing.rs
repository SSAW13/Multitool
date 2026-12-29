//! Read-only file operations. Work runs off the UI thread, including directory traversal.
use crate::dialog::{Dialogs, Request};
use eframe::egui;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashSet},
    fs::{self, File},
    io::Read,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering::Relaxed},
        mpsc::{self, Receiver, TryRecvError},
    },
    thread,
    time::Duration,
};

const STOPPED: &str = "Операция отменена";
const MAX_ENTRIES: usize = 200_000;
pub(super) const ERROR: egui::Color32 = egui::Color32::from_rgb(255, 182, 106);

#[derive(Default)]
pub(super) struct Progress {
    cancel: AtomicBool,
    read: AtomicU64,
    total: AtomicU64,
    files: AtomicU64,
}

impl Progress {
    pub fn check(&self) -> Result<(), String> {
        if self.cancel.load(Relaxed) {
            Err(STOPPED.into())
        } else {
            Ok(())
        }
    }
}

pub(super) struct Job<T> {
    progress: Arc<Progress>,
    receiver: Receiver<Result<T, String>>,
}

impl<T> Drop for Job<T> {
    fn drop(&mut self) {
        self.progress.cancel.store(true, Relaxed);
    }
}

impl<T: Send + 'static> Job<T> {
    pub fn start(work: impl FnOnce(&Progress) -> Result<T, String> + Send + 'static) -> Self {
        let progress = Arc::new(Progress::default());
        let shared = progress.clone();
        let (sender, receiver) = mpsc::channel();
        thread::spawn(move || {
            let result = work(&shared);
            let _ = sender.send(result);
        });
        Self { progress, receiver }
    }

    pub fn poll(&self, ui: &mut egui::Ui) -> Option<Result<T, String>> {
        let p = &self.progress;
        match self.receiver.try_recv() {
            Ok(result) => return Some(p.check().and(result)),
            Err(TryRecvError::Disconnected) => {
                return Some(Err("Фоновая задача завершилась с ошибкой".into()));
            }
            Err(TryRecvError::Empty) => (),
        }
        let total = p.total.load(Relaxed);
        let done = p.read.load(Relaxed);
        ui.horizontal_wrapped(|ui| {
            ui.spinner();
            ui.label(format!(
                "Обработано файлов: {}   •   Прочитано: {done} Б",
                p.files.load(Relaxed)
            ));
            if p.cancel.load(Relaxed) {
                ui.label("Отмена…");
            } else if ui.button("Отменить").clicked() {
                p.cancel.store(true, Relaxed);
            }
        });
        if total > 0 {
            ui.add(egui::ProgressBar::new(done as f32 / total as f32).show_percentage());
        }
        ui.ctx().request_repaint_after(Duration::from_millis(60));
        None
    }
}

pub(super) struct Fingerprint {
    pub path: PathBuf,
    pub size: u64,
    pub hash: String,
    pub data: Option<Vec<u8>>,
}

impl Fingerprint {
    pub fn same(&self, other: &Self) -> bool {
        self.size == other.size && self.hash == other.hash
    }
    pub fn show(&self, ui: &mut egui::Ui) {
        ui.label(format!("{}   •   {} Б", self.path.display(), self.size));
        ui.horizontal_wrapped(|ui| {
            if ui.button("Копировать SHA-256").clicked() {
                ui.ctx().copy_text(self.hash.clone());
            }
            ui.monospace(&self.hash);
        });
    }
}

fn linked(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        // Reparse points include junctions as well as symlinks.
        meta.file_attributes() & 0x400 != 0
    }
    #[cfg(not(windows))]
    meta.is_symlink()
}

fn info(path: &Path) -> Result<fs::Metadata, String> {
    fs::symlink_metadata(path).map_err(|e| format!("{} — {e}", path.display()))
}

fn fingerprint(path: &Path, limit: usize, progress: &Progress) -> Result<Fingerprint, String> {
    progress.check()?;
    let error = |e: std::io::Error| format!("{} — {e}", path.display());
    let meta = info(path)?;
    if linked(&meta) || !meta.is_file() {
        return Err(format!(
            "Выберите обычный файл без ссылок — {}",
            path.display()
        ));
    }
    let mut options = File::options();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let mut file = options.open(path).map_err(error)?;
    let before = file.metadata().map_err(error)?;
    if !before.is_file() {
        return Err("Ожидался обычный файл".into());
    }
    let mut hasher = Sha256::new();
    let mut data = (limit > 0 && before.len() <= limit as u64).then(Vec::new);
    let mut buf = vec![0; 128 * 1024];
    let mut size = 0u64;
    loop {
        progress.check()?;
        let n = file.read(&mut buf).map_err(error)?;
        if n == 0 {
            break;
        }
        size += n as u64;
        if size > before.len() {
            return Err(format!("Во время чтения файл вырос — {}", path.display()));
        }
        hasher.update(&buf[..n]);
        if let Some(copy) = &mut data {
            copy.extend_from_slice(&buf[..n]);
        }
        progress.read.fetch_add(n as u64, Relaxed);
    }
    let after = file.metadata().map_err(error)?;
    if size != before.len()
        || size != after.len()
        || before.modified().ok() != after.modified().ok()
    {
        return Err(format!(
            "Во время чтения файл изменился — {}",
            path.display()
        ));
    }
    progress.files.fetch_add(1, Relaxed);
    Ok(Fingerprint {
        path: path.to_owned(),
        size,
        hash: format!("{:x}", hasher.finalize()),
        data,
    })
}

pub(super) fn read_files(
    paths: &[PathBuf],
    limit: usize,
    p: &Progress,
) -> Result<Vec<Fingerprint>, String> {
    for path in paths {
        p.total.fetch_add(info(path)?.len(), Relaxed);
    }
    paths
        .iter()
        .map(|path| fingerprint(path, limit, p))
        .collect()
}

#[derive(Default)]
struct Duplicates {
    groups: Vec<Vec<PathBuf>>,
    files: usize,
    skipped: usize,
    errors: usize,
    first_error: Option<String>,
}

impl Duplicates {
    fn warn(&mut self, e: String) {
        self.errors += 1;
        self.first_error.get_or_insert(e);
    }
}

fn duplicates(roots: &[PathBuf], p: &Progress) -> Result<Duplicates, String> {
    let mut report = Duplicates::default();
    let mut pending = Vec::new();
    for root in roots {
        let meta = info(root)?;
        if linked(&meta) || !meta.is_dir() {
            return Err(format!("Выберите папку без ссылок — {}", root.display()));
        }
        pending.push(root.canonicalize().map_err(|e| e.to_string())?);
    }
    // Roots are canonical. Reject entries whose parents have since turned into links.
    let unchanged = |path: &Path| path.canonicalize().is_ok_and(|resolved| resolved == path);
    let mut seen = HashSet::new();
    let mut files = Vec::new();
    while let Some(dir) = pending.pop() {
        p.check()?;
        if !seen.insert(dir.clone()) {
            continue;
        }
        if !unchanged(&dir) {
            report.warn(format!(
                "Папка изменилась или недоступна — {}",
                dir.display()
            ));
            continue;
        }
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(e) => {
                report.warn(format!("{} — {e}", dir.display()));
                continue;
            }
        };
        for entry in entries {
            p.check()?;
            if seen.len() + pending.len() >= MAX_ENTRIES {
                return Err("Предел поиска — 200 000 объектов. Выберите меньшую папку.".into());
            }
            let path = match entry {
                Ok(entry) => entry.path(),
                Err(e) => {
                    report.warn(e.to_string());
                    continue;
                }
            };
            let m = match info(&path) {
                Ok(m) => m,
                Err(e) => {
                    report.warn(e);
                    continue;
                }
            };
            if linked(&m) {
                report.skipped += 1;
            } else if m.is_dir() {
                pending.push(path);
            } else if m.is_file() {
                if seen.insert(path.clone()) {
                    p.total.fetch_add(m.len(), Relaxed);
                    files.push(path);
                }
            } else {
                report.skipped += 1;
            }
        }
    }
    let mut groups = BTreeMap::new();
    for path in files {
        p.check()?;
        if !unchanged(&path) {
            report.warn(format!(
                "Путь изменился или недоступен — {}",
                path.display()
            ));
            continue;
        }
        match fingerprint(&path, 0, p) {
            Ok(f) => {
                report.files += 1;
                groups
                    .entry((f.size, f.hash))
                    .or_insert_with(Vec::new)
                    .push(path);
            }
            Err(e) => {
                p.check()?;
                report.warn(e);
            }
        }
    }
    report.groups = groups.into_values().filter(|v| v.len() > 1).collect();
    Ok(report)
}

fn verify(expected: &str, hash: &str) -> Result<bool, String> {
    let s = expected.trim();
    if s.len() != 64 || !s.bytes().all(|c| c.is_ascii_hexdigit()) {
        Err("Для SHA-256 укажите 64 шестнадцатеричные цифры".into())
    } else {
        Ok(s.eq_ignore_ascii_case(hash))
    }
}

pub(super) fn choose(
    ui: &mut egui::Ui,
    dialogs: &mut Dialogs,
    slot: usize,
    path: &mut Option<PathBuf>,
    label: &str,
) -> bool {
    let mut changed = false;
    ui.horizontal_wrapped(|ui| {
        if let Some(file) = dialogs.one(ui, label, Request::File(slot)) {
            *path = Some(file);
            changed = true;
        }
        if let Some(file) = path {
            ui.label(file.display().to_string());
        } else {
            ui.weak("Файл не выбран");
        }
    });
    changed
}

enum Output {
    Files(Vec<Fingerprint>),
    Groups(Duplicates),
}
#[derive(Default, PartialEq, Copy, Clone)]
enum Mode {
    #[default]
    Single,
    Pair,
    Duplicates,
}

#[derive(Default)]
pub struct Tool {
    mode: Mode,
    paths: [Option<PathBuf>; 2],
    expected: String,
    roots: Vec<PathBuf>,
    selected_group: usize,
    job: Option<Job<Output>>,
    result: Option<Result<Output, String>>,
}

impl Tool {
    fn select_directories(&mut self, ui: &mut egui::Ui, dialogs: &mut Dialogs) {
        ui.label("Поиск по размеру и SHA-256 во вложенных папках. Ссылки пропускаются, файлы не удаляются.");
        if let Some(roots) = dialogs.pick(ui, "Добавить папки", Request::Folders) {
            for root in roots {
                if !self.roots.contains(&root) {
                    self.roots.push(root);
                }
            }
            self.result = None;
        }
        self.roots.retain(|d| {
            ui.horizontal_wrapped(|ui| {
                let keep = !ui.small_button("Убрать").clicked();
                if !keep {
                    self.result = None;
                }
                ui.label(d.display().to_string());
                keep
            })
            .inner
        });
        if ui
            .add_enabled(!self.roots.is_empty(), egui::Button::new("Начать поиск"))
            .clicked()
        {
            self.result = None;
            self.selected_group = 0;
            let dirs = self.roots.clone();
            self.job = Some(Job::start(move |p| {
                duplicates(&dirs, p).map(Output::Groups)
            }));
        }
    }

    fn select_files(&mut self, ui: &mut egui::Ui, dialogs: &mut Dialogs) {
        let single = self.mode == Mode::Single;
        if choose(
            ui,
            dialogs,
            0,
            &mut self.paths[0],
            if single {
                "Выбрать файл"
            } else {
                "Первый файл"
            },
        ) {
            self.result = None;
        }
        if single {
            ui.add(
                egui::TextEdit::singleline(&mut self.expected)
                    .desired_width(f32::INFINITY)
                    .hint_text("Ожидаемый SHA-256, необязательно"),
            );
        } else if choose(ui, dialogs, 1, &mut self.paths[1], "Второй файл") {
            self.result = None;
        }
        let paths = &self.paths[..if single { 1 } else { 2 }];
        if ui
            .add_enabled(
                paths.iter().all(Option::is_some),
                egui::Button::new(if single {
                    "Вычислить SHA-256"
                } else {
                    "Сравнить"
                }),
            )
            .clicked()
        {
            let files: Vec<_> = paths.iter().flatten().cloned().collect();
            self.result = None;
            self.job = Some(Job::start(move |p| {
                read_files(&files, 0, p).map(Output::Files)
            }));
        }
    }

    pub fn show(&mut self, ui: &mut egui::Ui, dialogs: &mut Dialogs) {
        ui.add_enabled_ui(self.job.is_none(), |ui| {
            let old = self.mode;
            ui.horizontal_wrapped(|ui| {
                ui.selectable_value(&mut self.mode, Mode::Single, "Проверить SHA-256");
                ui.selectable_value(&mut self.mode, Mode::Pair, "Сравнить файлы");
                ui.selectable_value(&mut self.mode, Mode::Duplicates, "Найти дубликаты");
            });
            if old != self.mode {
                self.result = None;
            }
            ui.separator();
            match self.mode {
                Mode::Duplicates => self.select_directories(ui, dialogs),
                Mode::Single | Mode::Pair => self.select_files(ui, dialogs),
            }
        });
        if let Some(job) = &self.job
            && let Some(result) = job.poll(ui)
        {
            self.result = Some(result);
            self.job = None;
        }
        let Some(result) = &self.result else {
            return;
        };
        ui.separator();
        match result {
            Err(e) => {
                ui.colored_label(ERROR, e);
            }
            Ok(Output::Files(files)) => {
                for f in files {
                    f.show(ui);
                }
                if files.len() == 2 {
                    verdict(ui, files[0].same(&files[1]));
                } else if !self.expected.trim().is_empty() {
                    match verify(&self.expected, &files[0].hash) {
                        Ok(true) => {
                            ui.colored_label(super::ACCENT, "Хеш совпадает с ожидаемым");
                        }
                        Ok(false) => {
                            ui.colored_label(ERROR, "Хеш отличается от ожидаемого");
                        }
                        Err(e) => {
                            ui.colored_label(ERROR, e);
                        }
                    }
                }
            }
            Ok(Output::Groups(report)) => {
                ui.label(format!("Проверено файлов: {}   •   Групп дубликатов: {}   •   Ссылок и специальных файлов пропущено: {}",report.files,report.groups.len(),report.skipped));
                if let Some(e) = &report.first_error {
                    ui.colored_label(ERROR, format!("Ошибок: {}. Первая — {e}", report.errors));
                }
                egui::ScrollArea::vertical().max_height(380.).show_rows(
                    ui,
                    24.,
                    report.groups.len(),
                    |ui, range| {
                        for i in range {
                            let group = &report.groups[i];
                            ui.horizontal(|ui| {
                                ui.label(format!("Группа {} · {} файлов", i + 1, group.len()));
                                if ui.button("Показать пути").clicked() {
                                    self.selected_group = i;
                                }
                            });
                        }
                    },
                );
                let i = self.selected_group;
                if let Some(group) = report.groups.get(i) {
                    ui.strong(format!("Группа {}", i + 1));
                    egui::ScrollArea::vertical()
                        .id_salt("duplicate_paths")
                        .max_height(250.)
                        .show_rows(ui, 24., group.len(), |ui, range| {
                            for path in &group[range] {
                                ui.add(egui::Label::new(path.display().to_string()).truncate())
                                    .on_hover_text(path.display().to_string());
                            }
                        });
                }
            }
        }
    }
}

pub(super) fn verdict(ui: &mut egui::Ui, same: bool) {
    if same {
        ui.colored_label(super::ACCENT, "Размер и SHA-256 совпадают");
    } else {
        ui.colored_label(ERROR, "Файлы отличаются");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn known_hash_and_validation() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("тест");
        fs::write(&path, b"abc").unwrap();
        let result = fingerprint(&path, 3, &Progress::default()).unwrap();
        assert_eq!(
            result.hash,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert!(verify(&result.hash.to_uppercase(), &result.hash).unwrap());
        assert!(!verify(&"0".repeat(64), &result.hash).unwrap());
        assert!(verify(&"x".repeat(64), &result.hash).is_err());
        assert!(verify("abc", &result.hash).is_err());
    }
    #[test]
    fn chunked_binary_and_cancel() {
        let dir = tempfile::tempdir().unwrap();
        let a = dir.path().join("a");
        let b = dir.path().join("b");
        let bytes = vec![255; 300_000];
        fs::write(&a, &bytes).unwrap();
        fs::write(&b, &bytes).unwrap();
        let p = Progress::default();
        let result = read_files(&[a.clone(), b], 16, &p).unwrap();
        assert!(result[0].same(&result[1]) && result[0].data.is_none());
        assert_eq!(p.read.load(Relaxed), 600_000);
        p.cancel.store(true, Relaxed);
        assert!(matches!(fingerprint(&a,16,&p),Err(e) if e==STOPPED));
    }
    #[test]
    fn selected_roots_only() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("root");
        let nested = root.join("подпапка");
        fs::create_dir_all(&nested).unwrap();
        let outside = temp.path().join("outside");
        fs::write(&outside, "abc").unwrap();
        fs::write(root.join("a"), "abc").unwrap();
        fs::write(nested.join("b"), "abc").unwrap();
        fs::write(nested.join("c"), "abd").unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&outside, root.join("link")).unwrap();
            std::os::unix::fs::symlink(temp.path(), nested.join("loop")).unwrap();
        }
        let report = duplicates(&[root, nested], &Progress::default()).unwrap();
        assert_eq!(
            (report.files, report.groups.len(), report.groups[0].len()),
            (3, 1, 2)
        );
        assert_eq!(fs::read(outside).unwrap(), b"abc");
    }
}
