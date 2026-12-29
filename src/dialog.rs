//! One native picker per app. Only owned paths cross back into egui.
use eframe::egui;
use std::{
    future::Future,
    path::PathBuf,
    pin::Pin,
    sync::mpsc::{self, Receiver, TryRecvError},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Request {
    File(usize),
    Files,
    Folder,
    Folders,
    Capture,
    Export(&'static str),
    Recording(&'static str),
}
type Paths = Vec<PathBuf>;
type Task = Pin<Box<dyn Future<Output = Option<Paths>> + Send>>;

fn single(f: impl Future<Output = Option<rfd::FileHandle>> + Send + 'static) -> Task {
    Box::pin(async move { f.await.map(|v| vec![v.path().to_owned()]) })
}
fn multiple(f: impl Future<Output = Option<Vec<rfd::FileHandle>>> + Send + 'static) -> Task {
    Box::pin(async move {
        f.await
            .map(|v| v.into_iter().map(|x| x.path().to_owned()).collect())
    })
}

impl Request {
    // Construct the native future on the main thread (AppKit sheets require this).
    // Only the worker polls it, including portal I/O on Linux.
    fn native(self) -> Task {
        let picker = rfd::AsyncFileDialog::new();
        match self {
            Self::File(_) => single(picker.pick_file()),
            Self::Files => multiple(picker.pick_files()),
            Self::Folder => single(picker.pick_folder()),
            Self::Folders => multiple(picker.pick_folders()),
            Self::Capture => single(
                picker
                    .add_filter("PCAP / PCAPNG", &["pcap", "pcapng", "cap"])
                    .pick_file(),
            ),
            Self::Export(ext) | Self::Recording(ext) => single(
                picker
                    .add_filter(ext, &[ext])
                    .set_file_name(format!("capture.{ext}"))
                    .save_file(),
            ),
        }
    }
}

struct Pending {
    kind: Request,
    receiver: Receiver<Option<Paths>>,
    abandoned: bool,
}

#[derive(Default)]
pub struct Dialogs {
    pending: Option<Pending>,
    ready: Option<(Request, Paths)>,
    error: Option<String>,
}

impl Dialogs {
    #[cfg(test)]
    pub(crate) fn simulate_choice(&mut self, kind: Request, path: PathBuf) {
        self.ready = Some((kind, vec![path]));
    }
    pub fn leave(&mut self) {
        self.ready = None;
        self.error = None;
        if let Some(p) = &mut self.pending {
            p.abandoned = true;
        }
    }
    fn start(&mut self, ctx: &egui::Context, kind: Request, task: Task) {
        if self.pending.is_some() {
            return;
        }
        self.error = None;
        let (send, receiver) = mpsc::channel();
        let wake = ctx.clone();
        let spawned = std::thread::Builder::new()
            .name("file-dialog".into())
            .spawn(move || {
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    pollster::block_on(task)
                }));
                if let Ok(paths) = result {
                    let _ = send.send(paths);
                }
                drop(send);
                wake.request_repaint();
            });
        match spawned {
            Ok(_) => {
                self.pending = Some(Pending {
                    kind,
                    receiver,
                    abandoned: false,
                })
            }
            Err(e) => self.error = Some(format!("Не удалось открыть окно выбора — {e}")),
        }
        ctx.request_repaint();
    }
    pub fn poll(&mut self) {
        // A result is valid only for this render and its original control.
        self.ready = None;
        let Some(p) = &self.pending else {
            return;
        };
        let result = match p.receiver.try_recv() {
            Err(TryRecvError::Empty) => return,
            other => other,
        };
        let p = self.pending.take().unwrap();
        if p.abandoned {
            return;
        }
        match result {
            Ok(Some(paths)) if !paths.is_empty() => self.ready = Some((p.kind, paths)),
            Ok(_) => {} // rfd returns None for cancellation or an unavailable backend.
            Err(_) => self.error = Some("Не удалось завершить выбор. Повторите попытку.".into()),
        }
    }
    pub fn status(&mut self, ui: &mut egui::Ui) {
        if let Some(p) = &self.pending {
            ui.horizontal_wrapped(|ui| {
                ui.spinner();
                ui.label(if p.abandoned {
                    "Закройте предыдущее окно выбора. Результат будет отброшен."
                } else {
                    "Ожидание выбора в системном окне…"
                });
            });
        }
        if let Some(e) = &self.error {
            ui.colored_label(egui::Color32::LIGHT_RED, e);
        }
    }
    pub fn waiting(&self) -> bool {
        self.pending.as_ref().is_some_and(|p| !p.abandoned)
    }
    pub fn locked(&self) -> bool {
        // Do not let a click change a mode or file slot in the delivery frame.
        self.waiting() || self.ready.is_some()
    }
    pub fn pick(&mut self, ui: &mut egui::Ui, label: &str, kind: Request) -> Option<Paths> {
        let clicked = ui
            .add_enabled(self.pending.is_none(), egui::Button::new(label))
            .clicked();
        if self.ready.as_ref().is_some_and(|(k, _)| *k == kind) {
            ui.ctx().request_repaint();
            return self.ready.take().map(|(_, paths)| paths);
        }
        if clicked && self.pending.is_none() {
            match std::panic::catch_unwind(|| kind.native()) {
                Ok(task) => self.start(ui.ctx(), kind, task),
                Err(_) => self.error = Some("Не удалось создать системное окно выбора.".into()),
            }
        }
        None
    }
    pub fn one(&mut self, ui: &mut egui::Ui, label: &str, kind: Request) -> Option<PathBuf> {
        self.pick(ui, label, kind)?.pop()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    fn finish(d: &mut Dialogs) {
        let start = Instant::now();
        while d.pending.is_some() {
            assert!(start.elapsed() < Duration::from_secs(3));
            d.poll();
            std::thread::yield_now();
        }
    }

    #[test]
    fn delayed_selection_cancel_reopen_and_late_reply() {
        let ctx = egui::Context::default();
        for kind in [
            Request::File(0),
            Request::File(1),
            Request::Files,
            Request::Folder,
            Request::Folders,
            Request::Capture,
            Request::Export("pcap"),
            Request::Recording("pcapng"),
        ] {
            let mut d = Dialogs::default();
            for (cancel, leave) in [(true, false), (false, false), (false, true), (false, false)] {
                let (tx, rx) = mpsc::channel();
                let ui_thread = std::thread::current().id();
                d.start(
                    &ctx,
                    kind,
                    Box::pin(async move {
                        assert_ne!(ui_thread, std::thread::current().id());
                        rx.recv_timeout(Duration::from_secs(3)).unwrap()
                    }),
                );
                d.start(
                    &ctx,
                    Request::Folder,
                    Box::pin(async { panic!("duplicate") }),
                );
                for _ in 0..5 {
                    d.poll();
                    assert!(d.waiting());
                }
                if leave {
                    d.leave();
                    assert!(!d.waiting());
                }
                let paths = vec![PathBuf::from("тест")];
                tx.send((!cancel).then_some(paths.clone())).unwrap();
                finish(&mut d);
                assert!(d.error.is_none());
                assert_eq!(d.ready.take(), (!cancel && !leave).then_some((kind, paths)));
            }
        }
    }
    #[test]
    fn result_belongs_to_one_slot_and_is_consumed_once() {
        let ctx = egui::Context::default();
        let mut d = Dialogs::default();
        d.start(
            &ctx,
            Request::File(1),
            Box::pin(async { Some(vec!["second".into()]) }),
        );
        finish(&mut d);
        assert!(d.locked());
        let _ = ctx.run(Default::default(), |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                assert_eq!(d.one(ui, "a", Request::File(0)), None);
                assert_eq!(d.one(ui, "b", Request::File(1)), Some("second".into()));
                assert_eq!(d.one(ui, "again", Request::File(1)), None);
            });
        });
        assert!(!d.locked());
    }

    #[test]
    fn worker_failure_is_reported_and_recoverable() {
        let mut d = Dialogs::default();
        let ctx = egui::Context::default();
        d.start(
            &ctx,
            Request::Files,
            Box::pin(async { panic!("test failure") }),
        );
        finish(&mut d);
        assert!(d.error.is_some());
        d.start(&ctx, Request::Files, Box::pin(async { None }));
        finish(&mut d);
        assert!(d.error.is_none());
    }
}

#[cfg(all(test, target_os = "linux"))]
mod wayland;
