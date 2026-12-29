//! Run separately from the X11 smoke test (one winit event loop per process).
use super::*;
use crate::{App, Page, Session};
use std::{
    process::Command,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
use winit::platform::wayland::EventLoopBuilderExtWayland;

// Match only portal requests from this test process, not another app's picker.
fn portal_open() -> bool {
    let output = |args: &[&str]| {
        let out = Command::new("busctl")
            .arg("--user")
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success());
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
    let pid = std::process::id().to_string();
    let tree = output(&["tree", "org.freedesktop.portal.Desktop"]);
    output(&["--no-legend", "list"]).lines().any(|line| {
        let mut words = line.split_whitespace();
        let Some(id) = words.next().and_then(|v| v.strip_prefix(':')) else {
            return false;
        };
        words.next() == Some(pid.as_str())
            && tree.contains(&format!("/request/{}/", id.replace('.', "_")))
    })
}

struct Probe {
    app: App,
    opened: Option<Instant>,
    requested: bool,
    frames: u32,
    start: Instant,
    verified: Arc<AtomicBool>,
    scaled: bool,
    last: Instant,
    max_gap: Duration,
}
impl eframe::App for Probe {
    fn update(&mut self, ctx: &egui::Context, _: &mut eframe::Frame) {
        self.app.render(ctx);
        ctx.request_repaint_after(Duration::from_millis(40));
        if self.start.elapsed() > Duration::from_secs(22) {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            return;
        }
        if self.app.network.running() {
            return;
        }
        let d = &mut self.app.tools.dialogs;
        if self.opened.is_none() {
            if !self.requested {
                self.requested = true;
                let kind = Request::Capture;
                d.start(ctx, kind, kind.native());
            }
            if portal_open() {
                self.opened = Some(Instant::now());
                self.last = Instant::now();
                eprintln!("GNOME portal request active");
            }
            return;
        }
        let elapsed = self.opened.unwrap().elapsed();
        if !d.waiting() {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            return;
        }
        self.frames += 1;
        self.max_gap = self.max_gap.max(self.last.elapsed());
        self.last = Instant::now();
        if elapsed.as_secs() >= 4 && !self.scaled {
            ctx.set_zoom_factor(1.25);
            self.scaled = true;
        }
        if elapsed >= Duration::from_secs(10) {
            let active = portal_open();
            eprintln!(
                "Wayland: {elapsed:?}, {} frames, longest gap {:?}, zoom {}, portal active {active}",
                self.frames,
                self.max_gap,
                ctx.zoom_factor()
            );
            self.verified.store(
                active
                    && self.frames > 20
                    && self.max_gap < Duration::from_secs(3)
                    && (ctx.zoom_factor() - 1.25).abs() < 0.01,
                Ordering::SeqCst,
            );
            self.app.navigate(ctx, Page::Home);
            assert!(!self.app.tools.dialogs.waiting());
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
    }
}

#[test]
#[ignore = "Requires GNOME Wayland and an XDG portal. Leave the chooser open for ten seconds."]
fn wayland_portal_stays_responsive() {
    let verified = Arc::new(AtomicBool::new(false));
    let flag = verified.clone();
    let opts = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default().with_inner_size(Page::Network.size()),
        event_loop_builder: Some(Box::new(|b| {
            b.with_wayland().with_any_thread(true);
        })),
        ..Default::default()
    };
    eframe::run_native(
        "Multitool — Wayland test",
        opts,
        Box::new(move |cc| {
            crate::style(&cc.egui_ctx);
            let mut app = App {
                network: Default::default(),
                page: Page::Network,
                tools: Default::default(),
                session: Session::new()?,
                options: Default::default(),
                output: None,
                message: None,
            };
            app.network.open(None);
            Ok(Box::new(Probe {
                app,
                opened: None,
                requested: false,
                frames: 0,
                start: Instant::now(),
                verified: flag,
                scaled: false,
                last: Instant::now(),
                max_gap: Duration::ZERO,
            }))
        }),
    )
    .unwrap();
    assert!(verified.load(Ordering::SeqCst));
}
