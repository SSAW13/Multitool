#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]
mod calculator;
mod compare;
mod convert;
mod dialog;
mod hashing;
mod home;
mod rename;
use home::Page;
mod generator;
mod network;
use eframe::egui::{self, Color32, RichText, Vec2, vec2};
use generator::{Options, Secret, Session};
use std::time::{Duration, Instant};

const ACCENT: Color32 = Color32::from_rgb(99, 229, 193);
const INK: Color32 = Color32::from_rgb(16, 23, 31);
const CARD: Color32 = Color32::from_rgb(29, 39, 51);
const MUTED: Color32 = Color32::from_rgb(167, 183, 199);
const TTL: Duration = Duration::from_secs(30);

fn harden() -> std::io::Result<()> {
    #[cfg(unix)]
    {
        let limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: limit is initialized and valid for this synchronous call.
        if unsafe { libc::setrlimit(libc::RLIMIT_CORE, &limit) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    #[cfg(target_os = "linux")]
    // SAFETY: PR_SET_DUMPABLE takes an integer flag, no pointers.
    if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0usize, 0usize, 0usize, 0usize) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

fn main() -> eframe::Result {
    let demo = std::env::args_os().nth(1).is_some_and(|a| a == "--demo");
    let native = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size(if demo {
                Page::Network.size()
            } else {
                Page::Home.size()
            })
            .with_min_inner_size([420., 480.]),
        ..Default::default()
    };
    eframe::run_native(
        "Multitool",
        native,
        Box::new(move |cc| {
            harden()?;
            style(&cc.egui_ctx);
            let mut network = network::Analyzer::default();
            if demo {
                network.open(None);
            }
            Ok(Box::new(App {
                network,
                page: if demo { Page::Network } else { Page::Home },
                tools: Default::default(),
                session: Session::new()?,
                options: Options::default(),
                output: None,
                message: None,
            }))
        }),
    )
}

#[derive(Default)]
struct Tools {
    dialogs: dialog::Dialogs,
    hash: Option<hashing::Tool>,
    calc: Option<calculator::Tool>,
    convert: Option<convert::Tool>,
    rename: Option<rename::Tool>,
    compare: Option<compare::Tool>,
}

struct App {
    network: network::Analyzer,
    page: Page,
    tools: Tools,
    session: Session,
    options: Options,
    output: Option<(Secret, Instant)>,
    message: Option<&'static str>,
}

fn card() -> egui::Frame {
    egui::Frame::new()
        .fill(CARD)
        .inner_margin(18)
        .corner_radius(14)
}

impl App {
    fn clear(&mut self) {
        self.output = None;
        self.message = None;
    }

    fn expire(&mut self, focused: bool, now: Instant) {
        if !focused || self.output.as_ref().is_some_and(|(_, end)| now >= *end) {
            self.clear();
        }
    }

    fn panel(&mut self, ui: &mut egui::Ui, focused: bool) {
        ui.add_space(5.);
        let before = self.options;
        card().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.label("Длина");
                ui.spacing_mut().slider_width = (ui.available_width() - 70.).max(60.);
                ui.add(egui::Slider::new(
                    &mut self.options.length,
                    generator::LENGTH,
                ));
            });
            ui.separator();
            ui.checkbox(&mut self.options.mixed, "Строчные и заглавные буквы");
            ui.checkbox(&mut self.options.digits, "Цифры   0–9");
            ui.checkbox(&mut self.options.symbols, "Спецсимволы   ! @ # $ %");
            ui.checkbox(&mut self.options.cyrillic, "Добавить кириллицу   а–я, ё");
        });
        if before != self.options {
            self.clear();
        }
        let button = egui::Button::new(
            RichText::new("Сгенерировать пароль")
                .strong()
                .size(17.)
                .color(INK),
        )
        .fill(ACCENT)
        .corner_radius(11);
        if ui.add_sized([ui.available_width(), 46.], button).clicked() && focused {
            self.clear();
            match self.session.generate(self.options) {
                Ok(secret) => self.output = Some((secret, Instant::now() + TTL)),
                Err(error) => self.message = Some(error),
            }
        }
        card().show(ui, |ui| {
            ui.set_width(ui.available_width());
            let active = self.output.is_some();
            let width = ui.available_width();
            let columns = (width / 12.).floor().max(1.) as usize;
            let lines = if active {
                self.options.length.div_ceil(columns)
            } else {
                1
            };
            let (rect, _) =
                ui.allocate_exact_size(Vec2::new(width, 24. * lines as f32), egui::Sense::hover());
            let mut reveal = false;
            ui.add_enabled_ui(active, |ui| {
                ui.horizontal_wrapped(|ui| {
                    reveal = ui
                        .button("Удерживать для показа")
                        .is_pointer_button_down_on();
                    if ui.button("Копировать").clicked()
                        && let Some((secret, _)) = &self.output
                    {
                        ui.ctx().copy_text(secret.to_string());
                        self.message = Some("Скопировано в системный буфер обмена");
                    }
                    if ui.button("Очистить").clicked() {
                        self.clear();
                    }
                });
            });
            let painter = ui.painter();
            if let Some((secret, end)) = &self.output {
                // Render individual glyphs so the full password isn't cached as a text layout.
                for (i, ch) in secret.chars().enumerate() {
                    let pos =
                        rect.min + vec2(12. * (i % columns) as f32, 24. * (i / columns) as f32);
                    painter.text(
                        pos,
                        egui::Align2::LEFT_TOP,
                        if reveal { ch } else { '•' },
                        egui::FontId::monospace(19.),
                        ACCENT,
                    );
                }
                let left = end.saturating_duration_since(Instant::now());
                ui.ctx()
                    .request_repaint_after(left.min(Duration::from_secs(1)));
                ui.label(
                    RichText::new(format!("Удаление через {} с", left.as_secs_f32().ceil()))
                        .small()
                        .color(MUTED),
                );
            } else {
                painter.text(
                    rect.left_center(),
                    egui::Align2::LEFT_CENTER,
                    "Здесь появится пароль",
                    egui::FontId::proportional(16.),
                    MUTED,
                );
            }
        });
        if let Some(message) = self.message {
            ui.colored_label(ACCENT, message);
        }
        ui.label(
            RichText::new(
                "При потере фокуса пароль удаляется. Копия может остаться в истории буфера обмена.",
            )
            .size(14.)
            .color(MUTED),
        );
    }
}

impl App {
    fn navigate(&mut self, ctx: &egui::Context, page: Page) {
        if self.page == page {
            return;
        }
        self.clear();
        self.network.stop();
        self.tools.dialogs.leave();
        self.page = page;
        if !ctx.input(|i| i.viewport().maximized.unwrap_or(false)) {
            ctx.send_viewport_cmd(egui::ViewportCommand::InnerSize(page.size()));
        }
        ctx.request_repaint();
    }
    fn render(&mut self, ctx: &egui::Context) {
        self.tools.dialogs.poll();
        let focused = ctx.input(|i| i.focused);
        self.expire(focused, Instant::now());
        if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
            self.clear();
        }
        egui::CentralPanel::default()
            .frame(egui::Frame::new().fill(INK).inner_margin(24))
            .show(ctx, |ui| {
                if self.page != Page::Home {
                    let mut back = false;
                    ui.horizontal_wrapped(|ui| {
                        back = ui.button("На главную").clicked();
                        ui.label(RichText::new(self.page.info().0).size(23.).strong());
                    });
                    ui.separator();
                    if back {
                        self.navigate(ctx, Page::Home);
                        return;
                    }
                }
                self.tools.dialogs.status(ui);
                egui::ScrollArea::vertical()
                    .id_salt(self.page)
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        ui.push_id(self.page, |ui| {
                            ui.set_width(ui.available_width());
                            if self.tools.dialogs.locked() {
                                ui.disable();
                            }
                            match self.page {
                                Page::Home => {
                                    let page = home::show(ui);
                                    self.navigate(ctx, page);
                                }
                                Page::Password => self.panel(ui, focused),
                                Page::Network => self.network.show(ui, &mut self.tools.dialogs),
                                Page::Hash => self
                                    .tools
                                    .hash
                                    .get_or_insert_default()
                                    .show(ui, &mut self.tools.dialogs),
                                Page::Calculator => {
                                    self.tools.calc.get_or_insert_default().show(ui)
                                }
                                Page::Convert => self
                                    .tools
                                    .convert
                                    .get_or_insert_default()
                                    .show(ui, &mut self.tools.dialogs),
                                Page::Rename => self
                                    .tools
                                    .rename
                                    .get_or_insert_default()
                                    .show(ui, &mut self.tools.dialogs),
                                Page::Compare => self
                                    .tools
                                    .compare
                                    .get_or_insert_default()
                                    .show(ui, &mut self.tools.dialogs),
                            }
                        });
                    });
            });
    }
}
impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _: &mut eframe::Frame) {
        self.render(ctx);
    }
}

#[test]
fn clears_on_blur_and_timeout() {
    let now = Instant::now();
    let mut app = App {
        network: Default::default(),
        page: Page::Password,
        tools: Default::default(),
        session: Session::new().unwrap(),
        options: Options::default(),
        output: None,
        message: None,
    };
    for (focused, time) in [(false, now), (true, now + TTL)] {
        app.output = Some((app.session.generate(app.options).unwrap(), now + TTL));
        app.expire(true, now);
        assert!(app.output.is_some());
        app.expire(focused, time);
        assert!(app.output.is_none());
    }
}

fn style(ctx: &egui::Context) {
    ctx.send_viewport_cmd(egui::ViewportCommand::ContentProtected(true));
    ctx.set_visuals(egui::Visuals::dark());
    ctx.style_mut(|s| {
        s.spacing.item_spacing = vec2(10., 9.);
        s.spacing.interact_size.y = 25.;
        s.spacing.icon_width = 20.;
        s.visuals.selection.bg_fill = Color32::from_rgb(28, 122, 105);
        s.visuals.override_text_color = Some(Color32::from_rgb(231, 239, 248));
        s.visuals.widgets.inactive.bg_fill = Color32::from_rgb(47, 62, 79);
        s.text_styles
            .insert(egui::TextStyle::Body, egui::FontId::proportional(16.));
        s.text_styles
            .insert(egui::TextStyle::Button, egui::FontId::proportional(15.));
    });
}
#[cfg(all(test, target_os = "linux"))]
mod navigation_test;

#[test]
fn home_clears_password_and_stops_analyzer() {
    let ctx = egui::Context::default();
    let mut app = App {
        network: Default::default(),
        page: Page::Password,
        tools: Default::default(),
        session: Session::new().unwrap(),
        options: Options::default(),
        output: None,
        message: None,
    };
    app.output = Some((
        app.session.generate(app.options).unwrap(),
        Instant::now() + TTL,
    ));
    app.navigate(&ctx, Page::Home);
    assert!(app.output.is_none());
    app.navigate(&ctx, Page::Network);
    app.network.open(None);
    assert!(app.network.running());
    app.navigate(&ctx, Page::Home);
    assert!(!app.network.running());
}
