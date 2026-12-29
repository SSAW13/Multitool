//! Inject events only into this test window. No desktop automation or live capture.
use super::*;
use egui::{Event, PointerButton, RawInput, ViewportCommand, pos2};
use winit::platform::x11::EventLoopBuilderExtX11;
struct Walk {
    app: App,
    step: usize,
    frame: usize,
    done: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl eframe::App for Walk {
    fn raw_input_hook(&mut self, _: &egui::Context, input: &mut RawInput) {
        input.events.clear();
        if self.step >= 14 || self.frame < 6 {
            return;
        }
        let i = self.step / 2;
        let pos = if self.step.is_multiple_of(2) {
            pos2(125. + 375. * (i % 2) as f32, 160. + 108. * (i / 2) as f32)
        } else {
            pos2(60., 37.)
        };
        input.events.push(Event::PointerMoved(pos));
        if matches!(self.frame, 7 | 8) {
            input.events.push(Event::PointerButton {
                pos,
                button: PointerButton::Primary,
                pressed: self.frame == 7,
                modifiers: Default::default(),
            });
        }
    }
    fn update(&mut self, ctx: &egui::Context, _: &mut eframe::Frame) {
        self.app.render(ctx);
        ctx.request_repaint();
        if self.step >= 14 {
            self.done.store(true, std::sync::atomic::Ordering::SeqCst);
            ctx.send_viewport_cmd(ViewportCommand::Close);
            return;
        }
        let expected = if self.step.is_multiple_of(2) {
            home::TOOLS[self.step / 2]
        } else {
            Page::Home
        };
        if self.app.page == expected {
            eprintln!("Открыт экран {expected:?}");
            self.step += 1;
            self.frame = 0;
        } else {
            self.frame += 1;
            if self.frame > 25 {
                ctx.send_viewport_cmd(ViewportCommand::Close);
            }
        }
    }
}

#[test]
#[ignore = "Требуется графический сеанс X11 или XWayland"]
fn linux_window_all_seven_cards_and_return() {
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };
    let done = Arc::new(AtomicBool::new(false));
    let finished = done.clone();
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default().with_inner_size(Page::Home.size()),
        event_loop_builder: Some(Box::new(|b| {
            b.with_x11().with_any_thread(true);
        })),
        ..Default::default()
    };
    eframe::run_native(
        "Multitool — UI test",
        options,
        Box::new(move |cc| {
            style(&cc.egui_ctx);
            let app = App {
                network: Default::default(),
                page: Page::Home,
                tools: Default::default(),
                session: Session::new()?,
                options: Options::default(),
                output: None,
                message: None,
            };
            Ok(Box::new(Walk {
                app,
                step: 0,
                frame: 0,
                done: finished,
            }))
        }),
    )
    .unwrap();
    assert!(
        done.load(Ordering::SeqCst),
        "Не пройден маршрут по всем карточкам"
    );
}
