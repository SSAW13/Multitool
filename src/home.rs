use super::{ACCENT, CARD, MUTED};
use eframe::egui::{self, Color32, FontId, RichText, Stroke, vec2};

#[derive(Default, Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Page {
    #[default]
    Home,
    Password,
    Network,
    Hash,
    Calculator,
    Convert,
    Rename,
    Compare,
}
pub const TOOLS: [Page; 7] = [
    Page::Password,
    Page::Network,
    Page::Hash,
    Page::Calculator,
    Page::Convert,
    Page::Rename,
    Page::Compare,
];
impl Page {
    pub fn info(self) -> (&'static str, &'static str) {
        match self {
            Self::Home => ("Multitool", ""),
            Self::Password => ("Генератор паролей", "Длина, регистр и набор символов"),
            Self::Network => ("Сетевой анализатор", "Захват трафика, PCAP и PCAPNG"),
            Self::Hash => ("Хеширование файлов", "SHA-256, проверка и поиск копий"),
            Self::Calculator => ("Сетевой калькулятор", "IPv4, IPv6, DNS и TCP-порт"),
            Self::Convert => ("Конвертер", "Base64, HEX, URL и Unix-время"),
            Self::Rename => ("Пакетное переименование", "Шаблоны, замена и предпросмотр"),
            Self::Compare => ("Сравнение текста и файлов", "Различия по строкам и хешам"),
        }
    }
    pub fn size(self) -> egui::Vec2 {
        match self {
            Self::Home => vec2(790., 600.),
            Self::Password => vec2(580., 620.),
            Self::Network | Self::Compare => vec2(1120., 760.),
            _ => vec2(940., 720.),
        }
    }
}

pub fn show(ui: &mut egui::Ui) -> Page {
    ui.label(RichText::new("Multitool").size(33.).strong());
    ui.label(RichText::new("Инструменты").size(17.).color(ACCENT));
    ui.add_space(9.);
    let columns = if ui.available_width() >= 675. { 2 } else { 1 };
    let width = (ui.available_width() - 10. * (columns - 1) as f32) / columns as f32;
    let mut next = Page::Home;
    for row in TOOLS.chunks(columns) {
        ui.horizontal(|ui| {
            for &page in row {
                let (title, subtitle) = page.info();
                let (rect, response) =
                    ui.allocate_exact_size(vec2(width, 99.), egui::Sense::click());
                response.widget_info(|| {
                    egui::WidgetInfo::labeled(egui::WidgetType::Button, true, title)
                });
                let hover = response.hovered() || response.has_focus();
                let p = ui.painter();
                p.rect_filled(
                    rect,
                    13.,
                    if hover {
                        Color32::from_rgb(35, 58, 68)
                    } else {
                        CARD
                    },
                );
                if hover {
                    p.rect_stroke(
                        rect,
                        13.,
                        Stroke::new(1_f32, ACCENT),
                        egui::StrokeKind::Inside,
                    );
                }
                let start = rect.min + vec2(18., 21.);
                p.text(
                    start,
                    egui::Align2::LEFT_TOP,
                    title,
                    FontId::proportional(19.),
                    Color32::WHITE,
                );
                p.text(
                    start + vec2(0., 32.),
                    egui::Align2::LEFT_TOP,
                    subtitle,
                    FontId::proportional(15.),
                    MUTED,
                );
                let a = rect.right_center() - vec2(23., 0.);
                p.line_segment([a - vec2(5., 6.), a], Stroke::new(2_f32, ACCENT));
                p.line_segment([a, a + vec2(-5., 6.)], Stroke::new(2_f32, ACCENT));
                if response
                    .on_hover_cursor(egui::CursorIcon::PointingHand)
                    .clicked()
                {
                    next = page;
                }
            }
        });
    }
    next
}
