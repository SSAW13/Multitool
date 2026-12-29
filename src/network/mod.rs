mod analysis;
mod files;
mod source;
use crate::dialog::{Dialogs, Request};
use multitool::offline::Format;
#[cfg(test)]
mod tests;

use super::{ACCENT, CARD, INK, MUTED};
use analysis::{CAP, Filter, History, Row};
use chrono::DateTime;
use eframe::egui::{self, Color32, RichText, vec2};
use multitool::{Event, Interface};
use source::Source;
use std::{path::PathBuf, sync::mpsc::TryRecvError, time::Duration};

const WARN: Color32 = Color32::from_rgb(255, 182, 106);
const BLUE: Color32 = Color32::from_rgb(139, 188, 255);

fn clock(us: i64) -> String {
    DateTime::from_timestamp_micros(us)
        .map(|t| t.format("%H:%M:%S%.3f").to_string())
        .unwrap_or_default()
}

#[derive(Default)]
pub struct Analyzer {
    devices: Vec<Interface>,
    selected: Option<usize>,
    live_tab: bool,
    record: bool,
    format: Format,
    chosen: Option<PathBuf>,
    destination: Option<PathBuf>,
    recording: Option<files::Recording>,
    path: Option<PathBuf>,
    interfaces: Vec<String>,
    exporting: bool,
    source: Option<Source>,
    offline: bool,
    history: History,
    filter: Filter,
    status: String,
    error: Option<String>,
    label: String,
    diag: Option<usize>,
    origin: String,
    first: Option<i64>,
}

impl Analyzer {
    #[cfg(test)]
    pub fn running(&self) -> bool {
        self.source.is_some()
    }
    pub fn stop(&mut self) {
        self.chosen = None;
        self.record = false;
        if self.source.take().is_some() {
            self.status = if self.exporting {
                "Экспорт остановлен. Файл может быть неполным."
            } else {
                "Остановлено"
            }
            .into();
            self.exporting = false;
            if let Some(recording) = self.recording.take() {
                match recording.finish() {
                    Ok(n) => self.status = format!("Сохранено пакетов: {n}"),
                    Err(e) => self.error = Some(e),
                }
            }
            self.destination = None;
            self.record = false;
        }
    }
    fn refresh(&mut self) {
        self.selected = None;

        self.devices.clear();
        self.error = None;
        match source::interfaces() {
            Ok(devices) => self.devices = devices,
            Err(e) => self.error = Some(e),
        }
    }
    fn reset(&mut self) {
        self.stop();
        self.interfaces.clear();
        self.path = None;
        self.history = History::default();
        self.filter = Filter::default();
        self.error = None;
        self.diag = None;
        self.first = None;
        self.status.clear();
        self.origin.clear();
        self.label.clear();
    }
    pub fn open(&mut self, path: Option<PathBuf>) {
        self.reset();
        self.live_tab = false;
        self.offline = true;
        self.path = path.clone();

        self.origin = path
            .as_ref()
            .and_then(|p| p.file_name())
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "demo.pcap".into());
        if path.is_none() {
            self.history.addresses.push("192.0.2.10".parse().unwrap());
            self.label = "demo.example".into();
        }
        self.status = "Чтение PCAP…".into();
        self.source = Some(Source::offline(path));
    }
    fn start(&mut self, index: usize) {
        let destination = if self.record {
            let Some(path) = self.chosen.take() else {
                return;
            };
            Some(path)
        } else {
            None
        };
        self.reset();
        self.record = destination.is_some();
        self.destination = destination;
        self.offline = false;
        self.origin = self.devices[index].name.clone();
        match Source::live(&self.origin, self.destination.is_some()) {
            Ok(s) => {
                self.source = Some(s);
                self.status = "Открытие…".into();
            }
            Err(e) => {
                self.error = Some(e);
                self.destination = None;
                self.record = false;
            }
        }
    }
    fn poll(&mut self, ctx: &egui::Context) {
        for _ in 0..256 {
            let Some(source) = &self.source else {
                return;
            };
            match source.events.try_recv() {
                Ok(Event::Packet(p)) => {
                    let first = *self.first.get_or_insert(p.us);
                    if self.offline && self.history.total == 0 {
                        self.history.mark = Some(first);
                    }
                    self.history.add(p);
                }
                Ok(Event::Interfaces(names)) => {
                    if names.len() > 1 {
                        self.format = Format::Ng;
                    }
                    self.interfaces = names;
                }
                Ok(Event::Exported(n)) => {
                    self.stop();
                    self.status = format!("Экспортировано пакетов: {n}");
                }
                Ok(Event::Recorded(p, encoded)) => {
                    let result = self
                        .recording
                        .as_mut()
                        .ok_or_else(|| "Запись не включена".to_string())
                        .and_then(|r| r.append(&p, &encoded));
                    if let Err(e) = result {
                        self.stop();
                        self.error = Some(e);
                        return;
                    }
                    self.history.add(p);
                }
                Ok(Event::Ready(ips, link)) => {
                    if let Some(path) = &self.destination {
                        match files::Recording::start(path, self.format, &self.origin, link) {
                            Ok(w) => self.recording = Some(w),
                            Err(e) => {
                                self.stop();
                                self.error = Some(e);
                                return;
                            }
                        }
                    }
                    self.history.addresses = ips;
                    self.status = if self.recording.is_some() {
                        "Идёт запись пакетов"
                    } else {
                        "Идёт захват метаданных"
                    }
                    .into();
                }
                Ok(Event::Done(count)) => {
                    self.stop();
                    self.status = format!("Офлайн · пропущено записей: {count}");
                }
                Ok(Event::Error(e)) => {
                    self.stop();
                    self.error = Some(e);
                }
                Err(TryRecvError::Disconnected) => {
                    self.stop();
                    self.error = Some(
                        "Источник закрылся без ответа. Проверьте драйвер и разрешения.".into(),
                    );
                }
                Err(TryRecvError::Empty) => break,
            }
        }
        if self.source.is_some() {
            if self.offline && !self.exporting {
                ctx.request_repaint_after(Duration::from_millis(15));
            } else {
                ctx.request_repaint_after(Duration::from_millis(60));
            }
        }
    }

    fn formats(&mut self, ui: &mut egui::Ui) {
        if self.interfaces.len() <= 1 {
            ui.selectable_value(&mut self.format, Format::Pcap, "PCAP");
        }
        ui.selectable_value(&mut self.format, Format::Ng, "PCAPNG");
    }
    fn controls(&mut self, ui: &mut egui::Ui, dialogs: &mut Dialogs) {
        let busy = self.source.is_some();
        ui.horizontal_wrapped(|ui| {
            ui.add_enabled_ui(!busy, |ui| {
                if ui.selectable_label(!self.live_tab, "Офлайн").clicked() && self.live_tab {
                    self.reset();
                    self.live_tab = false;
                    self.record = false;
                }
                if ui.selectable_label(self.live_tab, "Захват").clicked() && !self.live_tab {
                    self.reset();
                    self.live_tab = true;
                    self.offline = false;
                    self.refresh();
                }
            });
            ui.separator();
            if self.live_tab {
                ui.add_enabled_ui(!busy, |ui| {
                    egui::ComboBox::from_id_salt("interface")
                        .width(188.)
                        .selected_text(
                            self.selected
                                .map(|i| self.devices[i].name.as_str())
                                .unwrap_or("Выберите интерфейс"),
                        )
                        .show_ui(ui, |ui| {
                            for (i, d) in self.devices.iter().enumerate() {
                                ui.selectable_value(
                                    &mut self.selected,
                                    Some(i),
                                    format!(
                                        "{}  {}  {}",
                                        d.name,
                                        if d.loopback {
                                            "loopback"
                                        } else {
                                            &d.description
                                        },
                                        d.addresses
                                            .iter()
                                            .map(ToString::to_string)
                                            .collect::<Vec<_>>()
                                            .join(", ")
                                    ),
                                );
                            }
                        });
                    if ui.button("Обновить").clicked() {
                        self.refresh();
                    }
                });
                ui.add_enabled(
                    !busy,
                    egui::Checkbox::new(&mut self.record, "Записать пакеты"),
                );
                if !self.record {
                    self.chosen = None;
                }
                if !self.record
                    && ui
                        .add_enabled(!busy && self.selected.is_some(), egui::Button::new("Старт"))
                        .clicked()
                    && let Some(i) = self.selected
                {
                    self.start(i);
                }
            } else {
                if let Some(path) = ui
                    .add_enabled_ui(!busy, |ui| {
                        dialogs.one(ui, "Открыть файл", Request::Capture)
                    })
                    .inner
                {
                    self.open(Some(path));
                }
                if ui.add_enabled(!busy, egui::Button::new("Демо")).clicked() {
                    self.open(None);
                }
                if !busy && !self.interfaces.is_empty() {
                    self.formats(ui);
                    let ext = self.format.extension();
                    if let Some(path) = dialogs.one(ui, "Экспорт всего файла", Request::Export(ext))
                    {
                        let out = path.with_extension(ext);
                        self.exporting = true;
                        self.error = None;
                        self.status = "Экспорт…".into();
                        self.source = Some(Source::export(self.path.clone(), out, self.format));
                    }
                }
            }
            if self.source.is_some()
                && ui
                    .button(if self.destination.is_some() {
                        "Стоп и сохранить"
                    } else {
                        "Стоп"
                    })
                    .clicked()
            {
                self.stop();
            }
            if ui
                .add_enabled(!busy, egui::Button::new("Очистить"))
                .clicked()
            {
                self.reset();
                self.record = false;
            }
        });
        if self.live_tab && self.record {
            ui.colored_label(WARN,"Файл может содержать личные данные и открытый текст. Записывайте только разрешённый трафик.");
            if let Some(path) = &self.destination {
                ui.label(path.display().to_string());
            } else {
                ui.horizontal_wrapped(|ui| {
                    let previous = self.format;
                    self.formats(ui);
                    if previous != self.format {
                        self.chosen = None;
                    }
                    let ext = self.format.extension();
                    if let Some(path) =
                        dialogs.one(ui, "Выбрать файл записи", Request::Recording(ext))
                    {
                        self.chosen = Some(path.with_extension(ext));
                    }
                    if let Some(path) = &self.chosen {
                        ui.label(path.display().to_string());
                        if ui
                            .add_enabled(
                                self.selected.is_some(),
                                egui::Button::new("Подтверждаю · начать запись"),
                            )
                            .clicked()
                            && let Some(i) = self.selected
                        {
                            self.start(i);
                        }
                    }
                });
            }
        } else if self.live_tab {
            ui.small("Только метаданные в памяти. Запись пакетов выключена. При выходе захват остановится.");
        } else if self.interfaces.len() > 1 {
            ui.small(format!("Интерфейсов: {}. У PCAP один канал. Для сохранения всех интерфейсов выбран PCAPNG.",self.interfaces.len()));
        } else {
            ui.small("PCAP и PCAPNG до 512 МиБ. Экспорт включает все исходные пакеты с содержимым, независимо от фильтра.");
        }
        if let Some(e) = &self.error {
            ui.colored_label(WARN, e);
        }
        if !self.origin.is_empty() {
            ui.horizontal_wrapped(|ui| {
                ui.colored_label(ACCENT, format!("{}   {}", self.origin, self.status));
                let h = &self.history;
                ui.label(format!(
                    "{} пак.   {} Б   TCP {}   UDP {}   DNS {}   Сигналы {}",
                    h.total,
                    h.bytes,
                    h.tcp,
                    h.total - h.tcp,
                    h.dns,
                    h.alerts
                ));
            });
        }
    }

    fn observation(&mut self, ui: &mut egui::Ui) {
        egui::Frame::new().fill(CARD).inner_margin(12).corner_radius(10).show(ui,|ui|{
            ui.set_width(ui.available_width());
            ui.horizontal_wrapped(|ui|{
                ui.label(RichText::new("Наблюдение").strong());
                ui.add(egui::TextEdit::singleline(&mut self.label).desired_width(162.).hint_text("Домен или метка"));
                if ui.add_enabled(if !self.live_tab {self.first.is_some()} else {self.source.is_some()},egui::Button::new(if !self.live_tab {"От начала файла"}else{"Отметить сейчас"})).clicked() {
                    if self.offline {self.history.mark=self.first;}
                    else {
                        self.history.mark=Some(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_micros() as i64);
                        let listeners=analysis::listeners();
                        self.diag=listeners.as_ref().map(|s|s.len());
                        self.history.listeners=listeners.unwrap_or_default();
                    }
                }
                if let Some(t)=self.history.mark {
                    ui.colored_label(BLUE,format!("{} UTC + 60 с",clock(t)));
                    ui.checkbox(&mut self.filter.marked,"Только окно");
                    if let Some(n)=self.diag {ui.label(format!("LISTEN: {n}"));}
                    else if !self.offline {ui.small("LISTEN недоступен");}
                }
            });
            let domain=self.label.trim().trim_end_matches('.').to_ascii_lowercase();
            let matches=|name:&str|!domain.is_empty() && (name==domain || name.strip_suffix(&domain).is_some_and(|s|s.ends_with('.')));
            if self.history.mark.is_some() {
                let mut count=0;
                let mut dns=0;
                let mut ips=0;
                for row in self.history.rows.iter().filter(|r|r.in_window(self.history.mark)) {
                    count+=1;
                    if row.p.dns.as_ref().is_some_and(|d|matches(&d.name)){dns+=1;}
                    if row.domains.iter().any(|d|matches(d)){ips+=1;}
                }
                ui.small(format!("В окне из буфера: {count} пак.   •   DNS по домену: {dns}   •   Совпадений IP по DNS: {ips}   •   Нажмите строку для новой отметки"));
            }
            ui.label(RichText::new("Время и DNS не доказывают связь с сайтом. Общие IP, HTTPS, DoH и кэш ограничивают выводы.").color(MUTED).size(14.));
        });
    }
    pub fn show(&mut self, ui: &mut egui::Ui, dialogs: &mut Dialogs) {
        self.poll(ui.ctx());
        self.controls(ui, dialogs);
        self.observation(ui);
        ui.horizontal_wrapped(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut self.filter.text)
                    .desired_width(155.)
                    .hint_text("IP, порт или домен"),
            );
            self.filter.text.make_ascii_lowercase();
            for name in ["Все", "TCP", "UDP", "DNS"] {
                ui.selectable_value(
                    &mut self.filter.protocol,
                    if name == "Все" { "" } else { name },
                    name,
                );
            }
            ui.checkbox(&mut self.filter.local, "Вход и локальные");
            ui.checkbox(&mut self.filter.alerts, "Только сигналы");
            if ui.button("Сброс").clicked() {
                self.filter = Filter::default();
            }
        });
        let rows: Vec<_> = self
            .history
            .rows
            .iter()
            .rev()
            .filter(|r| self.filter.matches(r, self.history.mark))
            .collect();
        ui.horizontal_wrapped(|ui| {
            ui.small(format!(
                "Показано {} из {}   /   буфер {CAP}",
                rows.len(),
                self.history.rows.len()
            ));
            ui.label(
                RichText::new("За 10 с: SYN на ≥5 портов или ≥3 отказов")
                    .color(WARN)
                    .size(13.),
            );
            ui.label(
                RichText::new("Локальный или редкий порт сам по себе не означает атаку")
                    .color(MUTED)
                    .size(13.),
            );
        });
        ui.separator();
        let mark = self.history.mark;
        let mut next = None;
        egui::ScrollArea::horizontal()
            .id_salt("columns")
            .show(ui, |ui| {
                let widths = column_widths(&rows, ui.available_width());
                let width = widths.iter().sum::<f32>();
                ui.set_min_width(width);
                line(
                    ui,
                    &widths,
                    [
                        "Время UTC",
                        "Источник",
                        "Назначение",
                        "Протокол",
                        "Байты",
                        "Направл.",
                        "Событие / DNS",
                    ],
                    MUTED,
                    CARD,
                );
                let height = (ui.available_height() - 56.).max(156.);
                egui::ScrollArea::vertical()
                    .id_salt("packets")
                    .max_height(height)
                    .auto_shrink([false, false])
                    .show_rows(ui, 22., rows.len(), |ui, range| {
                        for i in range {
                            let r = rows[i];
                            let p = &r.p;
                            let flag = if p.syn() {
                                " SYN"
                            } else if p.syn_ack() {
                                " SYN+ACK"
                            } else if p.reset() {
                                " RST"
                            } else {
                                ""
                            };
                            let mut details = r.notes.join(" · ");
                            if let Some(d) = &p.dns {
                                details = d.name.clone();
                            }
                            if !r.domains.is_empty() {
                                details.push_str(&format!("  IP по DNS: {}", r.domains.join(", ")));
                            }
                            if self.interfaces.len() > 1 {
                                details = format!("#{}  {}", p.interface, details);
                            }
                            let color = if r.alert {
                                WARN
                            } else if p.dns.is_some() {
                                ACCENT
                            } else {
                                Color32::from_gray(224)
                            };
                            let bg = if r.alert {
                                Color32::from_rgb(61, 44, 35)
                            } else if r.in_window(mark) {
                                Color32::from_rgb(25, 43, 61)
                            } else if i % 2 == 0 {
                                CARD
                            } else {
                                INK
                            };
                            let response = line(
                                ui,
                                &widths,
                                [
                                    &clock(p.us),
                                    &p.src.to_string(),
                                    &p.dst.to_string(),
                                    &format!("{}{flag}", p.protocol()),
                                    &p.bytes.to_string(),
                                    r.direction,
                                    &details,
                                ],
                                color,
                                bg,
                            );
                            if response
                                .on_hover_text(format!(
                                    "{} → {}\n{}\n{}\nНажмите, чтобы отметить время",
                                    p.src,
                                    p.dst,
                                    details,
                                    self.interfaces
                                        .get(p.interface)
                                        .map(String::as_str)
                                        .unwrap_or(&self.origin)
                                ))
                                .clicked()
                            {
                                next = Some(p.us);
                            }
                        }
                    });
            });
        if let Some(t) = next {
            self.history.mark = Some(t);
        }
        ui.label(
            RichText::new(
                "IP, порты и DNS видны в памяти. Для удаления результатов нажмите «Очистить».",
            )
            .size(13.)
            .color(MUTED),
        );
    }
}

fn column_widths(rows: &[&Row], available: f32) -> [f32; 7] {
    let v6 = rows
        .iter()
        .any(|r| r.p.src.is_ipv6() && !r.p.src.ip().is_loopback());
    let addr = if v6 { 355. } else { 170. };
    [
        118.,
        addr,
        addr,
        110.,
        65.,
        90.,
        (available - 383. - addr * 2.).max(355.),
    ]
}
fn line(
    ui: &mut egui::Ui,
    widths: &[f32; 7],
    fields: [&str; 7],
    color: Color32,
    bg: Color32,
) -> egui::Response {
    let (rect, response) =
        ui.allocate_exact_size(vec2(widths.iter().sum(), 22.), egui::Sense::click());
    ui.painter().rect_filled(
        rect,
        3.,
        if response.hovered() {
            bg.gamma_multiply(1.4)
        } else {
            bg
        },
    );
    let mut x = rect.left();
    for (field, &width) in fields.into_iter().zip(widths) {
        let clip = egui::Rect::from_min_size(egui::pos2(x, rect.top()), vec2(width, 22.));
        ui.painter().with_clip_rect(clip).text(
            egui::pos2(x + 4., rect.center().y),
            egui::Align2::LEFT_CENTER,
            field,
            egui::FontId::monospace(13.),
            color,
        );
        x += width;
    }
    response
}
