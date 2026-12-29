//! Offline prefix math and two separate, explicitly requested diagnostics.
use eframe::egui::{self, RichText};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::time::{Duration, Instant};

const TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug)]
struct Network {
    prefix: u8,
    first: IpAddr,
    last: IpAddr,
    mask: IpAddr,
    inverse: IpAddr,
    count: String,
    hosts: Option<(IpAddr, IpAddr)>,
}

fn calculate(text: &str) -> Result<Network, &'static str> {
    let (addr, suffix) = text
        .trim()
        .split_once('/')
        .ok_or("Укажите префикс через /, например 192.0.2.7/24")?;
    let ip: IpAddr = addr
        .trim()
        .parse()
        .map_err(|_| "Проверьте адрес IPv4 или IPv6")?;
    let prefix = suffix
        .trim()
        .parse::<u8>()
        .map_err(|_| "После / требуется целое число")?;
    let (value, bits, all) = match ip {
        IpAddr::V4(a) => (u32::from(a) as u128, 32, u32::MAX as u128),
        IpAddr::V6(a) => (u128::from(a), 128, u128::MAX),
    };
    if prefix > bits {
        return Err(if ip.is_ipv4() {
            "Префикс IPv4 от 0 до 32"
        } else {
            "Префикс IPv6 от 0 до 128"
        });
    }
    let from_bits = |v: u128| {
        if ip.is_ipv4() {
            IpAddr::V4(Ipv4Addr::from(v as u32))
        } else {
            IpAddr::V6(Ipv6Addr::from(v))
        }
    };
    let inverse = all.checked_shr(prefix.into()).unwrap_or_default();
    let mask = all ^ inverse;
    let first = value & mask;
    let last = first | inverse;
    let hosts = ip.is_ipv4().then(|| {
        let skip = u128::from(prefix < 31);
        (from_bits(first + skip), from_bits(last - skip))
    });
    let count = inverse
        .checked_add(1)
        .map(|n| n.to_string())
        .unwrap_or_else(|| "340282366920938463463374607431768211456".into());
    Ok(Network {
        prefix,
        first: from_bits(first),
        last: from_bits(last),
        mask: from_bits(mask),
        inverse: from_bits(inverse),
        count,
        hosts,
    })
}

fn hostname(text: &str) -> Result<String, &'static str> {
    let name = text.trim();
    let bare = name.strip_suffix('.').unwrap_or(name);
    if bare.is_empty()
        || bare.len() > 253
        || bare.parse::<IpAddr>().is_ok()
        || bare.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return Err(
            "Введите одно доменное имя без схемы, пути и порта. Для IDN используйте Punycode.",
        );
    }
    Ok(name.to_owned())
}

fn endpoint(addr: &str, port: &str) -> Result<SocketAddr, &'static str> {
    let ip = addr
        .trim()
        .parse::<IpAddr>()
        .map_err(|_| "Для TCP укажите один IP без маски или диапазона")?;
    let port = port
        .trim()
        .parse::<u16>()
        .ok()
        .filter(|&p| p != 0)
        .ok_or("Порт должен быть от 1 до 65535")?;
    if ip.is_unspecified()
        || ip.is_multicast()
        || ip == Ipv4Addr::BROADCAST
        || matches!(ip, IpAddr::V6(v) if v.to_ipv4_mapped().is_some_and(|a| a.is_multicast() || a.is_unspecified() || a.is_broadcast()))
    {
        return Err("Требуется конкретный одноадресный IP");
    }
    Ok(SocketAddr::new(ip, port))
}

enum Reply {
    Resolved(String, Vec<IpAddr>),
    Connected(SocketAddr, Duration),
}

type Response = Result<Reply, String>;

struct Job {
    rx: Receiver<(Response, Duration)>,
    started: Instant,
    label: String,
}

pub struct Tool {
    cidr: String,
    domain: String,
    address: String,
    port: String,
    job: Option<Job>,
    reply: Option<Response>,
}

impl Default for Tool {
    fn default() -> Self {
        Self {
            cidr: "192.0.2.7/24".into(),
            domain: String::new(),
            address: String::new(),
            port: String::new(),
            job: None,
            reply: None,
        }
    }
}

impl Tool {
    fn start(&mut self, label: String, work: impl FnOnce() -> Response + Send + 'static) {
        let (tx, rx) = mpsc::channel();
        self.reply = None;
        let started = Instant::now();
        match std::thread::Builder::new().spawn(move || {
            let result = work();
            let _ = tx.send((result, started.elapsed()));
        }) {
            Ok(_) => self.job = Some(Job { rx, started, label }),
            Err(err) => self.reply = Some(Err(format!("Не удалось запустить проверку: {err}"))),
        }
    }

    fn poll(&mut self, ui: &mut egui::Ui) {
        if let Some(job) = &self.job {
            let expired = job.started.elapsed() >= TIMEOUT;
            match job.rx.try_recv() {
                Ok((reply, elapsed)) => {
                    self.reply = Some(if elapsed >= TIMEOUT {
                        Err(format!("{} — вышло время ожидания", job.label))
                    } else {
                        reply
                    });
                    self.job = None;
                }
                Err(TryRecvError::Disconnected) => {
                    self.reply = Some(Err("Проверка прервана".into()));
                    self.job = None;
                }
                Err(TryRecvError::Empty) => {
                    if expired {
                        ui.colored_label(
                            egui::Color32::LIGHT_RED,
                            format!(
                                "{} — таймаут. Ждём завершения системного вызова.",
                                job.label
                            ),
                        );
                    } else {
                        ui.label(format!("{}…", job.label));
                    }
                }
            }
        }
    }

    fn resolve(&mut self) {
        match hostname(&self.domain) {
            Err(e) => self.reply = Some(Err(e.into())),
            Ok(name) => self.start(format!("DNS для {name}"), move || {
                let mut ips = Vec::new();
                for a in (name.as_str(), 0)
                    .to_socket_addrs()
                    .map_err(|e| format!("DNS для {name} — {e}"))?
                {
                    if !ips.contains(&a.ip()) {
                        ips.push(a.ip());
                    }
                }
                if ips.is_empty() {
                    Err(format!("Для {name} не найдены IP-адреса"))
                } else {
                    Ok(Reply::Resolved(name, ips))
                }
            }),
        }
    }

    fn connect(&mut self) {
        match endpoint(&self.address, &self.port) {
            Err(e) => self.reply = Some(Err(e.into())),
            Ok(addr) => self.start(format!("TCP {addr}"), move || {
                let start = Instant::now();
                match TcpStream::connect_timeout(&addr, TIMEOUT) {
                    Ok(_socket) => Ok(Reply::Connected(addr, start.elapsed())),
                    Err(e) => Err(format!(
                        "TCP {addr} — {} ({e})",
                        match e.kind() {
                            std::io::ErrorKind::ConnectionRefused => "соединение отклонено",
                            std::io::ErrorKind::TimedOut => "вышло время ожидания",
                            std::io::ErrorKind::PermissionDenied => "доступ запрещён",
                            _ => "соединение не установлено",
                        }
                    )),
                }
            }),
        }
    }

    pub fn show(&mut self, ui: &mut egui::Ui) {
        ui.heading("Подсеть IPv4 или IPv6");
        ui.horizontal_wrapped(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut self.cidr)
                    .desired_width(325.)
                    .hint_text("IP/префикс"),
            );
            if ui.button("Пример IPv4").clicked() {
                self.cidr = "192.0.2.7/24".into();
            }
            if ui.button("Пример IPv6").clicked() {
                self.cidr = "2001:db8:4::1/64".into();
            }
        });
        match calculate(&self.cidr) {
            Ok(net) => {
                egui::ScrollArea::horizontal()
                    .id_salt("prefix")
                    .show(ui, |ui| {
                        egui::Grid::new("network-results")
                            .striped(true)
                            .spacing([20., 6.])
                            .show(ui, |ui| {
                                let mut field = |label: &str, value: String| {
                                    ui.label(label);
                                    ui.monospace(value);
                                    ui.end_row();
                                };
                                field("Сеть", format!("{}/{}", net.first, net.prefix));
                                field("Маска", net.mask.to_string());
                                field("Обратная маска", net.inverse.to_string());
                                field("Весь диапазон", format!("{} – {}", net.first, net.last));
                                field("Всего адресов", net.count);
                                if let Some((a, b)) = net.hosts {
                                    field("Адреса узлов", format!("{a} – {b}"));
                                    if net.prefix < 31 {
                                        field("Broadcast", net.last.to_string());
                                    }
                                }
                            });
                    });
            }
            Err(e) => {
                ui.colored_label(egui::Color32::LIGHT_RED, e);
            }
        }
        ui.add_space(8.);
        ui.separator();
        ui.heading("Диагностика по запросу");
        ui.label("Только для разрешённых адресов. DNS использует системный резолвер. TCP открывает одно соединение без передачи данных. Таймаут 5 с.");
        self.poll(ui);
        ui.add_enabled_ui(self.job.is_none(), |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut self.domain)
                        .hint_text("Домен")
                        .desired_width(275.),
                );
                if ui.button("Разрешить DNS").clicked() {
                    self.resolve();
                }
            });
            ui.horizontal_wrapped(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut self.address)
                        .hint_text("Один IPv4 или IPv6")
                        .desired_width(275.),
                );
                ui.add(
                    egui::TextEdit::singleline(&mut self.port)
                        .hint_text("Порт")
                        .desired_width(65.),
                );
                if ui.button("Проверить TCP").clicked() {
                    self.connect();
                }
            });
        });
        if self.job.is_some() {
            ui.ctx().request_repaint_after(Duration::from_millis(100));
        }
        match &self.reply {
            Some(Ok(Reply::Resolved(name, ips))) => {
                ui.label(
                    RichText::new(format!("{name} · нажмите адрес для подстановки в поле TCP"))
                        .strong(),
                );
                ui.horizontal_wrapped(|ui| {
                    for ip in ips {
                        if ui.button(ip.to_string()).clicked() {
                            self.address = ip.to_string();
                        }
                    }
                });
            }
            Some(Ok(Reply::Connected(addr, elapsed))) => {
                ui.colored_label(
                    egui::Color32::LIGHT_GREEN,
                    format!(
                        "TCP {addr} — соединение установлено за {:.1} мс",
                        elapsed.as_secs_f64() * 1000.
                    ),
                );
            }
            Some(Err(e)) => {
                ui.colored_label(egui::Color32::LIGHT_RED, e);
            }
            None => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn v4_ranges_and_point_to_point() {
        let n = calculate("192.0.2.191/26").unwrap();
        assert_eq!(n.first.to_string(), "192.0.2.128");
        assert_eq!(n.last.to_string(), "192.0.2.191");
        assert_eq!(n.mask.to_string(), "255.255.255.192");
        assert_eq!(n.inverse.to_string(), "0.0.0.63");
        assert_eq!(n.count, "64");
        let (a, b) = n.hosts.unwrap();
        assert_eq!(
            (a.to_string(), b.to_string()),
            ("192.0.2.129".into(), "192.0.2.190".into())
        );
        for cidr in ["192.0.2.2/31", "255.255.255.255/32"] {
            let n = calculate(cidr).unwrap();
            assert_eq!(n.hosts, Some((n.first, n.last)));
        }
        assert_eq!(calculate("10.0.0.1/0").unwrap().count, "4294967296");
    }
    #[test]
    fn ipv6_boundaries() {
        let n = calculate("2001:db8:7::b/64").unwrap();
        assert_eq!(n.first.to_string(), "2001:db8:7::");
        assert_eq!(n.last.to_string(), "2001:db8:7:0:ffff:ffff:ffff:ffff");
        assert_eq!(n.mask.to_string(), "ffff:ffff:ffff:ffff::");
        assert!(n.hosts.is_none());
        assert_eq!(calculate("::1/128").unwrap().count, "1");
        assert_eq!(
            calculate("::1/0").unwrap().count,
            "340282366920938463463374607431768211456"
        );
        assert_eq!(
            calculate("::1/0").unwrap().last,
            IpAddr::V6(Ipv6Addr::from(u128::MAX))
        );
    }
    #[test]
    fn diagnostic_timeout_uses_worker_duration() {
        let ctx = egui::Context::default();
        for elapsed in [Duration::ZERO, TIMEOUT] {
            let (tx, rx) = mpsc::channel();
            tx.send((Ok(Reply::Resolved("test.example".into(), vec![])), elapsed))
                .unwrap();
            let mut tool = Tool {
                job: Some(Job {
                    rx,
                    started: Instant::now() - TIMEOUT,
                    label: "test.example".into(),
                }),
                ..Default::default()
            };
            let _ = ctx.run(Default::default(), |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| tool.poll(ui));
            });
            assert!(tool.job.is_none());
            assert_eq!(tool.reply.unwrap().is_err(), elapsed >= TIMEOUT);
        }
    }

    #[test]
    fn invalid_ranges_and_diagnostics() {
        for s in ["nope", "::/129", "127.0.0.1/33", "127.0.0.1/-1", "::1/1/1"] {
            assert!(calculate(s).is_err());
        }
        for s in [
            "",
            "http://example.org",
            "example.org:443",
            "a..b",
            "-x",
            "a,b",
            "127.0.0.1",
        ] {
            assert!(hostname(s).is_err());
        }
        assert!(hostname("example.org.").is_ok());
        for s in [
            "0.0.0.0",
            "ff02::1",
            "224.0.0.1",
            "255.255.255.255",
            "::ffff:224.0.0.1",
            "1.2.3.4/24",
            "example.org",
            "1.2.3.4,1.2.3.5",
        ] {
            assert!(endpoint(s, "443").is_err());
        }
        for p in ["0", "65536", "1-10", "1,3"] {
            assert!(endpoint("::1", p).is_err());
        }
        assert_eq!(endpoint("::1", "443").unwrap().to_string(), "[::1]:443");
    }
}
