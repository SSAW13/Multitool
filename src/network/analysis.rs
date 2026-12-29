use multitool::packet::Packet;
use std::{
    collections::{HashSet, VecDeque},
    net::{IpAddr, SocketAddr},
};

pub const CAP: usize = 2048;
const WINDOW: i64 = 10_000_000;
pub const OBSERVE: i64 = 60_000_000;

#[derive(Default)]
pub struct History {
    pub rows: VecDeque<Row>,
    pub addresses: Vec<IpAddr>,
    pub listeners: HashSet<SocketAddr>,
    pub total: u64,
    pub bytes: u64,
    pub tcp: u64,
    pub dns: u64,
    pub alerts: u64,
    pub mark: Option<i64>,
}
pub struct Row {
    pub p: Packet,
    pub direction: &'static str,
    pub notes: Vec<&'static str>,
    pub alert: bool,
    pub refused: bool,
    pub domains: Vec<String>,
}

#[derive(Default)]
pub struct Filter {
    pub text: String,
    pub protocol: &'static str,
    pub alerts: bool,
    pub marked: bool,
    pub local: bool,
}
impl Filter {
    pub fn matches(&self, row: &Row, mark: Option<i64>) -> bool {
        let p = &row.p;
        if self.alerts && !row.alert
            || self.local && !matches!(row.direction, "Петля" | "Локально" | "Вход")
            || self.marked && !row.in_window(mark)
            || !match self.protocol {
                "TCP" => p.flags.is_some(),
                "UDP" => p.flags.is_none(),
                "DNS" => p.dns.is_some(),
                _ => true,
            }
        {
            return false;
        }
        if self.text.is_empty() {
            return true;
        }
        if let Ok(port) = self.text.parse::<u16>() {
            return [p.src.port(), p.dst.port()].contains(&port);
        }
        if let Ok(ip) = self.text.parse::<IpAddr>() {
            return [p.src.ip(), p.dst.ip()].contains(&ip);
        }
        row.domains.iter().any(|d| d.contains(&self.text))
            || p.dns.as_ref().is_some_and(|d| d.name.contains(&self.text))
            || p.src.to_string().contains(&self.text)
            || p.dst.to_string().contains(&self.text)
    }
}
impl Row {
    pub fn in_window(&self, mark: Option<i64>) -> bool {
        mark.is_some_and(|t| (0..OBSERVE).contains(&(self.p.us - t)))
    }
}
impl History {
    pub fn add(&mut self, p: Packet) {
        let (src, dst) = (p.src.ip(), p.dst.ip());
        let local = |ip: IpAddr| ip.is_loopback() || self.addresses.contains(&ip);
        let direction = match (local(src), local(dst)) {
            (true, true) if src.is_loopback() && dst.is_loopback() => "Петля",
            (true, true) => "Локально",
            (true, false) => "Выход",
            (false, true) => "Вход",
            _ => "—",
        };
        let mut notes = vec![];
        let mut alert = false;
        let mut refused = false;
        let recent = || {
            self.rows
                .iter()
                .rev()
                .filter(|r| r.p.interface == p.interface && (0..=WINDOW).contains(&(p.us - r.p.us)))
        };
        if p.syn() {
            let mut ports = HashSet::from([p.dst.port()]);
            for row in recent().filter(|r| r.p.syn() && r.p.src.ip() == src && r.p.dst.ip() == dst)
            {
                ports.insert(row.p.dst.port());
                if ports.len() >= 5 {
                    alert = true;
                    notes.push("SYN ≥5 портов");
                    break;
                }
            }
            if local(dst) {
                notes.push("Локальный порт");
                if self.listeners.contains(&p.dst)
                    || self.listeners.iter().any(|s| {
                        s.ip().is_unspecified()
                            && s.is_ipv4() == p.dst.is_ipv4()
                            && s.port() == p.dst.port()
                    })
                {
                    notes.push("LISTEN");
                }
            }
            if !matches!(
                p.dst.port(),
                22 | 25
                    | 53
                    | 80
                    | 110
                    | 143
                    | 443
                    | 465
                    | 587
                    | 993
                    | 995
                    | 3306
                    | 5432
                    | 8080
                    | 8443
            ) {
                notes.push("Редкий порт");
            }
        }
        // A reverse RST+ACK only counts once, before a SYN-ACK for this 4-tuple.
        if p.reset() && p.flags.is_some_and(|v| v & 16 != 0) {
            refused = recent()
                .find(|r| {
                    (r.p.src == p.dst && r.p.dst == p.src && r.p.syn())
                        || (r.p.src == p.src && r.p.dst == p.dst && (r.p.syn_ack() || r.p.reset()))
                })
                .is_some_and(|r| r.p.syn());
            if refused {
                notes.push("Отказ");
                if recent()
                    .filter(|r| r.refused && r.p.src.ip() == src && r.p.dst.ip() == dst)
                    .take(2)
                    .count()
                    == 2
                {
                    alert = true;
                    notes.push("≥3 отказов");
                }
            }
        }
        let mut domains = Vec::new();
        if self.dns > 0 && p.dns.is_none() {
            for row in self.rows.iter().rev() {
                if row.p.interface != p.interface {
                    continue;
                }
                let Some(d) = &row.p.dns else { continue };
                let age = p.us - row.p.us;
                if d.answers.iter().any(|&(ip, ttl)| {
                    (0..i64::from(ttl) * 1_000_000).contains(&age)
                        && ((ip == dst && row.p.dst.ip() == src)
                            || (ip == src && row.p.dst.ip() == dst))
                }) && !domains.contains(&d.name)
                {
                    domains.push(d.name.clone());
                    if domains.len() == 3 {
                        break;
                    }
                }
            }
        }
        self.total += 1;
        self.bytes += u64::from(p.bytes);
        self.tcp += u64::from(p.flags.is_some());
        self.dns += u64::from(p.dns.is_some());
        self.alerts += u64::from(alert);
        if self.rows.len() >= CAP {
            self.rows.pop_front();
        }
        self.rows.push_back(Row {
            p,
            direction,
            notes,
            alert,
            refused,
            domains,
        });
    }
}

// Snapshot only listening addresses. No process names, credentials or socket contents.
#[cfg(target_os = "linux")]
pub fn listeners() -> Option<HashSet<SocketAddr>> {
    let mut result = HashSet::new();
    let mut available = false;
    for file in ["/proc/net/tcp", "/proc/net/tcp6"] {
        let Ok(text) = std::fs::read_to_string(file) else {
            continue;
        };
        available = true;
        for line in text.lines().skip(1) {
            let mut fields = line.split_whitespace();
            let Some((addr, port)) = fields.nth(1).and_then(|v| v.split_once(':')) else {
                continue;
            };
            if fields.nth(1) != Some("0A") {
                continue;
            }
            let Ok(port) = u16::from_str_radix(port, 16) else {
                continue;
            };
            let octets: Vec<_> = addr
                .as_bytes()
                .as_chunks::<8>()
                .0
                .iter()
                .filter_map(|s| u32::from_str_radix(std::str::from_utf8(s).ok()?, 16).ok())
                .flat_map(u32::to_ne_bytes)
                .collect();
            let ip = match octets.len() {
                4 => IpAddr::from(<[u8; 4]>::try_from(octets).unwrap()),
                16 => IpAddr::from(<[u8; 16]>::try_from(octets).unwrap()),
                _ => continue,
            };
            result.insert(SocketAddr::new(ip, port));
        }
    }
    available.then_some(result)
}
#[cfg(not(target_os = "linux"))]
pub fn listeners() -> Option<HashSet<SocketAddr>> {
    None
}
