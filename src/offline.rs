//! Streaming classic PCAP and PCAPNG (section, interface, enhanced packet blocks).
use crate::packet::{self, Packet};
use std::io::{BufRead, Read, Write};
const MAX_PACKET: usize = 262144;
pub const MAX_FILE: u64 = 512 * 1024 * 1024;
const SHB: u32 = 0x0a0d0d0a;
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Device {
    pub link: u16,
    pub snap: u32,
    pub name: String,
}
pub enum Record<'a> {
    Interface(&'a Device),
    Frame {
        id: usize,
        link: u16,
        ns: u64,
        wire: u32,
        data: &'a [u8],
    },
}
#[derive(Clone, Copy)]
struct Order(bool);
impl Order {
    fn u16(self, b: &[u8]) -> u16 {
        let v = b[..2].try_into().unwrap();
        if self.0 {
            u16::from_le_bytes(v)
        } else {
            u16::from_be_bytes(v)
        }
    }
    fn u32(self, b: &[u8]) -> u32 {
        let v = b[..4].try_into().unwrap();
        if self.0 {
            u32::from_le_bytes(v)
        } else {
            u32::from_be_bytes(v)
        }
    }
}
fn take(r: &mut impl Read, b: &mut [u8]) -> Result<(), String> {
    r.read_exact(b)
        .map_err(|e| format!("Файл оборван или недоступен: {e}"))
}
fn validate(size: usize, wire: u32, snap: u32) -> Result<(), String> {
    if size > MAX_PACKET || size > wire as usize || (snap != 0 && size > snap as usize) {
        return Err("Повреждённая длина записи или пакет больше 256 КиБ".into());
    }
    Ok(())
}
pub fn records(
    mut r: impl BufRead,
    mut emit: impl FnMut(Record<'_>) -> Result<bool, String>,
) -> Result<(), String> {
    let mut header = [0u8; 24];
    take(&mut r, &mut header[..4])?;
    if header[..4] == SHB.to_le_bytes() {
        return ng(r, emit);
    }
    take(&mut r, &mut header[4..])?;
    let (o, factor) = match u32::from_le_bytes(header[..4].try_into().unwrap()) {
        0xa1b2c3d4 => (Order(true), 1000),
        0xd4c3b2a1 => (Order(false), 1000),
        0xa1b23c4d => (Order(true), 1),
        0x4d3cb2a1 => (Order(false), 1),
        _ => return Err("Нет сигнатуры PCAP или PCAPNG".into()),
    };
    if o.u16(&header[4..]) != 2 || o.u16(&header[6..]) != 4 {
        return Err("Поддерживается PCAP 2.4".into());
    }
    let dev = Device {
        link: o.u32(&header[20..]) as u16,
        snap: o.u32(&header[16..]),
        name: String::new(),
    };
    if !emit(Record::Interface(&dev))? {
        return Ok(());
    }
    let mut data = Vec::new();
    while !r.fill_buf().map_err(|e| e.to_string())?.is_empty() {
        let mut h = [0; 16];
        take(&mut r, &mut h)?;
        let size = o.u32(&h[8..]) as usize;
        let wire = o.u32(&h[12..]);
        validate(size, wire, dev.snap)?;
        let fraction = u64::from(o.u32(&h[4..])) * factor;
        if fraction >= 1_000_000_000 {
            return Err("Некорректное время PCAP".into());
        }
        let ns = u64::from(o.u32(&h)) * 1_000_000_000 + fraction;
        data.resize(size, 0);
        take(&mut r, &mut data)?;
        if !emit(Record::Frame {
            id: 0,
            link: dev.link,
            ns,
            wire,
            data: &data,
        })? {
            break;
        }
    }
    Ok(())
}
struct Iface {
    device: Device,
    units: u64,
    offset: i64,
}
fn interface(b: &[u8], o: Order) -> Result<Iface, String> {
    if b.len() < 8 {
        return Err("Оборван IDB".into());
    }
    let mut dev = Device {
        link: o.u16(b),
        snap: o.u32(&b[4..]),
        name: String::new(),
    };
    let mut options = &b[8..];
    let mut units = 1_000_000;
    let mut offset = 0;
    while options.len() >= 4 {
        let code = o.u16(options);
        let len = o.u16(&options[2..]) as usize;
        let value = options.get(4..4 + len).ok_or("Оборвана опция IDB")?;
        match code {
            0 => break,
            2 => dev.name = String::from_utf8_lossy(value).into_owned(),
            9 if len == 1 => {
                let n = value[0];
                units = if n & 128 == 0 {
                    10u64.checked_pow(n.into())
                } else {
                    1u64.checked_shl((n & 127).into())
                }
                .ok_or("Слишком высокая точность PCAPNG")?;
            }
            14 if len == 8 => {
                let bytes = value.try_into().unwrap();
                offset = if o.0 {
                    i64::from_le_bytes(bytes)
                } else {
                    i64::from_be_bytes(bytes)
                };
            }
            9 | 14 => return Err("Повреждена временная опция IDB".into()),
            _ => {}
        }
        options = options
            .get(4 + len.next_multiple_of(4)..)
            .ok_or("Некорректное выравнивание IDB")?;
    }
    Ok(Iface {
        device: dev,
        units,
        offset,
    })
}
fn ng(
    mut r: impl BufRead,
    mut emit: impl FnMut(Record<'_>) -> Result<bool, String>,
) -> Result<(), String> {
    let mut o = Order(true);
    let mut kind = SHB;
    let mut devices = Vec::<Iface>::new();
    let mut base = 0;
    let mut b = Vec::new();
    loop {
        let mut len = [0; 4];
        take(&mut r, &mut len)?;
        let mut bom = [0; 4];
        if kind == SHB {
            take(&mut r, &mut bom)?;
            o = match bom {
                [0x4d, 0x3c, 0x2b, 0x1a] => Order(true),
                [0x1a, 0x2b, 0x3c, 0x4d] => Order(false),
                _ => return Err("Некорректный порядок байтов PCAPNG".into()),
            };
        }
        let size = o.u32(&len) as usize;
        if !(12..=1_048_576).contains(&size)
            || !size.is_multiple_of(4)
            || (kind == SHB && size < 28)
        {
            return Err("Повреждённый блок PCAPNG или размер более 1 МиБ".into());
        }
        b.resize(size - 12, 0);
        if kind == SHB {
            b[..4].copy_from_slice(&bom);
            take(&mut r, &mut b[4..])?;
        } else {
            take(&mut r, &mut b)?;
        }
        let mut tail = [0; 4];
        take(&mut r, &mut tail)?;
        if len != tail {
            return Err("Не совпадают длины блока PCAPNG".into());
        }
        match kind {
            SHB => {
                if o.u16(&b[4..]) != 1 {
                    return Err("Неизвестная версия PCAPNG".into());
                }
                base += devices.len();
                devices.clear();
            }
            1 => {
                if base + devices.len() >= 256 {
                    return Err("Более 256 интерфейсов".into());
                }
                let dev = interface(&b, o)?;
                if !emit(Record::Interface(&dev.device))? {
                    break;
                }
                devices.push(dev);
            }
            6 => {
                if b.len() < 20 {
                    return Err("Оборван EPB".into());
                }
                let id = o.u32(&b) as usize;
                let d = devices.get(id).ok_or("Неизвестный интерфейс EPB")?;
                let ticks = (u64::from(o.u32(&b[4..])) << 32) | u64::from(o.u32(&b[8..]));
                let ns = (i128::from(ticks) * 1_000_000_000 / i128::from(d.units)
                    + i128::from(d.offset) * 1_000_000_000)
                    .try_into()
                    .map_err(|_| "Время вне диапазона")?;
                let cap = o.u32(&b[12..]) as usize;
                let wire = o.u32(&b[16..]);
                validate(cap, wire, d.device.snap)?;
                let data = b.get(20..20 + cap).ok_or("Оборваны данные EPB")?;
                if !emit(Record::Frame {
                    id: base + id,
                    link: d.device.link,
                    ns,
                    wire,
                    data,
                })? {
                    break;
                }
            }
            2 | 3 => {
                return Err("Для пакетов PCAPNG необходимы блоки EPB с временными метками".into());
            }
            _ => {}
        }
        if r.fill_buf().map_err(|e| e.to_string())?.is_empty() {
            break;
        }
        let mut k = [0; 4];
        take(&mut r, &mut k)?;
        kind = o.u32(&k);
    }
    Ok(())
}

pub fn read(input: impl BufRead, mut emit: impl FnMut(Packet) -> bool) -> Result<u64, String> {
    let mut skipped = 0;
    records(input, |record| {
        if let Record::Frame {
            id,
            link,
            ns,
            wire,
            data,
        } = record
        {
            if let Some(mut p) = packet::decode(data, link.into(), (ns / 1000) as i64, wire) {
                p.interface = id;
                return Ok(emit(p));
            }
            skipped += 1;
        }
        Ok(true)
    })?;
    Ok(skipped)
}

#[derive(Default, Copy, Clone, PartialEq, Eq)]
pub enum Format {
    Pcap,
    #[default]
    Ng,
}
impl Format {
    pub fn extension(self) -> &'static str {
        match self {
            Self::Pcap => "pcap",
            Self::Ng => "pcapng",
        }
    }
}
pub struct Writer<W> {
    out: W,
    format: Format,
    interfaces: Vec<(u16, u32)>,
}
fn words(v: &[u32]) -> Vec<u8> {
    v.iter().flat_map(|x| x.to_le_bytes()).collect()
}
impl<W: Write> Writer<W> {
    pub fn new(out: W, format: Format) -> Result<Self, String> {
        let mut s = Self {
            out,
            format,
            interfaces: vec![],
        };
        if format == Format::Ng {
            s.block(SHB, words(&[0x1a2b3c4d, 1, u32::MAX, u32::MAX]))?;
        }
        Ok(s)
    }
    fn write(&mut self, bytes: &[u8]) -> Result<(), String> {
        self.out
            .write_all(bytes)
            .map_err(|e| format!("Ошибка записи: {e}"))
    }
    fn block(&mut self, kind: u32, mut b: Vec<u8>) -> Result<(), String> {
        b.resize(b.len().next_multiple_of(4), 0);
        let size = b.len() as u32 + 12;
        self.write(&words(&[kind, size]))?;
        self.write(&b)?;
        self.write(&size.to_le_bytes())
    }
    pub fn push(&mut self, record: Record<'_>) -> Result<(), String> {
        match record {
            Record::Interface(d) => {
                if self.interfaces.len() >= 256 {
                    return Err("Более 256 интерфейсов".into());
                }
                if self.format == Format::Pcap {
                    if !self.interfaces.is_empty() {
                        return Err("Для нескольких интерфейсов выберите PCAPNG".into());
                    }
                    self.write(&words(&[
                        0xa1b23c4d,
                        0x00040002,
                        0,
                        0,
                        if d.snap == 0 {
                            MAX_PACKET as u32
                        } else {
                            d.snap
                        },
                        d.link.into(),
                    ]))?;
                    self.interfaces.push((d.link, d.snap));
                    return Ok(());
                }
                let mut b = words(&[d.link.into(), d.snap]);
                if !d.name.is_empty() {
                    let n = u16::try_from(d.name.len()).map_err(|_| "Длинное имя интерфейса")?;
                    b.extend(2u16.to_le_bytes());
                    b.extend(n.to_le_bytes());
                    b.extend(d.name.as_bytes());
                    b.resize(b.len().next_multiple_of(4), 0);
                }
                b.extend([9, 0, 1, 0, 9, 0, 0, 0, 0, 0, 0, 0]);
                self.block(1, b)?;
                self.interfaces.push((d.link, d.snap));
                Ok(())
            }
            Record::Frame {
                id,
                ns,
                wire,
                data,
                link,
            } => {
                let &(expected, snap) = self.interfaces.get(id).ok_or("Нет описания интерфейса")?;
                if expected != link {
                    return Err("Тип канала не совпадает с интерфейсом".into());
                }
                validate(data.len(), wire, snap)?;
                if self.format == Format::Pcap {
                    let sec = u32::try_from(ns / 1_000_000_000)
                        .map_err(|_| "Время вне диапазона PCAP")?;
                    self.write(&words(&[
                        sec,
                        (ns % 1_000_000_000) as u32,
                        data.len() as u32,
                        wire,
                    ]))?;
                    self.write(data)
                } else {
                    let mut b = words(&[
                        id as u32,
                        (ns >> 32) as u32,
                        ns as u32,
                        data.len() as u32,
                        wire,
                    ]);
                    b.extend(data);
                    self.block(6, b)
                }
            }
        }
    }
    pub fn finish(mut self) -> Result<(), String> {
        if self.interfaces.is_empty() {
            return Err("В файле нет интерфейсов".into());
        }
        self.out.flush().map_err(|e| e.to_string())
    }
}
