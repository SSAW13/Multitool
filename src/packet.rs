use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Dns {
    pub name: String,
    pub answers: Vec<(IpAddr, u32)>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Packet {
    pub interface: usize,
    pub us: i64,
    pub src: SocketAddr,
    pub dst: SocketAddr,
    pub bytes: u32,
    pub flags: Option<u8>,
    pub dns: Option<Dns>,
}
impl Packet {
    pub fn syn(&self) -> bool {
        self.flags.is_some_and(|f| f & 0x17 == 2)
    }
    pub fn reset(&self) -> bool {
        self.flags.is_some_and(|f| f & 4 != 0)
    }
    pub fn syn_ack(&self) -> bool {
        self.flags.is_some_and(|f| f & 0x17 == 0x12)
    }
    pub fn protocol(&self) -> &'static str {
        if self.dns.is_some() {
            "DNS"
        } else if self.flags.is_some() {
            "TCP"
        } else {
            "UDP"
        }
    }
}

fn word(b: &[u8], i: usize) -> Option<u16> {
    Some(u16::from_be_bytes(b.get(i..i + 2)?.try_into().ok()?))
}
fn v6(b: &[u8]) -> Option<IpAddr> {
    Some(Ipv6Addr::from(<[u8; 16]>::try_from(b).ok()?).into())
}
fn v4(b: &[u8]) -> Option<IpAddr> {
    Some(Ipv4Addr::from(<[u8; 4]>::try_from(b).ok()?).into())
}

// Only one standard IN question and direct A/AAAA answers. No arbitrary pointer traversal.
fn dns(b: &[u8], response: bool) -> Option<Dns> {
    if word(b, 4)? != 1 || b[2] & 0x7a != 0 || (b[2] & 128 != 0) != response {
        return None;
    }
    let mut pos = 12;
    let mut labels = Vec::new();
    loop {
        let n = *b.get(pos)? as usize;
        pos += 1;
        if n == 0 {
            break;
        }
        if n > 63 || pos + n > 266 {
            return None;
        }
        let label = b.get(pos..pos + n)?;
        if !label
            .iter()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
        {
            return None;
        }
        labels.push(std::str::from_utf8(label).ok()?);
        pos += n;
    }
    if labels.is_empty() || word(b, pos + 2)? != 1 {
        return None;
    }
    pos += 4;
    let mut result = Dns {
        name: labels.join(".").to_ascii_lowercase(),
        answers: vec![],
    };
    if response && b[3] & 15 == 0 {
        for _ in 0..word(b, 6)?.min(16) {
            if word(b, pos)? != 0xc00c || word(b, pos + 4)? != 1 {
                break;
            }
            let ty = word(b, pos + 2)?;
            let ttl = u32::from_be_bytes(b.get(pos + 6..pos + 10)?.try_into().ok()?);
            let len = word(b, pos + 10)? as usize;
            pos += 12;
            let data = b.get(pos..pos + len)?;
            match ty {
                1 => result.answers.push((v4(data)?, ttl)),
                28 => result.answers.push((v6(data)?, ttl)),
                _ => {}
            }
            pos += len;
        }
    }
    Some(result)
}

pub fn supported(link: u32) -> bool {
    matches!(link, 0 | 1 | 12 | 14 | 101 | 108 | 113 | 228 | 229 | 276)
}

pub fn decode(frame: &[u8], link: u32, us: i64, bytes: u32) -> Option<Packet> {
    if frame.len() > bytes as usize {
        return None;
    }
    let (mut offset, mut ty) = match link {
        1 => (14, word(frame, 12)?),
        113 => (16, word(frame, 14)?),
        276 => (20, word(frame, 0)?),
        0 | 108 => (4, 0),
        12 | 14 | 101 => (0, 0),
        228 => (0, 0x800),
        229 => (0, 0x86dd),
        _ => return None,
    };
    for _ in 0..2 {
        if !matches!(ty, 0x8100 | 0x88a8) {
            break;
        }
        ty = word(frame, offset + 2)?;
        offset += 4;
    }
    let ip = frame.get(offset..)?;
    let (src, dst, mut proto, mut start, end) = match ip.first()? >> 4 {
        4 if matches!(ty, 0 | 0x800) => {
            let header = (ip[0] & 15) as usize * 4;
            if header < 20 || word(ip, 6)? & 0x3fff != 0 {
                return None;
            }
            (
                v4(ip.get(12..16)?)?,
                v4(ip.get(16..20)?)?,
                ip[9],
                header,
                word(ip, 2)? as usize,
            )
        }
        6 if matches!(ty, 0 | 0x86dd) => (
            v6(ip.get(8..24)?)?,
            v6(ip.get(24..40)?)?,
            ip[6],
            40,
            40 + word(ip, 4)? as usize,
        ),
        _ => return None,
    };
    if end + offset > bytes as usize {
        return None;
    }
    let ip = ip.get(..end.min(ip.len()))?;
    for _ in 0..8 {
        if !matches!(proto, 0 | 43 | 60 | 51) {
            break;
        }
        let len = *ip.get(start + 1)? as usize;
        let extension = proto;
        proto = *ip.get(start)?;
        start += if extension == 51 {
            (len + 2) * 4
        } else {
            (len + 1) * 8
        };
    }
    let segment = ip.get(start..)?;
    let sport = word(segment, 0)?;
    let dport = word(segment, 2)?;
    let (flags, payload) = match proto {
        6 => {
            let hdr = (*segment.get(12)? >> 4) as usize * 4;
            if hdr < 20 {
                return None;
            }
            let data = segment.get(hdr..)?;
            (Some(segment[13]), data)
        }
        17 => {
            let len = word(segment, 4)? as usize;
            if len < 8 || len > end - start {
                return None;
            }
            (None, segment.get(8..len.min(segment.len()))?)
        }
        _ => return None,
    };
    let dns = if sport == 53 || dport == 53 {
        let data = if proto == 6 {
            word(payload, 0).and_then(|n| payload.get(2..2 + n as usize))
        } else {
            Some(payload)
        };
        data.and_then(|b| dns(b, sport == 53))
    } else {
        None
    };
    Some(Packet {
        interface: 0,
        us,
        src: SocketAddr::new(src, sport),
        dst: SocketAddr::new(dst, dport),
        bytes,
        flags,
        dns,
    })
}
