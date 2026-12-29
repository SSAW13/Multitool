//! All inputs are generated locally. No live capture, elevated permissions or network access.
use multitool::offline::{Device, Format, Record, Writer, read, records};

const PCAP: &[u8] = include_bytes!("../fixtures/demo.pcap");

#[derive(Debug, PartialEq, Eq)]
struct Frame {
    id: usize,
    link: u16,
    ns: u64,
    wire: u32,
    data: Vec<u8>,
}

fn contents(bytes: &[u8]) -> Result<(Vec<Device>, Vec<Frame>), String> {
    let mut devices = vec![];
    let mut frames = vec![];
    records(bytes, |r| {
        match r {
            Record::Interface(d) => devices.push(d.clone()),
            Record::Frame {
                id,
                link,
                ns,
                wire,
                data,
            } => frames.push(Frame {
                id,
                link,
                ns,
                wire,
                data: data.to_vec(),
            }),
        }
        Ok(true)
    })?;
    Ok((devices, frames))
}

fn convert(bytes: &[u8], format: Format) -> Result<Vec<u8>, String> {
    let mut out = vec![];
    let mut writer = Writer::new(&mut out, format)?;
    records(bytes, |record| {
        writer.push(record)?;
        Ok(true)
    })?;
    writer.finish()?;
    Ok(out)
}

fn device(link: u16, name: &str) -> Device {
    Device {
        link,
        snap: 65535,
        name: name.into(),
    }
}

#[test]
fn roundtrip_nanoseconds_and_unaligned_truncated_frame() {
    for format in [Format::Pcap, Format::Ng] {
        let dev = device(1, "");
        let ns = 1_767_268_800_987_654_321;
        let mut bytes = Vec::new();
        let mut writer = Writer::new(&mut bytes, format).unwrap();
        writer.push(Record::Interface(&dev)).unwrap();
        let data = [0xff, 0x04, 0, 1, 7];
        writer
            .push(Record::Frame {
                id: 0,
                link: 1,
                ns,
                wire: 1500,
                data: &data,
            })
            .unwrap();
        writer.finish().unwrap();
        let (devices, frames) = contents(&bytes).unwrap();
        assert_eq!(devices, [dev]);
        assert_eq!(
            frames,
            [Frame {
                id: 0,
                link: 1,
                ns,
                wire: 1500,
                data: data.to_vec()
            }]
        );
        assert_eq!(read(&bytes[..], |_| panic!("Short Ethernet frame")), Ok(1));
    }
}

#[test]
fn pcapng_multiple_interfaces_preserve_names_and_packet_links() {
    let ethernet = device(1, "Локальная сеть");
    let raw = device(101, "tun0");
    let mut bytes = Vec::new();
    let mut writer = Writer::new(&mut bytes, Format::Ng).unwrap();
    writer.push(Record::Interface(&ethernet)).unwrap();
    writer.push(Record::Interface(&raw)).unwrap();
    let data = contents(PCAP).unwrap().1.remove(0).data;
    for (id, link, frame) in [(1, 101, &data[14..]), (0, 1, &data[..])] {
        writer
            .push(Record::Frame {
                id,
                link,
                ns: 123_456_789,
                wire: frame.len() as u32,
                data: frame,
            })
            .unwrap();
    }
    writer.finish().unwrap();
    let (devices, frames) = contents(&bytes).unwrap();
    assert_eq!(devices, [ethernet, raw]);
    assert_eq!(
        (frames[0].id, frames[0].link, frames[1].id, frames[1].link),
        (1, 101, 0, 1)
    );
    let mut seen = vec![];
    assert_eq!(
        read(&bytes[..], |p| {
            seen.push((p.interface, p.us, p.protocol()));
            true
        }),
        Ok(0)
    );
    assert_eq!(seen, [(1, 123456, "DNS"), (0, 123456, "DNS")]);
    assert!(convert(&bytes, Format::Pcap).is_err());
}

fn big_words(words: &[u32]) -> Vec<u8> {
    words.iter().flat_map(|x| x.to_be_bytes()).collect()
}

#[test]
fn big_endian_microsecond_and_nanosecond_pcap() {
    for (magic, factor) in [(0xa1b2c3d4, 1000), (0xa1b23c4d, 1)] {
        let mut bytes = big_words(&[magic, 0x00020004, 0, 0, 96, 1, 12, 543210, 3, 7]);
        bytes.extend([1, 2, 3]);
        let (devices, frames) = contents(&bytes).unwrap();
        assert_eq!((devices[0].snap, devices[0].link), (96, 1));
        assert_eq!(frames[0].ns, 12_000_000_000 + 543210 * factor);
        assert_eq!(frames[0].data, [1, 2, 3]);
    }
}

fn big_ng() -> Vec<u8> {
    // Decimal time is not assumed. if_tsresol=0x8a means 2^10 ticks/s,
    // if_tsoffset adds two seconds. The EPB has a one-byte pad.
    big_words(&[
        0x0a0d0d0a,
        28,
        0x1a2b3c4d,
        0x00010000,
        u32::MAX,
        u32::MAX,
        28,
        1,
        44,
        0x00010000,
        1500,
        0x00090001,
        0x8a000000,
        0x000e0008,
        0,
        2,
        0,
        44,
        6,
        36,
        0,
        0,
        512,
        3,
        7,
        0xaabbcc00,
        36,
    ])
}

#[test]
fn pcapng_sections_change_byte_order_and_reset_interface_ids() {
    let mut bytes = big_ng();
    bytes.extend(convert(PCAP, Format::Ng).unwrap());
    let (devices, frames) = contents(&bytes).unwrap();
    assert_eq!((devices.len(), frames.len()), (2, 19));
    assert_eq!(
        frames[0],
        Frame {
            id: 0,
            link: 1,
            ns: 2_500_000_000,
            wire: 7,
            data: vec![0xaa, 0xbb, 0xcc]
        }
    );
    assert!(frames[1..].iter().all(|f| f.id == 1));
    assert_eq!(
        contents(&convert(&bytes, Format::Ng).unwrap()).unwrap(),
        (devices, frames)
    );
}

#[test]
fn malformed_headers_lengths_and_times_are_rejected() {
    for bytes in [PCAP, big_ng().as_slice()] {
        for end in 0..24 {
            assert!(contents(&bytes[..end]).is_err());
        }
        assert!(contents(&bytes[..bytes.len() - 1]).is_err());
    }
    for (offset, value) in [(0, 0), (4, 1), (28, 1_000_000), (32, u32::MAX), (36, 0)] {
        let mut bytes = PCAP.to_vec();
        bytes[offset..offset + 4].copy_from_slice(&u32::to_le_bytes(value));
        assert!(contents(&bytes).is_err(), "classic PCAP offset {offset}");
    }
    for (offset, value) in [
        (4, 12),
        (8, 0),
        (24, 99),
        (32, u32::MAX),
        (44, 0x000900ff),
        (48, 0xff000000),
        (80, 1),
        (92, 9),
        (96, 2),
        (104, 0),
    ] {
        let mut bytes = big_ng();
        bytes[offset..offset + 4].copy_from_slice(&u32::to_be_bytes(value));
        assert!(contents(&bytes).is_err(), "PCAPNG offset {offset}");
    }
}

#[test]
fn streaming_stop_and_error_propagation() {
    let mut n = 0;
    read(PCAP, |_| {
        n += 1;
        false
    })
    .unwrap();
    assert_eq!(n, 1);
    let error = records(PCAP, |_| Err("cancelled".to_owned()));
    assert_eq!(error, Err("cancelled".to_owned()));
    for format in [Format::Pcap, Format::Ng] {
        let mut writer = Writer::new(Vec::new(), format).unwrap();
        assert!(
            writer
                .push(Record::Frame {
                    id: 0,
                    link: 1,
                    ns: 0,
                    wire: 1,
                    data: &[1]
                })
                .is_err()
        );
        assert!(writer.finish().is_err());
    }
}

#[test]
fn synthetic_fixture_bytes_and_decoded_protocols_roundtrip() {
    let ng = include_bytes!("../fixtures/demo.pcapng").as_slice();
    let expected = contents(PCAP).unwrap();
    assert_eq!(contents(ng).unwrap(), expected);
    assert_eq!(
        contents(&convert(ng, Format::Pcap).unwrap()).unwrap(),
        expected
    );
    assert_eq!(
        contents(&convert(PCAP, Format::Ng).unwrap()).unwrap(),
        expected
    );
    for input in [PCAP, ng] {
        let mut protocols = vec![];
        let skipped = read(input, |p| {
            protocols.push(p.protocol());
            true
        })
        .unwrap();
        assert_eq!(skipped, 0);
        assert_eq!(protocols.len(), 18);
        assert_eq!(&protocols[..2], &["DNS", "DNS"]);
        assert!(protocols[2..].iter().all(|p| *p == "TCP"));
    }
}
