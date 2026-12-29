use super::{analysis::*, source::Source};
use multitool::{
    Event, offline,
    packet::{self, Packet},
};
use std::io::Cursor;
const DEMO: &[u8] = include_bytes!("../../fixtures/demo.pcap");

fn sample() -> Vec<Packet> {
    let mut packets = Vec::new();
    assert_eq!(
        offline::read(Cursor::new(DEMO), |p| {
            packets.push(p);
            true
        }),
        Ok(0)
    );
    packets
}

#[test]
fn normal_handshake_and_ipv6_loopback_are_neutral() {
    let mut h = History::default();
    h.addresses.push("192.0.2.10".parse().unwrap());
    h.listeners.insert("[::1]:8080".parse().unwrap());
    for p in sample().into_iter().take(8) {
        h.add(p);
    }
    assert_eq!(h.rows[2].direction, "Выход");
    assert_eq!(h.rows[3].direction, "Вход");
    assert_eq!(h.rows[5].direction, "Петля");
    assert!(h.rows[5].notes.contains(&"LISTEN"));
    assert_eq!(h.alerts, 0);
    let mut reset = h.rows[6].p.clone();
    reset.flags = Some(20);
    reset.us += 100000;
    h.add(reset);
    assert!(!h.rows.back().unwrap().refused);
}

#[test]
fn distinct_ports_and_matched_refusals() {
    let mut h = History::default();
    for p in sample() {
        h.add(p);
    }
    assert_eq!((h.total, h.tcp, h.dns, h.bytes), (18, 16, 2, 1084));
    assert_eq!(h.alerts, 4);
    assert!(h.rows[16].notes.contains(&"SYN ≥5 портов"));
    assert!(h.rows[13].notes.contains(&"≥3 отказов"));
    assert_eq!(h.rows.iter().filter(|r| r.refused).count(), 5);
    let duplicate = h.rows[17].p.clone();
    h.add(duplicate);
    assert!(!h.rows[18].refused);
}

#[test]
fn retries_different_peers_and_expired_window_do_not_accumulate() {
    let packets = sample();
    for mode in 0..4 {
        let mut h = History::default();
        for n in 0..10 {
            let mut p = packets[8].clone();
            p.dst.set_port(if mode == 0 { 80 } else { n + 5000 });
            if mode == 1 {
                p.us += i64::from(n) * 11_000_000;
            }
            if mode == 2 {
                p.dst.set_ip([127, 0, 0, n as u8 + 1].into());
            }
            if mode == 3 {
                p.src.set_ip([127, 0, 0, n as u8 + 1].into());
            }
            h.add(p);
        }
        assert_eq!(h.alerts, 0);
    }
}

#[test]
fn dns_ip_ttl_and_observation_filters() {
    let mut h = History::default();
    for p in sample() {
        h.add(p);
    }
    let count = |f: Filter| {
        h.rows
            .iter()
            .filter(|r| f.matches(r, Some(h.rows[8].p.us)))
            .count()
    };
    assert_eq!(
        count(Filter {
            protocol: "DNS",
            ..Default::default()
        }),
        2
    );
    assert_eq!(
        count(Filter {
            text: "demo.example".into(),
            ..Default::default()
        }),
        5
    );
    assert_eq!(
        count(Filter {
            text: "443".into(),
            ..Default::default()
        }),
        3
    );
    assert_eq!(
        count(Filter {
            text: "::1".into(),
            ..Default::default()
        }),
        3
    );
    assert_eq!(
        count(Filter {
            marked: true,
            ..Default::default()
        }),
        10
    );
    assert_eq!(
        count(Filter {
            alerts: true,
            ..Default::default()
        }),
        4
    );
    let mut later = h.rows[2].p.clone();
    later.us += 91_000_000;
    h.add(later);
    assert!(h.rows.back().unwrap().domains.is_empty());
    assert!(!h.rows.back().unwrap().in_window(Some(h.rows[0].p.us)));
}
#[test]
fn malformed_and_truncated_frames() {
    for size in 0..DEMO.len() {
        let _ = offline::read(Cursor::new(&DEMO[..size]), |_| true);
    }
    let mut bad = DEMO.to_vec();
    bad[32..36].fill(255);
    assert!(offline::read(Cursor::new(bad), |_| true).is_err());
    assert!(offline::read(Cursor::new(&DEMO[..DEMO.len() - 1]), |_| true).is_err());
    for link in [0, 1, 12, 108, 113, 276] {
        for size in 0..100 {
            assert!(packet::decode(&vec![0xff; size], link, 0, 100).is_none());
        }
    }
    let ip = &DEMO[54..];
    let mut null = vec![2, 0, 0, 0];
    null.extend_from_slice(&ip[..ip.len().min(60)]);
    assert!(packet::decode(&null, 0, 0, 100).is_some());
}
#[test]
fn bounded_history_preserves_total() {
    let mut p = sample()[4].clone();
    let mut h = History::default();
    for n in 0..CAP + 5 {
        p.us = n as i64;
        h.add(p.clone());
    }
    assert_eq!(h.rows.len(), CAP);
    assert_eq!(h.rows.front().unwrap().p.us, 5);
    assert_eq!(h.total, CAP as u64 + 5);
}
#[test]
fn file_worker_and_embedded_demo_agree() {
    for path in [
        None,
        Some(std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/demo.pcap")),
    ] {
        let source = Source::offline(path);
        let mut n = 0;
        loop {
            match source
                .events
                .recv_timeout(std::time::Duration::from_secs(3))
                .unwrap()
            {
                Event::Packet(_) => n += 1,
                Event::Interfaces(_) => {}
                Event::Done(0) => break,
                _ => panic!("unexpected PCAP event"),
            }
        }
        assert_eq!(n, 18);
    }
}

#[test]
fn explicit_recording_roundtrips_and_never_overwrites() {
    use super::files::{Recording, export};
    use base64::{Engine, engine::general_purpose::STANDARD};
    use offline::{Format, Record};
    let temp = tempfile::tempdir().unwrap();
    for format in [Format::Ng, Format::Pcap] {
        let path = temp.path().join(format!("raw.{}", format.extension()));
        let mut writer = Recording::start(&path, format, "test", 1).unwrap();
        offline::records(DEMO, |record| {
            if let Record::Frame {
                link,
                ns,
                wire,
                data,
                ..
            } = record
            {
                let p = packet::decode(data, link.into(), (ns / 1000) as i64, wire).unwrap();
                writer.append(&p, &STANDARD.encode(data))?;
            }
            Ok(true)
        })
        .unwrap();
        assert_eq!(writer.finish().unwrap(), 18);
        let before = std::fs::read(&path).unwrap();
        assert!(Recording::start(&path, format, "test", 1).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), before);
        let dest = temp
            .path()
            .join(format!("converted.{}", format.extension()));
        assert_eq!(
            export(Some(&path), &dest, format, &false.into()).unwrap(),
            18
        );
        for bytes in [before, std::fs::read(dest).unwrap()] {
            let mut h = History::default();
            assert_eq!(
                offline::read(Cursor::new(bytes), |p| {
                    h.add(p);
                    true
                }),
                Ok(0)
            );
            assert_eq!((h.total, h.dns, h.alerts), (18, 2, 4));
        }
    }
}

#[test]
fn interface_isolation_and_file_limits() {
    let mut h = History::default();
    for (i, mut p) in sample().into_iter().enumerate() {
        p.interface = i;
        h.add(p);
    }
    assert_eq!(h.alerts, 0);
    assert!(h.rows[2].domains.is_empty());
    let file = tempfile::NamedTempFile::new().unwrap();
    file.as_file().set_len(offline::MAX_FILE + 1).unwrap();
    assert!(super::files::input(Some(file.path())).is_err());
}

#[test]
fn selecting_recording_path_never_starts_capture() {
    use crate::dialog::{Dialogs, Request};
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("not-written.pcapng");
    let mut analyzer = super::Analyzer {
        live_tab: true,
        record: true,
        selected: Some(0),
        devices: vec![multitool::Interface {
            name: "lo".into(),
            description: String::new(),
            addresses: vec![],
            loopback: true,
        }],
        ..Default::default()
    };
    let mut dialogs = Dialogs::default();
    dialogs.simulate_choice(Request::Recording("pcapng"), path.clone());
    let ctx = eframe::egui::Context::default();
    let _ = ctx.run(Default::default(), |ctx| {
        eframe::egui::CentralPanel::default().show(ctx, |ui| {
            analyzer.show(ui, &mut dialogs);
        });
    });
    assert_eq!(analyzer.chosen.as_ref(), Some(&path));
    assert!(!analyzer.running() && !path.exists());
    analyzer.stop();
    assert!(analyzer.chosen.is_none() && !analyzer.record);
}
