//! Separate, non-promiscuous capture helper. Only --record includes frame bytes.
#[path = "capture/pcap.rs"]
mod pcap;
use multitool::Event;
use std::io::Write;

fn send(event: Event) -> Result<(), String> {
    if matches!(event, Event::Ready(..)) {
        // Stop even an idle capture when the GUI closes its pipe.
        std::thread::spawn(|| {
            let mut byte = [0u8];
            let _ = std::io::Read::read(&mut std::io::stdin(), &mut byte);
            std::process::exit(0);
        });
    }
    let mut out = std::io::stdout().lock();
    serde_json::to_writer(&mut out, &event).map_err(|e| e.to_string())?;
    writeln!(out)
        .and_then(|_| out.flush())
        .map_err(|e| e.to_string())
}

fn run() -> Result<(), String> {
    let driver = pcap::Driver::load()?;
    let interfaces = driver.interfaces()?;
    let args: Vec<_> = std::env::args().skip(1).collect();
    match args.as_slice() {
        [list] if list == "--list" => {
            println!(
                "{}",
                serde_json::to_string(&interfaces).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        [mode, name] if mode == "--interface" || mode == "--record" => {
            let device = interfaces
                .iter()
                .find(|i| i.name == *name)
                .ok_or("Интерфейс недоступен. Обновите список.")?;
            driver.capture(device, mode == "--record", send)
        }
        _ => Err("mt-capture --list | --interface NAME".into()),
    }
}

fn main() {
    if let Err(e) = run() {
        let _ = send(Event::Error(e));
        std::process::exit(1);
    }
}
