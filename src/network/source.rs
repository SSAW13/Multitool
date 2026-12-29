use multitool::{Event, Interface, offline};
use std::{
    io::{BufRead, BufReader},
    path::PathBuf,
    process::{Child, Command, Stdio},
    sync::mpsc::{self, Receiver},
    thread,
};

fn helper() -> Result<Command, String> {
    let path = std::env::current_exe()
        .map_err(|e| e.to_string())?
        .with_file_name(format!("mt-capture{}", std::env::consts::EXE_SUFFIX));
    // Keep privileged executables separate from writable Cargo artifacts.
    #[cfg(target_os = "linux")]
    let path = {
        let installed = PathBuf::from("/usr/local/libexec/multitool-mt-capture");
        if installed.is_file() { installed } else { path }
    };
    if !path.is_file() {
        return Err(
            "Нет mt-capture рядом с Multitool. Соберите оба файла командой cargo build --bins."
                .into(),
        );
    }
    let cmd = Command::new(path);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let mut cmd = cmd;
        cmd.creation_flags(0x08000000);
        Ok(cmd)
    }
    #[cfg(not(windows))]
    Ok(cmd)
}

pub fn interfaces() -> Result<Vec<Interface>, String> {
    let output = helper()?
        .arg("--list")
        .output()
        .map_err(|e| format!("Не удалось запустить mt-capture: {e}"))?;
    if let Ok(Event::Error(e)) = serde_json::from_slice(&output.stdout) {
        return Err(e);
    }
    let devices: Vec<Interface> = serde_json::from_slice(&output.stdout)
        .map_err(|_| "Нет ответа от mt-capture. Проверьте драйвер, права и версию помощника.")?;
    if devices.is_empty() {
        return Err("Нет доступных интерфейсов. Проверьте драйвер и разрешения.".into());
    }
    Ok(devices)
}

pub struct Source {
    pub events: Receiver<Event>,
    child: Option<Child>,
    cancel: std::sync::Arc<std::sync::atomic::AtomicBool>,
}
impl Drop for Source {
    fn drop(&mut self) {
        self.cancel
            .store(true, std::sync::atomic::Ordering::Relaxed);
        if let Some(child) = self.child.as_mut() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}
impl Source {
    pub fn live(name: &str, record: bool) -> Result<Self, String> {
        let mut child = helper()?
            .args([if record { "--record" } else { "--interface" }, name])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .map_err(|e| format!("Не удалось запустить mt-capture. Проверьте права: {e}"))?;
        let output = child.stdout.take().unwrap();
        let (tx, events) = mpsc::sync_channel(256);
        thread::spawn(move || {
            for line in BufReader::new(output).lines() {
                let Some(event) = line.ok().and_then(|s| serde_json::from_str(&s).ok()) else {
                    break;
                };
                if tx.send(event).is_err() {
                    break;
                }
            }
        });
        Ok(Self {
            events,
            child: Some(child),
            cancel: Default::default(),
        })
    }

    fn job(
        work: impl FnOnce(
            mpsc::SyncSender<Event>,
            std::sync::Arc<std::sync::atomic::AtomicBool>,
        ) -> Result<Event, String>
        + Send
        + 'static,
    ) -> Self {
        let (tx, events) = mpsc::sync_channel(256);
        let cancel = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = cancel.clone();
        thread::spawn(move || {
            let result = work(tx.clone(), flag).unwrap_or_else(Event::Error);
            let _ = tx.send(result);
        });
        Self {
            events,
            child: None,
            cancel,
        }
    }
    pub fn offline(path: Option<PathBuf>) -> Self {
        Self::job(move |tx, cancel| {
            let mut names = vec![];
            let mut skipped = 0;
            offline::records(super::files::input(path.as_deref())?, |record| {
                if cancel.load(std::sync::atomic::Ordering::Relaxed) {
                    return Ok(false);
                }
                match record {
                    offline::Record::Interface(dev) => names.push(format!(
                        "{} · link {}",
                        if dev.name.is_empty() {
                            "Интерфейс"
                        } else {
                            &dev.name
                        },
                        dev.link
                    )),
                    offline::Record::Frame {
                        id,
                        link,
                        ns,
                        wire,
                        data,
                    } => {
                        if let Some(mut p) =
                            multitool::packet::decode(data, link.into(), (ns / 1000) as i64, wire)
                        {
                            p.interface = id;
                            return Ok(tx.send(Event::Packet(p)).is_ok());
                        }
                        skipped += 1;
                    }
                }
                Ok(true)
            })?;
            if names.is_empty() {
                return Err("Нет описания интерфейсов PCAPNG".into());
            }
            let _ = tx.send(Event::Interfaces(names));
            Ok(Event::Done(skipped))
        })
    }
    pub fn export(path: Option<PathBuf>, out: PathBuf, format: offline::Format) -> Self {
        Self::job(move |_, cancel| {
            super::files::export(path.as_deref(), &out, format, &cancel).map(Event::Exported)
        })
    }
}
