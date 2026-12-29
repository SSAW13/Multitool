use base64::{Engine, engine::general_purpose::STANDARD};
use multitool::{
    offline::{self, Device, Format, Record, Writer},
    packet::Packet,
};
use std::{
    fs::{File, OpenOptions},
    io::{BufRead, BufReader, BufWriter, Cursor},
    path::Path,
};

pub fn input(path: Option<&Path>) -> Result<Box<dyn BufRead>, String> {
    let Some(path) = path else {
        return Ok(Box::new(Cursor::new(include_bytes!(
            "../../fixtures/demo.pcap"
        ))));
    };
    let meta = std::fs::metadata(path).map_err(|e| e.to_string())?;
    if !meta.is_file() {
        return Err("Нужен обычный файл".into());
    }
    if meta.len() > offline::MAX_FILE {
        return Err("Размер файла превышает 512 МиБ".into());
    }
    let file = File::open(path).map_err(|e| e.to_string())?;
    Ok(Box::new(BufReader::new(file)))
}

fn create(path: &Path, format: Format) -> Result<Writer<BufWriter<File>>, String> {
    let mut options = OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = options
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|e| format!("Выберите новое имя файла. {e}"))?;
    Writer::new(BufWriter::new(file), format)
}
pub struct Recording {
    writer: Writer<BufWriter<File>>,
    link: u16,
    count: u64,
}
impl Recording {
    pub fn start(path: &Path, format: Format, name: &str, link: u16) -> Result<Self, String> {
        let mut writer = create(path, format)?;
        writer.push(Record::Interface(&Device {
            link,
            snap: 262144,
            name: name.into(),
        }))?;
        Ok(Self {
            writer,
            link,
            count: 0,
        })
    }
    pub fn append(&mut self, p: &Packet, encoded: &str) -> Result<(), String> {
        let data = STANDARD.decode(encoded).map_err(|e| e.to_string())?;
        let ns = u64::try_from(p.us)
            .ok()
            .and_then(|v| v.checked_mul(1000))
            .ok_or("Недопустимое время")?;
        self.writer.push(Record::Frame {
            id: 0,
            link: self.link,
            ns,
            wire: p.bytes,
            data: &data,
        })?;
        self.count += 1;
        Ok(())
    }
    pub fn finish(self) -> Result<u64, String> {
        self.writer.finish()?;
        Ok(self.count)
    }
}

pub fn export(
    path: Option<&Path>,
    out: &Path,
    format: Format,
    cancel: &std::sync::atomic::AtomicBool,
) -> Result<u64, String> {
    let reader = input(path)?;
    let mut writer = create(out, format)?;
    let mut count = 0;
    offline::records(reader, |record| {
        if cancel.load(std::sync::atomic::Ordering::Relaxed) {
            return Ok(false);
        }
        if matches!(record, Record::Frame { .. }) {
            count += 1;
        }
        writer.push(record)?;
        Ok(true)
    })?;
    writer.finish()?;
    Ok(count)
}
