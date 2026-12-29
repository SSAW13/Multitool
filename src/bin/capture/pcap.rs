use libloading::Library;
use multitool::{Event, Interface, packet};
use std::{
    ffi::{CStr, CString, c_char, c_int, c_long, c_void},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    ptr,
};

#[cfg(target_os = "linux")]
const LIB: &str = "libpcap.so.1";
#[cfg(target_os = "macos")]
const LIB: &str = "/usr/lib/libpcap.A.dylib";
#[cfg(windows)]
const LIB: &str = r"C:\Windows\System32\Npcap\wpcap.dll";

#[repr(C)]
struct Device {
    next: *const Device,
    name: *const c_char,
    description: *const c_char,
    addresses: *const Address,
    flags: u32,
}
#[repr(C)]
struct Address {
    next: *const Address,
    addr: *const u8,
    mask: *const u8,
    broadcast: *const u8,
    destination: *const u8,
}
#[repr(C)]
struct Header {
    sec: c_long,
    #[cfg(target_os = "macos")]
    usec: i32,
    #[cfg(not(target_os = "macos"))]
    usec: c_long,
    captured: u32,
    wire: u32,
}
type Handle = *mut c_void;
type Find = unsafe extern "C" fn(*mut *const Device, *mut c_char) -> c_int;
type Free = unsafe extern "C" fn(*const Device);
type Open = unsafe extern "C" fn(*const c_char, c_int, c_int, c_int, *mut c_char) -> Handle;
type Next = unsafe extern "C" fn(Handle, *mut *const Header, *mut *const u8) -> c_int;
type Link = unsafe extern "C" fn(Handle) -> c_int;
type Error = unsafe extern "C" fn(Handle) -> *const c_char;
type Close = unsafe extern "C" fn(Handle);

pub struct Driver {
    find: Find,
    free: Free,
    open: Open,
    next: Next,
    link: Link,
    error: Error,
    close: Close,
    _library: Library,
}

unsafe fn string(p: *const c_char) -> String {
    if p.is_null() {
        return String::new();
    }
    // SAFETY: libpcap provides a NUL-terminated string valid until list/handle release.
    unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned()
}

unsafe fn address(p: *const u8) -> Option<IpAddr> {
    if p.is_null() {
        return None;
    }
    // SAFETY: pcap_addr.addr is a platform sockaddr. Both sockaddr_in and
    // sockaddr_in6 store network-order addresses at byte offsets 4 and 8.
    unsafe {
        #[cfg(target_os = "macos")]
        let family = *p.add(1) as u16;
        #[cfg(not(target_os = "macos"))]
        let family = p.cast::<u16>().read_unaligned();
        #[cfg(windows)]
        let inet6 = 23;
        #[cfg(unix)]
        let inet6 = libc::AF_INET6 as u16;
        match family {
            2 => Some(Ipv4Addr::from(p.add(4).cast::<[u8; 4]>().read_unaligned()).into()),
            f if f == inet6 => {
                Some(Ipv6Addr::from(p.add(8).cast::<[u8; 16]>().read_unaligned()).into())
            }
            _ => None,
        }
    }
}

impl Driver {
    pub fn load() -> Result<Self, String> {
        // SAFETY: resolve only libpcap's public C ABI and retain the library for all calls.
        unsafe {
            #[cfg(windows)]
            let library = libloading::os::windows::Library::load_with_flags(LIB, 0x100 | 0x800)
                .map(Library::from);
            #[cfg(unix)]
            let library = Library::new(LIB);
            let lib = library.map_err(|e| {
                format!(
                    "Не удалось загрузить {LIB}. Проверьте libpcap или Npcap и его драйвер. {e}"
                )
            })?;
            macro_rules! function {
                ($sym:literal,$ty:ty) => {*lib.get::<$ty>($sym).map_err(|e|format!("Несовместимая библиотека захвата: {e}"))?};
            }
            Ok(Self {
                find: function!(b"pcap_findalldevs", Find),
                free: function!(b"pcap_freealldevs", Free),
                open: function!(b"pcap_open_live", Open),
                next: function!(b"pcap_next_ex", Next),
                link: function!(b"pcap_datalink", Link),
                error: function!(b"pcap_geterr", Error),
                close: function!(b"pcap_close", Close),
                _library: lib,
            })
        }
    }
    pub fn interfaces(&self) -> Result<Vec<Interface>, String> {
        let mut head = ptr::null();
        let mut err = [0; 256];
        let mut result = vec![];
        // SAFETY: all nodes are owned by libpcap and copied before freealldevs.
        unsafe {
            if (self.find)(&mut head, err.as_mut_ptr()) != 0 {
                return Err(format!(
                    "Проверьте драйвер и права доступа: {}",
                    string(err.as_ptr())
                ));
            }
            let mut cursor = head;
            while let Some(dev) = cursor.as_ref() {
                cursor = dev.next;
                let name = string(dev.name);
                if name == "any" || name.is_empty() {
                    continue;
                }
                let mut addresses = vec![];
                let mut item = dev.addresses;
                while let Some(a) = item.as_ref() {
                    if let Some(ip) = address(a.addr)
                        && !ip.is_unspecified()
                    {
                        addresses.push(ip);
                    }
                    item = a.next;
                }
                let loopback = dev.flags & 1 != 0 || name.ends_with("NPF_Loopback");
                if loopback || !addresses.is_empty() {
                    result.push(Interface {
                        name,
                        description: string(dev.description),
                        addresses,
                        loopback,
                    });
                }
            }
            if !head.is_null() {
                (self.free)(head);
            }
        }
        Ok(result)
    }

    pub fn capture(
        &self,
        device: &Interface,
        record: bool,
        send: fn(Event) -> Result<(), String>,
    ) -> Result<(), String> {
        let name = CString::new(device.name.as_str()).map_err(|e| e.to_string())?;
        let mut err = [0; 256];
        // SAFETY: live handle stays owned by this thread. Header and bytes are
        // borrowed only until the next next_ex call, copied only for explicit recording.
        unsafe {
            let snap = if record { 262144 } else { 2048 };
            let handle = (self.open)(name.as_ptr(), snap, 0, 100, err.as_mut_ptr());
            if handle.is_null() {
                return Err(format!(
                    "Не удалось открыть {}. Проверьте права mt-capture (Linux: CAP_NET_RAW), драйвер Npcap или доступ к BPF. {}",
                    device.name,
                    string(err.as_ptr())
                ));
            }
            let result = (|| {
                let link = (self.link)(handle) as u32;
                if !packet::supported(link) {
                    return Err(format!("Тип канала {link} не поддерживается"));
                }
                // Map platform DLT_RAW to the portable LINKTYPE_RAW.
                let portable = if matches!(link, 12 | 14) {
                    101
                } else {
                    link as u16
                };
                send(Event::Ready(device.addresses.clone(), portable))?;
                loop {
                    let mut header = ptr::null();
                    let mut data = ptr::null();
                    match (self.next)(handle, &mut header, &mut data) {
                        0 => continue,
                        1 => {}
                        _ => {
                            return Err(format!(
                                "Захват прерван: {}",
                                string((self.error)(handle))
                            ));
                        }
                    }
                    let h = header.as_ref().ok_or("Пустой заголовок")?;
                    if data.is_null() || h.captured > snap as u32 {
                        continue;
                    }
                    let frame = std::slice::from_raw_parts(data, h.captured as usize);
                    #[allow(clippy::unnecessary_cast)] // C long is 32 bits on Windows.
                    let us = (h.sec as i64)
                        .saturating_mul(1_000_000)
                        .saturating_add(h.usec as i64);
                    if let Some(p) = packet::decode(frame, link, us, h.wire) {
                        let local = |ip: IpAddr| {
                            device.addresses.contains(&ip) || (device.loopback && ip.is_loopback())
                        };
                        if local(p.src.ip()) || local(p.dst.ip()) {
                            if record {
                                use base64::Engine;
                                send(Event::Recorded(
                                    p,
                                    base64::engine::general_purpose::STANDARD.encode(frame),
                                ))?;
                            } else {
                                send(Event::Packet(p))?;
                            }
                        }
                    }
                }
            })();
            (self.close)(handle);
            result
        }
    }
}
