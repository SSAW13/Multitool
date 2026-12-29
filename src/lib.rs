//! Shared interface between capture and the desktop application.
pub mod offline;
pub mod packet;

#[derive(serde::Serialize, serde::Deserialize, Debug)]
pub struct Interface {
    pub name: String,
    pub description: String,
    pub addresses: Vec<std::net::IpAddr>,
    pub loopback: bool,
}

#[derive(serde::Serialize, serde::Deserialize)]
pub enum Event {
    Ready(Vec<std::net::IpAddr>, u16),
    Recorded(packet::Packet, String),
    Exported(u64),
    Interfaces(Vec<String>),
    Packet(packet::Packet),
    Error(String),
    Done(u64),
}
