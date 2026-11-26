//! Background scanning: send DHCPDISCOVER on each chosen adapter and collect every reply.

use crate::dhcp::{self, DhcpPacket};
use socket2::{Domain, Protocol, Socket, Type};
use std::collections::HashSet;
use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Clone)]
pub struct ScanTarget {
    pub key: u32,
    pub name: String,
    pub vlan: Option<u16>,
    pub bind_ip: Ipv4Addr,
    pub mac: [u8; 6],
}

#[derive(Clone)]
pub struct ScanOptions {
    pub listen_secs: f32,
    pub attempts: u32,
    pub random_mac: bool,
}

#[derive(Clone, Copy, PartialEq)]
pub enum Level {
    Info,
    Good,
    Warn,
    Error,
}

#[derive(Clone)]
pub struct Reply {
    pub adapter_key: u32,
    pub adapter_name: String,
    pub vlan: Option<u16>,
    pub from: Ipv4Addr,
    pub ms: u128,
    pub ours: bool,
    pub packet: DhcpPacket,
    pub raw: Vec<u8>,
}

#[derive(Clone, Default)]
pub struct HostInfo {
    pub mac: Option<[u8; 6]>,
    pub hostname: Option<String>,
    pub done: bool,
}

pub enum Event {
    Log(Level, String),
    Reply(Box<Reply>),
    Host(Ipv4Addr, HostInfo),
    AdapterDone(u32),
    Finished,
}

fn rand_u64() -> u64 {
    use std::hash::{BuildHasher, Hasher};
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write_u128(Instant::now().elapsed().as_nanos());
    h.finish()
}

pub fn random_mac() -> [u8; 6] {
    let r = rand_u64().to_be_bytes();
    // Locally administered, unicast.
    [0x02, r[1], r[2], r[3], r[4], r[5]]
}

pub fn start(
    targets: Vec<ScanTarget>,
    opts: ScanOptions,
    tx: Sender<Event>,
    repaint: Arc<dyn Fn() + Send + Sync>,
) {
    std::thread::spawn(move || {
        let looked_up: Arc<Mutex<HashSet<Ipv4Addr>>> = Arc::default();
        let handles: Vec<_> = targets
            .into_iter()
            .map(|t| {
                let (tx, opts, repaint, looked_up) = (tx.clone(), opts.clone(), repaint.clone(), looked_up.clone());
                std::thread::spawn(move || {
                    let key = t.key;
                    if let Err(e) = scan_one(&t, &opts, &tx, &repaint, &looked_up) {
                        let _ = tx.send(Event::Log(Level::Error, format!("{}: {e}", t.name)));
                    }
                    let _ = tx.send(Event::AdapterDone(key));
                    repaint();
                })
            })
            .collect();
        for h in handles {
            let _ = h.join();
        }
        let _ = tx.send(Event::Finished);
        repaint();
    });
}

fn open_socket(bind_ip: Ipv4Addr) -> Result<UdpSocket, String> {
    let s = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).map_err(|e| e.to_string())?;
    let _ = s.set_reuse_address(true);
    s.set_broadcast(true).map_err(|e| e.to_string())?;
    s.bind(&SocketAddrV4::new(bind_ip, 68).into()).map_err(|e| {
        format!(
            "could not listen on DHCP client port 68 ({e}). Another DHCP tool may be running, or the system blocks it."
        )
    })?;
    let u: UdpSocket = s.into();
    u.set_read_timeout(Some(Duration::from_millis(200))).map_err(|e| e.to_string())?;
    Ok(u)
}

fn scan_one(
    t: &ScanTarget,
    opts: &ScanOptions,
    tx: &Sender<Event>,
    repaint: &Arc<dyn Fn() + Send + Sync>,
    looked_up: &Arc<Mutex<HashSet<Ipv4Addr>>>,
) -> Result<(), String> {
    let sock = open_socket(t.bind_ip)?;
    let mac = if opts.random_mac { random_mac() } else { t.mac };
    let xid = (rand_u64() as u32) ^ t.key.rotate_left(16);
    let pkt = dhcp::build_discover(xid, mac);
    let dest = SocketAddrV4::new(Ipv4Addr::BROADCAST, 67);
    let attempts = opts.attempts.max(1);
    let total = Duration::from_secs_f32(opts.listen_secs.max(1.0));
    let gap = total / attempts;
    let start = Instant::now();
    let mut sent = 0u32;
    let mut last_send = start;
    let mut buf = [0u8; 4096];
    let mut seen_servers: HashSet<Ipv4Addr> = HashSet::new();

    while start.elapsed() < total {
        if sent < attempts && start.elapsed() >= gap * sent {
            sock.send_to(&pkt, dest).map_err(|e| format!("could not send discovery: {e}"))?;
            sent += 1;
            last_send = Instant::now();
            let _ = tx.send(Event::Log(
                Level::Info,
                format!(
                    "{}: sent DHCP DISCOVER #{sent} from {} (client MAC {}{})",
                    t.name,
                    t.bind_ip,
                    crate::oui::fmt_mac(&mac),
                    if opts.random_mac { ", random" } else { "" }
                ),
            ));
            repaint();
        }
        match sock.recv_from(&mut buf) {
            Ok((n, from)) => {
                let std::net::SocketAddr::V4(from) = from else { continue };
                let Some(p) = dhcp::parse(&buf[..n]) else { continue };
                if p.op != 2 {
                    continue; // only server replies
                }
                let ours = p.xid == xid;
                let server = p.server_id().unwrap_or(*from.ip());
                let mt = dhcp::msg_type_name(p.msg_type());
                if seen_servers.insert(server) {
                    let _ = tx.send(Event::Log(
                        Level::Good,
                        format!(
                            "{}: {} from DHCP server {} (sent by {}){}",
                            t.name,
                            mt,
                            server,
                            from.ip(),
                            if ours { "" } else { " - overheard, reply to another device" }
                        ),
                    ));
                }
                let reply = Reply {
                    adapter_key: t.key,
                    adapter_name: t.name.clone(),
                    vlan: t.vlan,
                    from: *from.ip(),
                    ms: last_send.elapsed().as_millis(),
                    ours,
                    packet: p,
                    raw: buf[..n].to_vec(),
                };
                for ip in [*from.ip(), server] {
                    lookup_host(ip, t.bind_ip, looked_up, tx, repaint);
                }
                let _ = tx.send(Event::Reply(Box::new(reply)));
                repaint();
            }
            Err(e) => {
                use std::io::ErrorKind::*;
                if !matches!(e.kind(), WouldBlock | TimedOut | ConnectionReset | Interrupted) {
                    return Err(format!("receive failed: {e}"));
                }
            }
        }
    }
    if seen_servers.is_empty() {
        let _ = tx.send(Event::Log(Level::Warn, format!("{}: no DHCP server answered", t.name)));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    /// Live check against the real network: `cargo test live_scan -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn live_scan() {
        let adapters = crate::sys::list_adapters().unwrap();
        let targets: Vec<super::ScanTarget> = adapters
            .iter()
            .filter(|a| a.up && !a.virtual_adapter && a.dhcp_enabled)
            .filter_map(|a| Some(super::ScanTarget { key: a.index, name: a.name.clone(), vlan: a.vlan, bind_ip: a.bind_ip()?, mac: a.mac? }))
            .collect();
        println!("targets: {:?}", targets.iter().map(|t| (&t.name, t.bind_ip)).collect::<Vec<_>>());
        let (tx, rx) = std::sync::mpsc::channel();
        super::start(targets, super::ScanOptions { listen_secs: 5.0, attempts: 2, random_mac: false }, tx, std::sync::Arc::new(|| {}));
        while let Ok(ev) = rx.recv_timeout(std::time::Duration::from_secs(20)) {
            match ev {
                super::Event::Log(_, t) => println!("LOG {t}"),
                super::Event::Reply(r) => println!(
                    "REPLY from {} server {:?} offer {} scope {:?} ours {} ms {} opts {:?}",
                    r.from, r.packet.server_id(), r.packet.yiaddr, r.packet.scope(), r.ours, r.ms,
                    r.packet.options.iter().map(|o| format!("{}={}", o.code, crate::dhcp::format_option(o.code, &o.data))).collect::<Vec<_>>()
                ),
                super::Event::Host(ip, h) => println!("HOST {ip} mac {:?} name {:?}", h.mac.map(|m| crate::oui::fmt_mac(&m)), h.hostname),
                super::Event::AdapterDone(_) => {}
                super::Event::Finished => println!("FINISHED"),
            }
        }
    }
}

fn lookup_host(
    ip: Ipv4Addr,
    src: Ipv4Addr,
    looked_up: &Arc<Mutex<HashSet<Ipv4Addr>>>,
    tx: &Sender<Event>,
    repaint: &Arc<dyn Fn() + Send + Sync>,
) {
    if ip.is_unspecified() || !looked_up.lock().unwrap().insert(ip) {
        return;
    }
    let (tx, repaint) = (tx.clone(), repaint.clone());
    std::thread::spawn(move || {
        let mac = crate::sys::arp_lookup(ip, Some(src));
        let _ = tx.send(Event::Host(ip, HostInfo { mac, hostname: None, done: false }));
        repaint();
        let hostname = crate::sys::reverse_dns(ip);
        let _ = tx.send(Event::Host(ip, HostInfo { mac, hostname, done: true }));
        repaint();
    });
}
