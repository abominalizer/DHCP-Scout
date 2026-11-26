//! DHCP packet building, parsing and human-readable decoding.

use std::net::Ipv4Addr;

pub const MAGIC: [u8; 4] = [99, 130, 83, 99];

#[derive(Clone, Debug)]
pub struct DhcpOption {
    pub code: u8,
    pub data: Vec<u8>,
}

#[derive(Clone, Debug)]
#[allow(dead_code)]
pub struct DhcpPacket {
    pub op: u8,
    pub hops: u8,
    pub xid: u32,
    pub secs: u16,
    pub flags: u16,
    pub ciaddr: Ipv4Addr,
    pub yiaddr: Ipv4Addr,
    pub siaddr: Ipv4Addr,
    pub giaddr: Ipv4Addr,
    pub chaddr: [u8; 6],
    pub sname: String,
    pub file: String,
    pub options: Vec<DhcpOption>,
}

/// Options we ask every server for, so we see as much of its configuration as possible.
const PARAM_REQUEST: &[u8] = &[
    1, 2, 3, 4, 6, 12, 15, 26, 28, 33, 42, 43, 44, 46, 51, 54, 58, 59, 66, 67, 100, 101, 114, 119,
    120, 121, 125, 138, 150, 176, 242, 249, 252,
];

pub fn build_discover(xid: u32, mac: [u8; 6]) -> Vec<u8> {
    let mut p = vec![0u8; 236];
    p[0] = 1; // BOOTREQUEST
    p[1] = 1; // Ethernet
    p[2] = 6; // MAC length
    p[4..8].copy_from_slice(&xid.to_be_bytes());
    p[10..12].copy_from_slice(&0x8000u16.to_be_bytes()); // ask for broadcast replies
    p[28..34].copy_from_slice(&mac);
    p.extend_from_slice(&MAGIC);
    // 53: DHCPDISCOVER
    p.extend_from_slice(&[53, 1, 1]);
    // 61: client identifier
    p.extend_from_slice(&[61, 7, 1]);
    p.extend_from_slice(&mac);
    // 57: max message size
    p.extend_from_slice(&[57, 2, 0x05, 0xDC]);
    // 60: vendor class
    let vc = b"DHCP-Scout";
    p.push(60);
    p.push(vc.len() as u8);
    p.extend_from_slice(vc);
    // 55: parameter request list
    p.push(55);
    p.push(PARAM_REQUEST.len() as u8);
    p.extend_from_slice(PARAM_REQUEST);
    p.push(255);
    while p.len() < 300 {
        p.push(0);
    }
    p
}

fn ip_at(b: &[u8], at: usize) -> Ipv4Addr {
    Ipv4Addr::new(b[at], b[at + 1], b[at + 2], b[at + 3])
}

fn cstr(b: &[u8]) -> String {
    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    String::from_utf8_lossy(&b[..end]).trim().to_string()
}

fn parse_options(data: &[u8], out: &mut Vec<DhcpOption>) {
    let mut i = 0;
    while i < data.len() {
        let code = data[i];
        if code == 0 {
            i += 1;
            continue;
        }
        if code == 255 || i + 1 >= data.len() {
            break;
        }
        let len = data[i + 1] as usize;
        let start = i + 2;
        let end = (start + len).min(data.len());
        // RFC 3396: repeated codes are concatenated
        if let Some(existing) = out.iter_mut().find(|o| o.code == code) {
            existing.data.extend_from_slice(&data[start..end]);
        } else {
            out.push(DhcpOption { code, data: data[start..end].to_vec() });
        }
        i = end;
    }
}

pub fn parse(b: &[u8]) -> Option<DhcpPacket> {
    if b.len() < 240 || b[236..240] != MAGIC {
        return None;
    }
    let mut chaddr = [0u8; 6];
    chaddr.copy_from_slice(&b[28..34]);
    let mut options = Vec::new();
    parse_options(&b[240..], &mut options);
    let mut sname = cstr(&b[44..108]);
    let mut file = cstr(&b[108..236]);
    // Option 52: option overload (sname/file carry options)
    if let Some(ov) = options.iter().find(|o| o.code == 52).and_then(|o| o.data.first().copied()) {
        if ov & 1 != 0 {
            parse_options(&b[108..236], &mut options);
            file.clear();
        }
        if ov & 2 != 0 {
            parse_options(&b[44..108], &mut options);
            sname.clear();
        }
    }
    Some(DhcpPacket {
        op: b[0],
        hops: b[3],
        xid: u32::from_be_bytes([b[4], b[5], b[6], b[7]]),
        secs: u16::from_be_bytes([b[8], b[9]]),
        flags: u16::from_be_bytes([b[10], b[11]]),
        ciaddr: ip_at(b, 12),
        yiaddr: ip_at(b, 16),
        siaddr: ip_at(b, 20),
        giaddr: ip_at(b, 24),
        chaddr,
        sname,
        file,
        options,
    })
}

impl DhcpPacket {
    pub fn opt(&self, code: u8) -> Option<&[u8]> {
        self.options.iter().find(|o| o.code == code).map(|o| o.data.as_slice())
    }
    pub fn msg_type(&self) -> u8 {
        self.opt(53).and_then(|d| d.first().copied()).unwrap_or(0)
    }
    pub fn opt_ip(&self, code: u8) -> Option<Ipv4Addr> {
        self.opt(code).filter(|d| d.len() >= 4).map(|d| ip_at(d, 0))
    }
    pub fn opt_ips(&self, code: u8) -> Vec<Ipv4Addr> {
        self.opt(code).map(ip_list).unwrap_or_default()
    }
    pub fn opt_u32(&self, code: u8) -> Option<u32> {
        self.opt(code).filter(|d| d.len() >= 4).map(|d| u32::from_be_bytes([d[0], d[1], d[2], d[3]]))
    }
    pub fn opt_str(&self, code: u8) -> Option<String> {
        self.opt(code).map(|d| cstr(d)).filter(|s| !s.is_empty())
    }
    pub fn server_id(&self) -> Option<Ipv4Addr> {
        self.opt_ip(54)
    }
    pub fn mask(&self) -> Option<Ipv4Addr> {
        self.opt_ip(1)
    }
    /// Network/prefix of the scope the offered address belongs to.
    pub fn scope(&self) -> Option<String> {
        let mask = self.mask()?;
        if self.yiaddr.is_unspecified() {
            return None;
        }
        let m = u32::from(mask);
        let net = Ipv4Addr::from(u32::from(self.yiaddr) & m);
        Some(format!("{}/{}", net, m.count_ones()))
    }
    pub fn relay_vlan(&self) -> Option<(u16, String)> {
        let data = self.opt(82)?;
        for (sub, val) in sub_options(data) {
            if sub == 1 && val.len() == 6 && val[0] == 0 && val[1] == 4 {
                let vlan = u16::from_be_bytes([val[2], val[3]]);
                return Some((vlan, format!("module {}, port {}", val[4], val[5])));
            }
        }
        None
    }
}

pub fn msg_type_name(t: u8) -> &'static str {
    match t {
        1 => "DISCOVER",
        2 => "OFFER",
        3 => "REQUEST",
        4 => "DECLINE",
        5 => "ACK",
        6 => "NAK",
        7 => "RELEASE",
        8 => "INFORM",
        _ => "UNKNOWN",
    }
}

pub fn option_name(code: u8) -> &'static str {
    match code {
        1 => "Subnet mask",
        2 => "Time offset",
        3 => "Default gateway (router)",
        4 => "Time server",
        5 => "Name server (IEN-116)",
        6 => "DNS servers",
        7 => "Log server",
        12 => "Host name",
        15 => "Domain name",
        19 => "IP forwarding",
        23 => "Default TTL",
        26 => "Interface MTU",
        28 => "Broadcast address",
        31 => "Router discovery",
        33 => "Static routes",
        35 => "ARP cache timeout",
        42 => "NTP servers",
        43 => "Vendor-specific info",
        44 => "WINS / NetBIOS name servers",
        46 => "NetBIOS node type",
        47 => "NetBIOS scope",
        50 => "Requested IP",
        51 => "Lease time",
        52 => "Option overload",
        53 => "DHCP message type",
        54 => "DHCP server identifier",
        56 => "Message",
        57 => "Max message size",
        58 => "Renewal time (T1)",
        59 => "Rebinding time (T2)",
        60 => "Vendor class",
        61 => "Client identifier",
        66 => "TFTP server name",
        67 => "Boot file name",
        69 => "SMTP servers",
        72 => "WWW servers",
        81 => "Client FQDN",
        82 => "Relay agent info (option 82)",
        100 => "Time zone (POSIX)",
        101 => "Time zone (tz database)",
        108 => "IPv6-only preferred",
        114 => "Captive portal URL",
        116 => "Auto-configure",
        119 => "Domain search list",
        120 => "SIP servers",
        121 => "Classless static routes",
        125 => "Vendor-identifying info",
        138 => "CAPWAP controllers",
        150 => "TFTP server addresses",
        176 => "IP phone config (Avaya)",
        242 => "IP phone config",
        249 => "Classless static routes (Microsoft)",
        252 => "Proxy auto-discovery (WPAD)",
        _ => "Unknown / private option",
    }
}

pub fn ip_list(d: &[u8]) -> Vec<Ipv4Addr> {
    d.chunks_exact(4).map(|c| Ipv4Addr::new(c[0], c[1], c[2], c[3])).collect()
}

fn join_ips(d: &[u8]) -> String {
    let v = ip_list(d);
    if v.is_empty() {
        return hex(d);
    }
    v.iter().map(|i| i.to_string()).collect::<Vec<_>>().join(", ")
}

pub fn hex(d: &[u8]) -> String {
    d.iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(" ")
}

fn printable(d: &[u8]) -> bool {
    !d.is_empty() && d.iter().all(|&c| (0x20..0x7F).contains(&c) || c == 0)
}

fn text_or_hex(d: &[u8]) -> String {
    if printable(d) {
        format!("\"{}\"", cstr(d))
    } else {
        let ascii: String = d.iter().map(|&c| if (0x20..0x7F).contains(&c) { c as char } else { '.' }).collect();
        format!("{}  ({})", hex(d), ascii)
    }
}

pub fn duration(secs: u32) -> String {
    if secs == u32::MAX {
        return "infinite".into();
    }
    let (d, h, m, s) = (secs / 86400, secs % 86400 / 3600, secs % 3600 / 60, secs % 60);
    let mut parts = Vec::new();
    if d > 0 {
        parts.push(format!("{d}d"));
    }
    if h > 0 {
        parts.push(format!("{h}h"));
    }
    if m > 0 {
        parts.push(format!("{m}m"));
    }
    if s > 0 || parts.is_empty() {
        parts.push(format!("{s}s"));
    }
    format!("{} ({} s)", parts.join(" "), secs)
}

fn sub_options(d: &[u8]) -> Vec<(u8, &[u8])> {
    let mut out = Vec::new();
    let mut i = 0;
    while i + 1 < d.len() {
        let code = d[i];
        let len = d[i + 1] as usize;
        let end = (i + 2 + len).min(d.len());
        out.push((code, &d[i + 2..end]));
        i = end;
    }
    out
}

fn classless_routes(d: &[u8]) -> String {
    let mut out = Vec::new();
    let mut i = 0;
    while i < d.len() {
        let width = d[i] as usize;
        let n = width.div_ceil(8);
        if width > 32 || i + 1 + n + 4 > d.len() {
            return hex(d);
        }
        let mut dest = [0u8; 4];
        dest[..n].copy_from_slice(&d[i + 1..i + 1 + n]);
        let gw = ip_at(d, i + 1 + n);
        out.push(format!("{}/{} via {}", Ipv4Addr::from(dest), width, gw));
        i += 1 + n + 4;
    }
    out.join(", ")
}

fn domain_search(d: &[u8]) -> String {
    let mut names = Vec::new();
    let mut i = 0;
    while i < d.len() {
        let mut labels = Vec::new();
        let mut pos = i;
        let mut jumped = false;
        let mut guard = 0;
        loop {
            guard += 1;
            if pos >= d.len() || guard > 64 {
                return hex(d);
            }
            let len = d[pos] as usize;
            if len == 0 {
                if !jumped {
                    i = pos + 1;
                }
                break;
            }
            if len & 0xC0 == 0xC0 {
                if pos + 1 >= d.len() {
                    return hex(d);
                }
                if !jumped {
                    i = pos + 2;
                }
                jumped = true;
                pos = ((len & 0x3F) << 8) | d[pos + 1] as usize;
                continue;
            }
            if pos + 1 + len > d.len() {
                return hex(d);
            }
            labels.push(String::from_utf8_lossy(&d[pos + 1..pos + 1 + len]).to_string());
            pos += 1 + len;
        }
        names.push(labels.join("."));
        if jumped && i >= d.len() {
            break;
        }
    }
    names.join(", ")
}

/// Human readable value of an option.
pub fn format_option(code: u8, d: &[u8]) -> String {
    match code {
        1 | 28 | 50 | 54 => join_ips(d),
        3 | 4 | 5 | 6 | 7 | 42 | 44 | 69 | 72 | 138 | 150 => join_ips(d),
        2 if d.len() == 4 => format!("{} s", i32::from_be_bytes([d[0], d[1], d[2], d[3]])),
        51 | 58 | 59 | 35 if d.len() == 4 => duration(u32::from_be_bytes([d[0], d[1], d[2], d[3]])),
        26 | 57 if d.len() == 2 => format!("{}", u16::from_be_bytes([d[0], d[1]])),
        19 | 31 | 23 if d.len() == 1 => format!("{}", d[0]),
        46 if d.len() == 1 => match d[0] {
            1 => "B-node (broadcast)".into(),
            2 => "P-node (peer)".into(),
            4 => "M-node (mixed)".into(),
            8 => "H-node (hybrid)".into(),
            x => format!("{x}"),
        },
        53 if d.len() == 1 => msg_type_name(d[0]).into(),
        33 => {
            let v = ip_list(d);
            v.chunks(2)
                .map(|p| if p.len() == 2 { format!("{} via {}", p[0], p[1]) } else { p[0].to_string() })
                .collect::<Vec<_>>()
                .join(", ")
        }
        121 | 249 => classless_routes(d),
        119 => domain_search(d),
        120 if !d.is_empty() && d[0] == 1 => join_ips(&d[1..]),
        120 if !d.is_empty() && d[0] == 0 => domain_search(&d[1..]),
        61 if !d.is_empty() && d[0] == 1 && d.len() == 7 => format!("MAC {}", crate::oui::fmt_mac(&d[1..7])),
        82 => sub_options(d)
            .iter()
            .map(|(c, v)| {
                let name = match c {
                    1 => "Circuit ID",
                    2 => "Remote ID",
                    5 => "Link selection",
                    9 => "Vendor",
                    11 => "Server ID override",
                    151 => "VRF name",
                    _ => "Sub-option",
                };
                let mut s = format!("{name} [{c}]: {}", text_or_hex(v));
                if *c == 1 && v.len() == 6 && v[0] == 0 && v[1] == 4 {
                    s.push_str(&format!(
                        " = VLAN {}, module {}, port {}",
                        u16::from_be_bytes([v[2], v[3]]),
                        v[4],
                        v[5]
                    ));
                }
                if *c == 5 && v.len() == 4 {
                    s = format!("{name} [{c}]: {}", ip_at(v, 0));
                }
                s
            })
            .collect::<Vec<_>>()
            .join("; "),
        108 if d.len() == 4 => duration(u32::from_be_bytes([d[0], d[1], d[2], d[3]])),
        _ => text_or_hex(d),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_discover() {
        let mac = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
        let p = build_discover(0xDEADBEEF, mac);
        let parsed = parse(&p).unwrap();
        assert_eq!(parsed.xid, 0xDEADBEEF);
        assert_eq!(parsed.msg_type(), 1);
        assert_eq!(parsed.chaddr, mac);
    }

    #[test]
    fn decode_routes_and_search() {
        assert_eq!(classless_routes(&[24, 10, 1, 2, 192, 168, 1, 1]), "10.1.2.0/24 via 192.168.1.1");
        let d = [3, b'l', b'a', b'n', 0, 3, b'c', b'o', b'r', 0xC0, 0];
        assert_eq!(domain_search(&d), "lan, cor.lan");
    }
}
