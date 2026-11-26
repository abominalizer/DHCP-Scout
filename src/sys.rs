//! Operating-system helpers: list network adapters, ARP lookups, reverse DNS, downloads.

use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::process::Command;

#[derive(Clone, Debug, Default)]
pub struct Adapter {
    pub index: u32,
    pub name: String,
    pub description: String,
    pub mac: Option<[u8; 6]>,
    pub status: String,
    pub up: bool,
    pub link_speed: String,
    pub media: String,
    pub vlan: Option<u16>,
    pub ipv4: Vec<(Ipv4Addr, u8)>,
    pub gateways: Vec<String>,
    pub dns: Vec<String>,
    pub dhcp_enabled: bool,
    pub dhcp_server: Option<Ipv4Addr>,
    pub lease_obtained: String,
    pub lease_expires: String,
    pub dns_domain: String,
    pub virtual_adapter: bool,
}

impl Adapter {
    pub fn bind_ip(&self) -> Option<Ipv4Addr> {
        self.ipv4.iter().map(|(ip, _)| *ip).find(|ip| !ip.is_loopback())
    }
    pub fn first_ip_text(&self) -> String {
        match self.ipv4.first() {
            Some((ip, p)) => format!("{ip}/{p}"),
            None => "no IPv4 address".into(),
        }
    }
    pub fn is_apipa(&self) -> bool {
        self.ipv4.iter().any(|(ip, _)| ip.is_link_local())
    }
}

fn hidden(cmd: &mut Command) -> &mut Command {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    cmd
}

#[cfg(windows)]
fn powershell(script: &str) -> Result<String, String> {
    let out = hidden(
        Command::new("powershell.exe").args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script]),
    )
    .output()
    .map_err(|e| format!("could not start PowerShell: {e}"))?;
    if !out.status.success() && out.stdout.is_empty() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

#[cfg(windows)]
const ADAPTER_SCRIPT: &str = r#"
$ErrorActionPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$cfg = Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled = TRUE'
$na = @(Get-CimInstance -Namespace root/StandardCimv2 MSFT_NetAdapter)
$vl = @(Get-CimInstance -Namespace root/StandardCimv2 MSFT_NetAdapterAdvancedPropertySettingData -Filter "RegistryKeyword='VlanID'")
$st = @{ 1 = 'Up'; 2 = 'Down'; 5 = 'Not present'; 7 = 'Disconnected' }
$md = @{ 1 = 'Wi-Fi'; 9 = 'Wi-Fi'; 14 = 'Ethernet'; 8 = 'Mobile broadband'; 10 = 'Bluetooth' }
$out = foreach ($c in $cfg) {
  $a = $na | Where-Object { $_.InterfaceIndex -eq $c.InterfaceIndex } | Select-Object -First 1
  $v = $null
  if ($a) { $v = $vl | Where-Object { $_.Name -eq $a.Name } | Select-Object -First 1 }
  $speed = ''
  if ($a -and $a.Speed -gt 0) { $speed = if ($a.Speed -ge 1e9) { '{0:0.#} Gbps' -f ($a.Speed / 1e9) } else { '{0:0} Mbps' -f ($a.Speed / 1e6) } }
  [pscustomobject]@{
    Index = [int]$c.InterfaceIndex
    Name = [string]$(if ($a) { $a.Name } else { $c.Description })
    Description = [string]$c.Description
    Mac = [string]$c.MACAddress
    Status = [string]$(if ($a -and $st[[int]$a.InterfaceOperationalStatus]) { $st[[int]$a.InterfaceOperationalStatus] } else { 'Unknown' })
    LinkSpeed = $speed
    Media = [string]$(if ($a) { $md[[int]$a.NdisPhysicalMedium] } else { '' })
    Virtual = [bool]$(if ($a) { $a.Virtual } else { $false })
    VlanId = [string]$(if ($a) { $a.VlanID } else { '' })
    VlanReg = [string]$(if ($v) { $v.RegistryValue -join '' } else { '' })
    Ips = @($c.IPAddress)
    Masks = @($c.IPSubnet)
    Gateways = @($c.DefaultIPGateway)
    Dns = @($c.DNSServerSearchOrder)
    DhcpEnabled = [bool]$c.DHCPEnabled
    DhcpServer = [string]$c.DHCPServer
    LeaseObtained = [string]$c.DHCPLeaseObtained
    LeaseExpires = [string]$c.DHCPLeaseExpires
    DnsDomain = [string]$c.DNSDomain
  }
}
ConvertTo-Json -Depth 4 -Compress -InputObject @($out)
"#;

fn str_list(v: &serde_json::Value) -> Vec<String> {
    match v {
        serde_json::Value::Array(a) => a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect(),
        serde_json::Value::String(s) => vec![s.clone()],
        _ => vec![],
    }
}

fn mask_to_prefix(m: &str) -> Option<u8> {
    let ip: Ipv4Addr = m.parse().ok()?;
    Some(u32::from(ip).count_ones() as u8)
}

#[cfg(windows)]
pub fn list_adapters() -> Result<Vec<Adapter>, String> {
    let text = powershell(ADAPTER_SCRIPT)?;
    let text = text.trim().trim_start_matches('\u{feff}');
    if text.is_empty() {
        return Err("Windows returned no network adapters".into());
    }
    let v: serde_json::Value = serde_json::from_str(text).map_err(|e| format!("could not read adapter list: {e}"))?;
    let items = match v {
        serde_json::Value::Array(a) => a,
        other => vec![other],
    };
    let s = |o: &serde_json::Value, k: &str| o.get(k).and_then(|x| x.as_str()).unwrap_or("").trim().to_string();
    let mut list = Vec::new();
    for o in &items {
        let ips = str_list(o.get("Ips").unwrap_or(&serde_json::Value::Null));
        let masks = str_list(o.get("Masks").unwrap_or(&serde_json::Value::Null));
        let mut ipv4 = Vec::new();
        for (i, ip) in ips.iter().enumerate() {
            if let Ok(a) = ip.parse::<Ipv4Addr>() {
                let p = masks.get(i).and_then(|m| mask_to_prefix(m)).unwrap_or(24);
                ipv4.push((a, p));
            }
        }
        let vlan = [s(o, "VlanId"), s(o, "VlanReg")]
            .iter()
            .filter_map(|t| t.parse::<u16>().ok())
            .find(|v| *v > 0 && *v < 4095);
        let status = s(o, "Status");
        list.push(Adapter {
            index: o.get("Index").and_then(|x| x.as_u64()).unwrap_or(0) as u32,
            name: s(o, "Name"),
            description: s(o, "Description"),
            mac: crate::oui::parse_mac(&s(o, "Mac")),
            up: status.eq_ignore_ascii_case("Up"),
            status,
            link_speed: s(o, "LinkSpeed"),
            media: s(o, "Media"),
            vlan,
            ipv4,
            gateways: str_list(o.get("Gateways").unwrap_or(&serde_json::Value::Null)),
            dns: str_list(o.get("Dns").unwrap_or(&serde_json::Value::Null)),
            dhcp_enabled: o.get("DhcpEnabled").and_then(|x| x.as_bool()).unwrap_or(false),
            dhcp_server: s(o, "DhcpServer").parse().ok().filter(|ip: &Ipv4Addr| !ip.is_broadcast()),
            lease_obtained: s(o, "LeaseObtained"),
            lease_expires: s(o, "LeaseExpires"),
            dns_domain: s(o, "DnsDomain"),
            virtual_adapter: o.get("Virtual").and_then(|x| x.as_bool()).unwrap_or(false),
        });
    }
    // Connected, physical adapters first.
    list.sort_by_key(|a| (!a.up, a.virtual_adapter, a.name.to_lowercase()));
    Ok(list)
}

#[cfg(not(windows))]
pub fn list_adapters() -> Result<Vec<Adapter>, String> {
    // Minimal fallback: find the address used for the default route.
    let sock = std::net::UdpSocket::bind("0.0.0.0:0").map_err(|e| e.to_string())?;
    let _ = sock.connect("192.0.2.1:9");
    let ip = match sock.local_addr().map_err(|e| e.to_string())?.ip() {
        IpAddr::V4(v) => v,
        _ => return Err("no IPv4 address".into()),
    };
    Ok(vec![Adapter {
        index: 1,
        name: "Default connection".into(),
        description: "Adapter details are only available on Windows".into(),
        status: "Up".into(),
        up: true,
        ipv4: vec![(ip, 24)],
        ..Default::default()
    }])
}

/// Hardware address of a host on the local subnet (sends an ARP request if needed).
#[cfg(windows)]
pub fn arp_lookup(ip: Ipv4Addr, src: Option<Ipv4Addr>) -> Option<[u8; 6]> {
    use windows_sys::Win32::NetworkManagement::IpHelper::SendARP;
    let mut buf = [0u8; 8];
    let mut len: u32 = 8;
    let dst = u32::from_ne_bytes(ip.octets());
    let s = src.map(|s| u32::from_ne_bytes(s.octets())).unwrap_or(0);
    let r = unsafe { SendARP(dst, s, buf.as_mut_ptr() as *mut _, &mut len) };
    if r == 0 && len >= 6 {
        let mut m = [0u8; 6];
        m.copy_from_slice(&buf[..6]);
        if m != [0; 6] {
            return Some(m);
        }
    }
    None
}

#[cfg(not(windows))]
pub fn arp_lookup(ip: Ipv4Addr, _src: Option<Ipv4Addr>) -> Option<[u8; 6]> {
    let text = std::fs::read_to_string("/proc/net/arp").ok()?;
    let ip = ip.to_string();
    text.lines()
        .skip(1)
        .find(|l| l.split_whitespace().next() == Some(ip.as_str()))
        .and_then(|l| l.split_whitespace().nth(3))
        .and_then(crate::oui::parse_mac)
}

pub fn reverse_dns(ip: Ipv4Addr) -> Option<String> {
    let name = dns_lookup::lookup_addr(&IpAddr::V4(ip)).ok()?;
    if name.is_empty() || name == ip.to_string() {
        None
    } else {
        Some(name)
    }
}

pub fn http_download(url: &str, to: &Path) -> Result<(), String> {
    #[cfg(windows)]
    {
        let script = format!(
            "$ProgressPreference='SilentlyContinue'; [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12; Invoke-WebRequest -UseBasicParsing -TimeoutSec 60 -UserAgent 'Mozilla/5.0 (DHCP Scout)' -Uri '{}' -OutFile '{}'",
            url.replace('\'', "''"),
            to.display().to_string().replace('\'', "''")
        );
        let out = hidden(Command::new("powershell.exe").args(["-NoProfile", "-NonInteractive", "-Command", &script]))
            .output()
            .map_err(|e| e.to_string())?;
        if !out.status.success() || !to.exists() {
            let err = String::from_utf8_lossy(&out.stderr);
            return Err(err.lines().find(|l| !l.trim().is_empty()).unwrap_or("download failed").trim().to_string());
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let st = Command::new("curl").args(["-fsSL", "-o"]).arg(to).arg(url).status().map_err(|e| e.to_string())?;
        if st.success() { Ok(()) } else { Err("curl failed".into()) }
    }
}

pub fn documents_dir() -> std::path::PathBuf {
    let home = std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(std::path::PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let docs = home.join("Documents");
    if docs.is_dir() { docs } else { home }
}

pub fn open_folder(p: &Path) {
    #[cfg(windows)]
    let _ = Command::new("explorer.exe").arg(p).spawn();
    #[cfg(target_os = "macos")]
    let _ = Command::new("open").arg(p).spawn();
    #[cfg(all(unix, not(target_os = "macos")))]
    let _ = Command::new("xdg-open").arg(p).spawn();
}

/// "YYYY-MM-DD HH:MM:SS" (UTC) and a file-name friendly variant.
pub fn utc_now() -> (String, String) {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let days = secs.div_euclid(86400);
    let tod = secs.rem_euclid(86400);
    // civil-from-days (Howard Hinnant)
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    let (h, mi, s) = (tod / 3600, tod % 3600 / 60, tod % 60);
    (
        format!("{y:04}-{m:02}-{d:02} {h:02}:{mi:02}:{s:02} UTC"),
        format!("{y:04}{m:02}{d:02}-{h:02}{mi:02}{s:02}"),
    )
}
