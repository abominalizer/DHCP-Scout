//! MAC address -> manufacturer lookup.
//!
//! A small built-in list of common networking vendors is always available.
//! The full IEEE registry can be downloaded once and is cached on disk.

use std::collections::HashMap;
use std::path::PathBuf;

pub fn fmt_mac(m: &[u8]) -> String {
    m.iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(":")
}

pub fn parse_mac(s: &str) -> Option<[u8; 6]> {
    let hex: String = s.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    if hex.len() != 12 {
        return None;
    }
    let mut m = [0u8; 6];
    for i in 0..6 {
        m[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(m)
}

/// Partial list (most common network gear, virtual machines, small boards).
const BUILTIN: &[(&str, &str)] = &[
    // Cisco
    ("00000C", "Cisco"), ("000142", "Cisco"), ("000143", "Cisco"), ("000163", "Cisco"), ("000164", "Cisco"),
    ("001794", "Cisco"), ("001AA1", "Cisco"), ("001B54", "Cisco"), ("001E13", "Cisco"), ("002290", "Cisco"),
    ("002304", "Cisco"), ("002545", "Cisco"), ("0026CB", "Cisco"), ("2C3124", "Cisco"), ("588D09", "Cisco"),
    ("649EF3", "Cisco"), ("70CA9B", "Cisco"), ("B0AA77", "Cisco"), ("CC46D6", "Cisco"), ("F872EA", "Cisco"),
    // Cisco Meraki
    ("00180A", "Cisco Meraki"), ("0C8DDB", "Cisco Meraki"), ("881544", "Cisco Meraki"), ("E0553D", "Cisco Meraki"),
    ("AC17C8", "Cisco Meraki"), ("3456FE", "Cisco Meraki"),
    // Ubiquiti
    ("00156D", "Ubiquiti"), ("002722", "Ubiquiti"), ("0418D6", "Ubiquiti"), ("24A43C", "Ubiquiti"),
    ("44D9E7", "Ubiquiti"), ("687251", "Ubiquiti"), ("788A20", "Ubiquiti"), ("802AA8", "Ubiquiti"),
    ("B4FBE4", "Ubiquiti"), ("DC9FDB", "Ubiquiti"), ("F09FC2", "Ubiquiti"), ("FCECDA", "Ubiquiti"),
    ("7483C2", "Ubiquiti"), ("E063DA", "Ubiquiti"), ("18E829", "Ubiquiti"), ("245A4C", "Ubiquiti"),
    ("68D79A", "Ubiquiti"), ("70A741", "Ubiquiti"), ("784558", "Ubiquiti"), ("AC8BA9", "Ubiquiti"),
    ("D021F9", "Ubiquiti"),
    // MikroTik
    ("000C42", "MikroTik"), ("4C5E0C", "MikroTik"), ("64D154", "MikroTik"), ("6C3B6B", "MikroTik"),
    ("B869F4", "MikroTik"), ("CC2DE0", "MikroTik"), ("D4CA6D", "MikroTik"), ("E48D8C", "MikroTik"),
    ("2CC81B", "MikroTik"), ("488F5A", "MikroTik"), ("744D28", "MikroTik"), ("DC2C6E", "MikroTik"),
    ("18FD74", "MikroTik"), ("C4AD34", "MikroTik"), ("085531", "MikroTik"), ("04F41C", "MikroTik (Routerboard)"),
    ("C4BDE5", "Intel"),
    // Juniper
    ("000585", "Juniper"), ("0010DB", "Juniper"), ("00121E", "Juniper"), ("0019E2", "Juniper"),
    ("001F12", "Juniper"), ("2C6BF5", "Juniper"), ("3C6104", "Juniper"), ("54E032", "Juniper"),
    ("7819F7", "Juniper"), ("84B59C", "Juniper"), ("F4CC55", "Juniper"), ("88E0F3", "Juniper"),
    // Firewalls
    ("00090F", "Fortinet"), ("085B0E", "Fortinet"), ("704CA5", "Fortinet"), ("906CAC", "Fortinet"),
    ("E81CBA", "Fortinet"), ("001B17", "Palo Alto Networks"), ("B40C25", "Palo Alto Networks"),
    ("0017C5", "SonicWall"), ("C0EAE4", "SonicWall"), ("18B169", "SonicWall"), ("00907F", "WatchGuard"),
    ("001C7F", "Check Point"), ("001A8C", "Sophos"), ("7C5A1C", "Sophos"), ("001DAA", "DrayTek"),
    ("00507F", "DrayTek"),
    // Aruba / HPE
    ("000B86", "Aruba (HPE)"), ("001A1E", "Aruba (HPE)"), ("00246C", "Aruba (HPE)"), ("04BD88", "Aruba (HPE)"),
    ("186472", "Aruba (HPE)"), ("204C03", "Aruba (HPE)"), ("24DEC6", "Aruba (HPE)"), ("40E3D6", "Aruba (HPE)"),
    ("6CF37F", "Aruba (HPE)"), ("703A0E", "Aruba (HPE)"), ("84D47E", "Aruba (HPE)"), ("94B40F", "Aruba (HPE)"),
    ("9C1C12", "Aruba (HPE)"), ("ACA31E", "Aruba (HPE)"), ("D8C7C8", "Aruba (HPE)"),
    ("0001E6", "HP"), ("0001E7", "HP"),
    // Other switching / wireless
    ("000496", "Extreme Networks"), ("00E02B", "Extreme Networks"), ("001392", "Ruckus"), ("001F41", "Ruckus"),
    ("2C5D93", "Ruckus"), ("58B633", "Ruckus"), ("74911A", "Ruckus"), ("C4017C", "Ruckus"),
    ("0000CD", "Allied Telesis"), ("000941", "Allied Telesis"), ("001577", "Allied Telesis"),
    ("001AEB", "Allied Telesis"), ("00A0C5", "Zyxel"), ("001349", "Zyxel"), ("0019CB", "Zyxel"),
    ("00E0FC", "Huawei"), ("001882", "Huawei"), ("00259E", "Huawei"), ("286ED4", "Huawei"),
    ("4846FB", "Huawei"), ("80FB06", "Huawei"),
    // Consumer / SMB routers
    ("00095B", "Netgear"), ("000FB5", "Netgear"), ("00146C", "Netgear"), ("001B2F", "Netgear"),
    ("001E2A", "Netgear"), ("00223F", "Netgear"), ("0024B2", "Netgear"), ("204E7F", "Netgear"),
    ("28C68E", "Netgear"), ("2CB05D", "Netgear"), ("30469A", "Netgear"), ("A040A0", "Netgear"),
    ("C03F0E", "Netgear"), ("E091F5", "Netgear"),
    ("50C7BF", "TP-Link"), ("14CC20", "TP-Link"), ("18D6C7", "TP-Link"), ("30B5C2", "TP-Link"),
    ("647002", "TP-Link"), ("98DAC4", "TP-Link"), ("A0F3C1", "TP-Link"), ("C04A00", "TP-Link"),
    ("E8DE27", "TP-Link"), ("F4F26D", "TP-Link"), ("EC086B", "TP-Link"), ("60E327", "TP-Link"),
    ("1C3BF3", "TP-Link"),
    ("00055D", "D-Link"), ("000D88", "D-Link"), ("001195", "D-Link"), ("001346", "D-Link"),
    ("0015E9", "D-Link"), ("00179A", "D-Link"), ("00195B", "D-Link"), ("001B11", "D-Link"),
    ("001CF0", "D-Link"), ("001E58", "D-Link"), ("002191", "D-Link"), ("0022B0", "D-Link"),
    ("002401", "D-Link"), ("1C7EE5", "D-Link"), ("28107B", "D-Link"), ("84C9B2", "D-Link"),
    ("C8BE19", "D-Link"),
    ("001A92", "ASUS"), ("04D4C4", "ASUS"), ("2C56DC", "ASUS"), ("50465D", "ASUS"), ("AC220B", "ASUS"),
    ("F832E4", "ASUS"), ("1C872C", "ASUS"),
    ("0014BF", "Linksys"), ("001839", "Linksys"), ("00259C", "Linksys"), ("C05627", "Belkin"),
    ("94103E", "Belkin"),
    ("00040E", "AVM (FRITZ!Box)"), ("246511", "AVM (FRITZ!Box)"), ("3CA62F", "AVM (FRITZ!Box)"),
    ("7CFF4D", "AVM (FRITZ!Box)"), ("C02506", "AVM (FRITZ!Box)"), ("E0286D", "AVM (FRITZ!Box)"),
    ("3810D5", "AVM (FRITZ!Box)"),
    // Servers, NAS, PCs
    ("001422", "Dell"), ("001E4F", "Dell"), ("180373", "Dell"), ("B82A72", "Dell"), ("F8B156", "Dell"),
    ("D4BED9", "Dell"), ("141877", "Dell"), ("54BF64", "Dell"),
    ("001132", "Synology"), ("245EBE", "QNAP"), ("00089B", "QNAP"),
    ("001B21", "Intel"), ("3CFDFE", "Intel"), ("A0369F", "Intel"), ("001517", "Intel"), ("6805CA", "Intel"),
    ("00E04C", "Realtek"),
    ("000393", "Apple"), ("000A95", "Apple"), ("3C0754", "Apple"), ("A483E7", "Apple"), ("F01898", "Apple"),
    ("ACBC32", "Apple"),
    ("3C5AB4", "Google"), ("F4F5D8", "Google"), ("546009", "Google"),
    // Virtual machines and boards
    ("005056", "VMware"), ("000C29", "VMware"), ("000569", "VMware"), ("00155D", "Microsoft Hyper-V"),
    ("080027", "VirtualBox"), ("525400", "QEMU / KVM"),
    ("B827EB", "Raspberry Pi"), ("DCA632", "Raspberry Pi"), ("E45F01", "Raspberry Pi"),
    ("D83ADD", "Raspberry Pi"), ("2CCF67", "Raspberry Pi"),
    // Phones / cameras that sometimes run DHCP by mistake
    ("000B82", "Grandstream"), ("0004F2", "Polycom"), ("64167F", "Polycom"), ("805EC0", "Yealink"),
    ("001565", "Yealink"), ("00408C", "Axis"), ("ACCC8E", "Axis"), ("B8A44F", "Axis"),
];

pub struct Vendors {
    map: HashMap<u32, String>,
    pub full_list: bool,
    pub count: usize,
}

fn key(m: &[u8]) -> u32 {
    ((m[0] as u32) << 16) | ((m[1] as u32) << 8) | m[2] as u32
}

pub fn cache_path() -> PathBuf {
    let base = std::env::var_os("LOCALAPPDATA")
        .or_else(|| std::env::var_os("XDG_DATA_HOME"))
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/share")))
        .unwrap_or_else(std::env::temp_dir);
    base.join("DHCP Scout").join("vendors.tsv")
}

impl Vendors {
    pub fn load() -> Self {
        let mut map: HashMap<u32, String> = BUILTIN
            .iter()
            .filter_map(|(p, n)| u32::from_str_radix(p, 16).ok().map(|k| (k, n.to_string())))
            .collect();
        let mut full_list = false;
        if let Ok(text) = std::fs::read_to_string(cache_path()) {
            for line in text.lines() {
                if let Some((p, n)) = line.split_once('\t') {
                    if let Ok(k) = u32::from_str_radix(p, 16) {
                        map.insert(k, n.to_string());
                        full_list = true;
                    }
                }
            }
        }
        let count = map.len();
        Vendors { map, full_list, count }
    }

    /// Returns (vendor text, is_known).
    pub fn lookup(&self, mac: &[u8; 6]) -> (String, bool) {
        if mac[0] & 0x02 != 0 {
            if let Some(v) = self.map.get(&key(mac)) {
                return (v.clone(), true);
            }
            return ("Private / randomized MAC (no brand)".into(), false);
        }
        match self.map.get(&key(mac)) {
            Some(v) => (v.clone(), true),
            None if self.full_list => ("Unregistered vendor".into(), false),
            None => ("Unknown (download full vendor list)".into(), false),
        }
    }
}

/// Parse IEEE oui.csv or Wireshark "manuf" into "XXXXXX\tName" lines.
fn normalize(text: &str) -> String {
    let mut out = String::new();
    for line in text.lines() {
        if line.starts_with("MA-L,") {
            // MA-L,XXXXXX,"Org, Inc.",Address
            let rest = &line[5..];
            let Some((prefix, rest)) = rest.split_once(',') else { continue };
            let name = if let Some(r) = rest.strip_prefix('"') {
                r.split('"').next().unwrap_or("")
            } else {
                rest.split(',').next().unwrap_or("")
            };
            if prefix.len() == 6 && !name.trim().is_empty() {
                out.push_str(&format!("{}\t{}\n", prefix.to_uppercase(), name.trim()));
            }
        } else if !line.starts_with('#') {
            // 00:00:0C<TAB>Cisco<TAB>Cisco Systems, Inc
            let mut f = line.split('\t');
            let (Some(p), Some(short)) = (f.next(), f.next()) else { continue };
            let long = f.next().unwrap_or(short);
            let hex: String = p.chars().filter(|c| c.is_ascii_hexdigit()).collect();
            if p.len() == 8 && hex.len() == 6 {
                out.push_str(&format!("{}\t{}\n", hex.to_uppercase(), long.trim()));
            }
        }
    }
    out
}

/// Download the full vendor registry (blocking). Uses the system's PowerShell so no
/// extra network libraries are needed.
pub fn download_full_list() -> Result<usize, String> {
    let path = cache_path();
    let dir = path.parent().unwrap().to_path_buf();
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let tmp = dir.join("download.tmp");
    let sources = [
        "https://standards-oui.ieee.org/oui/oui.csv",
        "https://www.wireshark.org/download/automated/data/manuf",
    ];
    let mut last_err = String::from("no source tried");
    for url in sources {
        let _ = std::fs::remove_file(&tmp);
        if let Err(e) = crate::sys::http_download(url, &tmp) {
            last_err = format!("{url}: {e}");
            continue;
        }
        let bytes = std::fs::read(&tmp).map_err(|e| e.to_string())?;
        let text = String::from_utf8_lossy(&bytes);
        let norm = normalize(&text);
        let n = norm.lines().count();
        if n > 10_000 {
            std::fs::write(&path, norm).map_err(|e| e.to_string())?;
            let _ = std::fs::remove_file(&tmp);
            return Ok(n);
        }
        last_err = format!("{url}: unexpected content ({n} entries)");
    }
    let _ = std::fs::remove_file(&tmp);
    Err(last_err)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `cargo test live_vendor_download -- --ignored --nocapture` (downloads to the temp folder only)
    #[test]
    #[ignore]
    fn live_vendor_download() {
        let tmp = std::env::temp_dir().join("dhcp-scout-oui-test.csv");
        crate::sys::http_download("https://standards-oui.ieee.org/oui/oui.csv", &tmp).unwrap();
        let text = String::from_utf8_lossy(&std::fs::read(&tmp).unwrap()).to_string();
        let norm = normalize(&text);
        println!("entries: {}", norm.lines().count());
        println!("04F41C -> {:?}", norm.lines().find(|l| l.starts_with("04F41C")));
        println!("C4BDE5 -> {:?}", norm.lines().find(|l| l.starts_with("C4BDE5")));
    }
    #[test]
    fn normalize_formats() {
        let ieee = "Registry,Assignment,Organization Name,Organization Address\nMA-L,00000C,\"Cisco Systems, Inc\",170 West Tasman\n";
        assert_eq!(normalize(ieee), "00000C\tCisco Systems, Inc\n");
        let ws = "# comment\n00:00:0C\tCisco\tCisco Systems, Inc\n00:1B:C5:00:00/36\tX\tY\n";
        assert_eq!(normalize(ws), "00000C\tCisco Systems, Inc\n");
    }
}
