//! The window: connections on the left, results in the middle, activity log at the bottom.

use crate::dhcp::{self, DhcpPacket};
use crate::oui::{self, Vendors};
use crate::scan::{self, Event, HostInfo, Level, Reply, ScanOptions, ScanTarget};
use crate::sys::{self, Adapter};
use eframe::egui::{self, Color32, CornerRadius, Margin, RichText, Stroke};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::sync::Arc;
use std::time::Instant;

const ACCENT: Color32 = Color32::from_rgb(56, 189, 248);
const GOOD: Color32 = Color32::from_rgb(74, 222, 128);
const WARN: Color32 = Color32::from_rgb(251, 191, 36);
const BAD: Color32 = Color32::from_rgb(248, 113, 113);
const MUTED: Color32 = Color32::from_rgb(148, 163, 184);
const BG: Color32 = Color32::from_rgb(17, 20, 26);
const PANEL: Color32 = Color32::from_rgb(23, 27, 34);
const CARD: Color32 = Color32::from_rgb(30, 36, 45);
const LINE: Color32 = Color32::from_rgb(45, 53, 66);

struct LogLine {
    t: f32,
    level: Level,
    text: String,
}

struct Shot {
    path: std::path::PathBuf,
    frames: u32,
    ready: u32,
    requested: bool,
    done: Arc<AtomicBool>,
}

/// All replies from one DHCP server seen on one connection.
#[derive(Clone)]
struct Server {
    adapter_key: u32,
    adapter_name: String,
    vlan: Option<u16>,
    server_ip: Ipv4Addr,
    from: Ipv4Addr,
    replies: Vec<usize>,
    best: usize,
    types: BTreeSet<u8>,
    ours: bool,
    min_ms: u128,
}

pub struct ScoutApp {
    adapters: Vec<Adapter>,
    selected: HashSet<u32>,
    adapters_rx: Option<Receiver<Result<Vec<Adapter>, String>>>,
    adapters_error: Option<String>,

    vendors: Vendors,
    vendor_rx: Option<Receiver<Result<usize, String>>>,

    scan_rx: Option<Receiver<Event>>,
    scanning: bool,
    scan_started: Option<Instant>,
    scan_time: Option<String>,
    scanned: Vec<(u32, String)>,
    pending: HashSet<u32>,
    replies: Vec<Reply>,
    hosts: HashMap<Ipv4Addr, HostInfo>,
    selected_server: Option<(u32, Ipv4Addr)>,

    listen_secs: f32,
    attempts: u32,
    random_mac: bool,
    include_overheard: bool,

    log: Vec<LogLine>,
    started: Instant,
    toast: Option<(String, Instant)>,
    shot: Option<Shot>,
    ctx: Option<egui::Context>,
}

impl ScoutApp {
    pub fn new(cc: &eframe::CreationContext<'_>, screenshot: Option<std::path::PathBuf>) -> Self {
        let ctx = &cc.egui_ctx;
        ctx.set_theme(egui::Theme::Dark);
        ctx.all_styles_mut(|s| {
            s.spacing.item_spacing = egui::vec2(8.0, 6.0);
            s.spacing.button_padding = egui::vec2(10.0, 5.0);
            let v = &mut s.visuals;
            v.panel_fill = PANEL;
            v.window_fill = PANEL;
            v.extreme_bg_color = Color32::from_rgb(12, 14, 18);
            v.faint_bg_color = Color32::from_rgb(27, 32, 40);
            v.selection.bg_fill = Color32::from_rgb(14, 90, 130);
            v.selection.stroke = Stroke::new(1.0, ACCENT);
            v.hyperlink_color = ACCENT;
            v.widgets.noninteractive.bg_stroke = Stroke::new(1.0, LINE);
        });
        let mut app = ScoutApp {
            adapters: Vec::new(),
            selected: HashSet::new(),
            adapters_rx: None,
            adapters_error: None,
            vendors: Vendors::load(),
            vendor_rx: None,
            scan_rx: None,
            scanning: false,
            scan_started: None,
            scan_time: None,
            scanned: Vec::new(),
            pending: HashSet::new(),
            replies: Vec::new(),
            hosts: HashMap::new(),
            selected_server: None,
            listen_secs: 6.0,
            attempts: 3,
            random_mac: false,
            include_overheard: true,
            log: Vec::new(),
            started: Instant::now(),
            toast: None,
            shot: screenshot.map(|path| Shot { path, frames: 0, ready: 0, requested: false, done: Arc::default() }),
            ctx: Some(ctx.clone()),
        };
        app.refresh_adapters(ctx);
        app.push(Level::Info, "Ready. Pick the connections to test, then press Scan.");
        app
    }

    fn push(&mut self, level: Level, text: impl Into<String>) {
        self.log.push(LogLine { t: self.started.elapsed().as_secs_f32(), level, text: text.into() });
        if self.log.len() > 2000 {
            self.log.drain(..500);
        }
    }

    fn refresh_adapters(&mut self, ctx: &egui::Context) {
        let (tx, rx) = mpsc::channel();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let _ = tx.send(sys::list_adapters());
            ctx.request_repaint();
        });
        self.adapters_rx = Some(rx);
        self.adapters_error = None;
    }

    fn start_scan(&mut self, ctx: &egui::Context) {
        let targets: Vec<ScanTarget> = self
            .adapters
            .iter()
            .filter(|a| self.selected.contains(&a.index))
            .filter_map(|a| {
                Some(ScanTarget {
                    key: a.index,
                    name: a.name.clone(),
                    vlan: a.vlan,
                    bind_ip: a.bind_ip()?,
                    mac: a.mac.unwrap_or_else(scan::random_mac),
                })
            })
            .collect();
        if targets.is_empty() {
            self.push(Level::Warn, "Select at least one connection that has an IPv4 address.");
            return;
        }
        self.replies.clear();
        self.hosts.clear();
        self.selected_server = None;
        self.scanned = targets.iter().map(|t| (t.key, t.name.clone())).collect();
        self.pending = targets.iter().map(|t| t.key).collect();
        let (tx, rx) = mpsc::channel();
        let c = ctx.clone();
        scan::start(
            targets,
            ScanOptions { listen_secs: self.listen_secs, attempts: self.attempts, random_mac: self.random_mac },
            tx,
            Arc::new(move || c.request_repaint()),
        );
        self.scan_rx = Some(rx);
        self.scanning = true;
        self.scan_started = Some(Instant::now());
        self.scan_time = Some(sys::utc_now().0);
        self.push(Level::Info, format!("Scan started on {} connection(s), listening {:.0} s.", self.scanned.len(), self.listen_secs));
    }

    fn poll(&mut self) {
        if let Some(rx) = &self.adapters_rx {
            if let Ok(res) = rx.try_recv() {
                self.adapters_rx = None;
                match res {
                    Ok(list) => {
                        let first_load = self.adapters.is_empty();
                        let known: HashSet<u32> = self.adapters.iter().map(|a| a.index).collect();
                        for a in &list {
                            let auto = a.up && a.bind_ip().is_some() && !a.virtual_adapter;
                            if (first_load || !known.contains(&a.index)) && auto {
                                self.selected.insert(a.index);
                            }
                        }
                        if first_load && self.selected.is_empty() {
                            if let Some(a) = list.iter().find(|a| a.up && a.bind_ip().is_some()) {
                                self.selected.insert(a.index);
                            }
                        }
                        let n = list.len();
                        self.adapters = list;
                        self.push(Level::Info, format!("Found {n} network connection(s)."));
                        // Developer switch: start a scan straight away (used to test the results view).
                        if first_load && std::env::var_os("DHCP_SCOUT_AUTOSCAN").is_some() {
                            if let Some(ctx) = self.ctx.clone() {
                                self.start_scan(&ctx);
                            }
                        }
                    }
                    Err(e) => {
                        self.push(Level::Error, format!("Could not list network connections: {e}"));
                        self.adapters_error = Some(e);
                    }
                }
            }
        }
        if let Some(rx) = &self.vendor_rx {
            if let Ok(res) = rx.try_recv() {
                self.vendor_rx = None;
                match res {
                    Ok(n) => {
                        self.vendors = Vendors::load();
                        self.push(Level::Good, format!("Full vendor list downloaded ({n} manufacturers)."));
                    }
                    Err(e) => self.push(Level::Error, format!("Vendor list download failed: {e}")),
                }
            }
        }
        let mut events = Vec::new();
        if let Some(rx) = &self.scan_rx {
            while let Ok(ev) = rx.try_recv() {
                events.push(ev);
            }
        }
        for ev in events {
            match ev {
                Event::Log(l, t) => self.push(l, t),
                Event::Reply(r) => self.replies.push(*r),
                Event::Host(ip, h) => {
                    self.hosts.insert(ip, h);
                }
                Event::AdapterDone(k) => {
                    self.pending.remove(&k);
                }
                Event::Finished => {
                    self.scanning = false;
                    let servers = self.servers();
                    self.push(
                        if servers.is_empty() { Level::Warn } else { Level::Good },
                        format!("Scan finished: {} DHCP server(s), {} reply message(s).", servers.len(), self.replies.len()),
                    );
                    if self.selected_server.is_none() {
                        self.selected_server = servers.first().map(|s| (s.adapter_key, s.server_ip));
                    }
                }
            }
        }
    }

    fn servers(&self) -> Vec<Server> {
        let mut out: Vec<Server> = Vec::new();
        for (i, r) in self.replies.iter().enumerate() {
            if !r.ours && !self.include_overheard {
                continue;
            }
            let sip = r.packet.server_id().unwrap_or(r.from);
            let mt = r.packet.msg_type();
            let pos = out.iter().position(|s| s.adapter_key == r.adapter_key && s.server_ip == sip);
            let s = match pos {
                Some(p) => &mut out[p],
                None => {
                    out.push(Server {
                        adapter_key: r.adapter_key,
                        adapter_name: r.adapter_name.clone(),
                        vlan: r.vlan,
                        server_ip: sip,
                        from: r.from,
                        replies: vec![],
                        best: i,
                        types: BTreeSet::new(),
                        ours: false,
                        min_ms: u128::MAX,
                    });
                    out.last_mut().unwrap()
                }
            };
            // Prefer one of our own OFFERs as the representative reply.
            let best = &self.replies[s.best];
            let better = (r.ours && !best.ours) || (r.ours == best.ours && mt == 2 && best.packet.msg_type() != 2);
            if better {
                s.best = i;
                s.from = r.from;
            }
            s.replies.push(i);
            s.types.insert(mt);
            s.ours |= r.ours;
            if r.ours {
                s.min_ms = s.min_ms.min(r.ms);
            }
        }
        out
    }

    fn adapter(&self, key: u32) -> Option<&Adapter> {
        self.adapters.iter().find(|a| a.index == key)
    }

    fn mac_of(&self, ip: Ipv4Addr) -> Option<[u8; 6]> {
        self.hosts.get(&ip).and_then(|h| h.mac)
    }

    fn vendor_text(&self, mac: Option<[u8; 6]>) -> (String, bool) {
        match mac {
            Some(m) => self.vendors.lookup(&m),
            None => ("—".into(), false),
        }
    }

    fn host_name(&self, ip: Ipv4Addr) -> Option<String> {
        self.hosts.get(&ip).and_then(|h| h.hostname.clone())
    }

    fn vlan_text(&self, s: &Server) -> String {
        let p = &self.replies[s.best].packet;
        if let Some((v, _)) = p.relay_vlan() {
            return format!("VLAN {v} (from relay)");
        }
        match s.vlan {
            Some(v) => format!("VLAN {v} (tagged)"),
            None => "Untagged / port VLAN".into(),
        }
    }

    fn status_of(&self, s: &Server, servers: &[Server]) -> (Color32, &'static str, String) {
        let others = servers.iter().filter(|o| o.adapter_key == s.adapter_key).count();
        let in_use = self.adapter(s.adapter_key).and_then(|a| a.dhcp_server) == Some(s.server_ip);
        if self.replies[s.best].packet.msg_type() == 6 {
            return (BAD, "NAK", "This server refused (NAK) a request".into());
        }
        if others > 1 && !in_use {
            return (WARN, "EXTRA", "More than one DHCP server answers on this connection. If you did not expect this one, it may be a rogue server.".into());
        }
        if in_use {
            return (GOOD, "IN USE", "This is the DHCP server this PC currently got its address from.".into());
        }
        if others > 1 {
            return (WARN, "SHARED", "Another DHCP server also answers on this connection.".into());
        }
        (ACCENT, "OK", "Only DHCP server answering on this connection.".into())
    }

    fn warnings(&self, servers: &[Server]) -> Vec<(Color32, String)> {
        let mut w = Vec::new();
        if self.scanning || self.scanned.is_empty() {
            return w;
        }
        for (key, name) in &self.scanned {
            let here: Vec<&Server> = servers.iter().filter(|s| s.adapter_key == *key).collect();
            if here.is_empty() {
                w.push((WARN, format!("{name}: no DHCP server answered. Check the cable/Wi-Fi, the switch port's VLAN, DHCP snooping or the firewall (UDP 67/68).")));
            } else if here.len() > 1 {
                let list = here.iter().map(|s| s.server_ip.to_string()).collect::<Vec<_>>().join(", ");
                w.push((BAD, format!("{name}: {} different DHCP servers answer ({list}). Clients may get wrong addresses - look for a rogue server.", here.len())));
            }
            if let Some(a) = self.adapter(*key) {
                if let Some(cur) = a.dhcp_server {
                    if !here.is_empty() && !here.iter().any(|s| s.server_ip == cur) {
                        w.push((WARN, format!("{name}: this PC's lease came from {cur}, but that server did not answer now.")));
                    }
                }
            }
        }
        for s in servers {
            let p = &self.replies[s.best].packet;
            let tag = format!("{} on {}", s.server_ip, s.adapter_name);
            if let (Some(gw), Some(mask)) = (p.opt_ips(3).first().copied(), p.mask()) {
                if !p.yiaddr.is_unspecified() && (u32::from(gw) & u32::from(mask)) != (u32::from(p.yiaddr) & u32::from(mask)) {
                    w.push((BAD, format!("{tag}: the gateway {gw} is outside the offered subnet {} - clients will not reach other networks.", p.scope().unwrap_or_default())));
                }
            }
            if s.ours && p.msg_type() == 2 {
                if p.opt(3).is_none() {
                    w.push((WARN, format!("{tag}: offers no default gateway.")));
                }
                if p.opt(6).is_none() {
                    w.push((WARN, format!("{tag}: offers no DNS servers.")));
                }
            }
            if let Some(l) = p.opt_u32(51) {
                if l < 600 {
                    w.push((WARN, format!("{tag}: very short lease ({}).", dhcp::duration(l))));
                }
            }
            if s.types.contains(&6) {
                w.push((BAD, format!("{tag}: sent a NAK (refused an address request).")));
            }
        }
        w
    }

    // ------------------------------------------------------------------ report

    fn report_text(&self) -> String {
        let servers = self.servers();
        let mut r = String::new();
        r.push_str("DHCP Scout report\n");
        r.push_str(&format!("Scan time: {}\n\n", self.scan_time.clone().unwrap_or_else(|| "not scanned yet".into())));
        r.push_str("Connections scanned:\n");
        for (k, n) in &self.scanned {
            if let Some(a) = self.adapter(*k) {
                r.push_str(&format!(
                    "  - {n} ({}) IP {} MAC {} VLAN {} | {}\n",
                    a.description,
                    a.first_ip_text(),
                    a.mac.map(|m| oui::fmt_mac(&m)).unwrap_or_default(),
                    a.vlan.map(|v| v.to_string()).unwrap_or_else(|| "untagged".into()),
                    match a.dhcp_server {
                        Some(s) => format!("PC's current DHCP server {s} (lease from {} until {})", a.lease_obtained, a.lease_expires),
                        None if a.dhcp_enabled => "DHCP enabled, no lease".into(),
                        None => "static address".into(),
                    }
                ));
            }
        }
        r.push_str(&format!("\nDHCP servers found: {}\n", servers.len()));
        for (i, s) in servers.iter().enumerate() {
            let p = &self.replies[s.best].packet;
            let mac = self.mac_of(s.from);
            let (vendor, _) = self.vendor_text(mac);
            r.push_str(&format!("\n[{}] {}{}\n", i + 1, s.server_ip, self.host_name(s.server_ip).map(|h| format!(" ({h})")).unwrap_or_default()));
            r.push_str(&format!("    Status:          {}\n", self.status_of(s, &servers).1));
            r.push_str(&format!("    Connection:      {}  |  {}\n", s.adapter_name, self.vlan_text(s)));
            r.push_str(&format!("    Answer sent by:  {}  MAC {}  Brand {}\n", s.from, mac.map(|m| oui::fmt_mac(&m)).unwrap_or_else(|| "unknown".into()), vendor));
            if !p.giaddr.is_unspecified() {
                r.push_str(&format!("    Relayed via:     {}\n", p.giaddr));
            }
            r.push_str(&format!("    Offered address: {}  scope {}\n", p.yiaddr, p.scope().unwrap_or_default()));
            r.push_str(&format!("    Messages:        {}  ({} total)\n", s.types.iter().map(|t| dhcp::msg_type_name(*t)).collect::<Vec<_>>().join(", "), s.replies.len()));
            if s.min_ms != u128::MAX {
                r.push_str(&format!("    Response time:   {} ms\n", s.min_ms));
            }
            if !p.siaddr.is_unspecified() || !p.file.is_empty() || !p.sname.is_empty() {
                r.push_str(&format!("    Boot:            next server {} name '{}' file '{}'\n", p.siaddr, p.sname, p.file));
            }
            for o in &p.options {
                r.push_str(&format!("    {:>3} {:<32} {}\n", o.code, dhcp::option_name(o.code), dhcp::format_option(o.code, &o.data)));
            }
        }
        let w = self.warnings(&servers);
        if !w.is_empty() {
            r.push_str("\nWarnings:\n");
            for (_, t) in w {
                r.push_str(&format!("  - {t}\n"));
            }
        }
        r
    }

    fn report_csv(&self) -> String {
        let servers = self.servers();
        let q = |s: &str| format!("\"{}\"", s.replace('"', "\"\""));
        let mut r = String::from("status,connection,vlan,server_ip,server_name,answer_from,mac,brand,relay,offered_ip,scope,mask,gateway,dns,domain,lease,response_ms,messages\n");
        for s in &servers {
            let p = &self.replies[s.best].packet;
            let mac = self.mac_of(s.from);
            let row = [
                self.status_of(s, &servers).1.to_string(),
                s.adapter_name.clone(),
                self.vlan_text(s),
                s.server_ip.to_string(),
                self.host_name(s.server_ip).unwrap_or_default(),
                s.from.to_string(),
                mac.map(|m| oui::fmt_mac(&m)).unwrap_or_default(),
                self.vendor_text(mac).0,
                if p.giaddr.is_unspecified() { String::new() } else { p.giaddr.to_string() },
                p.yiaddr.to_string(),
                p.scope().unwrap_or_default(),
                p.mask().map(|m| m.to_string()).unwrap_or_default(),
                p.opt(3).map(|d| dhcp::format_option(3, d)).unwrap_or_default(),
                p.opt(6).map(|d| dhcp::format_option(6, d)).unwrap_or_default(),
                p.opt_str(15).unwrap_or_default(),
                p.opt_u32(51).map(dhcp::duration).unwrap_or_default(),
                if s.min_ms == u128::MAX { String::new() } else { s.min_ms.to_string() },
                s.types.iter().map(|t| dhcp::msg_type_name(*t)).collect::<Vec<_>>().join(" "),
            ];
            r.push_str(&row.iter().map(|c| q(c)).collect::<Vec<_>>().join(","));
            r.push('\n');
        }
        r
    }

    fn save_report(&mut self) {
        let dir = sys::documents_dir().join("DHCP Scout");
        let stamp = sys::utc_now().1;
        let res = std::fs::create_dir_all(&dir)
            .and_then(|_| std::fs::write(dir.join(format!("dhcp-scan-{stamp}.txt")), self.report_text()))
            .and_then(|_| std::fs::write(dir.join(format!("dhcp-scan-{stamp}.csv")), self.report_csv()));
        match res {
            Ok(()) => {
                self.push(Level::Good, format!("Report saved to {} (dhcp-scan-{stamp}.txt and .csv)", dir.display()));
                self.toast = Some(("Report saved".into(), Instant::now()));
                sys::open_folder(&dir);
            }
            Err(e) => self.push(Level::Error, format!("Could not save report: {e}")),
        }
    }

    // ------------------------------------------------------------------ UI

    fn top_bar(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            let (r, _) = ui.allocate_exact_size(egui::vec2(30.0, 30.0), egui::Sense::hover());
            draw_logo(ui.painter(), r);
            ui.vertical(|ui| {
                ui.add_space(-2.0);
                ui.label(RichText::new("DHCP Scout").size(19.0).strong().color(Color32::WHITE));
                ui.label(RichText::new("Find every DHCP server on your network").size(11.5).color(MUTED));
            });
            ui.add_space(18.0);
            let can_scan = !self.scanning && !self.selected.is_empty();
            let label = if self.scanning { "Scanning…" } else { "Scan network" };
            let btn = egui::Button::new(RichText::new(label).size(15.0).strong().color(Color32::from_rgb(8, 20, 30)))
                .fill(if can_scan { ACCENT } else { Color32::from_rgb(70, 90, 105) })
                .min_size(egui::vec2(110.0, 34.0))
                .corner_radius(CornerRadius::same(6));
            if ui.add_enabled(can_scan, btn).on_hover_text("Send a DHCP discovery on each ticked connection and list every server that answers").clicked() {
                let ctx = ui.ctx().clone();
                self.start_scan(&ctx);
            }
            if self.scanning {
                ui.spinner();
                if let Some(t0) = self.scan_started {
                    let frac = (t0.elapsed().as_secs_f32() / self.listen_secs).min(1.0);
                    ui.add(egui::ProgressBar::new(frac).desired_width(110.0).show_percentage());
                }
            }
            ui.add_space(12.0);
            ui.separator();
            ui.label(RichText::new("Listen").color(MUTED));
            ui.add_enabled(!self.scanning, egui::Slider::new(&mut self.listen_secs, 2.0..=30.0).suffix(" s").step_by(1.0))
                .on_hover_text("How long to wait for answers. Slow or relayed servers may need longer.");
            ui.label(RichText::new("Tries").color(MUTED));
            ui.add_enabled(!self.scanning, egui::DragValue::new(&mut self.attempts).range(1..=10))
                .on_hover_text("How many discovery messages to send (helps on busy or lossy networks)");
            ui.add_enabled(!self.scanning, egui::Checkbox::new(&mut self.random_mac, "Random client MAC"))
                .on_hover_text("Pretend to be a brand-new device. Useful to test that the server still has free addresses, or to see servers that ignore known devices.");

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let has = !self.replies.is_empty() || !self.scanned.is_empty();
                if ui.add_enabled(has, egui::Button::new("Save report")).on_hover_text("Save a text report and a spreadsheet (CSV) in Documents\\DHCP Scout").clicked() {
                    self.save_report();
                }
                if ui.add_enabled(has, egui::Button::new("Copy report")).on_hover_text("Copy the full report to the clipboard").clicked() {
                    ui.ctx().copy_text(self.report_text());
                    self.toast = Some(("Report copied to clipboard".into(), Instant::now()));
                }
                if let Some((t, at)) = &self.toast {
                    if at.elapsed().as_secs_f32() < 3.0 {
                        ui.label(RichText::new(t).color(GOOD));
                    }
                }
            });
        });
    }

    fn adapters_panel(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.label(RichText::new("Network connections").strong().size(14.0));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.add_enabled(self.adapters_rx.is_none() && !self.scanning, egui::Button::new("Refresh").small())
                    .on_hover_text("Reload the list of connections")
                    .clicked()
                {
                    let ctx = ui.ctx().clone();
                    self.refresh_adapters(&ctx);
                }
            });
        });
        ui.label(RichText::new("Tick the ones to scan. Each is tested separately.").size(11.0).color(MUTED));
        ui.add_space(4.0);

        if self.adapters_rx.is_some() && self.adapters.is_empty() {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label("Reading network connections…");
            });
        }
        if let Some(e) = &self.adapters_error {
            ui.colored_label(BAD, e);
        }

        let footer_h = 92.0;
        egui::ScrollArea::vertical()
            .id_salt("adapters")
            .auto_shrink([false, false])
            .max_height((ui.available_height() - footer_h).max(80.0))
            .show(ui, |ui| {
                let adapters = self.adapters.clone();
                for a in &adapters {
                    self.adapter_card(ui, a);
                    ui.add_space(6.0);
                }
            });

        ui.separator();
        ui.label(RichText::new("Brand lookup").strong());
        if self.vendors.full_list {
            ui.label(RichText::new(format!("Full IEEE vendor list ({} makers)", self.vendors.count)).size(11.0).color(GOOD));
        } else {
            ui.label(RichText::new(format!("Built-in list of {} common makers", self.vendors.count)).size(11.0).color(MUTED));
        }
        ui.horizontal(|ui| {
            let busy = self.vendor_rx.is_some();
            let txt = if self.vendors.full_list { "Update vendor list" } else { "Download full vendor list" };
            if ui.add_enabled(!busy, egui::Button::new(txt).small())
                .on_hover_text("Download the official list of every network hardware maker (about 5 MB, saved for next time)")
                .clicked()
            {
                let (tx, rx) = mpsc::channel();
                let ctx = ui.ctx().clone();
                std::thread::spawn(move || {
                    let _ = tx.send(oui::download_full_list());
                    ctx.request_repaint();
                });
                self.vendor_rx = Some(rx);
                self.push(Level::Info, "Downloading the full vendor list…");
            }
            if busy {
                ui.spinner();
            }
        });
    }

    fn adapter_card(&mut self, ui: &mut egui::Ui, a: &Adapter) {
        let checked = self.selected.contains(&a.index);
        let usable = a.bind_ip().is_some();
        let stroke = if checked { Stroke::new(1.0, ACCENT.gamma_multiply(0.7)) } else { Stroke::new(1.0, LINE) };
        egui::Frame::new()
            .fill(CARD)
            .stroke(stroke)
            .corner_radius(CornerRadius::same(6))
            .inner_margin(Margin::same(8))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    let mut c = checked;
                    if ui.add_enabled(usable && !self.scanning, egui::Checkbox::without_text(&mut c)).changed() {
                        if c {
                            self.selected.insert(a.index);
                        } else {
                            self.selected.remove(&a.index);
                        }
                    }
                    let dot = if a.up { GOOD } else { MUTED };
                    status_dot(ui, dot).on_hover_text(&a.status);
                    ui.label(RichText::new(&a.name).strong().color(Color32::WHITE)).on_hover_text(&a.description);
                    if let Some(v) = a.vlan {
                        ui.label(RichText::new(format!("VLAN {v}")).size(11.0).color(Color32::BLACK).background_color(WARN));
                    }
                });
                let small = |ui: &mut egui::Ui, k: &str, v: String, col: Color32| {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(k).size(11.0).color(MUTED));
                        ui.label(RichText::new(v).size(11.5).color(col));
                    });
                };
                small(ui, "IP", a.first_ip_text() + if a.is_apipa() { "  (no DHCP lease!)" } else { "" }, if a.is_apipa() { WARN } else { Color32::LIGHT_GRAY });
                if let Some(m) = a.mac {
                    let (v, _) = self.vendors.lookup(&m);
                    small(ui, "MAC", format!("{}  {}", oui::fmt_mac(&m), v), Color32::LIGHT_GRAY);
                }
                let dh = match (a.dhcp_enabled, a.dhcp_server) {
                    (_, Some(s)) => format!("DHCP from {s}"),
                    (true, None) => "DHCP on, no server yet".into(),
                    (false, None) => "Static address (DHCP off)".into(),
                };
                small(ui, "Lease", dh, Color32::LIGHT_GRAY);
                if !a.lease_expires.is_empty() && a.dhcp_server.is_some() {
                    small(ui, "Expires", a.lease_expires.clone(), Color32::LIGHT_GRAY);
                }
                if !a.gateways.is_empty() {
                    small(ui, "Gateway", a.gateways.join(", "), Color32::LIGHT_GRAY);
                }
                if !a.dns.is_empty() {
                    let dom = if a.dns_domain.is_empty() { String::new() } else { format!("  ({})", a.dns_domain) };
                    small(ui, "DNS", a.dns.join(", ") + &dom, Color32::LIGHT_GRAY);
                }
                let mut extra = vec![a.status.clone()];
                if !a.link_speed.is_empty() && a.up {
                    extra.push(a.link_speed.clone());
                }
                if !a.media.is_empty() && a.media != "Unspecified" {
                    extra.push(a.media.clone());
                }
                if a.vlan.is_none() {
                    extra.push("untagged".into());
                }
                ui.label(RichText::new(extra.join(" · ")).size(10.5).color(MUTED));
            });
    }

    fn summary(&self, ui: &mut egui::Ui, servers: &[Server], warnings: usize) {
        let scopes: HashSet<String> = servers.iter().filter_map(|s| self.replies[s.best].packet.scope()).collect();
        let rogue = servers.iter().any(|s| self.status_of(s, servers).1 == "EXTRA");
        ui.horizontal(|ui| {
            stat_card(ui, "DHCP servers", &servers.len().to_string(), if servers.len() > 1 { WARN } else { ACCENT });
            stat_card(ui, "Scopes / subnets", &scopes.len().to_string(), ACCENT);
            stat_card(ui, "Replies received", &self.replies.len().to_string(), ACCENT);
            stat_card(ui, "Warnings", &warnings.to_string(), if warnings > 0 { WARN } else { GOOD });
            let (state, col) = if self.scanning {
                ("Scanning", ACCENT)
            } else if self.scanned.is_empty() {
                ("Not scanned", MUTED)
            } else if rogue {
                ("Rogue risk", BAD)
            } else if servers.is_empty() {
                ("No answer", WARN)
            } else {
                ("Healthy", GOOD)
            };
            stat_card(ui, "Network", state, col);
        });
    }

    fn servers_table(&mut self, ui: &mut egui::Ui, servers: &[Server]) {
        let mut clicked = None;
        self.servers_grid(ui, servers, &mut clicked);
        if clicked.is_some() {
            self.selected_server = clicked;
        }
    }

    fn servers_grid(&self, ui: &mut egui::Ui, servers: &[Server], clicked: &mut Option<(u32, Ipv4Addr)>) {
        egui::ScrollArea::horizontal().id_salt("tbl").show(ui, |ui| {
            ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Extend);
            egui::Grid::new("servers")
                .striped(true)
                .num_columns(9)
                .spacing([16.0, 6.0])
                .min_col_width(40.0)
                .show(ui, |ui| {
                    for h in ["Status", "DHCP server", "Hardware (MAC / brand)", "Connection / VLAN", "Scope offered", "Gateway", "DNS", "Lease", "Reply"] {
                        ui.label(RichText::new(h).size(11.5).strong().color(MUTED));
                    }
                    ui.end_row();
                    for s in servers {
                        let p = &self.replies[s.best].packet;
                        let (col, tag, why) = self.status_of(s, servers);
                        ui.label(RichText::new(format!(" {tag} ")).size(11.0).strong().color(Color32::BLACK).background_color(col))
                            .on_hover_text(why);
                        let sel = self.selected_server == Some((s.adapter_key, s.server_ip));
                        ui.vertical(|ui| {
                            if ui.selectable_label(sel, RichText::new(s.server_ip.to_string()).strong().size(13.5)).on_hover_text("Show every detail of this server").clicked() {
                                *clicked = Some((s.adapter_key, s.server_ip));
                            }
                            let name = self.host_name(s.server_ip).unwrap_or_else(|| if self.hosts.get(&s.server_ip).is_some_and(|h| h.done) { "no DNS name".into() } else { "looking up name…".into() });
                            ui.label(RichText::new(name).size(10.5).color(MUTED));
                        });
                        let mac = self.mac_of(s.from);
                        ui.vertical(|ui| {
                            let mt = match mac {
                                Some(m) => oui::fmt_mac(&m),
                                None if self.hosts.contains_key(&s.from) => "not on this subnet".into(),
                                None => "looking up…".into(),
                            };
                            ui.label(RichText::new(mt).monospace().size(12.0));
                            let (v, known) = self.vendor_text(mac);
                            ui.label(RichText::new(v).size(11.0).color(if known { Color32::WHITE } else { MUTED }));
                        });
                        ui.vertical(|ui| {
                            ui.label(&s.adapter_name);
                            ui.label(RichText::new(self.vlan_text(s)).size(11.0).color(MUTED));
                        });
                        ui.vertical(|ui| {
                            ui.label(p.scope().unwrap_or_else(|| "—".into()));
                            let mut sub = format!("offers {}", p.yiaddr);
                            if !p.giaddr.is_unspecified() {
                                sub.push_str(&format!(" · relay {}", p.giaddr));
                            } else if s.from != s.server_ip {
                                sub.push_str(&format!(" · via {}", s.from));
                            }
                            ui.label(RichText::new(sub).size(11.0).color(MUTED));
                        });
                        ui.label(p.opt(3).map(|d| dhcp::format_option(3, d)).unwrap_or_else(|| "none".into()));
                        ui.label(p.opt(6).map(|d| dhcp::format_option(6, d).replace(", ", "\n")).unwrap_or_else(|| "none".into()));
                        ui.label(p.opt_u32(51).map(|l| dhcp::duration(l).split(" (").next().unwrap_or("").to_string()).unwrap_or_else(|| "—".into()));
                        ui.vertical(|ui| {
                            ui.label(if s.min_ms == u128::MAX { "overheard".to_string() } else { format!("{} ms", s.min_ms) });
                            let types = s.types.iter().map(|t| dhcp::msg_type_name(*t)).collect::<Vec<_>>().join(", ");
                            ui.label(RichText::new(format!("{} × {types}", s.replies.len())).size(10.5).color(MUTED));
                        });
                        ui.end_row();
                    }
                });
        });
    }

    fn details(&self, ui: &mut egui::Ui, s: &Server) {
        let r = &self.replies[s.best];
        let p: &DhcpPacket = &r.packet;
        let mac = self.mac_of(s.from);
        let (vendor, _) = self.vendor_text(mac);
        card(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new(format!("Server {}", s.server_ip)).size(16.0).strong().color(Color32::WHITE));
                if let Some(h) = self.host_name(s.server_ip) {
                    ui.label(RichText::new(h).color(MUTED));
                }
            });
            ui.add_space(4.0);
            ui.columns(2, |cols| {
                kv_grid(&mut cols[0], "srv_a", &[
                    ("Answer sent by", s.from.to_string()),
                    ("MAC address", mac.map(|m| oui::fmt_mac(&m)).unwrap_or_else(|| "unknown (other subnet or blocked)".into())),
                    ("Brand", vendor),
                    ("Connection", s.adapter_name.clone()),
                    ("VLAN", self.vlan_text(s)),
                    ("Relay agent", if !p.giaddr.is_unspecified() {
                        format!("{} - the server is on another network, this router forwards for it", p.giaddr)
                    } else if s.from != s.server_ip {
                        format!("answer forwarded by {}", s.from)
                    } else {
                        "none - the server is on this network segment".into()
                    }),
                    ("Seen as", if s.ours { "Answer to our discovery".into() } else { "Overheard answer to another device".to_string() }),
                ]);
                kv_grid(&mut cols[1], "srv_b", &[
                    ("Offered address", p.yiaddr.to_string()),
                    ("Scope / subnet", p.scope().unwrap_or_else(|| "—".into())),
                    ("Subnet mask", p.mask().map(|m| m.to_string()).unwrap_or_else(|| "—".into())),
                    ("Gateway", p.opt(3).map(|d| dhcp::format_option(3, d)).unwrap_or_else(|| "none".into())),
                    ("DNS servers", p.opt(6).map(|d| dhcp::format_option(6, d)).unwrap_or_else(|| "none".into())),
                    ("Domain", p.opt_str(15).unwrap_or_else(|| "—".into())),
                    ("Lease", p.opt_u32(51).map(dhcp::duration).unwrap_or_else(|| "—".into())),
                    ("Boot / PXE", {
                        let mut b = Vec::new();
                        if !p.siaddr.is_unspecified() { b.push(format!("next server {}", p.siaddr)); }
                        if let Some(t) = p.opt_str(66).or_else(|| (!p.sname.is_empty()).then(|| p.sname.clone())) { b.push(format!("TFTP {t}")); }
                        if let Some(f) = p.opt_str(67).or_else(|| (!p.file.is_empty()).then(|| p.file.clone())) { b.push(format!("file {f}")); }
                        if b.is_empty() { "none".into() } else { b.join(", ") }
                    }),
                ]);
            });
        });
        ui.add_space(6.0);
        card(ui, |ui| {
            ui.label(RichText::new(format!("All DHCP options sent by {} ({} option(s))", s.server_ip, p.options.len())).strong());
            ui.add_space(2.0);
            egui::Grid::new("opts").striped(true).num_columns(3).spacing([14.0, 4.0]).show(ui, |ui| {
                for h in ["Code", "Option", "Value"] {
                    ui.label(RichText::new(h).size(11.0).color(MUTED));
                }
                ui.end_row();
                for o in &p.options {
                    ui.label(RichText::new(o.code.to_string()).monospace().color(ACCENT));
                    ui.label(dhcp::option_name(o.code));
                    ui.add(egui::Label::new(RichText::new(dhcp::format_option(o.code, &o.data)).monospace().size(12.0)).wrap());
                    ui.end_row();
                }
            });
            ui.add_space(4.0);
            egui::CollapsingHeader::new(RichText::new("Raw packet (hex)").color(MUTED)).id_salt("raw").show(ui, |ui| {
                let text = r.raw.chunks(16).enumerate().map(|(i, c)| format!("{:04X}  {}", i * 16, dhcp::hex(c))).collect::<Vec<_>>().join("\n");
                ui.label(RichText::new(text).monospace().size(11.0));
            });
        });
    }

    fn empty_state(&self, ui: &mut egui::Ui) {
        card(ui, |ui| {
            ui.vertical_centered(|ui| {
                ui.add_space(18.0);
                let (r, _) = ui.allocate_exact_size(egui::vec2(64.0, 64.0), egui::Sense::hover());
                draw_logo(ui.painter(), r);
                ui.add_space(8.0);
                if self.scanning {
                    ui.label(RichText::new("Listening for DHCP servers…").size(17.0).strong());
                    ui.label(RichText::new("Answers appear here as soon as they arrive.").color(MUTED));
                } else if self.scanned.is_empty() {
                    ui.label(RichText::new("No scan yet").size(17.0).strong());
                    ui.label(RichText::new("Tick one or more connections on the left and press Scan.").color(MUTED));
                    ui.add_space(6.0);
                    ui.label(RichText::new("DHCP Scout asks the network \"who hands out addresses here?\" and lists every server that answers:\nits address, hardware MAC and brand, the subnet and VLAN it serves, gateway, DNS, lease time and all other settings.").size(12.0).color(MUTED));
                } else {
                    ui.label(RichText::new("No DHCP server answered").size(17.0).strong().color(WARN));
                    ui.label(RichText::new("Check the connection, the switch port's VLAN, DHCP snooping, and that the firewall lets this app receive on UDP port 68.\nTry a longer listen time or more tries.").color(MUTED));
                }
                ui.add_space(18.0);
            });
        });
    }

    fn log_panel(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.label(RichText::new("Activity").strong());
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.small_button("Clear").clicked() {
                    self.log.clear();
                }
                ui.checkbox(&mut self.include_overheard, "Include overheard replies")
                    .on_hover_text("Also list servers seen answering other devices during the scan");
            });
        });
        egui::ScrollArea::vertical().id_salt("log").auto_shrink([false, false]).stick_to_bottom(true).show(ui, |ui| {
            for l in &self.log {
                let col = match l.level {
                    Level::Info => Color32::LIGHT_GRAY,
                    Level::Good => GOOD,
                    Level::Warn => WARN,
                    Level::Error => BAD,
                };
                ui.horizontal(|ui| {
                    ui.label(RichText::new(format!("{:7.1}s", l.t)).monospace().size(11.0).color(MUTED));
                    ui.label(RichText::new(&l.text).size(12.0).color(col));
                });
            }
        });
    }

    fn handle_screenshot(&mut self, ctx: &egui::Context) {
        let loading = self.adapters_rx.is_some() || self.scanning;
        let Some(s) = &mut self.shot else { return };
        ctx.request_repaint();
        s.frames += 1;
        if !loading || s.frames > 900 {
            s.ready += 1;
        }
        if s.ready >= 120 && !s.requested {
            s.requested = true;
            let (path, done) = (s.path.clone(), s.done.clone());
            ctx.request_screenshot(move |img| {
                let [w, h] = img.size;
                let bytes: Vec<u8> = img.pixels.iter().flat_map(|c| c.to_srgba_unmultiplied()).collect();
                if let Some(parent) = path.parent() {
                    let _ = std::fs::create_dir_all(parent);
                }
                match image::RgbaImage::from_raw(w as u32, h as u32, bytes) {
                    Some(im) => {
                        if let Err(e) = im.save(&path) {
                            eprintln!("could not save screenshot: {e}");
                        }
                    }
                    None => eprintln!("screenshot had unexpected size"),
                }
                done.store(true, Ordering::SeqCst);
            });
        }
        if s.done.load(Ordering::SeqCst) || s.frames > 4000 {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
    }
}

impl eframe::App for ScoutApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.poll();
        let ctx = ui.ctx().clone();
        if self.scanning || self.adapters_rx.is_some() || self.vendor_rx.is_some() {
            ctx.request_repaint_after(std::time::Duration::from_millis(100));
        }

        egui::Panel::top("top")
            .frame(egui::Frame::new().fill(BG).inner_margin(Margin::symmetric(14, 10)))
            .show(ui, |ui| self.top_bar(ui));
        egui::Panel::left("adapters")
            .default_size(320.0)
            .min_size(260.0)
            .frame(egui::Frame::new().fill(PANEL).inner_margin(Margin::same(12)))
            .show(ui, |ui| self.adapters_panel(ui));
        egui::Panel::bottom("log")
            .default_size(150.0)
            .min_size(80.0)
            .frame(egui::Frame::new().fill(BG).inner_margin(Margin::symmetric(12, 8)))
            .show(ui, |ui| self.log_panel(ui));
        egui::CentralPanel::default()
            .frame(egui::Frame::new().fill(BG).inner_margin(Margin::same(14)))
            .show(ui, |ui| {
                let servers = self.servers();
                let warnings = self.warnings(&servers);
                self.summary(ui, &servers, warnings.len());
                ui.add_space(8.0);
                egui::ScrollArea::vertical().id_salt("main").auto_shrink([false, false]).show(ui, |ui| {
                    for (col, w) in &warnings {
                        egui::Frame::new()
                            .fill(col.gamma_multiply(0.12))
                            .stroke(Stroke::new(1.0, col.gamma_multiply(0.6)))
                            .corner_radius(CornerRadius::same(5))
                            .inner_margin(Margin::symmetric(10, 6))
                            .show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                ui.horizontal(|ui| { status_dot(ui, *col); ui.label(RichText::new(w).color(*col)); });
                            });
                        ui.add_space(4.0);
                    }
                    if servers.is_empty() {
                        self.empty_state(ui);
                    } else {
                        card(ui, |ui| self.servers_table(ui, &servers));
                        ui.add_space(8.0);
                        let sel = self
                            .selected_server
                            .and_then(|(k, ip)| servers.iter().find(|s| s.adapter_key == k && s.server_ip == ip))
                            .or(servers.first());
                        if let Some(s) = sel {
                            self.details(ui, s);
                        }
                    }
                });
            });

        self.handle_screenshot(&ctx);
    }
}

fn status_dot(ui: &mut egui::Ui, col: Color32) -> egui::Response {
    let (r, resp) = ui.allocate_exact_size(egui::vec2(10.0, 14.0), egui::Sense::hover());
    ui.painter().circle_filled(r.center(), 4.0, col);
    resp
}

fn card<R>(ui: &mut egui::Ui, add: impl FnOnce(&mut egui::Ui) -> R) -> R {
    egui::Frame::new()
        .fill(CARD)
        .stroke(Stroke::new(1.0, LINE))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::same(12))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            add(ui)
        })
        .inner
}

fn stat_card(ui: &mut egui::Ui, title: &str, value: &str, col: Color32) {
    egui::Frame::new()
        .fill(CARD)
        .stroke(Stroke::new(1.0, LINE))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::symmetric(14, 8))
        .show(ui, |ui| {
            ui.set_min_width(120.0);
            ui.vertical(|ui| {
                ui.label(RichText::new(title).size(11.0).color(MUTED));
                ui.label(RichText::new(value).size(22.0).strong().color(col));
            });
        });
}

fn kv_grid(ui: &mut egui::Ui, id: &str, rows: &[(&str, String)]) {
    egui::Grid::new(id).num_columns(2).spacing([12.0, 5.0]).show(ui, |ui| {
        for (k, v) in rows {
            ui.label(RichText::new(*k).color(MUTED));
            ui.add(egui::Label::new(RichText::new(v).color(Color32::WHITE)).wrap());
            ui.end_row();
        }
    });
}

/// Simple original mark: a radar sweep over a node.
fn draw_logo(p: &egui::Painter, r: egui::Rect) {
    let c = r.center();
    let rad = r.width().min(r.height()) / 2.0;
    p.circle_filled(c, rad, Color32::from_rgb(12, 40, 58));
    for (i, f) in [0.92f32, 0.64, 0.36].iter().enumerate() {
        p.circle_stroke(c, rad * f, Stroke::new(1.2 + i as f32 * 0.2, ACCENT.gamma_multiply(0.35 + i as f32 * 0.25)));
    }
    let tip = c + egui::vec2(rad * 0.62, -rad * 0.62);
    p.line_segment([c, tip], Stroke::new(2.0, ACCENT));
    p.circle_filled(c, rad * 0.14, ACCENT);
    p.circle_filled(c + egui::vec2(-rad * 0.42, rad * 0.30), rad * 0.11, GOOD);
    p.circle_filled(c + egui::vec2(rad * 0.30, rad * 0.45), rad * 0.11, WARN);
}
