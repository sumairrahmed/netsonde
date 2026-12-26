use crate::{Clue, vendor};
use std::net::IpAddr;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Kind { Router, Switch, AccessPoint, Server, Database, Printer, Storage, Pc, Laptop, Phone, Tablet, Tv, Speaker, Console, Camera, Smart, Unknown }

impl Kind {
    pub fn label(self) -> &'static str {
        match self {
            Kind::Router => "Router",
            Kind::Switch => "Switch",
            Kind::AccessPoint => "Access point",
            Kind::Server => "Server",
            Kind::Database => "Database server",
            Kind::Printer => "Printer",
            Kind::Pc => "Workstation",
            Kind::Laptop => "Laptop",
            Kind::Storage => "Network storage",
            Kind::Phone => "Phone or tablet",
            Kind::Tablet => "Tablet",
            Kind::Tv => "TV or streaming device",
            Kind::Speaker => "Speaker",
            Kind::Console => "Game console",
            Kind::Camera => "Camera",
            Kind::Smart => "Smart home device",
            Kind::Unknown => "Not identified",
        }
    }
    pub fn group(self) -> &'static str {
        match self {
            Kind::Router | Kind::Switch | Kind::AccessPoint => "Network",
            Kind::Server | Kind::Database | Kind::Storage => "Servers",
            Kind::Printer => "Printers",
            Kind::Pc | Kind::Laptop => "Workstations",
            Kind::Phone | Kind::Tablet => "Phones",
            Kind::Tv | Kind::Speaker | Kind::Console => "Media",
            Kind::Camera | Kind::Smart => "Smart home",
            Kind::Unknown => "Unknown",
        }
    }
}

/// A port with its protocol: 53 over TCP and 53 over UDP are two different things.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PortId { pub number: u16, pub udp: bool }
impl PortId {
    pub const fn tcp(number: u16) -> Self { Self { number, udp: false } }
    pub const fn udp(number: u16) -> Self { Self { number, udp: true } }
}
/// "80", or "161/udp".
impl std::fmt::Display for PortId { fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result { write!(f, "{}{}", self.number, if self.udp { "/udp" } else { "" }) } }
impl std::str::FromStr for PortId {
    type Err = std::num::ParseIntError;
    fn from_str(t: &str) -> Result<Self, Self::Err> { match t.strip_suffix("/udp") { Some(n) => n.parse().map(Self::udp), None => t.strip_suffix("/tcp").unwrap_or(t).parse().map(Self::tcp) } }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Port {
    pub number: u16,
    pub protocol: String,
    pub state: String,
    pub service: String,
    pub product: String,
    pub version: String,
    /// Operating system type nmap read from this service, if any.
    pub ostype: String,
    /// What nmap's scripts reported about this port: name and text.
    pub scripts: Vec<(String, String)>,
}

impl Port {
    pub fn is_open(&self) -> bool { self.state == "open" }
    pub fn is_udp(&self) -> bool { self.protocol == "udp" }
    pub fn id(&self) -> PortId { PortId { number: self.number, udp: self.is_udp() } }
    /// Product and version, or a plain statement that nmap did not identify them.
    pub fn detail(&self) -> String {
        match (self.product.is_empty(), self.version.is_empty()) {
            (true, _) => "Version not identified".into(),
            (false, true) => self.product.clone(),
            (false, false) => format!("{} {}", self.product, self.version),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Host {
    pub addr: IpAddr,
    pub mac: Option<String>,
    /// Who made its network hardware.
    pub vendor: Option<String>,
    /// Who made the device, as it says itself.
    pub maker: Option<String>,
    pub model: Option<String>,
    pub name: Option<String>,
    /// What it is called on the network, which can be another name than the one its owner gave it.
    pub hostname: Option<String>,
    pub os: Option<String>,
    pub ports: Vec<Port>,
    pub kind: Kind,
    /// Seen on the network, but it did not answer nmap, so its ports were not checked.
    pub quiet: bool,
    pub this_pc: bool,
    /// The name and the note that the person gave it.
    pub given: Option<String>,
    pub note: Option<String>,
    /// What it and the network said about it.
    pub clues: Vec<Clue>,
    /// What nmap's scripts reported about the device as a whole.
    pub scripts: Vec<(String, String)>,
}

impl Host {
    pub fn new(addr: IpAddr) -> Self {
        Self { addr, mac: None, vendor: None, maker: None, model: None, name: None, hostname: None, os: None, ports: vec![], kind: Kind::Unknown, quiet: false, this_pc: false, given: None, note: None, clues: vec![], scripts: vec![] }
    }
    pub fn is_this_pc(&self) -> bool { self.this_pc || self.addr == IpAddr::from([127, 0, 0, 1]) }
    pub fn display_name(&self) -> String { self.given.clone().unwrap_or_else(|| self.usual_name()) }
    /// The name in tables: the one the person gave, else what the network calls it, else its own name or model.
    pub fn table_name(&self) -> String {
        let model = || self.model.clone().filter(|_| self.name.is_none() && !self.is_this_pc());
        self.given.clone().or_else(|| self.hostname.clone()).or_else(model).unwrap_or_else(|| self.usual_name())
    }
    /// What goes with it, unless it says so already.
    pub fn table_extra(&self) -> Option<String> {
        let name = self.table_name();
        let new = |t: &String| !name.to_lowercase().contains(&t.to_lowercase());
        if self.is_this_pc() { return Some("this PC".to_string()).filter(new) }
        self.model.clone().filter(new).or_else(|| self.name.clone().filter(new)).or_else(|| self.private().then(|| "private".into()))
    }
    /// What it is called when the person gave it no name.
    pub fn usual_name(&self) -> String {
        if self.is_this_pc() { return "This PC".into(); }
        if let Some(name) = &self.name { return name.clone() }
        let known = self.kind != Kind::Unknown;
        match &self.vendor {
            Some(v) if vendor::makes_chips(v) && !known => format!("Device with {} chip", vendor::brand(v)),
            Some(v) if !vendor::makes_chips(v) => format!("{} {}", vendor::brand(v), if known { self.type_word() } else { "device".into() }),
            _ if known => self.kind.label().into(),
            _ => "Unknown device".into(),
        }
    }
    fn type_word(&self) -> String { match self.kind { Kind::Tv => "TV".into(), Kind::Phone => "phone".into(), k => k.label().to_lowercase() } }
    /// Over TCP and UDP.
    pub fn open_ports(&self) -> impl Iterator<Item = &Port> { self.ports.iter().filter(|p| p.is_open()) }
    pub fn open_tcp(&self) -> impl Iterator<Item = &Port> { self.open_ports().filter(|p| !p.is_udp()) }

    /// `port:445` matches an open port exactly; anything else is a substring of the name, address or system.
    /// Several words must all match.
    pub fn matches(&self, query: &str) -> bool {
        query.split_whitespace().all(|word| {
            let word = word.to_lowercase();
            if let Some(port) = word.strip_prefix("port:") {
                return port.is_empty() || port.parse().is_ok_and(|n: u16| self.open_ports().any(|p| p.number == n)) || port.contains('/') && port.parse().is_ok_and(|n: PortId| self.open_ports().any(|p| p.id() == n));
            }
            self.display_name().to_lowercase().contains(&word)
                || self.addr.to_string().contains(&word)
                || self.os.as_deref().unwrap_or("").to_lowercase().contains(&word)
                || self.kind.label().to_lowercase().contains(&word)
                || self.private() && "private".starts_with(&word)
                || [&self.mac, &self.vendor, &self.maker, &self.model, &self.note, &self.hostname].into_iter().flatten().any(|t| t.to_lowercase().contains(&word))
                || self.name.as_deref().unwrap_or("").to_lowercase().contains(&word)
        })
    }
}

/// Which TCP ports a scan looked at. Needed so a port that was not scanned is never reported as closed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Coverage(pub Vec<(u16, u16)>);

impl Coverage {
    pub fn all() -> Self { Self(vec![(0, u16::MAX)]) }
    /// These ports, given in order.
    pub fn of(ports: &[u16]) -> Self {
        let mut out: Vec<(u16, u16)> = vec![];
        for &p in ports { match out.last_mut() { Some(l) if p as u32 == l.1 as u32 + 1 => l.1 = p, _ => out.push((p, p)) } }
        Self(out)
    }
    /// As nmap takes and gives it: "22,80-90".
    pub fn text(&self) -> String { self.0.iter().map(|&(a, b)| if a == b { a.to_string() } else { format!("{a}-{b}") }).collect::<Vec<_>>().join(",") }
    pub fn parse(text: &str) -> Self {
        Self(text.split(',').filter_map(|part| {
            let (a, b) = part.split_once('-').unwrap_or((part, part));
            Some((a.trim().parse().ok()?, b.trim().parse().ok()?))
        }).collect())
    }
    pub fn count(&self) -> usize { self.0.iter().map(|&(a, b)| (b.max(a) - a) as usize + 1).sum() }
    pub fn contains(&self, port: u16) -> bool { self.0.iter().any(|&(a, b)| (a..=b).contains(&port)) }
}

impl Scan {
    /// Whether it looked at this port.
    pub fn looked_at(&self, p: PortId) -> bool { if p.udp { self.udp.contains(p.number) } else { self.coverage.contains(p.number) } }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Scan {
    /// Unix seconds.
    pub started: i64,
    pub finished: Option<i64>,
    pub args: String,
    pub nmap_version: String,
    pub coverage: Coverage,
    /// The same for UDP.
    pub udp: Coverage,
    pub hosts: Vec<Host>,
    /// False when the scan was cancelled or its file was cut short.
    pub complete: bool,
    /// What scripts reported about the network as a whole.
    pub scripts: Vec<(String, String)>,
    /// What Netsonde found out about ports by itself, if it did.
    pub checked: Option<crate::Checked>,
}
