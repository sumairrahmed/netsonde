//! What a device is, from everything it and the network say about it. What was said is kept with the scan, so a better
//! reading of it also improves older scans.
use crate::{Host, Kind, vendor};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum About {
    Name, Model, Maker, System,
    /// Something it offers, such as "airplay", or a UPnP device type.
    Offers,
    /// How many more hops its answer to a ping could have made.
    Hops,
    /// The title of its web page.
    Title,
    /// The Windows workgroup or domain it is in.
    Group,
}
const ABOUT: [(About, &str); 8] = [(About::Name, "name"), (About::Model, "model"), (About::Maker, "maker"), (About::System, "system"), (About::Offers, "offers"), (About::Hops, "hops"), (About::Title, "title"), (About::Group, "group")];

/// One thing that was said about a device, and how it was learned.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Clue { pub about: About, pub from: &'static str, pub text: String }

/// The ways of learning something, in the order in which their names for a device are preferred.
const SOURCES: [&str; 10] = ["Windows", "DNS", "Cast", "AirPlay", "NetBIOS", "LLMNR", "mDNS", "UPnP", "Ping", "Web page"];
const LONGEST: usize = 120;
/// Those that give the name of the computer, and not one for people to read.
const HOSTNAMES: [&str; 5] = ["Windows", "DNS", "NetBIOS", "LLMNR", "mDNS"];
/// More than this from one device is not information any more.
pub const MOST_CLUES: usize = 60;

impl Clue {
    /// Devices can say anything, so control characters and those that turn text around are dropped, and the length is limited.
    pub fn new(about: About, from: &'static str, text: &str) -> Option<Self> {
        let text: String = text.chars().filter(|c| !c.is_control() && !matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{feff}' | '\u{fffd}')).take(LONGEST).collect();
        let text = text.split_whitespace().collect::<Vec<_>>().join(" ");
        (!text.is_empty()).then_some(Self { about, from, text })
    }
}

pub(crate) fn write(list: &[Clue]) -> String {
    list.iter().take(MOST_CLUES).map(|k| format!("{}|{}|{}", ABOUT.iter().find(|a| a.0 == k.about).unwrap().1, k.from, k.text)).collect::<Vec<_>>().join("\u{1f}")
}
pub(crate) fn read(text: &str) -> Vec<Clue> {
    text.split('\u{1f}').filter_map(|c| {
        let mut f = c.splitn(3, '|');
        let (about, from) = (f.next()?, f.next()?);
        Clue::new(ABOUT.iter().find(|a| a.1 == about)?.0, SOURCES.iter().find(|s| **s == from)?, f.next()?)
    }).take(MOST_CLUES).collect()
}

/// What things are called that devices offer. Others are not worth telling.
const OFFERS: [(&str, &str); 22] = [("airplay", "AirPlay"), ("raop", "AirPlay"), ("googlecast", "Google Cast"), ("ipp", "printing"), ("ipps", "printing"), ("printer", "printing"), ("pdl-datastream", "printing"), ("uscan", "scanning"), ("scanner", "scanning"), ("hap", "Apple Home"), ("matter", "Matter"), ("spotify-connect", "Spotify Connect"), ("sonos", "Sonos"), ("smb", "file sharing"), ("afpovertcp", "file sharing"), ("adisk", "Time Machine"), ("ssh", "SSH"), ("sftp-ssh", "SSH"), ("rfb", "screen sharing"), ("MediaServer", "media sharing"), ("MediaRenderer", "media playback"), ("InternetGatewayDevice", "internet access")];

fn has(words: &[&str], text: &str) -> bool { words.iter().any(|w| text.contains(w)) }
fn starts(words: &[&str], text: &str) -> bool { words.iter().any(|w| text.starts_with(w)) }

/// The type that a name or a model gives away. `text` is in lower case.
fn kind_in(text: &str) -> Option<Kind> {
    let words: Vec<&str> = text.split(|c: char| !c.is_alphanumeric()).collect();
    let word = |list: &[&str]| words.iter().any(|w| list.contains(w));
    Some(if has(&["ipad", "galaxy tab", "galaxy-tab"], text) || word(&["tablet"]) { Kind::Tablet }
    else if has(&["iphone", "galaxy-", "galaxy s", "galaxy a", "galaxy z", "redmi", "oneplus"], text) || word(&["pixel", "poco", "phone"]) { Kind::Phone }
    else if has(&["appletv", "apple tv", "chromecast", "bravia", "fire tv", "firetv", "smart tv", "smarttv", "android tv", "androidtv", "google tv", "webos"], text) || word(&["tv", "roku", "aft"]) { Kind::Tv }
    else if has(&["audioaccessory", "homepod", "google home", "nest mini", "nest audio", "nest hub", "soundbar", "echo dot"], text) || word(&["sonos", "speaker"]) { Kind::Speaker }
    else if has(&["playstation", "xbox"], text) || word(&["ps4", "ps5", "nintendo"]) { Kind::Console }
    else if has(&["laserjet", "officejet", "deskjet", "pixma", "ecotank", "workforce", "imageclass", "envy photo"], text) || word(&["printer"]) { Kind::Printer }
    else if has(&["ipcam", "ip camera", "network camera", "doorbell", "webcam"], text) || word(&["camera", "nvr", "dvr"]) { Kind::Camera }
    else if has(&["diskstation", "rackstation", "readynas"], text) || word(&["nas"]) { Kind::Storage }
    else if has(&["macbook", "precision 5", "xps 1", "laptop", "notebook", "thinkpad", "latitude"], text) { Kind::Laptop }
    else if has(&["imac", "macmini", "mac mini", "macpro", "desktop-"], text) || text.strip_prefix("mac").is_some_and(|r| r.starts_with(|c: char| c.is_ascii_digit())) { Kind::Pc }
    else if has(&["access point"], text) { Kind::AccessPoint }
    else if word(&["router", "gateway"]) { Kind::Router }
    else { return None })
}

/// Makers whose devices on a network are nearly always of one type.
fn kind_of_maker(maker: &str) -> Option<Kind> {
    let m = maker.to_lowercase();
    Some(if starts(&["hangzhou hikvision", "zhejiang dahua", "axis communications", "ring ", "reolink", "amcrest", "ezviz"], &m) { Kind::Camera }
    else if starts(&["nintendo", "sony interactive"], &m) { Kind::Console }
    else if starts(&["sonos"], &m) && !starts(&["sonosite", "sonoscape", "sonosound"], &m) { Kind::Speaker }
    else if starts(&["roku"], &m) { Kind::Tv }
    else if starts(&["synology", "qnap"], &m) { Kind::Storage }
    else if starts(&["hmd global", "oneplus", "guangdong oppo", "vivo mobile", "realme", "tecno mobile", "infinix", "motorola mobility", "nothing technology", "lg electronics (mobile", "honor device"], &m) { Kind::Phone }
    else if starts(&["tuya", "espressif", "signify", "philips lighting", "shelly", "allterco"], &m) { Kind::Smart }
    else if starts(&["eero"], &m) { Kind::AccessPoint }
    else { return None })
}

fn kind_of_offers(offers: &[&str]) -> Option<Kind> {
    let any = |list: &[&str]| offers.iter().any(|o| list.contains(o));
    Some(if any(&["ipp", "ipps", "printer", "pdl-datastream", "Printer"]) { Kind::Printer }
    else if any(&["InternetGatewayDevice"]) { Kind::Router }
    else if any(&["WLANAccessPointDevice"]) { Kind::AccessPoint }
    else if any(&["sonos", "ZonePlayer"]) { Kind::Speaker }
    else if any(&["androidtvremote2", "amzn-wplay", "googlecast", "dial"]) { Kind::Tv }
    else if any(&["axis-video", "rtsp", "DigitalSecurityCamera"]) { Kind::Camera }
    else if any(&["apple-mobdev2"]) { Kind::Phone }
    else if any(&["hue", "matter", "matterc", "hap", "shelly", "esphomelib", "miio"]) { Kind::Smart }
    else if any(&["spotify-connect"]) { Kind::Speaker }
    else { return None })
}

/// Nmap's own words for types.
pub(crate) fn kind_of_nmap(devicetype: &str) -> Kind {
    match devicetype {
        "printer" | "print server" => Kind::Printer, "router" | "broadband router" | "firewall" => Kind::Router, "WAP" => Kind::AccessPoint, "switch" | "bridge" | "hub" => Kind::Switch,
        "webcam" => Kind::Camera, "phone" => Kind::Phone, "game console" => Kind::Console, "storage-misc" => Kind::Storage, "media device" => Kind::Tv, _ => Kind::Unknown,
    }
}

/// Apple names its models "iPhone14,5", and each family runs one system.
fn system_of(model: &str) -> Option<&'static str> {
    let m = model.to_lowercase();
    Some(if m.starts_with("iphone") { "iOS" } else if m.starts_with("ipad") { "iPadOS" } else if m.starts_with("appletv") { "tvOS" } else if m.starts_with("audioaccessory") { "HomePod software" }
    else if starts(&["mac", "imac"], &m) && m.contains(|c: char| c.is_ascii_digit()) { "macOS" } else { return None })
}

/// Android calls itself "Android", "Android-2" or "Android_A1B2".
fn android(name: &str) -> bool { let n = name.to_lowercase(); n.strip_prefix("android").is_some_and(|r| !r.starts_with(|c: char| c.is_alphabetic() || c == ' ')) }

/// Numbers and codes that some devices use for a name say nothing.
fn telling(name: &str) -> bool {
    let bare: String = name.chars().filter(|c| c.is_alphanumeric()).collect();
    let code = bare.len() >= 10 && bare.chars().all(|c| c.is_ascii_hexdigit());
    bare.len() > 1 && !code && !android(name) && !["localhost", "unknown", "linux", "none"].contains(&bare.to_lowercase().as_str())
}

impl Host {
    /// Fills in what the clues give away. What nmap said itself stays.
    pub(crate) fn identify(&mut self) {
        let by_source = |about: About| {
            let mut list: Vec<&Clue> = self.clues.iter().filter(|c| c.about == about).collect();
            list.sort_by_key(|c| SOURCES.iter().position(|s| *s == c.from));
            list
        };
        let first = |about| by_source(about).first().map(|c| c.text.clone());
        // A name that nmap found is from the DNS server.
        let hostname = self.name.clone().or_else(|| by_source(About::Name).iter().find(|c| HOSTNAMES.contains(&c.from)).map(|c| c.text.clone()));
        let name = by_source(About::Name).iter().map(|c| c.text.as_str()).find(|n| telling(n)).map(String::from);
        let model = by_source(About::Model).iter().map(|c| c.text.as_str()).find(|n| telling(n)).map(String::from);
        let vendor = self.vendor.clone().filter(|v| v != "Private address").or_else(|| self.mac.as_deref().and_then(vendor::vendor).map(String::from));
        let maker = first(About::Maker);
        let offers: Vec<&str> = self.clues.iter().filter(|c| c.about == About::Offers).map(|c| c.text.as_str()).collect();
        let lower = |t: &Option<String>| t.as_deref().unwrap_or_default().to_lowercase();
        let open = |n| self.open_ports().any(|p| p.number == n);

        let android = by_source(About::Name).iter().any(|c| android(&c.text));
        let mut kind = self.kind;
        // Nmap and Windows only say that this computer is one.
        if self.this_pc && kind == Kind::Pc && (kind_in(&lower(&name)) == Some(Kind::Laptop) || kind_in(&lower(&model)) == Some(Kind::Laptop)) { kind = Kind::Laptop }
        if kind == Kind::Unknown {
            kind = kind_in(&lower(&model)).or_else(|| kind_of_offers(&offers)).or_else(|| kind_in(&lower(&self.name.clone().or(name.clone())))).or_else(|| kind_in(&lower(&hostname))).or_else(|| vendor.as_deref().and_then(kind_of_maker)).or_else(|| maker.as_deref().and_then(kind_of_maker))
                .or_else(|| open(62078).then_some(Kind::Phone)).or_else(|| (open(8008) && open(8009)).then_some(Kind::Tv))
                // Several makers of televisions say only that theirs plays media.
                .or_else(|| (offers.contains(&"MediaRenderer") && has(&["samsung", "lg ", "sony", "philips", "tcl", "hisense", "panasonic", "vizio"], &format!("{} ", lower(&maker)))).then_some(Kind::Tv))
                .unwrap_or(Kind::Unknown);
        }
        // Televisions with Android keep their real address; what moves around makes one up.
        if kind == Kind::Unknown && android && vendor.is_none() && self.mac.as_deref().is_some_and(vendor::made_up) { kind = Kind::Phone }
        let hops = first(About::Hops).and_then(|h| h.parse::<u16>().ok());
        let windows = hops.is_some_and(|h| (65..=128).contains(&h));
        if kind == Kind::Unknown && windows && self.clues.iter().any(|c| c.from == "NetBIOS") { kind = Kind::Pc }

        let brand = vendor.as_deref().map(vendor::brand).unwrap_or_default();
        let said = first(About::System);
        // "Windows 11 Pro" is the same as nmap's "Windows", only better known.
        let os = self.os.clone().map(|o| said.clone().filter(|s| s.starts_with(&o)).unwrap_or(o)).or_else(|| said.clone()).or_else(|| model.as_deref().and_then(system_of).map(String::from))
            .or_else(|| offers.contains(&"androidtvremote2").then(|| "Android TV".into()))
            .or_else(|| android.then(|| "Android".into()))
            .or_else(|| offers.contains(&"workstation").then(|| "Linux".into()))
            .or_else(|| Some(match hops? {
                65..=128 => "Windows, probably",
                33..=64 if kind == Kind::Phone && !brand.is_empty() && brand != "Apple" => "Android, probably",
                33..=64 if brand == "Apple" => "An Apple system",
                33..=64 if matches!(kind, Kind::Unknown | Kind::Phone | Kind::Tablet | Kind::Laptop) => "Linux, Android or Apple",
                33..=64 => "Linux, probably",
                _ => return None,
            }.into()));
        if self.name.is_none() { self.name = name }
        (self.model, self.vendor, self.kind, self.os) = (model, vendor, kind, os);
        (self.maker, self.hostname) = (maker, hostname);
    }

    /// It uses an address it made up, so its maker cannot be looked up.
    pub fn private(&self) -> bool { self.vendor.is_none() && self.mac.as_deref().is_some_and(vendor::made_up) }

    /// What it offers to others, in words.
    pub fn offers(&self) -> Vec<&'static str> {
        let mut out: Vec<&str> = vec![];
        for c in self.clues.iter().filter(|c| c.about == About::Offers) { if let Some((_, w)) = OFFERS.iter().find(|o| o.0 == c.text) && !out.contains(w) { out.push(w) } }
        out
    }

    /// The ways in which something was learned about it.
    pub fn told_by(&self) -> Vec<&'static str> { SOURCES.into_iter().filter(|s| self.clues.iter().any(|c| c.from == *s)).collect() }

    pub fn clue(&self, about: About) -> Option<&str> { self.clues.iter().find(|c| c.about == about).map(|c| c.text.as_str()) }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn host(mac: &str, clues: &[(About, &'static str, &str)]) -> Host {
        vendor::use_vendors(vendor::tests::SAMPLE);
        let mut h = Host { mac: (!mac.is_empty()).then(|| mac.into()), clues: clues.iter().filter_map(|&(a, f, t)| Clue::new(a, f, t)).collect(), ..Host::new([10, 0, 0, 5].into()) };
        h.identify();
        h
    }
    fn short(h: &Host) -> (String, Kind, Option<&str>) { (h.display_name(), h.kind, h.os.as_deref()) }
    use About::*;

    #[test] fn puts_clues_together() {
        assert_eq!(short(&host("DA:00:00:00:00:07", &[(Name, "AirPlay", "Ada's iPhone"), (Model, "AirPlay", "iPhone14,5"), (Hops, "Ping", "64")])), ("Ada's iPhone".into(), Kind::Phone, Some("iOS")));
        assert_eq!(short(&host("", &[(Name, "mDNS", "b1946ac92492d2347c6235b4"), (Name, "Cast", "Living room"), (Model, "Cast", "Chromecast"), (Offers, "Cast", "googlecast")])), ("Living room".into(), Kind::Tv, None));
        assert_eq!(short(&host("3C:D9:2B:00:00:09", &[(Offers, "mDNS", "ipp"), (Model, "mDNS", "HP LaserJet M404")])), ("HP printer".into(), Kind::Printer, None));
        assert_eq!(short(&host("", &[(Name, "NetBIOS", "FRONTDESK"), (Name, "UPnP", "FRONTDESK: Ada:"), (Hops, "Ping", "128")])), ("FRONTDESK".into(), Kind::Pc, Some("Windows, probably")));
        assert_eq!(short(&host("", &[(Model, "mDNS", "Mac14,2")])).2, Some("macOS"));
        let g = host("", &[(Offers, "UPnP", "InternetGatewayDevice"), (Offers, "UPnP", "MediaServer")]);
        assert_eq!((g.kind, g.offers(), g.told_by()), (Kind::Router, vec!["internet access", "media sharing"], vec!["UPnP"]));
    }

    #[test] fn a_made_up_address_is_said_not_guessed_away() {
        let h = host("DA:00:00:00:00:07", &[(Hops, "Ping", "64")]);
        assert!(h.private() && h.matches("private"));
        assert_eq!(short(&h), ("Unknown device".into(), Kind::Unknown, Some("Linux, Android or Apple")));
        assert!(!host("3C:D9:2B:00:00:09", &[]).private() && !host("", &[]).private());
        assert_eq!(host("", &[]).os, None);
    }

    #[test] fn android_is_a_system_not_a_name() {
        for n in ["Android", "Android-2", "Android_A1B2C3D4"] {
            assert_eq!(short(&host("DA:00:00:00:00:07", &[(Name, "mDNS", n), (Hops, "Ping", "64")])), ("Phone or tablet".into(), Kind::Phone, Some("Android")));
            assert_eq!(short(&host("3C:D9:2B:00:00:09", &[(Name, "mDNS", n)])), ("HP device".into(), Kind::Unknown, Some("Android")));
        }
        assert_eq!(host("", &[(Name, "Cast", "Android TV kitchen")]).display_name(), "Android TV kitchen");
        let mut h = Host { this_pc: true, kind: Kind::Pc, clues: vec![Clue::new(Model, "Windows", "ThinkPad X1").unwrap()], ..Host::new([10, 0, 0, 2].into()) };
        h.identify();
        assert_eq!(h.kind, Kind::Laptop);
    }

    #[test] fn the_exact_system_wins_over_the_same_in_general() {
        let system = |nmap: &str| { let mut h = Host { os: Some(nmap.into()), clues: vec![Clue::new(System, "Windows", "Windows 11 Pro 26H2").unwrap()], ..Host::new([10, 0, 0, 2].into()) }; h.identify(); h.os.unwrap() };
        assert_eq!([system("Windows"), system("Linux")], ["Windows 11 Pro 26H2", "Linux"]);
    }

    #[test] fn a_hostname_is_kept_beside_a_friendly_name() {
        let both = |clues: &[(About, &'static str, &str)]| { let h = host("", clues); (h.display_name(), h.hostname.clone()) };
        assert_eq!(both(&[(Name, "Cast", "Living room TV"), (Name, "mDNS", "b1946ac92492d2347c6235b4")]), ("Living room TV".into(), Some("b1946ac92492d2347c6235b4".into())));
        assert_eq!(both(&[(Name, "mDNS", "Android-2")]).1.as_deref(), Some("Android-2"), "it says little, but it is the hostname");
        assert_eq!(both(&[(Name, "UPnP", "Archer AX55")]).1, None);
        assert_eq!(both(&[(Name, "mDNS", "desk"), (Name, "LLMNR", "DESK-1"), (Name, "DNS", "desk-1.office.lan")]).1.as_deref(), Some("desk-1.office.lan"));
        let mut h = Host { name: Some("gw.lan".into()), ..Host::new([10, 0, 0, 1].into()) };
        h.identify();
        assert!(h.hostname.as_deref() == Some("gw.lan") && h.matches("gw.lan"));
    }

    #[test] fn nmap_knows_better() {
        let mut h = Host { os: Some("FreeBSD 14".into()), name: Some("gw".into()), kind: Kind::Router, clues: vec![Clue::new(Name, "UPnP", "Other").unwrap(), Clue::new(Hops, "Ping", "128").unwrap()], ..Host::new([10, 0, 0, 1].into()) };
        h.identify();
        assert_eq!(short(&h), ("gw".into(), Kind::Router, Some("FreeBSD 14")));
    }

    #[test] fn clues_survive_storing_and_hostile_text() {
        let list = [Clue::new(Name, "mDNS", "a|b\tc\u{1f}\n\u{202e}d").unwrap(), Clue::new(Hops, "Ping", "64").unwrap()];
        assert_eq!(list[0].text, "a|bcd");
        assert_eq!(read(&write(&list)), list);
        assert!(read("junk|x|y\u{1f}name|mDNS|\u{1f}||").is_empty());
        assert!(Clue::new(Name, "mDNS", &"x".repeat(5000)).unwrap().text.len() == LONGEST && Clue::new(Name, "mDNS", " \u{202e}").is_none());
    }
}
