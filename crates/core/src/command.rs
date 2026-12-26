use crate::{Coverage, Target};
use std::{collections::{BTreeMap, BTreeSet}, ffi::OsString, fmt, net::Ipv4Addr, path::Path};

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Ports {
    /// Only look for devices.
    None,
    Common100,
    Common1000,
    All,
    /// Checked by `Ports::parse`, such as `22,80,8000-8100`.
    List(String),
}

impl Ports {
    /// Numbers and ranges separated by commas or spaces, tidied: sorted, with overlaps joined.
    pub fn parse(text: &str) -> Result<Self, String> {
        let mut list: Vec<(u16, u16)> = vec![];
        for word in text.split([',', ' ', '\t']).filter(|w| !w.is_empty()) {
            let number = |t: &str| t.bytes().all(|b| b.is_ascii_digit()).then(|| t.parse::<u16>().ok()).flatten().filter(|&n| n > 0);
            let (a, b) = word.split_once('-').unwrap_or((word, word));
            let pair = number(a).zip(number(b)).filter(|(a, b)| a <= b);
            list.push(pair.ok_or_else(|| format!("\"{}\" is not a port from 1 to 65535 or a range like 8000-8100", word.chars().take(20).collect::<String>()))?);
        }
        if list.is_empty() { return Err("Type the ports to check, such as 22, 80, 8000-8100".into()) }
        list.sort();
        let mut joined: Vec<(u16, u16)> = vec![];
        for (a, b) in list {
            match joined.last_mut() { Some(l) if a as u32 <= l.1 as u32 + 1 => l.1 = l.1.max(b), _ => joined.push((a, b)) }
        }
        // Windows limits the length of a command.
        if joined.len() > 1000 { return Err("That is more than 1,000 separate ports. Use ranges, or check all ports".into()) }
        Ok(Self::List(joined.iter().map(|(a, b)| if a == b { a.to_string() } else { format!("{a}-{b}") }).collect::<Vec<_>>().join(",")))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Scripts { None, Standard, Weaknesses }

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Speed { Gentle, Normal, Fast }

/// How to scan. Only the last three need administrator rights.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Options {
    pub ports: Ports, pub versions: bool, pub scripts: Scripts, pub speed: Speed,
    /// Works out the operating system from how a device answers.
    pub system: bool,
    /// Never completes a connection, so that fewer services take note of it.
    pub half_open: bool,
    /// Asks some ports over UDP too.
    pub udp: bool,
}

/// The ports asked over UDP: names, times, addresses, management, phones, remote access and industry. More would take
/// very long, because a device that does not want to answer says nothing at all.
pub const UDP_PORTS: [u16; 36] = [53, 67, 69, 88, 111, 123, 137, 138, 161, 162, 177, 389, 427, 443, 500, 514, 520, 623, 1194, 1434, 1604, 1645, 1701, 1812, 1900, 2049, 3478, 4500, 5060, 5093, 5353, 5355, 5683, 11211, 27015, 47808];
fn udp_text() -> String { UDP_PORTS.map(|p| p.to_string()).join(",") }

impl Options {
    pub fn finds_only(&self) -> bool { self.ports == Ports::None }
    /// Nmap has to send packets of its own for these, which Windows only lets administrators do.
    pub fn needs_rights(&self) -> bool { !self.finds_only() && (self.system || self.half_open || self.udp) }
    /// Whether Netsonde may find the open ports itself. It completes connections and tries many at once.
    pub fn ports_first(&self) -> bool { !self.finds_only() && !self.half_open && self.speed != Speed::Gentle }

    /// The form kept in the history file.
    pub fn encode(&self) -> String {
        let ports = match &self.ports { Ports::None => "none", Ports::Common100 => "100", Ports::Common1000 => "1000", Ports::All => "all", Ports::List(l) => return format!("list:{l};{}", self.rest()) };
        format!("{ports};{}", self.rest())
    }
    fn rest(&self) -> String {
        let scripts = match self.scripts { Scripts::None => "none", Scripts::Standard => "standard", Scripts::Weaknesses => "weaknesses" };
        let speed = match self.speed { Speed::Gentle => "gentle", Speed::Normal => "normal", Speed::Fast => "fast" };
        let rights = match (self.system, self.half_open) { (false, false) => "", (true, false) => ";system", (false, true) => ";half-open", (true, true) => ";system+half-open" };
        let udp = if self.udp { ";udp" } else { "" };
        format!("{};{scripts};{speed}{rights}{udp}", if self.versions { "versions" } else { "ports" })
    }
    pub fn decode(text: &str) -> Option<Self> {
        let (text, udp) = text.strip_suffix(";udp").map_or((text, false), |t| (t, true));
        let (text, (system, half_open)) = [(";system+half-open", (true, true)), (";system", (true, false)), (";half-open", (false, true))].into_iter().find_map(|(end, r)| Some((text.strip_suffix(end)?, r))).unwrap_or((text, (false, false)));
        let [ports, versions, scripts, speed] = text.split(';').collect::<Vec<_>>().try_into().ok()?;
        Some(Self {
            ports: match ports { "none" => Ports::None, "100" => Ports::Common100, "1000" => Ports::Common1000, "all" => Ports::All, l => Ports::parse(l.strip_prefix("list:")?).ok()? },
            versions: match versions { "versions" => true, "ports" => false, _ => return None },
            scripts: match scripts { "none" => Scripts::None, "standard" => Scripts::Standard, "weaknesses" => Scripts::Weaknesses, _ => return None },
            speed: match speed { "gentle" => Speed::Gentle, "normal" => Speed::Normal, "fast" => Speed::Fast, _ => return None },
            system, half_open, udp,
        })
    }
}

/// Options with a name: one of those built in, or one the person saved.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScanType { pub name: String, pub options: Options }

/// The scan types that come with Netsonde.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Profile { Find, Quick, Services, AllPorts }

impl Profile {
    pub const ALL: [Profile; 4] = [Profile::Find, Profile::Quick, Profile::Services, Profile::AllPorts];
    pub fn at(self, speed: Speed) -> ScanType { ScanType { name: self.label().into(), options: Options { speed, ..self.options() } } }
    pub fn label(self) -> &'static str {
        match self {
            Profile::Find => "Find devices",
            Profile::Quick => "Quick sweep",
            Profile::Services => "Services and versions",
            Profile::AllPorts => "All ports",
        }
    }
    pub fn options(self) -> Options {
        let (ports, versions) = match self {
            Profile::Find => (Ports::None, false),
            Profile::Quick => (Ports::Common100, false),
            Profile::Services => (Ports::Common1000, true),
            Profile::AllPorts => (Ports::All, true),
        };
        Options { ports, versions, scripts: Scripts::None, speed: Speed::Fast, system: false, half_open: false, udp: false }
    }
    pub fn named(label: &str) -> Option<Self> { Self::ALL.into_iter().find(|p| p.label() == label) }
}

impl From<Profile> for ScanType {
    fn from(p: Profile) -> Self { Self { name: p.label().into(), options: p.options() } }
}

/// One scan: where, what to leave out, and how.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Plan { pub target: Target, pub exclude: Option<Target>, pub options: Options }

impl Plan {
    pub fn includes(&self, a: Ipv4Addr) -> bool { self.target.contains(a) && !self.exclude.as_ref().is_some_and(|e| e.contains(a)) }
    /// Addresses scanned, without the ones left out.
    pub fn count(&self) -> u64 { self.target.count() - self.exclude.as_ref().map_or(0, |e| self.target.shared(e)) }
}

/// What a piece of the command is for, so that the window can point at it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Part { Method, Ports, Versions, Scripts, Speed, Discovery, Exclude, Targets }

/// `vulners` and others in this group send what they find to outside services, and some try to crash the device.
/// Neither belongs in a check of one's own network.
const WEAKNESSES: &str = "vuln and not (external or dos)";

/// How devices are found. On this computer there is nothing to find, and its hosts file can give it unrelated names,
/// so names are not looked up. Elsewhere, common ports are tried: a reply means a device is there.
fn discovery(target: &Target) -> &'static [&'static str] {
    if target.is_this_pc() { &["-Pn", "-n"] } else { &["-PS22,53,80,135,139,443,445,515,3389,8080,9100"] }
}

/// The options of the command. With `found`, nmap does not look for devices again.
fn flags(plan: &Plan, found: bool) -> Vec<(Part, Vec<String>)> {
    let o = &plan.options;
    // -sT: connect scan, which needs neither administrator rights nor Npcap. -sS needs both.
    let udp = o.udp && !o.finds_only();
    let mut out: Vec<(Part, Vec<String>)> = vec![(Part::Method, vec![if o.finds_only() { "-sn" } else if o.half_open { "-sS" } else { "-sT" }.into()])];
    if udp { out[0].1.push("-sU".into()) }
    let mut add = |part, words: &[&str]| if !words.is_empty() { out.push((part, words.iter().map(|w| w.to_string()).collect())) };
    if !o.finds_only() {
        match &o.ports { Ports::None | Ports::Common1000 => {} Ports::Common100 => add(Part::Ports, &["-F"]), Ports::All if udp => add(Part::Ports, &["-p", &format!("T:1-65535,U:{}", udp_text())]), Ports::List(l) if udp => add(Part::Ports, &["-p", &format!("T:{l},U:{}", udp_text())]), Ports::All => add(Part::Ports, &["-p-"]), Ports::List(l) => add(Part::Ports, &["-p", l]) }
        if o.versions { add(Part::Versions, &["-sV"]) }
        if o.system { add(Part::Versions, &["-O"]) }
        match o.scripts { Scripts::None => {} Scripts::Standard => add(Part::Scripts, &["-sC"]), Scripts::Weaknesses => add(Part::Scripts, &["--script", WEAKNESSES]) }
    }
    add(Part::Speed, &[match o.speed { Speed::Gentle => "-T2", Speed::Normal => "-T3", Speed::Fast => "-T4" }]);
    add(Part::Discovery, if found { &["-Pn"] } else { discovery(&plan.target) });
    if let Some(e) = &plan.exclude { add(Part::Exclude, &["--exclude", &e.words().collect::<Vec<_>>().join(",")]) }
    out
}

/// Arguments for nmap as a list, never a shell string. `found` holds the devices Netsonde already found itself,
/// which nmap then checks without looking for them again.
pub fn scan_args(plan: &Plan, found: Option<&[Ipv4Addr]>, xml: &Path) -> Vec<OsString> {
    let mut args: Vec<OsString> = flags(plan, found.is_some()).into_iter().flat_map(|f| f.1).map(Into::into).collect();
    args.extend(["-v", "--stats-every", "1s", "-oX"].map(Into::into));
    args.push(xml.into());
    match found {
        Some(list) => args.extend(compact(list).into_iter().map(Into::into)),
        None => args.extend(plan.target.words().map(Into::into)),
    }
    args
}

/// Arguments for a closer look at devices whose open ports are known already. Without any, nmap only takes note of them.
pub fn look_args(plan: &Plan, devices: &[Ipv4Addr], open: &Coverage, xml: &Path) -> Vec<OsString> {
    let mut parts = flags(plan, true);
    let ports = open.text();
    let udp = plan.options.udp;
    if ports.is_empty() && udp {
        parts.retain(|p| !matches!(p.0, Part::Method | Part::Ports));
        parts.insert(0, (Part::Method, vec!["-sU".into()]));
        parts.insert(1, (Part::Ports, vec!["-p".into(), format!("U:{}", udp_text()), "--max-retries".into(), "2".into()]));
    } else if ports.is_empty() {
        parts.retain(|p| matches!(p.0, Part::Speed | Part::Discovery | Part::Exclude));
        parts.insert(0, (Part::Method, vec!["-sn".into()]));
    } else if ports.len() < 8000 {
        // A device that says yes to everything would make the list too long for a command, and is asked the usual way.
        parts.retain(|p| p.0 != Part::Ports);
        // They answered a moment ago, so there is no need to ask many times.
        let ports = if udp { format!("T:{ports},U:{}", udp_text()) } else { ports };
        parts.insert(1, (Part::Ports, vec!["-p".into(), ports, "--max-retries".into(), "2".into()]));
    }
    // Names are looked up by Netsonde at the same time as everything else.
    parts.push((Part::Discovery, vec!["-n".into()]));
    let mut args: Vec<OsString> = parts.into_iter().flat_map(|f| f.1).map(Into::into).collect();
    args.extend(["-v", "--stats-every", "1s", "-oX"].map(Into::into));
    args.push(xml.into());
    args.extend(compact(devices).into_iter().map(Into::into));
    args
}

/// Addresses in nmap's short form, one word per /24: `10.0.0.1,7,20`.
fn compact(list: &[Ipv4Addr]) -> Vec<String> {
    let mut nets: BTreeMap<[u8; 3], BTreeSet<u8>> = BTreeMap::new();
    for a in list { let [a, b, c, d] = a.octets(); nets.entry([a, b, c]).or_default().insert(d); }
    nets.into_iter().map(|([a, b, c], d)| format!("{a}.{b}.{c}.{}", d.iter().map(u8::to_string).collect::<Vec<_>>().join(","))).collect()
}

/// The command in pieces, as it could be typed: without the plumbing Netsonde adds to read progress and results.
pub fn command_parts(plan: &Plan) -> Vec<(Part, String)> {
    let quote = |w: &String| if w.contains(' ') { format!("\"{w}\"") } else { w.clone() };
    flags(plan, false).into_iter().map(|(p, words)| (p, words.iter().map(quote).collect::<Vec<_>>().join(" "))).chain([(Part::Targets, plan.target.to_string())]).collect()
}

/// The command a scan would run. With `finds_first`, the addresses are not known until Netsonde has looked for devices,
/// and with `ports_first` neither are the ports.
pub fn display_command(plan: &Plan, finds_first: bool, ports_first: bool) -> String {
    let parts = command_parts(plan).into_iter().map(|(p, text)| match p {
        Part::Ports if ports_first => if plan.options.udp { format!("-p T:(open ports found),U:{}", udp_text()) } else { "-p (open ports found)".into() },
        Part::Discovery if finds_first => "-Pn".into(),
        Part::Targets if finds_first => format!("(devices found on {text})"),
        _ => text,
    });
    std::iter::once("nmap".to_string()).chain(parts).collect::<Vec<_>>().join(" ")
}

/// The command nmap recorded in its results: without the plumbing if it was run from here, and as it is otherwise.
pub fn tidy_command(args: &str) -> Option<String> {
    let own = || {
        let start = args.find(" -s")?;
        let (flags, rest) = args[start + 1..].split_once(" -v --stats-every 1s -oX ")?;
        let (_, targets) = rest.rsplit_once(".xml")?;
        Some(format!("nmap {flags} {}", targets.trim_start_matches(['"', ' '])))
    };
    own().or_else(|| {
        // The program may be there with its whole path, in quotes if that has spaces.
        let args = args.trim();
        let (program, rest) = match args.strip_prefix('"') { Some(a) => a.split_once('"')?, None => args.split_once(' ')? };
        program.to_lowercase().trim_end_matches(".exe").ends_with("nmap").then(|| format!("nmap {}", rest.trim()))
    })
}

/// The addresses a recorded command left out.
pub fn left_out(args: &str) -> Option<Target> {
    let (_, rest) = args.split_once(" --exclude ")?;
    // Leaving out a lot is fine, so the size limit of a scan does not apply.
    Target::read(rest.split(' ').next()?).ok()
}

impl fmt::Display for ScanType { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str(&self.name) } }
