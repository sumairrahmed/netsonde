use crate::{Coverage, Host, Kind, Port, Scan, identify::kind_of_nmap};
use quick_xml::{Reader, events::{BytesStart, Event}};
use std::fmt;

#[derive(Debug, PartialEq, Eq)]
pub enum ParseError { NotNmap }

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("This is not an Nmap XML file") }
}
impl std::error::Error for ParseError {}

const MAX_TEXT: usize = 512;
/// Lists of ciphers are long.
const MAX_SCRIPT: usize = 16 * 1024;

/// Attribute value with control characters removed and its length capped: banners are untrusted.
fn attr(e: &BytesStart, name: &str) -> Option<String> { capped(e, name, MAX_TEXT) }

fn capped(e: &BytesStart, name: &str, max: usize) -> Option<String> {
    let a = e.attributes().with_checks(false).flatten().find(|a| a.key.as_ref() == name.as_bytes())?;
    let raw = String::from_utf8_lossy(&a.value).into_owned();
    let text = quick_xml::escape::unescape(&raw).map(|c| c.into_owned()).unwrap_or(raw);
    Some(text.chars().filter(|c| !c.is_control()).take(max).collect())
}

/// What a script reported, line by line. Scripts that could not do their check say so with ERROR, which tells nobody anything.
fn script(e: &BytesStart) -> Option<(String, String)> {
    let a = e.attributes().with_checks(false).flatten().find(|a| a.key.as_ref() == b"output")?;
    let raw = String::from_utf8_lossy(&a.value).into_owned();
    let text = quick_xml::escape::unescape(&raw).map(|c| c.into_owned()).unwrap_or(raw);
    let text: String = text.chars().filter(|c| !c.is_control() || *c == '\n').take(MAX_SCRIPT).collect();
    let text = text.lines().map(str::trim_end).filter(|l| !l.trim().is_empty()).collect::<Vec<_>>().join("\n");
    let text = text.trim();
    let useless = text.is_empty() || text == "false" || text.starts_with("ERROR") || text.ends_with("ERROR");
    (!useless).then(|| (attr(e, "id").unwrap_or_default(), text.to_string()))
}

/// Reads nmap's XML. A file that is cut short or damaged gives every host that was finished,
/// with `complete` set to false.
pub fn parse_xml(bytes: &[u8]) -> Result<Scan, ParseError> {
    let mut reader = Reader::from_reader(bytes);
    reader.config_mut().check_end_names = false;
    let mut buf = Vec::new();
    let mut scan: Option<Scan> = None;
    let mut host: Option<Host> = None;
    let mut port: Option<Port> = None;
    let mut told = Kind::Unknown;
    let mut up = true;
    let mut closed_root = false;
    let mut success = false;

    loop {
        buf.clear();
        let event = match reader.read_event_into(&mut buf) {
            Ok(Event::Eof) | Err(_) => break,
            Ok(event) => event,
        };
        let (e, empty) = match &event {
            Event::Start(e) => (e, false),
            Event::Empty(e) => (e, true),
            Event::End(e) => {
                match e.name().as_ref() {
                    b"port" => if let (Some(h), Some(p)) = (host.as_mut(), port.take()) { h.ports.push(p) },
                    b"host" => if let (Some(s), Some(h)) = (scan.as_mut(), host.take()) && up { let mut h = finish(h); if h.kind == Kind::Unknown { h.kind = told } s.hosts.push(h) },
                    b"nmaprun" => closed_root = true,
                    _ => {}
                }
                continue;
            }
            _ => continue,
        };
        match e.name().as_ref() {
            b"nmaprun" => {
                scan = Some(Scan {
                    started: attr(e, "start").and_then(|s| s.parse().ok()).unwrap_or(0),
                    finished: None,
                    args: capped(e, "args", 32 * 1024).unwrap_or_default(),
                    nmap_version: attr(e, "version").unwrap_or_default(),
                    coverage: Coverage::default(),
                    udp: Coverage::default(),
                    hosts: vec![],
                    complete: false,
                    scripts: vec![],
                    checked: None,
                });
            }
            b"scaninfo" => if let Some(s) = scan.as_mut() && let Some(udp) = match attr(e, "protocol").as_deref() { Some("tcp") => Some(false), Some("udp") => Some(true), _ => None } {
                // Not through attr(): the list of ports can be longer than the text cap.
                if let Some(a) = e.attributes().flatten().find(|a| a.key.as_ref() == b"services") {
                    *(if udp { &mut s.udp } else { &mut s.coverage }) = Coverage::parse(&String::from_utf8_lossy(&a.value));
                }
            },
            b"finished" => if let Some(s) = scan.as_mut() {
                s.finished = attr(e, "time").and_then(|t| t.parse().ok());
                success = attr(e, "exit").is_none_or(|x| x == "success");
            },
            b"host" if !empty => { host = None; up = true; told = Kind::Unknown; pending_host(&mut host) }
            b"status" => up = attr(e, "state").as_deref() != Some("down"),
            b"address" => if let (Some(h), Some(addr)) = (host.as_mut(), attr(e, "addr")) {
                if attr(e, "addrtype").as_deref() == Some("mac") {
                    h.mac = Some(addr);
                    h.vendor = attr(e, "vendor");
                } else if let Ok(ip) = addr.parse() { h.addr = ip }
            },
            b"hostname" => if let Some(h) = host.as_mut() && h.name.is_none() {
                h.name = attr(e, "name").filter(|n| !n.is_empty())
            },
            b"osmatch" => if let Some(h) = host.as_mut() && h.os.is_none() { h.os = attr(e, "name").map(|n| if attr(e, "accuracy").and_then(|a| a.parse::<u8>().ok()).is_some_and(|a| a < 95) { format!("{n}, probably") } else { n }) },
            b"osclass" => if told == Kind::Unknown { told = attr(e, "type").map_or(told, |t| kind_of_nmap(&t)) },
            b"port" if host.is_some() => {
                let p = Port {
                    number: attr(e, "portid").and_then(|n| n.parse().ok()).unwrap_or(0),
                    protocol: attr(e, "protocol").unwrap_or_default(),
                    ..Default::default()
                };
                if !empty { port = Some(p) }
            }
            b"state" => if let Some(p) = port.as_mut() { p.state = attr(e, "state").unwrap_or_default() },
            b"script" => if let Some(s) = script(e) { match (host.as_mut(), scan.as_mut()) { (Some(h), _) => port.as_mut().map_or(&mut h.scripts, |p| &mut p.scripts).push(s), (_, Some(n)) => n.scripts.push(s), _ => {} } },
            b"service" => if let Some(p) = port.as_mut() {
                p.service = attr(e, "name").unwrap_or_default();
                p.product = attr(e, "product").unwrap_or_default();
                p.version = attr(e, "version").unwrap_or_default();
                p.ostype = attr(e, "ostype").unwrap_or_default();
                if told == Kind::Unknown { told = attr(e, "devicetype").map_or(told, |t| kind_of_nmap(&t)) }
            },
            _ => {}
        }
    }
    let mut scan = scan.ok_or(ParseError::NotNmap)?;
    scan.complete = closed_root && success;
    Ok(scan)
}

fn pending_host(slot: &mut Option<Host>) {
    *slot = Some(Host::new(std::net::Ipv4Addr::UNSPECIFIED.into()));
}

fn finish(mut h: Host) -> Host {
    h.ports.sort_by_key(Port::id);
    if h.os.is_none() {
        h.os = h.ports.iter().map(|p| &p.ostype).find(|o| !o.is_empty()).cloned();
    }
    h.kind = guess_kind(&h);
    h
}

/// Only claims a type when the evidence is plain; everything else stays "not identified".
pub(crate) fn guess_kind(h: &Host) -> Kind {
    let open = |n| h.open_tcp().any(|p| p.number == n);
    if h.is_this_pc() { Kind::Pc }
    else if open(9100) || open(631) && open(515) { Kind::Printer }
    else if open(3306) || open(5432) || open(1433) { Kind::Database }
    else { Kind::Unknown }
}
