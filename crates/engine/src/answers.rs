//! Questions that devices on a network answer about themselves, and what their answers mean. No I/O. Anything can come
//! back, so every read is checked and nothing is trusted to be true, only shown.
use netsonde_core::{About, Clue};
use std::net::Ipv4Addr;

/// Services whose answers say what a device is. Three packets, because small devices only read short ones.
const SERVICES: [[&str; 7]; 3] = [
    ["_googlecast._tcp", "_airplay._tcp", "_raop._tcp", "_device-info._tcp", "_companion-link._tcp", "_androidtvremote2._tcp", "_amzn-wplay._tcp"],
    ["_ipp._tcp", "_ipps._tcp", "_printer._tcp", "_pdl-datastream._tcp", "_uscan._tcp", "_hap._tcp", "_matter._tcp"],
    ["_workstation._tcp", "_smb._tcp", "_adisk._tcp", "_spotify-connect._tcp", "_sonos._tcp", "_hue._tcp", "_esphomelib._tcp"],
];
const PTR: u16 = 12;
const TXT: u16 = 16;
const SRV: u16 = 33;

fn question(packet: &mut Vec<u8>, name: &str) {
    for label in name.split('.') { packet.push(label.len() as u8); packet.extend(label.as_bytes()) }
    // The top bit of the class asks for an answer to this computer only.
    packet.extend([0, 0, PTR as u8, 0x80, 1]);
}

/// The questions for one device, or for everyone if no address is given.
pub fn mdns_questions(addr: Option<Ipv4Addr>) -> Vec<Vec<u8>> {
    let mut lists: Vec<Vec<String>> = SERVICES.iter().map(|l| l.iter().map(|s| format!("{s}.local")).collect()).collect();
    // The name that belongs to the address.
    if let Some([a, b, c, d]) = addr.map(|a| a.octets()) { lists[0].insert(0, format!("{d}.{c}.{b}.{a}.in-addr.arpa")) }
    lists.iter().map(|l| { let mut p = vec![0, 0, 0, 0, 0, l.len() as u8, 0, 0, 0, 0, 0, 0]; l.iter().for_each(|n| question(&mut p, n)); p }).collect()
}

fn word(p: &[u8], at: usize) -> Option<usize> { Some(u16::from_be_bytes([*p.get(at)?, *p.get(at + 1)?]) as usize) }

/// A name as its parts, and where it ends. Names can point back to earlier ones, which must not go round in circles.
fn labels(p: &[u8], mut at: usize) -> Option<(Vec<String>, usize)> {
    let (mut out, mut end, mut jumps) = (vec![], None, 0);
    loop {
        let n = *p.get(at)? as usize;
        match n {
            0 => return Some((out, end.unwrap_or(at + 1))),
            1..=63 => { out.push(String::from_utf8_lossy(p.get(at + 1..at + 1 + n)?).into_owned()); at += 1 + n; if out.len() > 32 { return None } }
            0xc0.. => { end.get_or_insert(at + 2); at = word(p, at)? & 0x3fff; jumps += 1; if jumps > 16 { return None } }
            _ => return None,
        }
    }
}

/// "_airplay" of a name like Living room._airplay._tcp.local.
fn service(name: &[String]) -> Option<&str> { name.iter().find_map(|l| l.strip_prefix('_').filter(|s| !["tcp", "udp", "services", "dns-sd", "sub"].contains(s))) }

pub fn read_mdns(p: &[u8]) -> Vec<Clue> { mdns(p).unwrap_or_default() }

fn mdns(p: &[u8]) -> Option<Vec<Clue>> {
    let mut out: Vec<Clue> = vec![];
    if p.get(2)? & 0x80 == 0 { return None } // a question
    let mut at = 12;
    for _ in 0..word(p, 4)? { at = labels(p, at)?.1 + 4 }
    for _ in 0..(word(p, 6)? + word(p, 8)? + word(p, 10)?).min(200) {
        // A packet that is cut short still tells what came before.
        let Some((name, next)) = labels(p, at) else { break };
        let (Some(kind), Some(size)) = (word(p, next), word(p, next + 8)) else { break };
        let from = next + 10;
        let Some(data) = p.get(from..from + size) else { break };
        at = from + size;
        let mut add = |about, how, text: &str| out.extend(Clue::new(about, how, text));
        let host = |l: &[String]| l.first().filter(|_| l.last().is_some_and(|t| t == "local") && l.len() == 2).cloned();
        match kind as u16 {
            PTR if name.last().is_some_and(|l| l == "arpa") => if let Some(n) = labels(p, from).and_then(|(l, _)| host(&l)) { add(About::Name, "mDNS", &n) },
            PTR => if let (Some(s), Some((to, _))) = (service(&name), labels(p, from)) {
                add(About::Offers, how(s), s);
                if let Some(own) = to.first() { match s {
                    "airplay" | "companion-link" => add(About::Name, "AirPlay", own),
                    "raop" => if let Some((_, n)) = own.split_once('@') { add(About::Name, "AirPlay", n) },
                    _ => {}
                } }
            },
            SRV => if let Some(n) = labels(p, from + 6).and_then(|(l, _)| host(&l)) { add(About::Name, "mDNS", &n) },
            TXT => {
                let (s, mut i) = (service(&name).unwrap_or_default(), 0);
                while let Some(&n) = data.get(i) {
                    let Some(pair) = data.get(i + 1..i + 1 + n as usize) else { break };
                    i += 1 + n as usize;
                    let pair = String::from_utf8_lossy(pair);
                    let Some((key, value)) = pair.split_once('=') else { continue };
                    let about = match (s, key.to_ascii_lowercase().as_str()) {
                        ("googlecast", "fn") => About::Name,
                        ("googlecast" | "hap" | "hue", "md") | ("airplay" | "device-info", "model") | ("raop", "am") | ("companion-link", "rpmd") | ("ipp" | "ipps" | "uscan" | "printer" | "pdl-datastream", "ty") => About::Model,
                        ("ipp" | "ipps" | "printer" | "pdl-datastream", "usb_mfg") | ("airplay", "manufacturer") => About::Maker,
                        _ => continue,
                    };
                    add(about, how(s), value);
                }
            }
            _ => {}
        }
    }
    out.dedup();
    Some(out)
}

fn how(service: &str) -> &'static str { match service { "googlecast" => "Cast", "airplay" | "raop" | "companion-link" => "AirPlay", _ => "mDNS" } }

/// Asks a Windows computer for its name in the way that came after NetBIOS.
pub fn llmnr_question(addr: Ipv4Addr) -> Vec<u8> {
    let [a, b, c, d] = addr.octets();
    let mut p = vec![0x4e, 0x53, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    question(&mut p, &format!("{d}.{c}.{b}.{a}.in-addr.arpa"));
    // Here the class is a plain one.
    let at = p.len() - 2;
    p[at] = 0;
    p
}

/// The name in an answer about `from` itself. A device could tell anything about others.
pub fn read_llmnr(p: &[u8], from: Ipv4Addr) -> Option<Clue> {
    let [a, b, c, d] = from.octets().map(|o| o.to_string());
    let about = [d, c, b, a, "in-addr".into(), "arpa".into()];
    if p.get(2)? & 0x80 == 0 || p[..2] != [0x4e, 0x53] { return None }
    let mut at = 12;
    for _ in 0..word(p, 4)? { at = labels(p, at)?.1 + 4 }
    for _ in 0..word(p, 6)?.min(16) {
        let (name, next) = labels(p, at)?;
        let (kind, size) = (word(p, next)?, word(p, next + 8)?);
        if kind as u16 == PTR && name.iter().map(|l| l.to_lowercase()).eq(about.iter().cloned()) { return Clue::new(About::Name, "LLMNR", &labels(p, next + 10)?.0.join(".")) }
        at = next + 10 + size;
    }
    None
}

/// Asks for all names a Windows computer goes by.
pub fn netbios_question() -> Vec<u8> {
    let mut p = vec![0x53, 0x4e, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 32];
    p.extend(b"CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
    p.extend([0, 0, 0x21, 0, 1]);
    p
}

pub fn read_netbios(p: &[u8]) -> Vec<Clue> {
    let read = || {
        let at = labels(p, 12)?.1;
        if p.get(2)? & 0x80 == 0 || word(p, at)? != 0x21 { return None }
        let (count, list) = (*p.get(at + 10)? as usize, at + 11);
        let mut out = vec![];
        for i in 0..count {
            let Some(e) = p.get(list + i * 18..list + i * 18 + 18) else { break };
            let (text, group) = (String::from_utf8_lossy(&e[..15]).into_owned(), e[16] & 0x80 != 0);
            match (e[15], group) {
                (0, false) if !out.iter().any(|c: &Clue| c.about == About::Name) => out.extend(Clue::new(About::Name, "NetBIOS", &text)),
                (0, true) => out.extend(Clue::new(About::Group, "NetBIOS", &text)),
                (0x20, false) => out.extend(Clue::new(About::Offers, "NetBIOS", "smb")),
                _ => {}
            }
        }
        // Samba, the file sharing of Linux and network storage, has no hardware address to give.
        if p.get(list + count * 18..list + count * 18 + 6)? == [0; 6] { out.extend(Clue::new(About::System, "NetBIOS", "Linux with Samba")) }
        Some(out)
    };
    read().unwrap_or_default()
}

/// Asks what UPnP devices there are; `to` is a device or the address for everyone.
pub fn upnp_question(to: Ipv4Addr) -> Vec<u8> {
    let wait = if to.is_multicast() { "MX: 1\r\n" } else { "" };
    format!("M-SEARCH * HTTP/1.1\r\nHOST: {to}:1900\r\nMAN: \"ssdp:discover\"\r\n{wait}ST: upnp:rootdevice\r\n\r\n").into_bytes()
}

fn header<'a>(text: &'a str, name: &str) -> Option<&'a str> { text.lines().find_map(|l| { let (k, v) = l.split_once(':')?; k.trim().eq_ignore_ascii_case(name).then(|| v.trim()) }) }

/// What an answer says, and where the description is. That is only read from the device that answered.
pub fn read_upnp(p: &[u8], from: Ipv4Addr) -> (Vec<Clue>, Option<(u16, String)>) {
    let text = String::from_utf8_lossy(p);
    if !text.starts_with("HTTP/") { return (vec![], None) }
    // "Linux/4.9, UPnP/1.0, Maker/1.2"
    let system = header(&text, "server").and_then(|s| { let first = s.split([',', ' ']).next()?; let (n, v) = first.split_once('/')?; (n.eq_ignore_ascii_case("linux") || n.to_lowercase().starts_with("windows")).then(|| format!("{n} {}", v.split('-').next().unwrap_or_default())) });
    let place = header(&text, "location").and_then(|l| {
        let (host, path) = l.strip_prefix("http://")?.split_once('/')?;
        let (host, port) = host.split_once(':').unwrap_or((host, "80"));
        let fine = path.len() < 300 && path.bytes().all(|b| b.is_ascii_graphic());
        (host.parse() == Ok(from) && fine).then_some((port.parse().ok()?, format!("/{path}")))
    });
    // Windows says "Microsoft-Windows/10.0", which does not tell 10 from 11.
    (system.and_then(|s| Clue::new(About::System, "UPnP", &s)).into_iter().collect(), place)
}

fn plain(text: &str) -> String { text.replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"").replace("&#39;", "'").replace("&apos;", "'").replace("&nbsp;", " ").replace("&amp;", "&") }

/// The text of the first `<tag>`, whatever its attributes.
fn tag<'a>(text: &'a str, name: &str) -> Option<&'a str> {
    // Only ASCII changes, so places are the same in both.
    let low = text.to_ascii_lowercase();
    let mut from = 0;
    loop {
        let at = from + low[from..].find(&format!("<{name}"))? + 1 + name.len();
        match low[at..].chars().next()? {
            '>' | ' ' | '\n' | '\r' | '\t' => { let start = at + low[at..].find('>')? + 1; let end = start + low[start..].find("</")?; return Some(text[start..end].trim()) }
            _ => from = at,
        }
    }
}

pub fn read_description(xml: &str) -> Vec<Clue> {
    let mut out: Vec<Clue> = [("friendlyname", About::Name), ("manufacturer", About::Maker)].into_iter().filter_map(|(t, a)| Clue::new(a, "UPnP", &plain(tag(xml, t)?))).collect();
    let (name, number) = (tag(xml, "modelname").map(plain).unwrap_or_default(), tag(xml, "modelnumber").map(plain).unwrap_or_default());
    let whole = if number.len() > 24 || name.contains(&number) || !name.is_empty() && number.bytes().all(|b| b.is_ascii_digit() || b == b'.') { name } else if number.contains(&name) { number } else { format!("{name} {number}") };
    out.extend(Clue::new(About::Model, "UPnP", &whole));
    // urn:schemas-upnp-org:device:MediaRenderer:1
    for part in xml.split("<deviceType>").skip(1).take(8) { if let Some(t) = part.split('<').next().and_then(|t| t.split(':').nth(3)) { out.extend(Clue::new(About::Offers, "UPnP", t)) } }
    out
}

pub fn read_title(html: &str) -> Option<Clue> { Clue::new(About::Title, "Web page", &plain(tag(html, "title")?)) }

/// Head and body of a web answer.
pub fn read_web(bytes: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(bytes);
    let (head, body) = text.split_once("\r\n\r\n")?;
    if !head.starts_with("HTTP/") { return None }
    if !header(head, "transfer-encoding").is_some_and(|t| t.eq_ignore_ascii_case("chunked")) { return Some(body.into()) }
    let (mut out, mut rest) = (String::new(), body);
    while let Some((size, after)) = rest.split_once("\r\n") {
        let Ok(n) = usize::from_str_radix(size.split(';').next().unwrap_or_default().trim(), 16) else { break };
        // The size counts bytes; unreadable ones were replaced above, so a cut can be off, which only spoils the text.
        if n == 0 { break }
        let Some(part) = after.get(..n) else { out.push_str(after); break };
        out.push_str(part);
        rest = after.get(n + 2..).unwrap_or_default();
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn said(list: &[Clue]) -> Vec<(About, &str, &str)> { list.iter().map(|c| (c.about, c.from, c.text.as_str())).collect() }
    fn name(p: &mut Vec<u8>, n: &[&str]) { for l in n { p.push(l.len() as u8); p.extend(l.as_bytes()) } p.push(0) }
    fn record(p: &mut Vec<u8>, n: &[&str], kind: u16, data: &[u8]) { name(p, n); p.extend(kind.to_be_bytes()); p.extend([0, 1, 0, 0, 0, 9]); p.extend((data.len() as u16).to_be_bytes()); p.extend(data) }

    fn cast() -> Vec<u8> {
        let mut p = vec![0, 0, 0x84, 0, 0, 0, 0, 4, 0, 0, 0, 0];
        let own = ["Chromecast-b194", "_googlecast", "_tcp", "local"];
        let mut to = vec![]; name(&mut to, &own);
        record(&mut p, &own[1..], PTR, &to);
        record(&mut p, &own, TXT, b"\x0cfn=Family \xc3\xa9\x0dmd=Chromecast\x05x");
        let mut srv = vec![0, 0, 0, 0, 0x1f, 0x49]; name(&mut srv, &["b194-host", "local"]);
        record(&mut p, &own, SRV, &srv);
        record(&mut p, &["5", "0", "0", "10", "in-addr", "arpa"], PTR, b"\x02tv\x05local\0");
        p
    }

    #[test] fn reads_what_devices_announce() {
        let p = cast();
        assert_eq!(said(&read_mdns(&p)), [(About::Offers, "Cast", "googlecast"), (About::Name, "Cast", "Family é"), (About::Model, "Cast", "Chromecast"), (About::Name, "mDNS", "b194-host"), (About::Name, "mDNS", "tv")]);
        for q in mdns_questions(Some([10, 0, 0, 5].into())) { assert!(q.len() < 512 && read_mdns(&q).is_empty()) }
    }

    /// Every cut and every changed byte must be survived.
    #[test] fn damaged_answers_do_no_harm() {
        let mut p = cast();
        for i in 0..p.len() { read_mdns(&p[..i]); read_netbios(&p[..i]); let old = p[i]; for b in [0, 0xff, 0xc0, 63] { p[i] = b; read_mdns(&p); read_netbios(&p); } p[i] = old }
        // A name that points at itself.
        assert!(read_mdns(&[0, 0, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0xc0, 12, 0, 12, 0, 1]).is_empty());
        for t in ["", "<", "<title", "<title>", "<TITLE a='é'>x", "<titleé>", "HTTP/1.1 200\r\n\r\n"] { let _ = (read_title(t), read_description(t), read_web(t.as_bytes())); }
    }

    #[test] fn reads_the_name_of_a_newer_windows() {
        let me = Ipv4Addr::new(10, 0, 0, 5);
        let mut p = llmnr_question(me);
        assert!(read_llmnr(&p, me).is_none(), "a question is no answer");
        (p[2], p[7]) = (0x80, 1);
        record(&mut p, &["5", "0", "0", "10", "in-addr", "arpa"], PTR, b"\x06DESK-1\0");
        assert_eq!(read_llmnr(&p, me).unwrap().text, "DESK-1");
        assert!(read_llmnr(&p, [10, 0, 0, 6].into()).is_none(), "about another device");
        for i in 0..p.len() { read_llmnr(&p[..i], me); let old = p[i]; for b in [0, 0xff, 0xc0] { p[i] = b; read_llmnr(&p, me); } p[i] = old }
    }

    #[test] fn reads_windows_names() {
        let mut p = netbios_question();
        p[2] = 0x84;
        p.extend([0; 6]); // time to live and size
        let at = 12 + 34 + 4;
        p.truncate(at); p.extend([0, 0, 0, 0, 0, 101, 3]);
        for (n, suffix, flags) in [("FRONTDESK", 0u8, 4u8), ("OFFICE", 0, 0x84), ("FRONTDESK", 0x20, 4)] { p.extend(format!("{n:<15}").as_bytes()); p.extend([suffix, flags, 0]) }
        let mut samba = p.clone();
        p.extend([2, 0, 0, 0, 0, 1]); samba.extend([0; 6]);
        assert_eq!(said(&read_netbios(&p)), [(About::Name, "NetBIOS", "FRONTDESK"), (About::Group, "NetBIOS", "OFFICE"), (About::Offers, "NetBIOS", "smb")]);
        assert_eq!(read_netbios(&samba).last().unwrap().text, "Linux with Samba");
    }

    #[test] fn a_description_is_only_read_from_the_device_itself() {
        let answer = |place: &str| format!("HTTP/1.1 200 OK\r\nServer: Linux/4.9.1-x UPnP/1.0\r\nLOCATION: {place}\r\n\r\n").into_bytes();
        let me = [10, 0, 0, 5].into();
        let (clues, place) = read_upnp(&answer("http://10.0.0.5:49152/d.xml"), me);
        assert_eq!((said(&clues), place), (vec![(About::System, "UPnP", "Linux 4.9.1")], Some((49152, "/d.xml".into()))));
        for other in ["http://10.0.0.6/d.xml", "http://example.com/d.xml", "https://10.0.0.5/d", "file:///c:/x", "http://10.0.0.5:80@10.0.0.6/d", "http://10.0.0.5/a b"] { assert_eq!(read_upnp(&answer(other), me).1, None, "{other}") }
        let d = read_description("<root><device><deviceType>urn:schemas-upnp-org:device:MediaRenderer:1</deviceType><friendlyName>TV &amp; co</friendlyName><manufacturer>LG</manufacturer><modelName>OLED</modelName><modelNumber>C1</modelNumber></device></root>");
        assert_eq!(said(&d), [(About::Name, "UPnP", "TV & co"), (About::Maker, "UPnP", "LG"), (About::Model, "UPnP", "OLED C1"), (About::Offers, "UPnP", "MediaRenderer")]);
    }

    #[test] fn reads_titles() {
        let page = read_web(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n9\r\n<TITLE>AB\r\n9\r\nC</title>\r\n0\r\n\r\n").unwrap();
        assert_eq!(read_title(&page).unwrap().text, "ABC");
        assert!(read_web(b"SSH-2.0\r\n\r\n").is_none());
    }
}
