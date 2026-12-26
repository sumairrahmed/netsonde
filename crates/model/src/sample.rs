//! A made-up office network for `netsonde --sample`, to check the design and large lists without scanning anyone.
use crate::{Network, checks::Asked, now};
use netsonde_core::{Cabling, Every, Jack, Profile, Rules, Schedule, Switch, Target, Coverage, Expected, Host, Kind, Port, Scan};
use std::{collections::HashSet, net::{IpAddr, Ipv4Addr}};

const W: &str = "Windows 11";
const S: &str = "Windows Server 2022";
const D: &str = "Debian 12";
type Def = (u8, &'static str, Kind, &'static str, &'static str, &'static [u16], i32);

/// The last field is the change: a port that opened, minus a port that closed, or 1 for a new device.
#[rustfmt::skip]
const HOSTS: [Def; 22] = [
    (1, "gw-01", Kind::Router, "RouterOS 7", "MikroTik", &[22, 53, 80, 443], 0),
    (2, "sw-core", Kind::Switch, "Cisco IOS", "Cisco", &[22, 443], 0),
    (3, "sw-floor2", Kind::Switch, "Cisco IOS", "Cisco", &[22, 443], 0),
    (4, "ap-lobby", Kind::AccessPoint, "Linux", "Ubiquiti", &[22, 443], 0),
    (5, "ap-floor2", Kind::AccessPoint, "Linux", "Ubiquiti", &[22, 443], 0),
    (10, "dc-01", Kind::Server, S, "Dell", &[53, 135, 445, 3389], 0),
    (11, "dc-02", Kind::Server, S, "Dell", &[53, 135, 445, 3389], 0),
    (12, "files-01", Kind::Server, S, "Dell", &[135, 445, 3389], 0),
    (20, "web-01", Kind::Server, D, "VMware", &[22, 80, 443], 0),
    (21, "web-02", Kind::Server, D, "VMware", &[22, 80, 443, 8080], 8080),
    (22, "db-01", Kind::Database, D, "VMware", &[22, 3306], 3306),
    (30, "printer-01", Kind::Printer, "HP firmware", "HP", &[80, 443, 9100], 0),
    (31, "printer-02", Kind::Printer, "HP firmware", "HP", &[80, 9100], -443),
    (32, "printer-03", Kind::Printer, "HP firmware", "HP", &[80, 443, 9100], 0),
    (101, "ws-101", Kind::Pc, W, "Lenovo", &[135, 445], 0),
    (102, "ws-102", Kind::Pc, W, "Lenovo", &[135, 445], 0),
    (103, "ws-103", Kind::Laptop, W, "Lenovo", &[135, 445], 0),
    (104, "ws-104", Kind::Laptop, W, "Lenovo", &[135, 445, 3389], 3389),
    (105, "ws-105", Kind::Pc, W, "Lenovo", &[135, 445], 0),
    (106, "ws-106", Kind::Laptop, W, "Lenovo", &[135, 445], 0),
    (107, "ws-107", Kind::Pc, W, "Lenovo", &[135, 445], 0),
    (148, "", Kind::Unknown, "Linux, best guess", "", &[22, 80, 8080], 1),
];

fn port(n: u16, os: &str) -> Port {
    let service = match n { 22 => "ssh", 53 => "dns", 80 => "http", 135 => "msrpc", 443 => "https", 445 => "smb", 3306 => "mysql", 3389 => "rdp", 8080 => "http-alt", _ => "print" };
    let (product, version) = match (n, os) {
        (22, D) => ("OpenSSH", "9.2p1"), (80 | 443, D) => ("nginx", "1.22.1"), (3306, _) => ("MySQL", "8.0"),
        (135, _) => ("Microsoft RPC", ""), (445, _) => ("Windows file sharing", ""), (3389, _) => ("Remote Desktop", ""), _ => ("", ""),
    };
    Port { number: n, protocol: "tcp".into(), state: "open".into(), service: service.into(), product: product.into(), version: version.into(), ..Default::default() }
}

/// Two scans, 13 days apart, whose real comparison gives the changes in the design.
pub fn scans(count: usize) -> [Scan; 2] {
    let (mut before, mut after) = (vec![], vec![]);
    for i in 0..count {
        let (n, name, kind, os, vendor, ports, change) = HOSTS[i % HOSTS.len()];
        let copy = i / HOSTS.len();
        // Copies are ordinary devices; only the first 22 carry the changes and the single router.
        let (change, kind) = if copy > 0 { (0, if kind == Kind::Router { Kind::Server } else { kind }) } else { (change, kind) };
        let mut h = Host::new(IpAddr::V4(if copy == 0 { Ipv4Addr::new(192, 168, 10, n) } else { Ipv4Addr::new(10, (copy >> 8) as u8, copy as u8, n) }));
        h.name = (!name.is_empty()).then(|| if copy == 0 { name.into() } else { format!("{name}-{copy}") });
        h.hostname = h.name.clone();
        h.mac = Some(format!("02:00:5E:{:02X}:{:02X}:{n:02X}", copy >> 8, copy as u8));
        (h.vendor, h.os, h.kind) = ((!vendor.is_empty()).then(|| vendor.into()), Some(os.into()), kind);
        h.ports = ports.iter().map(|&p| port(p, os)).collect();
        if change != 1 {
            let mut old = h.clone();
            if change > 1 { old.ports.retain(|p| p.number as i32 != change) }
            if change < 0 { old.ports.push(port(-change as u16, os)) }
            before.push(old);
        }
        after.push(h);
    }
    let scan = |started, hosts| Scan { started, finished: Some(started + 41), args: "nmap -sT -sV -T4 192.168.10.0/24".into(), nmap_version: String::new(), coverage: Coverage::all(), udp: Default::default(), hosts, complete: true, scripts: vec![], checked: None };
    let t = now();
    [scan(t - 13 * 86400, before), scan(t - 600, after)]
}

/// Ports that opened and closed again over the weeks before, by device and port.
const PASSING: [(&str, u16); 7] = [("web-01", 8080), ("files-01", 22), ("printer-01", 22), ("dc-02", 80), ("ws-105", 3389), ("db-01", 80), ("sw-core", 80)];
/// Which of them changed in each of those scans.
const WHEN: [&[usize]; 11] = [&[0, 1], &[], &[0, 2, 3], &[1], &[], &[2, 3, 4, 5], &[], &[4], &[5, 6], &[], &[6]];

/// Thirteen scans, oldest first, ending with the two of `scans`.
pub fn history(count: usize) -> Vec<Scan> {
    let [before, after] = scans(count);
    let mut open: HashSet<usize> = HashSet::new();
    let mut out: Vec<Scan> = std::iter::once(&[][..]).chain(WHEN).enumerate().map(|(i, toggled)| {
        for &p in toggled { if !open.remove(&p) { open.insert(p); } }
        let mut s = before.clone();
        s.started -= 6 * 86400 * (WHEN.len() - i) as i64;
        s.finished = Some(s.started + 38 + (i * 7 % 11) as i64);
        for &p in &open {
            let (name, number) = PASSING[p];
            if let Some(h) = s.hosts.iter_mut().find(|h| h.name.as_deref() == Some(name)) { h.ports.push(port(number, "")); h.ports.sort_by_key(|p| p.number) }
        }
        s
    }).collect();
    out.push(after);
    out
}

/// The history with everything but the latest scan reviewed, as it would be in an office that looks after it.
pub fn marks(scans: &[Scan]) -> Vec<(i64, Expected)> {
    let devices = |s: &Scan| s.hosts.iter().map(|h| h.addr).collect();
    scans.iter().enumerate().map(|(i, s)| (i as i64 + 1, if i + 1 < scans.len() { Expected { devices: devices(s), ..Default::default() } } else { Expected::default() })).collect()
}

/// How that office is cabled: a switch for the servers and one for the second floor, each with an access point.
pub fn cabling() -> Cabling {
    let mac = |name: &str| HOSTS.iter().find(|h| h.1 == name).map(|h| format!("02:00:5E:00:00:{:02X}", h.0)).unwrap_or_default();
    let core: [(&str, &[&str]); 6] = [("Gi1/0/1", &["gw-01"]), ("Gi1/0/2", &["dc-01"]), ("Gi1/0/3", &["dc-02"]), ("Gi1/0/4", &["files-01"]), ("Gi1/0/8", &["web-01", "web-02", "db-01"]), ("Gi1/0/12", &["ap-lobby", ""])];
    let floor: [(&str, &[&str]); 8] = [("Gi1/0/1", &["printer-01"]), ("Gi1/0/2", &["printer-02"]), ("Gi1/0/3", &["printer-03"]), ("Gi1/0/5", &["ws-101"]), ("Gi1/0/6", &["ws-102"]), ("Gi1/0/7", &["ws-105"]), ("Gi1/0/9", &["ws-107"]), ("Gi1/0/16", &["ap-floor2", "ws-103", "ws-104", "ws-106"])];
    let jacks = |own: &[(&str, &[&str])], others: &[(&str, &[&str])], other: &str| {
        let jack = |name: &str, macs: Vec<String>| Jack { name: name.into(), macs, ..Default::default() };
        let mut all: Vec<Jack> = own.iter().map(|(p, names)| jack(p, names.iter().map(|n| mac(n)).collect())).collect();
        all.push(Jack { neighbor: other.into(), neighbor_mac: mac(other), neighbor_port: "Gi1/0/24".into(), ..jack("Gi1/0/24", others.iter().flat_map(|o| o.1).chain([&other]).map(|n| mac(n)).collect()) });
        all
    };
    let switch = |n: u8, name: &str, jacks| Switch { addr: Ipv4Addr::new(192, 168, 10, n), name: name.into(), about: "Cisco IOS".into(), own: vec![mac(name)], jacks };
    Cabling { at: now() - 300, switches: vec![switch(2, "sw-core", jacks(&core, &floor, "sw-floor2")), switch(3, "sw-floor2", jacks(&floor, &core, "sw-core"))] }
}

/// Scans planned there, with a name for each network.
pub fn plans() -> Vec<(Schedule, &'static str)> {
    let plan = |uid: &str, net: &str, kind: Profile, every, at, ago: i64, result: &str| Schedule { uid: uid.into(), target: Target::parse(net).unwrap_or_else(|_| Target::this_pc()), name: kind.label().into(), options: kind.options(), every, at, paused: false, last: Some(now() - ago), result: result.into() };
    vec![(plan("0000000000000001", "192.168.10.0/24", Profile::Services, Every::Day, 120, 9 * 3600, "1 new device, 3 ports opened"), "Office"), (plan("0000000000000002", "192.168.20.0/24", Profile::Quick, Every::Hours(1), 0, 1500, "No change"), "Warehouse"), (plan("0000000000000003", "192.168.30.0/24", Profile::AllPorts, Every::Week(6), 180, 6 * 86400, "No change"), "Shop")]
}

/// Made-up answers in the words nmap would use, so that they are read as real ones are.
pub fn script_runs(net: &Network) -> Vec<Asked> {
    let t = now();
    let day = |days: i64| crate::local(t + days * 86400).map(|d| d.format("%Y-%m-%dT00:00:00").to_string()).unwrap_or_default();
    let cert = |name: &str, by: &str, left: i64| format!("Subject: commonName={name}\nIssuer: {by}\nPublic Key type: rsa\nPublic Key bits: 2048\nSignature Algorithm: sha256WithRSAEncryption\nNot valid before: {}\nNot valid after:  {}", day(-300), day(left));
    let make = |scripts: &[&str], args: &str, only: &[u16], say: &dyn Fn(&str, u16, &Host) -> Vec<(&'static str, String)>| {
        let mut hosts: Vec<Host> = net.rows.iter().map(|r| r.host.clone()).filter(|h| h.ports.iter().any(|p| only.contains(&p.number))).collect();
        for h in &mut hosts {
            let (whole, name) = (h.clone(), h.display_name());
            for p in h.ports.iter_mut().filter(|p| only.contains(&p.number)) { p.scripts = say(&name, p.number, &whole).into_iter().map(|(a, b)| (a.to_string(), b)).collect() }
        }
        Asked { at: t - 480, scripts: scripts.iter().map(|s| s.to_string()).collect(), args: args.into(), hosts: hosts.iter().map(|h| h.addr).collect(), scan: Scan { started: t - 480, finished: Some(t - 440), args: String::new(), nmap_version: String::new(), coverage: Coverage::default(), udp: Default::default(), hosts, complete: true, scripts: vec![], checked: None } }
    };
    vec![
        make(&["ssl-cert"], "", &[443], &|n, _, _| vec![("ssl-cert", match n { "web-01" => cert(n, "commonName=R11/organizationName=Let's Encrypt/countryName=US", 20), "printer-01" => cert(n, &format!("commonName={n}"), -190), "web-02" => cert(n, "commonName=R11/organizationName=Let's Encrypt/countryName=US", 71), _ => cert(n, &format!("commonName={n}"), 1900) })]),
        make(&["ssl-enum-ciphers"], "", &[443], &|_, _, h| vec![("ssl-enum-ciphers", if h.kind == Kind::Printer { "TLSv1.0:\n    ciphers:\n      TLS_RSA_WITH_3DES_EDE_CBC_SHA (rsa 2048) - C\n  TLSv1.2:" } else { "TLSv1.2:\n    ciphers:\n      TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 (ecdh_x25519) - A" }.into())]),
        make(&["smb-protocols", "smb2-security-mode"], "", &[445], &|n, _, _| vec![("smb-protocols", if n == "files-01" { "dialects:\n    NT LM 0.12 (SMBv1) [dangerous, but default]\n    3.11" } else { "dialects:\n    2.02\n    3.11" }.into()), ("smb2-security-mode", "3.11:\n    Message signing enabled and required".into())]),
        make(&["smb-protocols", "smb-vuln-ms17-010"], "vulns.showall=1", &[445], &|n, _, _| vec![("smb-protocols", if n == "files-01" { "dialects:\n    NT LM 0.12 (SMBv1) [dangerous, but default]\n    3.11" } else { "dialects:\n    2.02\n    3.11" }.into()), ("smb-vuln-ms17-010", "NOT VULNERABLE:\n    State: NOT VULNERABLE".into())]),
        make(&["http-title", "http-security-headers"], "", &[80, 443, 8080], &|n, p, h| {
            let title = match (n, h.kind) { ("web-01", _) => "Intranet", ("web-02", _) => "Welcome to nginx!", (_, Kind::Router) => "RouterOS", (_, Kind::Printer) => "Printer status", (_, Kind::Unknown) => "Camera setup", _ => "Sign in" };
            let mut out = vec![("http-title", title.to_string())];
            if p != 8080 { out.push(("http-security-headers", if n == "web-01" { "X_Frame_Options:\n    Header: X-Frame-Options: DENY\n  X_Content_Type_Options:\n    Header: X-Content-Type-Options: nosniff\n  Content_Security_Policy:\n    Header: Content-Security-Policy: default-src 'self'" } else { "X_Frame_Options:\n    Header: X-Frame-Options: SAMEORIGIN" }.into())) }
            out
        }),
    ]
}

pub fn network(count: usize) -> Network { with_rules(count, &Rules::default()) }
pub fn with_rules(count: usize, rules: &Rules) -> Network { Network::from_scans(&history(count), &Expected::default(), rules) }

#[cfg(test)]
mod tests {
    use super::*;

    #[test] fn every_sample_device_has_its_place() {
        let net = network(22);
        let (root, list, notes) = crate::cabled(&net, &cabling());
        assert_eq!((list.iter().map(|b| format!("{} {}", b.name, b.count())).collect::<Vec<_>>(), root), (vec!["sw-core 9".to_string(), "sw-floor2 12".into()], Some(0)));
        let of = |name: &str| net.rows.iter().position(|r| r.host.name.as_deref() == Some(name)).map(|i| notes[&i].as_str()).unwrap();
        assert_eq!([of("dc-01"), of("web-01"), of("ws-104"), of("sw-floor2")], ["Gi1/0/2", "Gi1/0/8, shared", "Gi1/0/16, shared", "To sw-core"]);
    }
}
