use netsonde_core::*;
use std::path::Path;

const TWO: &str = r#"<?xml version="1.0"?><!DOCTYPE nmaprun><nmaprun scanner="nmap" args="nmap -sT x" start="100" version="7.80">
<scaninfo type="connect" protocol="tcp" numservices="4" services="22,80,440-445"/>
<host><status state="up"/><address addr="10.0.0.1" addrtype="ipv4"/><address addr="02:00:5E:00:00:01" addrtype="mac" vendor="A &amp; B"/>
<hostnames><hostname name="gw" type="PTR"/></hostnames><ports><port protocol="tcp" portid="80"><state state="open"/><service name="http" product="nginx" version="1.2"/></port>
<port protocol="tcp" portid="22"><state state="closed"/></port></ports></host>
<host><status state="up"/><address addr="10.0.0.2" addrtype="ipv4"/><ports><port protocol="tcp" portid="445"><state state="open"/><service name="smb" ostype="Windows"/></port></ports></host>
<host><status state="down"/><address addr="10.0.0.3" addrtype="ipv4"/></host>
<runstats><finished time="130" exit="success"/></runstats></nmaprun>"#;

fn plan(t: &str, o: Options) -> Plan { Plan { target: Target::parse(t).unwrap(), exclude: None, options: o } }
fn diff(before: &Scan, now: &Scan) -> Comparison { Timeline::new(&[before.clone(), now.clone()]).compare(1) }
fn changed(c: &Comparison) -> usize { c.devices.values().filter(|d| !d.changes.is_empty()).count() }

fn scan(ports: &str, coverage: &str) -> Scan {
    let ports: String = ports.split(',').filter(|p| !p.is_empty())
        .map(|p| format!(r#"<port protocol="tcp" portid="{p}"><state state="open"/></port>"#)).collect();
    parse_xml(format!(r#"<nmaprun start="1"><scaninfo protocol="tcp" services="{coverage}"/><host><address addr="10.0.0.1" addrtype="ipv4"/><ports>{ports}</ports></host><runstats><finished time="2" exit="success"/></runstats></nmaprun>"#).as_bytes()).unwrap()
}

#[test] fn reads_a_full_file() {
    let s = parse_xml(TWO.as_bytes()).unwrap();
    assert!(s.complete);
    assert_eq!((s.started, s.finished, s.hosts.len()), (100, Some(130), 2));
    let h = &s.hosts[0];
    assert_eq!((h.name.as_deref(), h.vendor.as_deref()), (Some("gw"), Some("A & B")));
    assert_eq!(h.open_ports().map(|p| p.number).collect::<Vec<_>>(), [80]);
    assert_eq!(h.ports[1].detail(), "nginx 1.2");
    assert_eq!(s.hosts[1].os.as_deref(), Some("Windows"));
    assert!(s.coverage.contains(443) && !s.coverage.contains(81));
}

#[test] fn every_cut_is_safe_and_keeps_finished_hosts() {
    let first_end = TWO.find("</host>").unwrap() + 7;
    for i in 0..TWO.len() {
        if let Ok(s) = parse_xml(&TWO.as_bytes()[..i]) {
            assert!(!s.complete, "cut at {i}");
            if i >= first_end { assert!(!s.hosts.is_empty(), "cut at {i}"); }
        }
    }
}

#[test] fn rejects_other_files_and_cleans_text() {
    assert_eq!(parse_xml(b"").unwrap_err(), ParseError::NotNmap);
    assert_eq!(parse_xml(b"<html><host/></html>").unwrap_err(), ParseError::NotNmap);
    assert_eq!(parse_xml(&[0xff, 0xfe, 0, 1]).unwrap_err(), ParseError::NotNmap);
    let long = "A".repeat(5000);
    let s = parse_xml(format!("<nmaprun><host><address addr='10.0.0.1'/><ports><port portid='1'><state state='open'/><service name='x' product='a&#27;[31mb{long}'/></port></ports></host></nmaprun>").as_bytes()).unwrap();
    let p = &s.hosts[0].ports[0].product;
    assert!(p.starts_with("a[31mb") && p.len() == 512);
}

#[test] fn finds_changes_only_where_both_scans_looked() {
    let d = diff(&scan("22,80", "1-1000"), &scan("22,443", "1-1000"));
    assert_eq!(d.devices.values().next().unwrap().changes, [Change::Closed(PortId::tcp(80)), Change::Opened(PortId::tcp(443))]);
    // 8080 was not looked at before; 80 is not looked at now.
    assert_eq!(diff(&scan("80", "1-1000"), &scan("8080", "8000-9000")).count(), 0);
    assert_eq!(diff(&scan("22", "1-1000"), &scan("22", "1-65535")).count(), 0);
}

#[test] fn new_and_gone_devices() {
    let two = parse_xml(TWO.as_bytes()).unwrap();
    let mut one = two.clone();
    let gone = one.hosts.pop().unwrap();
    assert_eq!(diff(&one, &two).devices[&gone.addr].changes, [Change::NewDevice]);
    // Missing once or twice says little. Three times in a row is reported, once.
    let gone_at = |s: &[Scan]| (0..s.len()).map(|i| Timeline::new(s).compare(i).gone.len()).collect::<Vec<_>>();
    let mut runs = vec![two.clone(), one.clone(), one.clone(), one.clone(), one.clone()];
    assert_eq!(gone_at(&runs), [0, 0, 0, 1, 0]);
    assert_eq!(Timeline::new(&runs).compare(3).gone, [gone.clone()]);
    runs[2] = two.clone();
    assert_eq!(gone_at(&runs), [0; 5]);
    one.complete = false;
    assert_eq!(gone_at(&[two.clone(), one.clone(), one.clone(), one]), [0; 4], "a cancelled scan must not report devices as gone");
}

#[test] fn search() {
    let s = parse_xml(TWO.as_bytes()).unwrap();
    let hits = |q: &str| s.hosts.iter().filter(|h| h.matches(q)).count();
    assert_eq!([hits(""), hits("GW"), hits("10.0.0"), hits("port:445"), hits("port:44"), hits("port:22"), hits("port:445 windows"), hits("port:445 gw"), hits("port:x")],
               [2, 1, 2, 1, 0, 0, 1, 0, 0]);
}

#[test] fn command_is_local_and_hides_plumbing() {
    for p in Profile::ALL {
        let args = scan_args(&plan("127.0.0.1", p.options()), None, Path::new("C:/a b/x.xml"));
        assert_eq!(args.last().unwrap(), "127.0.0.1");
        assert!(args.contains(&"C:/a b/x.xml".into()));
        assert!(!display_command(&plan("127.0.0.1", p.options()), false, false).contains("-oX"));
    }
}

#[test] fn targets_are_checked_and_tidied() {
    let ok = |t: &str| { let t = Target::parse(t).unwrap(); (t.to_string(), t.count()) };
    assert_eq!(ok("192.168.1.77/24"), ("192.168.1.0/24".into(), 256));
    assert_eq!(ok("10.0.0.5-20, 10.0.0.9 10.0.0.9"), ("10.0.0.5-20 10.0.0.9".into(), 16));
    assert_eq!(ok("LOCALHOST"), ("127.0.0.1".into(), 1));
    assert_eq!(ok("10.1.0.0/16").1, MAX_ADDRESSES);
    for bad in ["", " , ", "-iL", "--script=x", "10.0.0.1;calc", "10.0.0.1/33", "10.0.0.1/", "10.0.0.1/+8", "10.0.0.20-5", "10.0.0.1-256", "example.com",
        "10.0.0.0/15", "1.0.0.0/0", "0.0.0.0", "224.0.0.1", "255.255.255.255", "010.0.0.1", "10.0.0.1 -oN x", "10.0.0.0/16 10.1.0.1"] {
        assert!(Target::parse(bad).is_err(), "{bad} was accepted");
    }
    for t in ["10.0.0.0/8", "::1"] { assert!(Target::parse(t).is_err()) }
}

#[test] fn knows_which_targets_are_public() {
    let public = |t: &str| Target::parse(t).unwrap().is_public();
    for t in ["10.9.0.0/24", "172.16.0.1", "172.31.255.255", "192.168.0.0/16", "127.0.0.1", "169.254.1.1", "100.64.0.1"] { assert!(!public(t), "{t}") }
    for t in ["8.8.8.8", "172.32.0.1", "192.169.0.1", "100.128.0.1", "192.168.1.1 1.1.1.1", "11.0.0.0/24"] { assert!(public(t), "{t}") }
}

#[test] fn network_scans_look_for_devices_first() {
    let t = plan("10.0.0.0/30,10.0.1.1", Profile::Quick.options());
    let args = scan_args(&t, None, Path::new("x.xml"));
    assert_eq!(args[args.len() - 2..], ["10.0.0.0/30", "10.0.1.1"]);
    assert!(!args.contains(&"-Pn".into()) && display_command(&t, false, false).ends_with(" 10.0.0.0/30 10.0.1.1"));
}

#[test] fn neighbors_fill_in_what_nmap_missed() {
    let n = |last, mac: &str, role| Neighbor { addr: [10, 0, 0, last].into(), mac: mac.into(), vendor: "V\tx".into(), role, clues: vec![] };
    let list = [n(1, "AA", Role::Gateway), n(2, "BB", Role::ThisPc), n(9, "CC", Role::Device)];
    let stored = read_neighbors(&write_neighbors(&list));
    assert_eq!((stored.len(), stored[0].role, stored[2].vendor.as_str()), (3, Role::Gateway, "V x"));
    assert!(read_neighbors("junk\n1.2.3\t\t\t\n").is_empty());

    let before = parse_xml(TWO.as_bytes()).unwrap();
    let mut now = before.clone();
    now.add_neighbors(&stored);
    assert_eq!(now.hosts.len(), 3);
    assert_eq!((now.hosts[0].mac.as_deref(), now.hosts[0].kind), (Some("02:00:5E:00:00:01"), Kind::Router), "nmap's own answer is kept");
    assert!(now.hosts[1].is_this_pc() && now.hosts[2].quiet);
    assert_eq!(changed(&diff(&before, &now)), 1);
    // A device that goes quiet has not closed its ports.
    let mut later = now.clone();
    later.hosts[0] = Host { quiet: true, ..Host::new(later.hosts[0].addr) };
    assert_eq!(diff(&now, &later).count(), 0);
}

#[test] fn found_devices_are_passed_in_short_form() {
    let t = plan("10.0.0.0/23", Profile::Quick.options());
    assert_eq!((t.target.addresses().count(), t.target.addresses().last()), (512, Some([10, 0, 1, 255].into())));
    let found = [[10, 0, 1, 9], [10, 0, 0, 20], [10, 0, 0, 3], [10, 0, 0, 3]].map(Into::into);
    let args = scan_args(&t, Some(&found), Path::new("x.xml"));
    assert_eq!(args[args.len() - 2..], ["10.0.0.3,20", "10.0.1.9"]);
    assert!(args.contains(&"-Pn".into()) && !args.iter().any(|a| a.to_string_lossy().starts_with("-PS")));
}

#[test] fn recorded_commands_are_tidied() {
    let raw = r#""C:\Program Files (x86)\Nmap\nmap.exe" -sT -F -T4 -Pn -v --stats-every 1s -oX "C:\a -s b\x.xml" 10.0.0.3,20 10.0.1.9"#;
    assert_eq!(tidy_command(raw).unwrap(), "nmap -sT -F -T4 -Pn 10.0.0.3,20 10.0.1.9");
    assert_eq!(tidy_command(&raw.replace("b\\x.xml\"", "b\\x.xml")).unwrap(), "nmap -sT -F -T4 -Pn 10.0.0.3,20 10.0.1.9");
    assert!(tidy_command("nmap x").as_deref() == Some("nmap x"));
}

#[test] fn unnamed_devices_say_what_is_known() {
    let h = |vendor: Option<&str>, kind| Host { vendor: vendor.map(Into::into), kind, ..Host::new([10, 0, 0, 1].into()) }.display_name();
    assert_eq!([h(None, Kind::Router), h(Some("ZTE"), Kind::Printer), h(Some("ZTE"), Kind::Unknown), h(Some("Intel Corporate"), Kind::Unknown), h(None, Kind::Unknown)],
        ["Router", "ZTE printer", "ZTE device", "Device with Intel chip", "Unknown device"]);
}

fn device(last: u8, mac: &str, open: &[u16]) -> Host {
    let ports = open.iter().map(|&number| Port { number, state: "open".into(), ..Default::default() }).collect();
    Host { mac: (!mac.is_empty()).then(|| mac.into()), ports, ..Host::new([10, 0, 0, last].into()) }
}
fn at(started: i64, coverage: &str, hosts: Vec<Host>) -> Scan {
    Scan { started, finished: None, args: String::new(), nmap_version: String::new(), coverage: Coverage::parse(coverage), udp: Default::default(), hosts, complete: true, scripts: vec![], checked: None }
}

#[test] fn a_device_that_missed_a_scan_is_not_new() {
    let (phone, pc) = (device(8, "AA", &[]), device(1, "BB", &[80]));
    let scans = [at(1, "1-100", vec![pc.clone(), phone.clone()]), at(2, "1-100", vec![pc.clone()]), at(3, "1-100", vec![pc.clone(), phone.clone()])];
    let c = Timeline::new(&scans).compare(2);
    let d = &c.devices[&phone.addr];
    assert_eq!((c.count(), d.returning, d.since), (0, true, Some(1)));
    assert!(!c.devices[&pc.addr].returning);
}

#[test] fn devices_are_followed_by_hardware_address() {
    let seen = |a: Vec<Host>, b: Vec<Host>| Timeline::new(&[at(1, "1-100", a), at(2, "1-100", b)]).compare(1);
    // A new address from the router, with a port opened meanwhile.
    let c = seen(vec![device(8, "AA", &[])], vec![device(9, "AA", &[22])]);
    assert_eq!(c.devices[&device(9, "", &[]).addr].changes, [Change::Opened(PortId::tcp(22))]);
    // Another device at a known address is new.
    assert_eq!(seen(vec![device(8, "AA", &[])], vec![device(8, "CC", &[])]).count(), 1);
    // Behind a repeater, one hardware address stands for several devices, so a new one must still be reported.
    let c = seen(vec![device(8, "RR", &[])], vec![device(8, "RR", &[]), device(9, "RR", &[])]);
    assert_eq!((c.count(), &c.devices[&device(9, "", &[]).addr].changes[..]), (1, &[Change::NewDevice][..]));
}

#[test] fn ports_are_compared_with_the_last_scan_that_looked() {
    let scans = [at(1, "1-9000", vec![device(1, "", &[80, 2179])]), at(2, "1-100", vec![device(1, "", &[80])]),
        at(3, "1-9000", vec![device(1, "", &[80, 8000])]), at(4, "1-9000", vec![device(1, "", &[80, 8000])])];
    let t = Timeline::new(&scans);
    let d = |i| t.compare(i).devices.into_values().next().unwrap();
    assert!(d(1).changes.is_empty() && d(3).changes.is_empty());
    assert_eq!((d(2).changes, d(2).since, d(2).closed[0].number), (vec![Change::Closed(PortId::tcp(2179)), Change::Opened(PortId::tcp(8000))], Some(1), 2179));
}

#[test] fn ports_are_checked_and_tidied() {
    let ok = |t: &str| match Ports::parse(t) { Ok(Ports::List(l)) => l, other => panic!("{t}: {other:?}") };
    assert_eq!([ok("443, 22 80,22"), ok("8000-8100,8050-8200,8201"), ok("1-65535")], ["22,80,443", "8000-8201", "1-65535"]);
    for bad in ["", " , ", "0", "65536", "80-22", "22-", "-22", "T:22", "http", "22;calc", "+22", "1-70000", "--script"] { assert!(Ports::parse(bad).is_err(), "{bad} was accepted") }
    assert!(Ports::parse(&(1..=2100).step_by(2).map(|n| n.to_string()).collect::<Vec<_>>().join(",")).is_err());
}

#[test] fn options_give_the_right_command_and_survive_storage() {
    let command = |o: Options| display_command(&plan("10.0.0.0/24", o), false, false).replace(" -PS22,53,80,135,139,443,445,515,3389,8080,9100", "");
    assert_eq!(Profile::ALL.map(|p| command(p.options())), ["nmap -sn -T4 10.0.0.0/24", "nmap -sT -F -T4 10.0.0.0/24", "nmap -sT -sV -T4 10.0.0.0/24", "nmap -sT -p- -sV -T4 10.0.0.0/24"]);
    let own = Options { ports: Ports::parse("22,80").unwrap(), versions: false, scripts: Scripts::Weaknesses, speed: Speed::Gentle, system: false, half_open: false, udp: false };
    assert_eq!(command(own.clone()), "nmap -sT -p 22,80 --script \"vuln and not (external or dos)\" -T2 10.0.0.0/24");
    // Looking for devices leaves no room for anything about ports.
    assert_eq!(command(Options { ports: Ports::None, versions: true, scripts: Scripts::Standard, speed: Speed::Normal, system: false, half_open: false, udp: false }), "nmap -sn -T3 10.0.0.0/24");
    for o in Profile::ALL.map(Profile::options).into_iter().chain([own]) { assert_eq!(Options::decode(&o.encode()), Some(o)) }
    for bad in ["", "100", "list:-iL;ports;none;fast", "100;ports;none;fast;x", "100;ports;evil;fast"] { assert_eq!(Options::decode(bad), None) }
}

#[test] fn addresses_can_be_left_out() {
    let mut p = plan("10.0.0.0/24", Profile::Quick.options());
    p.exclude = Target::parse("10.0.0.30-32 10.0.0.31 10.0.0.7 10.9.9.9").ok();
    assert_eq!((p.count(), p.includes([10, 0, 0, 31].into()), p.includes([10, 0, 0, 33].into())), (252, false, true));
    // Also when nmap only gets the devices already found.
    for found in [None, Some(&[[10, 0, 0, 1].into()][..])] {
        let args = scan_args(&p, found, Path::new("x.xml"));
        let i = args.iter().position(|a| a == "--exclude").unwrap();
        assert_eq!(args[i + 1], "10.0.0.30-32,10.0.0.31,10.0.0.7,10.9.9.9");
    }
    assert!(display_command(&p, true, false).ends_with("(devices found on 10.0.0.0/24)"));
    let same = plan("10.0.0.0/24", Profile::Quick.options());
    assert_eq!(Plan { exclude: Some(same.target.clone()), ..same }.count(), 0);
    let raw = r#""C:\nmap.exe" -sT -T4 --exclude 10.0.0.30-32,10.0.0.7 -v --stats-every 1s -oX x.xml 10.0.0.1,20"#;
    assert_eq!(left_out(raw).unwrap().count(), 4);
    assert!(left_out("nmap -sT 10.0.0.1").is_none());
}

#[test] fn leaving_a_device_out_is_not_a_change() {
    let (a, b) = (device(1, "", &[80]), device(2, "", &[22]));
    let full = |t| at(t, "1-100", vec![a.clone(), b.clone()]);
    let without = |t| Scan { args: "nmap -sT --exclude 10.0.0.2 -v x".into(), ..at(t, "1-100", vec![a.clone()]) };
    let counts = |s: &[Scan]| (0..s.len()).map(|i| Timeline::new(s).compare(i).count()).collect::<Vec<_>>();
    assert_eq!(counts(&[full(1), without(2), without(3), without(4), without(5), full(6)]), [0; 6]);
    let scans = [full(1), without(2), full(3)];
    assert!(!Timeline::new(&scans).compare(2).devices[&b.addr].returning);
    // Never looked at before, so it is not known to be new.
    let scans = [without(1), full(2)];
    let d = &Timeline::new(&scans).compare(1).devices[&b.addr];
    assert_eq!((d.changes.len(), d.since), (0, None));
}

#[test] fn a_scan_for_devices_says_nothing_about_ports() {
    let scans = [at(1, "1-100", vec![device(1, "", &[80])]), at(2, "", vec![device(1, "", &[]), device(2, "", &[])]), at(3, "1-100", vec![device(1, "", &[80]), device(2, "", &[22])])];
    let t = Timeline::new(&scans);
    assert_eq!((t.compare(1).count(), t.compare(2).count()), (1, 0));
}

#[test] fn reads_what_scripts_found() {
    let xml = "<nmaprun><host><address addr='10.0.0.1'/><ports><port portid='80'><state state='open'/><script id='http-title' output='&#xa;  Hello&#xa;&#xa;  there &#27;[1m'><elem key='title'>Hello</elem></script><script id='clamav-exec' output='ERROR: failed'/></port></ports><hostscript><script id='smb' output='signing off'/><script id='x' output='false'/></hostscript></host><postscript><script id='late' output='y'/></postscript></nmaprun>";
    let h = &parse_xml(xml.as_bytes()).unwrap().hosts[0];
    assert_eq!(h.ports[0].scripts, [("http-title".to_string(), "Hello\n  there [1m".to_string())]);
    assert_eq!(h.scripts, [("smb".to_string(), "signing off".to_string())]);
}

#[test]
fn tables_show_the_hostname_first() {
    let mut h = Host { name: Some("Living room TV".into()), hostname: Some("tv-1.lan".into()), model: Some("X90".into()), ..Host::new([10, 0, 0, 9].into()) };
    let shown = |h: &Host| (h.table_name(), h.table_extra());
    assert_eq!(shown(&h), ("tv-1.lan".into(), Some("X90".into())));
    h.model = None;
    assert_eq!(shown(&h), ("tv-1.lan".into(), Some("Living room TV".into())));
    h.hostname = None;
    assert_eq!(shown(&h), ("Living room TV".into(), None));
    (h.name, h.model) = (None, Some("X90".into()));
    assert_eq!(shown(&h), ("X90".into(), None));
    h.model = None;
    assert_eq!(shown(&h), ("Unknown device".into(), None));
    (h.hostname, h.given) = (Some("tv-1.lan".into()), Some("Lobby".into()));
    assert_eq!(h.table_name(), "Lobby");
    let pc = Host { this_pc: true, hostname: Some("DESK-1".into()), model: Some("Precision".into()), ..Host::new([10, 0, 0, 2].into()) };
    assert_eq!(shown(&pc), ("DESK-1".into(), Some("this PC".into())));
}

#[test]
fn udp_ports_are_ports_of_their_own() {
    let scan = |start: i64, udp: &str, ports: &str| parse_xml(format!("<nmaprun args='nmap -sT -sU' start='{start}'><scaninfo type='connect' protocol='tcp' services='53,80'/><scaninfo type='udp' protocol='udp' services='{udp}'/><host><status state='up'/><address addr='10.0.0.1' addrtype='ipv4'/><ports>{ports}</ports></host><runstats><finished time='9' exit='success'/></runstats></nmaprun>").as_bytes()).unwrap();
    let port = |proto: &str, n: u16, state: &str| format!("<port protocol='{proto}' portid='{n}'><state state='{state}'/></port>");
    let a = scan(1, "53,161", &(port("tcp", 53, "open") + &port("udp", 161, "open|filtered") + &port("udp", 53, "open")));
    assert_eq!(a.hosts[0].open_ports().map(|p| p.id().to_string()).collect::<Vec<_>>(), ["53", "53/udp"], "silence is not open");
    assert_eq!((a.hosts[0].open_tcp().count(), a.looked_at(PortId::udp(161)), a.looked_at(PortId::udp(80)), a.looked_at(PortId::tcp(80))), (1, true, false, true));
    assert!(a.hosts[0].matches("port:53/udp") && !a.hosts[0].matches("port:161/udp"));
    // Another scan, over TCP only, says nothing about UDP.
    let mut b = scan(2, "", &port("tcp", 53, "open"));
    b.udp = Coverage::default();
    let c = scan(3, "53,161", &(port("tcp", 53, "open") + &port("udp", 161, "open") + &port("udp", 53, "open|filtered")));
    let d = scan(4, "53,161", &(port("tcp", 53, "open") + &port("udp", 161, "closed")));
    let changes = |scans: &[Scan]| Timeline::new(scans).compare(scans.len() - 1).devices.into_values().next().unwrap().changes;
    assert!(changes(&[a.clone(), b.clone()]).is_empty());
    assert_eq!(changes(&[a.clone(), b, c.clone()]), [Change::Opened(PortId::udp(161))], "53 only kept silent");
    assert_eq!(changes(&[a, c, d]), [Change::Closed(PortId::udp(161))], "that one said no");
    for ch in [Change::Opened(PortId::udp(161)), Change::Closed(PortId::tcp(80))] { assert_eq!(Change::decode(&ch.encode()), Some(ch)) }
}

#[test]
fn udp_goes_into_the_command() {
    let plan = Plan { target: Target::parse("10.0.0.0/24").unwrap(), exclude: None, options: Options { udp: true, ..Profile::Quick.options() } };
    assert!(plan.options.needs_rights() && Options::decode(&plan.options.encode()).as_ref() == Some(&plan.options));
    let text = |open: &[u16]| look_args(&plan, &[[10, 0, 0, 1].into()], &Coverage::of(open), std::path::Path::new("x.xml")).iter().map(|a| a.to_string_lossy().into_owned()).collect::<Vec<_>>().join(" ");
    assert!(text(&[22, 80]).starts_with("-sT -sU -p T:22,80,U:53,67,"), "{}", text(&[22, 80]));
    assert!(text(&[]).starts_with("-sU -p U:53,67,") && !text(&[]).contains("-sn") && !text(&[]).contains("-sT"));
    assert!(display_command(&plan, true, true).contains("-p T:(open ports found),U:53,"));
}

#[test]
fn shows_the_command_of_foreign_scans_as_it_was() {
    let tidy = |a: &str| tidy_command(a);
    assert_eq!(tidy("nmap -T4 -A -v 10.0.0.0/24").as_deref(), Some("nmap -T4 -A -v 10.0.0.0/24"));
    assert_eq!(tidy(r#""C:\Program Files (x86)\Nmap\nmap.exe" -sn 10.0.0.1"#).as_deref(), Some("nmap -sn 10.0.0.1"));
    assert_eq!((tidy(""), tidy(" -sV"), tidy("something else")), (None, None, None));
}
