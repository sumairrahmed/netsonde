//! Scans that were not made with Netsonde: what they were scans of, and how they were made, as far as they tell.
use crate::{Options, Ports, Profile, Scan, ScanType, Scripts, Speed, Target};
use std::{collections::BTreeSet, net::IpAddr};

/// Options of nmap that are followed by a value, which must not be taken for a target.
const WITH_VALUE: [&str; 38] = ["-p", "-oX", "-oN", "-oG", "-oA", "-oS", "-iL", "-iR", "-e", "-S", "-D", "-g", "-b", "-sI", "--exclude", "--excludefile", "--exclude-ports", "--script", "--script-args", "--script-args-file", "--script-timeout",
    "--top-ports", "--port-ratio", "--version-intensity", "--max-retries", "--min-rate", "--max-rate", "--host-timeout", "--scan-delay", "--dns-servers", "--stats-every", "--datadir", "--ttl", "--min-parallelism", "--max-parallelism", "--source-port", "--data-length", "--max-rtt-timeout"];

fn words(args: &str) -> Vec<String> {
    let (mut out, mut word, mut quoted) = (vec![], String::new(), None);
    for ch in args.chars() {
        match (ch, quoted) {
            (q, Some(open)) if q == open => quoted = None,
            ('"' | '\'', None) => quoted = Some(ch),
            (' ', None) => if !word.is_empty() { out.push(std::mem::take(&mut word)) },
            _ => word.push(ch),
        }
    }
    if !word.is_empty() { out.push(word) }
    out
}

impl Scan {
    fn v4(&self) -> impl Iterator<Item = std::net::Ipv4Addr> { self.hosts.iter().filter_map(|h| match h.addr { IpAddr::V4(a) => Some(a), _ => None }) }

    /// What was scanned: the addresses in the command if every device found is among them, and otherwise the networks
    /// those devices are on. None if there is nothing to go by.
    pub fn target(&self) -> Option<Target> {
        let all = words(&self.args);
        let given: Vec<&str> = all.iter().enumerate().skip(1).filter(|(i, w)| !w.starts_with('-') && !WITH_VALUE.contains(&all[i - 1].as_str())).map(|(_, w)| w.as_str()).filter(|w| Target::parse(w).is_ok()).collect();
        if !given.is_empty() && let Ok(t) = Target::parse(&given.join(" ")) && self.v4().all(|a| t.contains(a)) { return Some(t) }
        let found: Vec<_> = self.v4().collect();
        if let [one] = found.as_slice() { return Target::parse(&one.to_string()).ok() }
        let nets: BTreeSet<[u8; 3]> = found.iter().map(|a| { let [a, b, c, _] = a.octets(); [a, b, c] }).collect();
        if nets.is_empty() { return None }
        Target::parse(&nets.iter().map(|[a, b, c]| format!("{a}.{b}.{c}.0/24")).collect::<Vec<_>>().join(" ")).ok()
    }

    /// How it was made, to scan the same way again.
    pub fn kind(&self) -> ScanType {
        let all = words(&self.args);
        let has = |w: &str| all.iter().any(|a| a == w);
        let a = has("-A");
        let ports = if has("-sn") || has("-sP") || has("-sL") { Ports::None } else { match self.coverage.count() { 0 => Ports::None, 100 => Ports::Common100, 1000 => Ports::Common1000, n if n >= 65_535 => Ports::All, _ => Ports::parse(&self.coverage.text()).unwrap_or(Ports::Common1000) } };
        let speed = if ["-T0", "-T1", "-T2"].iter().any(|t| has(t)) { Speed::Gentle } else if has("-T4") || has("-T5") { Speed::Fast } else { Speed::Normal };
        // Scripts someone chose by name are not one of the two sets here, and are not run again unasked.
        let options = Options { ports, versions: a || has("-sV"), scripts: if a || has("-sC") { Scripts::Standard } else { Scripts::None }, speed, system: a || has("-O"), half_open: has("-sS"), udp: has("-sU"), ..Profile::Quick.options() };
        let name = Profile::ALL.into_iter().find(|p| p.options() == options).map_or("Imported scan", |p| p.label());
        ScanType { name: name.into(), options }
    }
}

#[cfg(test)]
mod tests {
    use crate::{Options, Ports, Profile, Scripts, parse_xml};

    #[test] fn knows_what_a_foreign_scan_was_of() {
        let scan = |args: &str, hosts: &[&str]| parse_xml(format!("<nmaprun args='{args}' start='5'>{}<runstats><finished time='9'/></runstats></nmaprun>", hosts.iter().map(|h| format!("<host><status state='up'/><address addr='{h}' addrtype='ipv4'/></host>")).collect::<String>()).as_bytes()).unwrap();
        let of = |args: &str, hosts: &[&str]| scan(args, hosts).target().map(|t| t.to_string());
        let some = |t: &str| Some(t.to_string());
        assert_eq!(of("nmap -T4 -A -v 192.168.1.0/24", &["192.168.1.7"]), some("192.168.1.0/24"));
        assert_eq!(of("nmap 10.0.0.5 10.0.0.9 -oX C:/10.0.0.1 --exclude 10.0.0.7", &["10.0.0.5"]), some("10.0.0.5 10.0.0.9"), "values of options are no targets");
        assert_eq!(of("nmap -p 22 \"-oN\" \"my file\" server.example", &["10.0.0.5"]), some("10.0.0.5"));
        assert_eq!(of("nmap 192.168.1.1,7,9", &["192.168.1.7", "192.168.1.9"]), some("192.168.1.0/24"));
        assert_eq!(of("nmap 10.0.0.1", &["10.0.9.1", "10.0.8.1"]), some("10.0.8.0/24 10.0.9.0/24"), "the devices know better");
        assert_eq!(of("nmap -6 fe80::1", &[]), None);
    }

    #[test] fn knows_how_a_foreign_scan_was_made() {
        let scan = |args: &str, n: u16| parse_xml(format!("<nmaprun args='{args}'><scaninfo protocol='tcp' services='1-{n}'/></nmaprun>").as_bytes()).unwrap().kind();
        assert_eq!(scan("nmap -T4 -F 10.0.0.0/24", 100).name, "Quick sweep");
        let all = scan("nmap -T4 -A 10.0.0.0/24", 1000);
        assert_eq!((all.name.as_str(), all.options), ("Imported scan", Options { scripts: Scripts::Standard, system: true, ..Profile::Services.options() }));
        assert_eq!(scan("nmap -p 1-3 x", 3).options.ports, Ports::List("1-3".into()));
        assert_eq!(parse_xml(b"<nmaprun args='nmap -sn 10.0.0.0/24'></nmaprun>").unwrap().kind().options.ports, Ports::None);
    }
}
