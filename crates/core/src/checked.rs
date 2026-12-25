//! What Netsonde found out about ports before nmap looked at the open ones. It is kept with the scan, because nmap's
//! results only tell about the ports it was given.
use crate::{Coverage, Host, Kind, Port, Scan, parse::guess_kind};
use std::{collections::BTreeMap, net::{IpAddr, Ipv4Addr}};

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Checked {
    /// When the scan began, in Unix seconds. Nmap only starts later.
    pub began: i64,
    /// Every port that was tried.
    pub ports: Coverage,
    /// The open ones of each device, also for devices without any.
    pub devices: BTreeMap<Ipv4Addr, Vec<u16>>,
}

impl Checked {
    /// "1789000000;22,80-90;10.0.0.1=22,80 10.0.0.7="
    pub fn encode(&self) -> String {
        let devices: Vec<String> = self.devices.iter().map(|(a, p)| format!("{a}={}", Coverage::of(p).text())).collect();
        format!("{};{};{}", self.began, self.ports.text(), devices.join(" "))
    }
    pub fn decode(text: &str) -> Option<Self> {
        let [began, ports, devices] = text.splitn(3, ';').collect::<Vec<_>>().try_into().ok()?;
        let list = |t: &str| Coverage::parse(t).0.iter().flat_map(|&(a, b)| a..=b).collect::<Vec<u16>>();
        let devices = devices.split(' ').filter(|d| !d.is_empty()).map(|d| { let (a, p) = d.split_once('=')?; Some((a.parse().ok()?, list(p))) }).collect::<Option<_>>()?;
        Some(Self { began: began.parse().ok()?, ports: Coverage::parse(ports), devices })
    }
    /// Every port that is open somewhere.
    pub fn open(&self) -> Vec<u16> { let mut all: Vec<u16> = self.devices.values().flatten().copied().collect(); all.sort(); all.dedup(); all }
}

impl Scan {
    /// Adds devices and open ports that nmap was not asked about, or did not see open again a moment later.
    pub fn add_checked(&mut self, c: Checked) {
        for (&addr, open) in &c.devices {
            let addr = IpAddr::V4(addr);
            let at = self.hosts.iter().position(|h| h.addr == addr).unwrap_or_else(|| { self.hosts.push(Host::new(addr)); self.hosts.len() - 1 });
            let h = &mut self.hosts[at];
            for &number in open {
                match h.ports.iter_mut().find(|p| p.number == number && p.protocol == "tcp") {
                    Some(p) if p.is_open() => {}
                    Some(p) => p.state = "open".into(),
                    None => h.ports.push(Port { number, protocol: "tcp".into(), state: "open".into(), ..Default::default() }),
                }
            }
            h.ports.sort_by_key(|p| p.number);
            if h.kind == Kind::Unknown { h.kind = guess_kind(h) }
        }
        self.hosts.sort_by_key(|h| h.addr);
        self.coverage = c.ports.clone();
        self.started = c.began;
        self.checked = Some(c);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse_xml;

    #[test] fn completes_what_nmap_was_asked() {
        let xml = b"<nmaprun start='50'><scaninfo protocol='tcp' services='22,80'/><host><address addr='10.0.0.1'/><ports><port protocol='tcp' portid='22'><state state='open'/><service name='ssh'/></port><port protocol='tcp' portid='80'><state state='filtered'/></port></ports></host><runstats><finished time='60' exit='success'/></runstats></nmaprun>";
        let mut s = parse_xml(xml).unwrap();
        let c = Checked { began: 40, ports: Coverage(vec![(1, 100), (9100, 9100)]), devices: [([10, 0, 0, 7].into(), vec![]), ([10, 0, 0, 1].into(), vec![22, 80]), ([10, 0, 0, 3].into(), vec![9100])].into() };
        assert_eq!(c.encode(), "40;1-100,9100;10.0.0.1=22,80 10.0.0.3=9100 10.0.0.7=");
        assert_eq!((Checked::decode(&c.encode()).as_ref(), c.open()), (Some(&c), vec![22, 80, 9100]));
        s.add_checked(c);
        let open = |i: usize| s.hosts[i].open_ports().map(|p| (p.number, p.service.as_str())).collect::<Vec<_>>();
        assert_eq!((open(0), open(1), open(2)), (vec![(22, "ssh"), (80, "")], vec![(9100, "")], vec![]));
        assert!(s.hosts[1].kind == Kind::Printer && !s.hosts[2].quiet && s.coverage.count() == 101 && s.started == 40);
        for bad in ["", "x;1;", "1;2", "1;22;nonsense", "1;22;1.2.3=4"] { assert_eq!(Checked::decode(bad), None, "{bad}") }
    }
}
