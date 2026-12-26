//! What managed switches know about cables: which hardware address they see on which of their ports.
use std::{collections::HashSet, net::Ipv4Addr};

/// A port of a switch and what is behind it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Jack {
    /// As the switch calls it, such as "Gi1/0/5".
    pub name: String,
    /// Hardware addresses seen there, in capitals with colons.
    pub macs: Vec<String>,
    /// What the device at the other end says it is and which of its ports it uses, if it says so (LLDP).
    pub neighbor: String,
    pub neighbor_mac: String,
    pub neighbor_port: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Switch {
    pub addr: Ipv4Addr,
    pub name: String,
    pub about: String,
    /// Its own hardware addresses.
    pub own: Vec<String>,
    pub jacks: Vec<Jack>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Cabling { pub at: i64, pub switches: Vec<Switch> }

/// Where a device is plugged in, as places in `Cabling`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cable { pub switch: usize, pub jack: usize,
    /// How many devices are behind that port. With more than one, something that was not asked is in between, such as
    /// an access point or a small switch.
    pub shared: usize,
}

fn clean(t: &str) -> String { t.chars().map(|c| if c.is_control() { ' ' } else { c }).take(200).collect::<String>().trim().to_string() }

impl Cabling {
    pub fn encode(&self) -> String {
        let mut out = format!("{}\n", self.at);
        for s in &self.switches {
            out += &format!("S\t{}\t{}\t{}\t{}\n", s.addr, clean(&s.name), clean(&s.about), s.own.join(","));
            for j in &s.jacks { out += &format!("J\t{}\t{}\t{}\t{}\t{}\n", clean(&j.name), j.macs.join(","), clean(&j.neighbor), clean(&j.neighbor_mac), clean(&j.neighbor_port)); }
        }
        out
    }
    pub fn decode(text: &str) -> Option<Self> {
        let mut lines = text.lines();
        let mut out = Self { at: lines.next()?.parse().ok()?, switches: vec![] };
        let list = |t: &str| t.split(',').filter(|m| !m.is_empty()).map(String::from).collect::<Vec<_>>();
        for l in lines {
            match l.split('\t').collect::<Vec<_>>().as_slice() {
                ["S", addr, name, about, own] => out.switches.push(Switch { addr: addr.parse().ok()?, name: name.to_string(), about: about.to_string(), own: list(own), jacks: vec![] }),
                ["J", name, macs, neighbor, mac, port] => out.switches.last_mut()?.jacks.push(Jack { name: name.to_string(), macs: list(macs), neighbor: neighbor.to_string(), neighbor_mac: mac.to_string(), neighbor_port: port.to_string() }),
                _ => return None,
            }
        }
        Some(out)
    }

    /// The other switch that this port leads to, whether directly or not.
    pub fn leads_to(&self, switch: usize, jack: usize) -> Option<usize> {
        let j = &self.switches[switch].jacks[jack];
        let macs: HashSet<&str> = j.macs.iter().map(String::as_str).chain([j.neighbor_mac.as_str()]).filter(|m| !m.is_empty()).collect();
        let others = || self.switches.iter().enumerate().filter(|(i, _)| *i != switch);
        others().find(|(_, s)| !j.neighbor.is_empty() && s.name.eq_ignore_ascii_case(&j.neighbor)).or_else(|| others().find(|(_, s)| s.own.iter().any(|m| macs.contains(m.as_str())))).map(|(i, _)| i)
    }

    /// Every switch between here and a device sees it, on the port that leads there. It is plugged in where the fewest
    /// others are seen, on a port that leads to no other switch.
    pub fn find(&self, mac: &str) -> Option<Cable> {
        self.switches.iter().enumerate().flat_map(|(s, sw)| sw.jacks.iter().enumerate().filter(|(_, j)| j.macs.iter().any(|m| m == mac)).map(move |(j, jack)| Cable { switch: s, jack: j, shared: jack.macs.len() }))
            .min_by_key(|c| (self.leads_to(c.switch, c.jack).is_some(), c.shared, c.switch, c.jack))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn jack(name: &str, macs: &[&str]) -> Jack { Jack { name: name.into(), macs: macs.iter().map(|m| m.to_string()).collect(), ..Default::default() } }

    #[test] fn finds_where_a_device_is_plugged_in() {
        // Two switches. PC A and an access point with phones P and Q are on the second one, printer B on the first.
        let one = Switch { addr: [10, 0, 0, 2].into(), name: "core".into(), about: "x".into(), own: vec!["S1".into()], jacks: vec![jack("1", &["B"]), jack("24", &["A", "P", "Q", "S2"])] };
        let two = Switch { addr: [10, 0, 0, 3].into(), name: "Floor 2".into(), about: String::new(), own: vec!["S2".into()], jacks: vec![jack("5", &["A"]), jack("7", &["P", "Q"]), jack("48", &["B", "S1"])] };
        let c = Cabling { at: 9, switches: vec![one, two] };
        assert_eq!(c.find("A"), Some(Cable { switch: 1, jack: 0, shared: 1 }));
        assert_eq!(c.find("B"), Some(Cable { switch: 0, jack: 0, shared: 1 }), "not on the port that only leads there");
        assert_eq!(c.find("P"), Some(Cable { switch: 1, jack: 1, shared: 2 }));
        assert_eq!((c.leads_to(0, 1), c.leads_to(1, 2), c.leads_to(1, 0), c.find("Z")), (Some(1), Some(0), None, None));
        // Seen only on the way to another switch, which did not know it any more.
        assert_eq!(Cabling { at: 0, switches: vec![c.switches[0].clone(), Switch { jacks: vec![], ..c.switches[1].clone() }] }.find("A").unwrap().jack, 1);
        assert_eq!(Cabling::decode(&c.encode()), Some(c.clone()));
        let mut odd = c;
        odd.switches[0].name = "a\tb\nc".into();
        assert_eq!(Cabling::decode(&odd.encode()).unwrap().switches[0].name, "a b c");
        assert!(Cabling::decode("").is_none() && Cabling::decode("5\nJ\tx").is_none());
    }
}
