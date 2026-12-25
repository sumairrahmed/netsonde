use crate::{Clue, Host, Kind, Scan, identify};
use std::net::{IpAddr, Ipv4Addr};

/// What is known about an address apart from nmap: its hardware address, whether it is the gateway or this computer, and
/// what the device said when asked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Neighbor { pub addr: Ipv4Addr, pub mac: String, pub vendor: String, pub role: Role, pub clues: Vec<Clue> }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role { Device, Gateway, ThisPc }

/// One line each, for storing beside the scan.
pub fn write_neighbors(list: &[Neighbor]) -> String {
    list.iter().map(|n| format!("{}\t{}\t{}\t{}\t{}\n", n.addr, n.mac, match n.role { Role::Device => "", Role::Gateway => "gateway", Role::ThisPc => "this" }, n.vendor.replace(['\t', '\n', '\r'], " "), identify::write(&n.clues))).collect()
}

pub fn read_neighbors(text: &str) -> Vec<Neighbor> {
    text.lines().filter_map(|l| {
        let mut f = l.splitn(5, '\t');
        Some(Neighbor { addr: f.next()?.parse().ok()?, mac: f.next()?.into(), role: match f.next()? { "gateway" => Role::Gateway, "this" => Role::ThisPc, _ => Role::Device }, vendor: f.next()?.into(), clues: f.next().map(identify::read).unwrap_or_default() })
    }).collect()
}

impl Scan {
    /// Adds hardware addresses and roles, and the devices that are present but did not answer nmap.
    pub fn add_neighbors(&mut self, list: &[Neighbor]) {
        for n in list {
            let addr = IpAddr::V4(n.addr);
            let at = self.hosts.iter().position(|h| h.addr == addr).unwrap_or_else(|| {
                self.hosts.push(Host { quiet: true, ..Host::new(addr) });
                self.hosts.len() - 1
            });
            let h = &mut self.hosts[at];
            if h.mac.is_none() && !n.mac.is_empty() { h.mac = Some(n.mac.clone()) }
            if h.vendor.is_none() && !n.vendor.is_empty() && n.vendor != "Private address" { h.vendor = Some(n.vendor.clone()) }
            h.clues = n.clues.clone();
            match n.role {
                Role::Gateway => h.kind = Kind::Router,
                Role::ThisPc => { h.this_pc = true; h.kind = Kind::Pc }
                Role::Device => {}
            }
        }
        for h in &mut self.hosts { h.identify() }
        self.hosts.sort_by_key(|h| h.addr);
    }
}
