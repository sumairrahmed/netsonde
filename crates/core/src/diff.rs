use crate::{Coverage, Host, Port, PortId, Scan, Target, left_out};
use std::{collections::{HashMap, HashSet}, net::IpAddr};

/// A device counts as gone once this many scans in a row did not find it. Phones that are saving power
/// miss one or two scans all the time.
pub const GONE_AFTER: usize = 3;
/// What counts as a change, as the person set it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rules {
    pub gone_after: usize,
    /// Ports whose opening and closing is not a change.
    pub ignored: Coverage,
    /// Point out devices that the scan before did not find.
    pub returning: bool,
}
static USUAL: Rules = Rules { gone_after: GONE_AFTER, ignored: Coverage(Vec::new()), returning: true };
impl Default for Rules { fn default() -> Self { USUAL.clone() } }

/// How many earlier scans each scan is compared with.
pub const COMPARED: usize = 23;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Change { NewDevice, Opened(PortId), Closed(PortId),
    /// Missing for as many scans in a row as the rules say.
    Gone,
}

impl Change {
    pub fn encode(self) -> String { match self { Change::NewDevice => "new".into(), Change::Gone => "gone".into(), Change::Opened(p) => format!("+{p}"), Change::Closed(p) => format!("-{p}") } }
    pub fn decode(text: &str) -> Option<Self> {
        match text { "new" => Some(Change::NewDevice), "gone" => Some(Change::Gone), _ => {
            let port = text.get(1..)?.parse().ok()?;
            match text.as_bytes()[0] { b'+' => Some(Change::Opened(port)), b'-' => Some(Change::Closed(port)), _ => None }
        } }
    }
}

/// What the person marked as expected in one scan.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Expected {
    /// Everything about these devices, as marks were kept at first.
    pub devices: HashSet<IpAddr>,
    pub changes: HashSet<(IpAddr, Change)>,
}

impl Expected {
    pub fn has(&self, addr: IpAddr, change: Change) -> bool { self.changes.contains(&(addr, change)) || self.devices.contains(&addr) }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeviceChange {
    pub changes: Vec<Change>,
    /// Start of the earlier scan the device was compared with.
    pub since: Option<i64>,
    /// Known from an earlier scan, but the previous one did not find it.
    pub returning: bool,
    /// The ports reported as closed, as they were when open.
    pub closed: Vec<Port>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Comparison {
    /// Every device of the scan, by address.
    pub devices: HashMap<IpAddr, DeviceChange>,
    /// Devices that have just now been missing for long enough.
    pub gone: Vec<Host>,
}

impl Comparison {
    pub fn count(&self) -> usize { self.devices.values().map(|d| d.changes.len()).sum::<usize>() + self.gone.len() }
}

/// One scan, with quick ways to find a device in it.
struct Seen<'a> { scan: &'a Scan, by_addr: HashMap<IpAddr, &'a Host>, by_mac: HashMap<&'a str, Option<&'a Host>>, left_out: Option<Target> }

impl<'a> Seen<'a> {
    fn new(scan: &'a Scan) -> Self {
        let mut by_mac: HashMap<&str, Option<&Host>> = HashMap::new();
        for h in &scan.hosts {
            // Wi-Fi repeaters answer for several devices with one hardware address, which then identifies none of them.
            if let Some(mac) = &h.mac { by_mac.entry(mac).and_modify(|e| *e = None).or_insert(Some(h)); }
        }
        Self { scan, by_addr: scan.hosts.iter().map(|h| (h.addr, h)).collect(), by_mac, left_out: left_out(&scan.args) }
    }

    /// The scan was told not to touch this address, so a device missing there says nothing.
    fn skipped(&self, a: IpAddr) -> bool { matches!((a, &self.left_out), (IpAddr::V4(a), Some(t)) if t.contains(a)) }

    /// The same device in this scan: at the same address, or at another one if its hardware address proves it.
    fn find(&self, h: &Host, home: &Seen) -> Option<&'a Host> {
        if let Some(&o) = self.by_addr.get(&h.addr) && (o.mac.is_none() || h.mac.is_none() || o.mac == h.mac) { return Some(o) }
        let mac = h.mac.as_deref()?;
        home.by_mac.get(mac).copied().flatten()?;
        self.by_mac.get(mac).copied().flatten()
    }
}

/// Scans of one network, oldest first.
pub struct Timeline<'a>(Vec<Seen<'a>>, &'a Rules);

impl<'a> Timeline<'a> {
    pub fn new(scans: &'a [Scan]) -> Self { Self::with(scans, &USUAL) }
    pub fn with(scans: &'a [Scan], rules: &'a Rules) -> Self { Self(scans.iter().map(Seen::new).collect(), rules) }

    /// A device of scan `home`, as scan `at` found it.
    pub fn find(&self, h: &Host, home: usize, at: usize) -> Option<&'a Host> { self.0[at].find(h, &self.0[home]) }
    /// Scan `at` was told to leave this address out.
    pub fn skipped(&self, a: IpAddr, at: usize) -> bool { self.0[at].skipped(a) }

    /// What is different in scan `at` compared with the ones before it. Each port is compared with the latest
    /// earlier scan that looked at it, so a port nobody looked at is never reported.
    pub fn compare(&self, at: usize) -> Comparison {
        let (earlier, now) = (&self.0[at.saturating_sub(COMPARED)..at], &self.0[at]);
        let mut out = Comparison::default();
        for h in &now.scan.hosts {
            // Latest first.
            let past: Vec<(&Scan, &Host)> = earlier.iter().rev().filter_map(|s| Some((s.scan, s.find(h, now)?))).collect();
            let mut d = DeviceChange::default();
            match past.first() {
                None => if earlier.iter().any(|s| s.scan.complete && !s.skipped(h.addr)) { d.changes.push(Change::NewDevice) },
                Some((last, _)) => {
                    d.since = Some(last.started);
                    d.returning = self.1.returning && earlier.last().is_some_and(|s| !std::ptr::eq(s.scan, *last) && !s.skipped(h.addr));
                    ports(h, now.scan, &past, &self.1.ignored, &mut d);
                }
            }
            out.devices.insert(h.addr, d);
        }
        let missed = self.1.gone_after;
        if at >= missed && self.0[at + 1 - missed..=at].iter().all(|s| s.scan.complete) {
            let last = &self.0[at - missed];
            out.gone = last.scan.hosts.iter().filter(|h| self.0[at + 1 - missed..=at].iter().all(|s| s.find(h, last).is_none() && !s.skipped(h.addr))).cloned().collect();
        }
        out
    }

    /// Devices marked as expected to be gone, where these rules find them gone in another scan than the marked one:
    /// the scan with the mark, the address, and the scan that the mark belongs to now.
    pub fn moved_marks(&self, marks: &[Expected]) -> Vec<(usize, IpAddr, usize)> {
        let mut out = vec![];
        for (at, e) in marks.iter().enumerate() {
            for &(addr, _) in e.changes.iter().filter(|c| c.1 == Change::Gone) {
                let Some(last) = (0..at).rev().find(|&i| self.0[i].by_addr.contains_key(&addr)) else { continue };
                let to = last + self.1.gone_after;
                if to != at && to < self.0.len() && !marks[to].has(addr, Change::Gone) && self.compare(to).gone.iter().any(|h| h.addr == addr) { out.push((at, addr, to)) }
            }
        }
        out
    }
}

fn ports(h: &Host, now: &Scan, past: &[(&Scan, &Host)], ignored: &Coverage, d: &mut DeviceChange) {
    // The ports of a quiet device were not checked, so nothing can be said about them.
    if h.quiet { return }
    let looked = |n: PortId| past.iter().find(|(s, o)| !o.quiet && s.looked_at(n));
    let open = |h: &Host, n: PortId| h.open_ports().any(|p| p.id() == n);
    // Silence over UDP can mean anything, so a port there only counts as closed if the device says so.
    let shut = |n: PortId| !open(h, n) && (!n.udp || h.ports.iter().any(|p| p.id() == n && p.state == "closed"));
    let mut since = None;
    for p in h.open_ports().filter(|p| !ignored.contains(p.number)) {
        if let Some((s, o)) = looked(p.id()) && !open(o, p.id()) {
            d.changes.push(Change::Opened(p.id()));
            since = since.max(Some(s.started));
        }
    }
    for (s, o) in past.iter().filter(|(_, o)| !o.quiet) {
        for p in o.open_ports().filter(|p| !ignored.contains(p.number) && now.looked_at(p.id()) && shut(p.id())) {
            // Only where this was the latest look at the port; otherwise it closed, and was reported, earlier.
            if looked(p.id()).is_some_and(|(l, _)| std::ptr::eq(*l, *s)) {
                d.changes.push(Change::Closed(p.id()));
                d.closed.push(p.clone());
                since = since.max(Some(s.started));
            }
        }
    }
    d.changes.sort_by_key(|c| match c { Change::NewDevice | Change::Gone => PortId::tcp(0), Change::Opened(p) | Change::Closed(p) => *p });
    if since.is_some() { d.since = since }
}
