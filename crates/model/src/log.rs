//! Everything that changed over the kept scans, and what each changed port or device looked like in every one of them.
use crate::since_label;
use netsonde_core::{Change, Expected, Host, Kind, Port, PortId, Rules, Scan, Timeline};
use std::{collections::HashMap, net::IpAddr};

/// How a port or a device was found by one scan.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cell { Yes, No,
    /// The scan did not look, so it cannot say.
    Unknown,
}

/// A port of a device, or the device itself, that changed at least once.
#[derive(Debug)]
pub struct Track {
    pub name: String,
    pub addr: IpAddr,
    pub kind: Kind,
    /// None for the device itself.
    pub port: Option<PortId>,
    pub service: String,
    /// Where the device is in the latest scan, if it is there.
    pub now: Option<IpAddr>,
    /// One for each scan.
    pub cells: Vec<Cell>,
    /// Its changes, as places in `Log::events`, the latest first.
    pub events: Vec<usize>,
}

/// One change, found by one scan.
#[derive(Debug)]
pub struct Event {
    pub track: usize,
    pub scan: usize,
    pub change: Change,
    pub name: String,
    pub addr: IpAddr,
    pub kind: Kind,
    pub detail: String,
    /// The scan that has the device in it.
    pub seen_in: i64,
    pub expected: bool,
}

#[derive(Default, Debug)]
pub struct Log {
    /// Id and start of each scan, oldest first.
    pub scans: Vec<(i64, i64)>,
    /// The first scan to show. Those before it were only read to compare the others with.
    pub first: usize,
    pub tracks: Vec<Track>,
    /// The latest scan first.
    pub events: Vec<Event>,
    /// Scans in a row that a device must miss to count as gone.
    pub gone_after: usize,
}

/// "at 09:14 today" or "on 12 December".
fn on(ts: i64, now: i64) -> String { let l = since_label(ts, now); if l.ends_with(" today") { format!("at {l}") } else { format!("on {l}") } }

fn list(ports: &[PortId]) -> String {
    match ports {
        [] => "No open ports found".into(),
        [p] => format!("Port {p} is open"),
        [first @ .., last] if first.len() < 4 => format!("Ports {} and {last} are open", first.iter().map(PortId::to_string).collect::<Vec<_>>().join(", ")),
        many => format!("{} ports are open", many.len()),
    }
}

impl Log {
    /// Scans are oldest first, with the id and the marks of each. Changes of the latest `keep` are listed.
    pub fn new(scans: &[Scan], about: &[(i64, Expected)], keep: usize, rules: &Rules) -> Self {
        let line = Timeline::with(scans, rules);
        let mut log = Log { scans: about.iter().zip(scans).map(|(a, s)| (a.0, s.started)).collect(), first: scans.len().saturating_sub(keep), gone_after: rules.gone_after, ..Default::default() };
        // Which track a port of the device at an address belongs to, in each scan.
        let mut index: HashMap<(usize, IpAddr, Option<PortId>), usize> = HashMap::new();
        for at in (log.first.max(1)..scans.len()).rev() {
            let result = line.compare(at);
            let versions = scans[at].args.contains("-sV");
            let mut found: Vec<(&Host, Change, usize, Option<&Port>)> = vec![];
            for h in &scans[at].hosts {
                let Some(d) = result.devices.get(&h.addr) else { continue };
                found.extend(d.changes.iter().map(|&ch| (h, ch, at, match ch {
                    Change::Opened(n) => h.open_ports().find(|p| p.id() == n),
                    Change::Closed(n) => d.closed.iter().find(|p| p.id() == n),
                    _ => None,
                })));
            }
            found.extend(result.gone.iter().map(|h| (h, Change::Gone, at - rules.gone_after, None)));
            for (h, change, home, port) in found {
                let number = match change { Change::Opened(n) | Change::Closed(n) => Some(n), Change::NewDevice | Change::Gone => None };
                let track = *index.entry((home, h.addr, number)).or_insert(usize::MAX);
                let track = if track != usize::MAX { track } else {
                    let new = log.tracks.len();
                    let last = line.find(h, home, scans.len() - 1).map(|o| o.addr);
                    let cells = (0..scans.len()).map(|j| {
                        let there = line.find(h, home, j);
                        if let Some(o) = there { index.insert((j, o.addr, number), new); }
                        match (there, number) {
                            (Some(_), None) => Cell::Yes,
                            (None, None) => if line.skipped(h.addr, j) { Cell::Unknown } else { Cell::No },
                            (Some(o), Some(n)) if !o.quiet && scans[j].looked_at(n) => if o.open_ports().any(|p| p.id() == n) { Cell::Yes } else if n.udp && !o.ports.iter().any(|p| p.id() == n && p.state == "closed") { Cell::Unknown } else { Cell::No },
                            _ => Cell::Unknown,
                        }
                    }).collect();
                    log.tracks.push(Track { name: h.display_name(), addr: h.addr, now: last, kind: h.kind, port: number, service: port.map(|p| p.service.clone()).unwrap_or_default(), cells, events: vec![] });
                    new
                };
                let detail = match (change, port) {
                    (Change::NewDevice, _) if h.quiet || scans[at].coverage.count() == 0 => "Its ports were not checked".into(),
                    (Change::NewDevice, _) => list(&h.open_ports().map(Port::id).collect::<Vec<_>>()),
                    (Change::Opened(_), _) if !versions => "This scan did not check versions".into(),
                    (_, Some(p)) => p.detail(),
                    _ => String::new(),
                };
                log.tracks[track].events.push(log.events.len());
                log.events.push(Event { track, scan: at, change, name: h.display_name(), addr: h.addr, kind: h.kind, detail, seen_in: about[home].0, expected: about[at].1.has(h.addr, change) });
            }
        }
        log
    }

    pub fn latest(&self) -> usize { self.scans.len().saturating_sub(1) }
    /// Changes nobody has marked as expected. They wait here however many scans follow.
    pub fn to_review(&self) -> usize { self.events.iter().filter(|e| !e.expected).count() }
    /// Those that one scan found.
    pub fn left_in(&self, scan: usize) -> usize { self.events.iter().filter(|e| e.scan == scan && !e.expected).count() }

    /// What was known by the time of a scan: a port that it did not check is as the scan before it found it, and
    /// a device is there until it has missed enough scans to count as gone.
    pub fn known(&self, track: usize, at: usize) -> Cell {
        let (t, cells) = (&self.tracks[track], &self.tracks[track].cells[..=at]);
        if t.port.is_some() { return cells.iter().rev().copied().find(|&c| c != Cell::Unknown).unwrap_or(Cell::Unknown) }
        match cells.iter().rposition(|&c| c == Cell::Yes) {
            None => if cells.contains(&Cell::No) { Cell::No } else { Cell::Unknown },
            Some(y) => if cells.get(y + 1..=y + self.gone_after).is_some_and(|m| m.iter().all(|&c| c == Cell::No)) { Cell::No } else { Cell::Yes },
        }
    }

    /// A device that scan did not find, but that has not been missing long enough to count as gone.
    pub fn missed(&self, track: usize, at: usize) -> bool { self.tracks[track].port.is_none() && self.tracks[track].cells[at] == Cell::No && self.known(track, at) == Cell::Yes }

    /// Different in two scans, as far as both can tell.
    pub fn differs(&self, track: usize, from: usize, to: usize) -> bool {
        let (a, b) = (self.known(track, from), self.known(track, to));
        a != b && a != Cell::Unknown && b != Cell::Unknown
    }

    /// The change that explains why the track differs in scan `to`, if that scan found it.
    pub fn event_at(&self, track: usize, scan: usize) -> Option<usize> { self.tracks[track].events.iter().copied().find(|&e| self.events[e].scan == scan) }

    /// The first scan after a change that found the opposite.
    fn undone(&self, e: &Event) -> Option<usize> {
        let back = if matches!(e.change, Change::NewDevice | Change::Opened(_)) { Cell::No } else { Cell::Yes };
        (e.scan + 1..self.scans.len()).find(|&i| if e.change == Change::NewDevice { self.known(e.track, i) } else { self.tracks[e.track].cells[i] } == back)
    }

    /// Since when the port was open before it closed, and whether it may have been open before that.
    fn open_since(&self, e: &Event) -> Option<(usize, bool)> {
        let cells = &self.tracks[e.track].cells[..e.scan];
        let end = cells.iter().rposition(|&c| c == Cell::Yes)?;
        let closed = cells[..end].iter().rposition(|&c| c == Cell::No);
        let start = closed.map_or(0, |i| i + 1);
        Some((start + cells[start..=end].iter().position(|&c| c == Cell::Yes)?, closed.is_none()))
    }

    /// What there is to say about a change next to it in the list.
    pub fn note(&self, e: &Event, now: i64) -> String {
        let at = |i: usize| on(self.scans[i].1, now);
        match (e.change, self.undone(e)) {
            (Change::Opened(_), Some(i)) => format!("Closed again {}", at(i)),
            (Change::Closed(_), Some(i)) => format!("Opened again {}", at(i)),
            (Change::NewDevice, Some(i)) => format!("Gone {}", at(i)),
            (Change::Gone, Some(i)) => format!("Seen again {}", at(i)),
            (Change::Closed(_), None) => self.open_since(e).map(|(i, longer)| format!("{} {}", if longer { "Open since at least" } else { "Was open since" }, since_label(self.scans[i].1, now))).unwrap_or_default(),
            (Change::Gone, None) => self.last_seen(e).map(|i| format!("Last seen {}", at(i))).unwrap_or_default(),
            _ => e.detail.clone(),
        }
    }

    fn last_seen(&self, e: &Event) -> Option<usize> { self.tracks[e.track].cells[..e.scan].iter().rposition(|&c| c == Cell::Yes) }

    /// The scan a change was worked out from: the latest one before it that could tell.
    pub fn before(&self, e: &Event) -> Option<usize> {
        if e.change == Change::Gone { return self.last_seen(e) }
        self.tracks[e.track].cells[..e.scan].iter().rposition(|&c| c != Cell::Unknown)
    }

    pub fn sentence(&self, e: &Event, now: i64) -> String {
        let t = &self.tracks[e.track];
        let port = |p: PortId| if t.service.is_empty() { format!("Port {p}") } else { format!("Port {p} ({})", t.service) };
        let before = self.before(e).map(|i| on(self.scans[i].1, now)).unwrap_or_else(|| "before".into());
        let later = self.undone(e).map(|i| on(self.scans[i].1, now));
        let (text, again) = match e.change {
            Change::Opened(p) => (format!("{} opened. It was closed {before}.", port(p)), "It closed again"),
            Change::Closed(p) => (format!("{} closed. It was open {before}.", port(p)), "It opened again"),
            Change::NewDevice => ("This device was not in the scans before this one.".into(), "It was gone"),
            Change::Gone => (if self.gone_after == 1 { format!("This device is missing. It was last seen {before}.") } else { format!("This device has been missing for {} scans in a row. It was last seen {before}.", self.gone_after) }, "It was seen again"),
        };
        match later { Some(l) => format!("{text} {again} {l}."), None => text }
    }

    pub fn state(&self, track: usize, cell: Cell) -> &'static str {
        match (self.tracks[track].port.is_some(), cell) { (true, Cell::Yes) => "Open", (true, Cell::No) => "Closed", (false, Cell::Yes) => "On the network", (false, Cell::No) => "Not on the network", (_, Cell::Unknown) => "Not checked" }
    }
}

impl Track {
    /// Words of the search must all be found; `port:80` or a number is that port exactly, or part of an address.
    pub fn matches(&self, query: &str) -> bool {
        query.split_whitespace().all(|w| {
            let w = w.to_lowercase();
            if let Some(p) = w.strip_prefix("port:") { return p.is_empty() || self.port.is_some_and(|n| n.to_string() == p) }
            self.name.to_lowercase().contains(&w) || self.addr.to_string().contains(&w) || self.port.is_some_and(|n| n.to_string() == w) || self.service.to_lowercase().contains(&w)
        })
    }
}

/// "Port 80 opened".
pub fn what(change: Change) -> String {
    match change { Change::NewDevice => "New device".into(), Change::Gone => "Device gone".into(), Change::Opened(p) => format!("Port {p} opened"), Change::Closed(p) => format!("Port {p} closed") }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sample;
    use netsonde_core::Coverage;

    fn log(scans: &[Scan], keep: usize) -> Log { Log::new(scans, &(1..=scans.len() as i64).map(|i| (i, Expected::default())).collect::<Vec<_>>(), keep, &Rules::default()) }
    fn cells(t: &Track) -> String { t.cells.iter().map(|c| match c { Cell::Yes => '1', Cell::No => '0', Cell::Unknown => '?' }).collect() }

    #[test] fn the_log_agrees_with_the_chart() {
        let scans = sample::history(22);
        let l = log(&scans, 200);
        assert_eq!((l.events.len(), l.tracks.len(), l.to_review(), l.left_in(12)), (19, 12, 19, 5));
        let net = sample::network(22);
        assert_eq!((1..13).map(|i| l.events.iter().filter(|e| e.scan == i).count()).collect::<Vec<_>>(), net.history.iter().map(|h| h.1).collect::<Vec<_>>());
        assert_eq!((net.changes_left(), net.to_review()), (5, 5));
        let find = |name: &str, port: Option<u16>| l.tracks.iter().find(|t| t.name == name && t.port == port.map(PortId::tcp)).unwrap();
        assert_eq!([cells(find("db-01", Some(80))), cells(find("printer-02", Some(443))), cells(find("db-01", Some(3306)))], ["0000001110000", "1111111111110", "0000000000001"]);
        // Two differences between any scan and the next are the changes that scan found.
        for to in 1..13 { assert_eq!((0..12).filter(|&t| l.differs(t, to - 1, to)).count(), l.events.iter().filter(|e| e.scan == to).count()) }
        assert_eq!(l.events.iter().filter(|e| l.tracks[e.track].matches("printer 443")).count(), 1);
        // Fewer scans listed, compared with the same ones.
        let short = log(&scans, 3);
        assert_eq!((short.first, short.events.len(), short.left_in(12)), (10, 6, 5));
    }

    #[test] fn says_when_a_change_was_undone() {
        let l = log(&sample::history(22), 200);
        let now = crate::now();
        let e = |name: &str, change| l.events.iter().find(|e| e.name == name && e.change == change).unwrap();
        assert!(l.note(e("db-01", Change::Opened(PortId::tcp(80))), now).starts_with("Closed again on "));
        assert!(l.note(e("db-01", Change::Closed(PortId::tcp(80))), now).starts_with("Was open since "));
        assert!(l.note(e("printer-02", Change::Closed(PortId::tcp(443))), now).starts_with("Open since at least "));
        assert_eq!(l.note(e("db-01", Change::Opened(PortId::tcp(3306))), now), "MySQL 8.0");
        assert_eq!(l.note(e("Unknown device", Change::NewDevice), now), "Ports 22, 80 and 8080 are open");
        assert!(l.sentence(e("db-01", Change::Opened(PortId::tcp(3306))), now).starts_with("Port 3306 (mysql) opened. It was closed on "));
    }

    #[test] fn a_scan_that_did_not_look_says_nothing() {
        let [a, b] = sample::scans(22);
        let mut narrow = a.clone();
        narrow.coverage = Coverage::parse("80");
        for h in &mut narrow.hosts { h.ports.retain(|p| p.number == 80) }
        let l = log(&[a, narrow, b], 200);
        let i = l.tracks.iter().position(|t| t.name == "printer-02").unwrap();
        assert_eq!(cells(&l.tracks[i]), "1?0");
        // The difference to the last scan is still seen, because the one before it is remembered.
        assert!(l.differs(i, 1, 2) && !l.differs(i, 0, 1));
        assert_eq!(l.before(&l.events[l.event_at(i, 2).unwrap()]), Some(0));
    }

    #[test] fn a_device_is_gone_after_three_scans_and_can_come_back() {
        let [a, _] = sample::scans(22);
        let mut without = a.clone();
        without.hosts.retain(|h| h.display_name() != "ws-101");
        let (w, a) = (|| without.clone(), || a.clone());
        let l = log(&[a(), w(), a(), w(), w(), w(), a()], 200);
        assert_eq!(l.events.iter().map(|e| (e.scan, e.change, e.seen_in)).collect::<Vec<_>>(), [(5, Change::Gone, 3)]);
        assert_eq!(cells(&l.tracks[0]), "1010001");
        assert_eq!((0..7).map(|i| l.known(0, i) == Cell::Yes).collect::<Vec<_>>(), [true, true, true, true, true, false, true]);
        assert_eq!((0..7).filter(|&i| l.missed(0, i)).collect::<Vec<_>>(), [1, 3, 4]);
        assert!(l.note(&l.events[0], crate::now()).starts_with("Seen again "));
        assert_eq!((l.to_review(), l.tracks[0].now.is_some()), (1, true), "still waiting, though it came back");
        assert_eq!(log(&[a(), w(), w(), w()], 200).to_review(), 1);
    }

    #[test] fn unmarked_changes_wait_through_later_scans() {
        let scans = sample::history(22);
        let mut about = sample::marks(&scans);
        let (db, web): (IpAddr, IpAddr) = ("192.168.10.22".parse().unwrap(), "192.168.10.20".parse().unwrap());
        // Two scans in which these were not marked: db-01 port 80 opened, and web-01 port 8080 closed.
        about[6].1.devices.remove(&db);
        about[3].1.devices.remove(&web);
        let l = Log::new(&scans, &about, 200, &Rules::default());
        assert_eq!((l.to_review(), l.left_in(6), l.left_in(3), l.left_in(12)), (7, 1, 1, 5));
        let mut net = crate::Network::from_scans(&scans, &about[12].1, &Rules::default());
        net.wait(&l);
        let row = |a| net.find(a).unwrap();
        // db-01 also changed in the latest scan, which is what its line says.
        assert_eq!((row(db).waiting, row(db).note().as_str(), row(db).hot()), (1, "Port 3306 opened", true));
        assert_eq!((row(web).waiting, row(web).note().as_str(), row(web).hot(), row(web).expected()), (1, "1 earlier change", true, false));
        assert!(row(web).sentence(crate::now()).starts_with("1 change from an earlier scan"));
        assert_eq!((net.to_review(), net.filter("", None, true).len()), (6, 6));
        assert!(net.rows.iter().any(|r| r.hot() && r.host.display_name() == "web-01"));
    }

    #[test] fn marks_are_for_single_changes() {
        let scans = sample::history(22);
        let db: IpAddr = "192.168.10.22".parse().unwrap();
        let mut about = sample::marks(&scans);
        assert_eq!(Log::new(&scans, &about, 200, &Rules::default()).to_review(), 5);
        about[12].1.changes.insert((db, Change::Opened(PortId::tcp(3306))));
        assert_eq!(Log::new(&scans, &about, 200, &Rules::default()).to_review(), 4);
        about[12].1.devices.insert("192.168.10.21".parse().unwrap());
        assert_eq!(Log::new(&scans, &about, 200, &Rules::default()).to_review(), 3);
        let net = crate::Network::from_scans(&scans, &about[12].1, &Rules::default());
        assert_eq!((net.to_review(), net.changes_left(), net.find(db).unwrap().expected()), (3, 3, true));
    }
}
