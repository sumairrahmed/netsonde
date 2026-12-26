//! What the window shows, worked out from scans. No drawing here, so it can be tested.
pub mod sample;
pub mod plans;
pub mod checks;
mod log;
mod settings;
mod topology;
pub mod report;

pub use topology::{Branch, By, Layout, RAIL_Y, ROOT_Y, TILE, branches, cabled, layout};
pub use settings::{Keep, Settings, speed};
pub use log::{Cell, Event, Log, Track, what};

use chrono::{DateTime, Local, TimeZone};
use netsonde_core::{COMPARED, Change, Comparison, Expected, Host, DeviceChange, Port, Rules, Scan, Timeline, tidy_command, PortId};
use std::{collections::HashMap, net::IpAddr, sync::atomic::{AtomicBool, Ordering}};

/// Scans in the chart. `from_scans` should get more than this, so that the oldest shown have something to compare with.
pub const SHOWN: usize = 12;

pub const GROUPS: [&str; 8] = ["Network", "Servers", "Printers", "Workstations", "Phones", "Media", "Smart home", "Unknown"];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SocketState { Open, New, Closed }

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Socket { pub port: PortId, pub service: String, pub detail: String, pub state: SocketState,
    /// What nmap's scripts reported: name and text.
    pub scripts: Vec<(String, String)>,
}

pub struct Row {
    pub host: Host,
    pub changes: Vec<Change>,
    /// Those of them marked as expected.
    pub marked: Vec<Change>,
    /// Changes that earlier scans found and nobody has marked yet.
    pub waiting: usize,
    /// Known, but missing from the previous scan.
    pub returning: bool,
    /// The earlier scan this device was compared with.
    pub since: Option<i64>,
    /// How many earlier scans there were to compare with.
    pub earlier: usize,
    pub sockets: Vec<Socket>,
    /// The scan is still going on, so nothing was compared yet.
    pub live: bool,
}

impl Row {
    /// Something about it is still to review.
    pub fn hot(&self) -> bool { self.left() + self.waiting > 0 }
    /// Changes of this scan not yet marked as expected.
    pub fn left(&self) -> usize { self.changes.iter().filter(|c| !self.marked.contains(c)).count() }
    pub fn expected(&self) -> bool { !self.changes.is_empty() && !self.hot() }

    pub fn note(&self) -> String {
        match self.changes.as_slice() {
            _ if self.earlier == 0 && !self.live => "First scan".into(),
            _ if self.live && self.waiting == 0 => String::new(),
            _ if self.left() == 0 && self.waiting > 0 => format!("{} earlier {}", self.waiting, if self.waiting == 1 { "change" } else { "changes" }),
            [] if self.returning => "Seen again".into(),
            [] if self.since.is_none() => "Not scanned before".into(),
            [] => "No change".into(),
            _ if self.expected() => "Expected".into(),
            [Change::NewDevice] => "New device".into(),
            [Change::Opened(p)] => format!("Port {p} opened"),
            [Change::Closed(p)] => format!("Port {p} closed"),
            many => format!("{} port changes", many.len()),
        }
    }

    pub fn sentence(&self, now: i64) -> String {
        if self.live && self.waiting == 0 { return "Still being scanned. Changes are worked out at the end".into() }
        if self.earlier == 0 && !self.live { return "First scan, so there is nothing to compare with yet".into() }
        if self.left() == 0 && self.waiting > 0 { return if self.waiting == 1 { "1 change from an earlier scan is still to review".into() } else { format!("{} changes from earlier scans are still to review", self.waiting) } }
        let since = self.since.map(|t| since_label(t, now)).unwrap_or_default();
        let name = |p: PortId| self.sockets.iter().find(|s| s.port == p && !s.service.is_empty())
            .map(|s| format!("Port {p} ({})", s.service)).unwrap_or(format!("Port {p}"));
        match self.changes.as_slice() {
            [] if self.returning => format!("It was missing from the scan before this one. Nothing has changed since {since}, when it was last seen"),
            [] if self.since.is_none() => "Earlier scans left this address out, so there is nothing to compare with yet".into(),
            [] => format!("No change since {since}"),
            [Change::NewDevice] if self.earlier == 1 => "This device was not in the scan before this one".into(),
            [Change::NewDevice] => format!("This device was not in any of the {} scans before this one", self.earlier),
            [Change::Opened(p)] => format!("{} is open. It was not open in the scan of {since}.", name(*p)),
            [Change::Closed(p)] => format!("{} has closed. It was open in the scan of {since}.", name(*p)),
            many => {
                let opened = many.iter().filter(|c| matches!(c, Change::Opened(_))).count();
                match (opened, many.len() - opened) { (0, n) => format!("{n} ports closed since {since}"), (n, 0) => format!("{n} ports opened since {since}"), (1, n) => format!("1 port opened and {n} closed since {since}"), (a, b) => format!("{a} ports opened and {b} closed since {since}") }
            }
        }
    }
}

pub struct Network {
    pub rows: Vec<Row>,
    pub started: Option<i64>,
    pub took: Option<i64>,
    /// The command that gave these results.
    pub command: Option<String>,
    pub before: Option<i64>,
    /// Ports looked at on each device; none if the scan only looked for devices.
    pub ports_checked: usize,
    pub opened: usize,
    pub closed: usize,
    pub new_devices: usize,
    pub gone: usize,
    pub gone_hosts: Vec<Host>,
    /// Those of them not marked as expected.
    pub gone_left: Vec<IpAddr>,
    /// Changes found by each scan, oldest first.
    pub history: Vec<(i64, usize)>,
}

impl Network {
    pub fn empty() -> Self {
        Self { rows: vec![], started: None, took: None, command: None, before: None, ports_checked: 0, opened: 0, closed: 0, new_devices: 0, gone: 0, gone_hosts: vec![], gone_left: vec![], history: vec![] }
    }

    /// Scans are oldest first; the last is shown and compared with the one before it.
    pub fn from_scans(scans: &[Scan], expected: &Expected, rules: &Rules) -> Self {
        let Some(now) = scans.last() else { return Self::empty() };
        let before = scans.len().checked_sub(2).map(|i| &scans[i]);
        let line = Timeline::with(scans, rules);
        let last = scans.len() - 1;
        let changes = line.compare(last);
        let latest = (now.started, changes.count());
        let mut net = Self::build(now, before, last.min(COMPARED), changes, expected);
        if last > 0 {
            net.history = (last.saturating_sub(SHOWN - 1).max(1)..last).map(|i| (scans[i].started, line.compare(i).count())).collect();
            net.history.push(latest);
        }
        net
    }

    fn build(now: &Scan, before: Option<&Scan>, earlier: usize, mut diffs: Comparison, expected: &Expected) -> Self {
        let all: Vec<Change> = diffs.devices.values().flat_map(|d| &d.changes).cloned().collect();
        let versions = now.args.contains("-sV");
        let rows = now.hosts.iter().map(|h| {
            let DeviceChange { changes, since, returning, closed } = diffs.devices.remove(&h.addr).unwrap_or_default();
            let new_device = changes == [Change::NewDevice];
            let socket = |p: &Port, state, detail| Socket { port: p.id(), service: p.service.clone(), detail, state, scripts: p.scripts.clone() };
            let mut sockets: Vec<Socket> = h.open_ports().map(|p| {
                let fresh = new_device || changes.contains(&Change::Opened(p.id()));
                socket(p, if fresh { SocketState::New } else { SocketState::Open }, if !now.complete && p.service.is_empty() { "Nmap has not looked at it yet".into() } else if versions { p.detail() } else { "This scan did not check versions".into() })
            }).collect();
            sockets.extend(closed.iter().map(|p| socket(p, SocketState::Closed, "No longer answers".into())));
            sockets.sort_by_key(|s| s.port);
            Row { host: h.clone(), marked: changes.iter().copied().filter(|&ch| expected.has(h.addr, ch)).collect(), changes, waiting: 0, since, returning, earlier, live: !now.complete, sockets }
        }).collect();
        let count = |f: fn(&Change) -> bool| all.iter().filter(|c| f(c)).count();
        Self {
            rows,
            started: Some(now.started),
            took: now.finished.map(|f| f - now.started),
            command: tidy_command(&now.args),
            before: before.map(|b| b.started),
            ports_checked: now.coverage.count(),
            opened: count(|c| matches!(c, Change::Opened(_))),
            closed: count(|c| matches!(c, Change::Closed(_))),
            new_devices: count(|c| matches!(c, Change::NewDevice)),
            gone: diffs.gone.len(),
            gone_left: diffs.gone.iter().map(|h| h.addr).filter(|&a| !expected.has(a, Change::Gone)).collect(),
            gone_hosts: diffs.gone,
            history: vec![],
        }
    }

    /// What a scan that is still going on has found by now. Totals and history stay those of the last one that ended.
    pub fn live(scan: &Scan, rules: &Rules, last: Self) -> Self {
        let now = Self::from_scans(std::slice::from_ref(scan), &Expected::default(), rules);
        Self { rows: now.rows, ports_checked: now.ports_checked, ..last }
    }

    /// Takes in what earlier scans left to review.
    pub fn wait(&mut self, log: &Log) {
        let mut waiting: HashMap<IpAddr, usize> = HashMap::new();
        for e in log.events.iter().filter(|e| !e.expected && e.scan != log.latest()) { if let Some(a) = log.tracks[e.track].now { *waiting.entry(a).or_default() += 1 } }
        for r in &mut self.rows { r.waiting = waiting.get(&r.host.addr).copied().unwrap_or(0) }
    }

    /// Devices with something to review.
    pub fn to_review(&self) -> usize { self.rows.iter().filter(|r| r.hot()).count() + self.gone_left.len() }
    /// Single changes to review.
    pub fn changes_left(&self) -> usize { self.rows.iter().map(Row::left).sum::<usize>() + self.gone_left.len() }
    pub fn find(&self, addr: IpAddr) -> Option<&Row> { self.rows.iter().find(|r| r.host.addr == addr) }

    pub fn filter(&self, query: &str, group: Option<&str>, changed_only: bool) -> Vec<usize> {
        (0..self.rows.len()).filter(|&i| {
            let r = &self.rows[i];
            (!changed_only || !r.changes.is_empty() || r.waiting > 0) && group.is_none_or(|g| r.host.kind.group() == g) && r.host.matches(query)
        }).collect()
    }

    /// The ports worth a column in the Services grid: changed ones first, then the most common.
    pub fn columns(&self, rows: &[usize], max: usize) -> (Vec<(PortId, String)>, usize) {
        let mut seen: HashMap<PortId, (bool, usize, &str)> = HashMap::new();
        for s in rows.iter().flat_map(|&i| &self.rows[i].sockets) {
            let e = seen.entry(s.port).or_insert((false, 0, &s.service));
            e.0 |= s.state != SocketState::Open;
            e.1 += 1;
        }
        let total = seen.len();
        let mut list: Vec<_> = seen.into_iter().collect();
        list.sort_by_key(|(p, (changed, n, _))| (!changed, usize::MAX - n, *p));
        list.truncate(max);
        list.sort_by_key(|(p, _)| *p);
        (list.into_iter().map(|(p, (_, _, s))| (p, s.to_string())).collect(), total)
    }
}

/// One line of the Scans screen: a past scan and what it found.
pub struct Past {
    pub id: i64,
    pub profile: String,
    pub started: i64,
    pub took: Option<i64>,
    pub command: Option<String>,
    pub nmap_version: String,
    pub ports_checked: usize,
    /// Over UDP.
    pub udp_checked: usize,
    pub devices: usize,
    /// Devices that were on the network but whose ports were not checked.
    pub unchecked: usize,
    pub open_ports: usize,
    /// Nothing came before it.
    pub first: bool,
    pub to_review: usize,
    /// Devices that changed: name, address, what changed, still to review.
    pub changed: Vec<(String, IpAddr, String, bool)>,
    pub gone: Vec<(String, IpAddr)>,
    /// Ports opened, ports closed, new devices.
    counts: [usize; 3],
}

impl Past {
    pub fn changes(&self) -> usize { self.counts.iter().sum::<usize>() + self.gone.len() }

    /// "1 new device, 2 ports opened".
    pub fn sentence(&self) -> String {
        if self.first { return "First scan, so there was nothing to compare with".into() }
        let [opened, closed, new] = self.counts;
        let n = |n: usize, one: &str, many: &str| (n > 0).then(|| format!("{n} {}", if n == 1 { one } else { many }));
        let parts: Vec<String> = [n(new, "new device", "new devices"), n(self.gone.len(), "device gone", "devices gone"),
            n(opened, "port opened", "ports opened"), n(closed, "port closed", "ports closed")].into_iter().flatten().collect();
        if parts.is_empty() { "Nothing changed".into() } else { parts.join(", ") }
    }
}

/// Every scan with what it changed. Scans are oldest first, as is the result; `about` has the id, profile and
/// expected changes of each.
pub fn past(scans: &[Scan], about: Vec<(i64, String, Expected)>, rules: &Rules) -> Vec<Past> {
    let line = Timeline::with(scans, rules);
    about.into_iter().zip(scans).enumerate().map(|(i, ((id, profile, expected), scan))| {
        let net = Network::build(scan, i.checked_sub(1).map(|b| &scans[b]), i.min(COMPARED), line.compare(i), &expected);
        Past {
            id, profile, started: scan.started, took: net.took, nmap_version: scan.nmap_version.clone(), ports_checked: scan.coverage.count(), udp_checked: scan.udp.count(),
            devices: net.rows.len(), unchecked: if net.ports_checked == 0 { 0 } else { net.rows.iter().filter(|r| r.host.quiet).count() },
            open_ports: scan.hosts.iter().map(|h| h.open_ports().count()).sum(), first: i == 0, to_review: net.to_review(),
            changed: net.rows.iter().filter(|r| !r.changes.is_empty()).map(|r| (r.host.display_name(), r.host.addr, r.note(), r.hot())).collect(),
            gone: net.gone_hosts.iter().map(|h| (h.display_name(), h.addr)).collect(),
            counts: [net.opened, net.closed, net.new_devices], command: net.command,
        }
    }).collect()
}

/// "41 seconds" or "1 min 22 s".
pub fn duration(s: i64) -> String {
    match s { 1 => "1 second".into(), ..60 => format!("{s} seconds"), 60..3600 => format!("{} min {} s", s / 60, s % 60), _ => format!("{} h {} min", s / 3600, s % 3600 / 60) }
}

fn local(ts: i64) -> Option<DateTime<Local>> { Local.timestamp_opt(ts, 0).single() }

static HALF_DAYS: AtomicBool = AtomicBool::new(false);
/// Writes times as 9:14 AM from now on, or as 09:14.
pub fn use_24_hours(yes: bool) { HALF_DAYS.store(!yes, Ordering::Relaxed) }
fn clock(t: &DateTime<Local>) -> String { time_of(t, HALF_DAYS.load(Ordering::Relaxed)) }
fn time_of(t: &DateTime<Local>, half_days: bool) -> String { t.format(if half_days { "%-I:%M %p" } else { "%H:%M" }).to_string() }

/// "25 December", with the year if it is not plain which one is meant.
fn day(t: &DateTime<Local>, now: i64) -> String { t.format(if (now - t.timestamp()).abs() > 200 * 86400 { "%-d %B %Y" } else { "%-d %B" }).to_string() }

/// "09:14 today" or "12 December".
pub fn since_label(ts: i64, now: i64) -> String {
    match (local(ts), local(now)) {
        (Some(t), Some(n)) if t.date_naive() == n.date_naive() => format!("{} today", clock(&t)),
        (Some(t), _) => day(&t, now),
        _ => "an earlier scan".into(),
    }
}

/// "today at 09:14" or "12 December at 09:14".
pub fn when(ts: i64, now: i64) -> String {
    match (local(ts), local(now)) {
        (Some(t), Some(n)) if t.date_naive() == n.date_naive() => format!("today at {}", clock(&t)),
        (Some(t), _) => format!("{} at {}", day(&t, now), clock(&t)),
        _ => "at an unknown time".into(),
    }
}

/// "25 Dec" and "09:14", for narrow columns.
pub fn day_and_time(ts: i64) -> (String, String) { local(ts).map(|t| (t.format("%-d %b").to_string(), clock(&t))).unwrap_or_default() }

/// "2026-12-25-0914", for file names.
pub fn file_stamp(ts: i64) -> String { local(ts).map(|t| t.format("%Y-%m-%d-%H%M").to_string()).unwrap_or_default() }

pub fn now() -> i64 { Local::now().timestamp() }

#[cfg(test)]
mod tests {
    use super::*;
    
    #[test] fn sample_matches_the_design() {
        let net = sample::network(22);
        assert_eq!((net.rows.len(), net.to_review()), (22, 5));
        assert_eq!((net.opened, net.closed, net.new_devices, net.gone), (3, 1, 1, 0));
        let count = |q, g, c| net.filter(q, g, c).len();
        assert_eq!([count("port:3389", None, false), count("", None, true), count("", Some("Servers"), false), count("zzz", None, false)], [4, 5, 6, 0]);
        let p = net.rows.iter().find(|r| r.host.display_name() == "printer-02").unwrap();
        assert_eq!(p.sockets.iter().map(|s| (s.port.number, s.state)).collect::<Vec<_>>(), [(80, SocketState::Open), (443, SocketState::Closed), (9100, SocketState::Open)]);
        assert_eq!(p.note(), "Port 443 closed");
        assert!(p.sentence(now()).starts_with("Port 443 (https) has closed"));
        let (cols, total) = net.columns(&net.filter("", None, false), 10);
        assert_eq!((cols.len(), total), (10, 10));
    }

    #[test] fn a_scan_under_way_claims_nothing() {
        let scans = sample::scans(22);
        let whole = Network::from_scans(&scans, &Expected::default(), &Rules::default());
        let history = whole.history.clone();
        let mut part = scans[1].clone();
        part.complete = false;
        part.hosts.truncate(9);
        part.hosts[2].ports = vec![Port { number: 80, protocol: "tcp".into(), state: "open".into(), ..Default::default() }];
        let net = Network::live(&part, &Rules::default(), whole);
        assert_eq!((net.rows.len(), net.history, net.opened), (9, history, 3));
        assert!(net.rows.iter().all(|r| r.live && !r.hot() && r.changes.is_empty() && r.note().is_empty() && r.sentence(now()).starts_with("Still being scanned")));
        assert_eq!(net.rows[2].sockets[0].detail, "Nmap has not looked at it yet");
    }

    #[test] fn expected_changes_leave_the_review_list() {
        let mut net = sample::network(22);
        net.rows.iter_mut().find(|r| r.hot()).map(|r| r.marked = r.changes.clone());
        assert_eq!(net.to_review(), 4);
        assert_eq!(net.filter("", None, true).len(), 5, "still listed as changed");
    }

    #[test] fn a_quick_scan_does_not_claim_versions_are_unknown() {
        let mut scans = sample::scans(22);
        scans[1].args = "nmap -sT -F".into();
        let net = Network::from_scans(&scans, &Expected::default(), &Rules::default());
        assert_eq!(net.rows[0].sockets[0].detail, "This scan did not check versions");
    }

    #[test] fn a_returning_device_is_not_an_alert() {
        let [mut a, b] = sample::scans(22);
        a.hosts = b.hosts.clone();
        let mut gap = b.clone();
        gap.hosts.retain(|h| h.display_name() != "ws-101");
        let net = Network::from_scans(&[a, gap, b], &Expected::default(), &Rules::default());
        let r = net.rows.iter().find(|r| r.host.display_name() == "ws-101").unwrap();
        assert_eq!((net.to_review(), net.new_devices, net.gone, r.note().as_str()), (0, 0, 0, "Seen again"));
        assert!(r.sentence(now()).starts_with("It was missing from the scan before this one"));
        assert_eq!(net.history.iter().map(|h| h.1).collect::<Vec<_>>(), [0, 0]);
    }

    #[test] fn past_scans_agree_with_the_chart() {
        let scans = sample::history(22);
        let about = (0..scans.len()).map(|i| (i as i64, "Quick".into(), Expected::default())).collect();
        // Both from the same scans: made twice, their times could be a second apart.
        let (past, net) = (past(&scans, about, &Rules::default()), Network::from_scans(&scans, &Expected::default(), &Rules::default()));
        assert_eq!(past[1..].iter().map(|p| (p.started, p.changes())).collect::<Vec<_>>(), net.history);
        assert_eq!(past.iter().map(Past::changes).collect::<Vec<_>>(), [0, 2, 0, 3, 1, 0, 4, 0, 1, 2, 0, 1, 5]);
        assert!(past[0].first && !past[1].first);
        let last = past.last().unwrap();
        assert_eq!((last.devices, last.to_review, last.changed.len(), last.sentence().as_str()), (22, 5, 5, "1 new device, 3 ports opened, 1 port closed"));
        assert_eq!(past[2].sentence(), "Nothing changed");
        assert_eq!([1, 41, 82, 3700].map(duration), ["1 second", "41 seconds", "1 min 22 s", "1 h 1 min"]);
    }

    #[test] fn a_first_scan_reports_no_changes() {
        let scans = sample::scans(22);
        let net = Network::from_scans(&scans[1..], &Expected::default(), &Rules::default());
        assert_eq!((net.to_review(), net.history.len(), net.before), (0, 0, None));
        assert!(net.rows[0].sentence(now()).starts_with("First scan"));
    }

    #[test] fn writes_times_both_ways() {
        let t = |h, m| Local.with_ymd_and_hms(2026, 12, 25, h, m, 0).unwrap();
        assert_eq!([time_of(&t(0, 5), true), time_of(&t(12, 0), true), time_of(&t(21, 14), true), time_of(&t(9, 14), false)], ["12:05 AM", "12:00 PM", "9:14 PM", "09:14"]);
    }

    #[test] fn old_dates_have_a_year() {
        use chrono::TimeZone;
        let at = |y, m, d| Local.with_ymd_and_hms(y, m, d, 9, 0, 0).unwrap().timestamp();
        let now = at(2027, 1, 3);
        assert_eq!([since_label(at(2026, 12, 25), now), since_label(at(2025, 12, 25), now), since_label(at(2026, 2, 1), now)], ["25 December", "25 December 2025", "1 February 2026"]);
        assert!(when(at(2023, 11, 15), now).starts_with("15 November 2023 at "));
    }
}
