//! What the person chose on the Settings screen. Each value is kept as a line of text, and one that cannot be read
//! any more falls back to the usual one.
use crate::report::{Format, Report};
use netsonde_core::{COMPARED, Coverage, GONE_AFTER, Ports, Profile, Rules, ScanType, Speed, Target};
use std::{collections::HashMap, path::PathBuf};

/// Which scans of a network stay in the file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Keep { All, Latest(usize), Year }

impl Keep {
    pub const CHOICES: [Keep; 4] = [Keep::All, Keep::Latest(200), Keep::Latest(50), Keep::Year];
    pub fn name(self) -> String { match self { Keep::All => "All of them".into(), Keep::Latest(n) => format!("The latest {n} of each network"), Keep::Year => "For a year".into() } }
    fn encode(self) -> String { match self { Keep::All => "all".into(), Keep::Latest(n) => n.to_string(), Keep::Year => "year".into() } }

    /// The first of these scans to list. Starts are oldest first. A scan with something left to review stays, and so does the latest.
    pub fn first(self, starts: &[i64], to_review: Option<usize>, now: i64) -> usize {
        let last = starts.len().saturating_sub(1);
        let cut = match self { Keep::All => 0, Keep::Latest(n) => starts.len().saturating_sub(n), Keep::Year => starts.iter().position(|&t| t > now - 365 * 86400).unwrap_or(last) };
        cut.min(last).min(to_review.unwrap_or(usize::MAX))
    }
    /// The first to stay in the file: some more, so that the oldest one listed has something to be compared with.
    pub fn stays(first: usize) -> usize { first.saturating_sub(COMPARED) }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Settings {
    /// Nmap itself, if not the one found in the usual places.
    pub nmap: Option<PathBuf>,
    /// Name of the scan type that the scan button starts with.
    pub kind: String,
    /// How fast the scan types that come with Netsonde are.
    pub speed: Speed,
    /// Never scanned, on any network.
    pub out: Option<Target>,
    /// Whether devices are asked for their name, model and system.
    pub ask: bool,
    /// Whether Netsonde finds the open ports itself, before nmap looks at them.
    pub fast: bool,
    pub gone: usize,
    /// Ports that are never reported as a change, as `Ports::parse` writes them.
    pub ports: String,
    pub returning: bool,
    pub keep: Keep,
    /// Where reports are saved.
    pub folder: Option<PathBuf>,
    /// File type of device lists and open ports.
    pub sheet: Format,
    pub macs: bool,
    /// Whether reports include the notes about devices.
    pub notes: bool,
    /// Percent.
    pub size: u32,
    pub clock24: bool,
    /// Whether Netsonde asks GitHub for a newer version of itself.
    pub updates: bool,
    /// Whether Netsonde stays beside the clock when its window is closed.
    pub stay: bool,
    /// Whether the icon there has one colour, like those of Windows.
    pub plain_icon: bool,
    /// What Netsonde tells with notifications of Windows: that it stays, how scans ended, what planned scans found, and new versions.
    pub tell_stays: bool,
    pub tell_scans: bool,
    pub tell_plans: bool,
    pub tell_updates: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self { nmap: None, kind: Profile::Services.label().into(), speed: Speed::Fast, out: None, ask: true, fast: true, gone: GONE_AFTER, ports: String::new(), returning: true, keep: Keep::All, folder: None, sheet: Report::Devices.usual(), macs: true, notes: false, size: 100, clock24: true, updates: true, stay: true, plain_icon: false, tell_stays: true, tell_scans: true, tell_plans: true, tell_updates: true }
    }
}

fn yes(b: bool) -> String { if b { "yes" } else { "no" }.into() }

impl Settings {
    pub const GONE: [usize; 4] = [1, 2, 3, 5];
    pub const SIZES: [u32; 4] = [90, 100, 110, 125];
    pub const SPEEDS: [(Speed, &str); 3] = [(Speed::Gentle, "Gentle"), (Speed::Normal, "Normal"), (Speed::Fast, "Fast")];

    /// Every setting with its name in the file. An empty value means nothing was chosen.
    fn lines(&self) -> [(&'static str, String); 23] {
        let path = |p: &Option<PathBuf>| p.as_ref().and_then(|p| p.to_str()).unwrap_or_default().to_string();
        [("nmap", path(&self.nmap)), ("kind", self.kind.clone()), ("speed", speed(self.speed).to_lowercase()), ("leave_out", self.out.as_ref().map(|t| t.to_string()).unwrap_or_default()), ("ask_devices", yes(self.ask)), ("find_ports", yes(self.fast)), ("gone_after", self.gone.to_string()),
            ("ignore_ports", self.ports.clone()), ("returning", yes(self.returning)), ("keep", self.keep.encode()), ("report_folder", path(&self.folder)), ("sheet", self.sheet.ending().into()), ("hardware_addresses", yes(self.macs)), ("device_notes", yes(self.notes)), ("size", self.size.to_string()), ("clock24", yes(self.clock24)), ("look_for_updates", yes(self.updates)),
            ("stay_in_tray", yes(self.stay)), ("plain_tray_icon", yes(self.plain_icon)), ("tell_stays", yes(self.tell_stays)), ("tell_scans", yes(self.tell_scans)), ("tell_plans", yes(self.tell_plans)), ("tell_updates", yes(self.tell_updates))]
    }

    /// What has to be written to go from `old` to this: `None` for a setting that is as it was at first.
    pub fn changes(&self, old: &Settings) -> Vec<(&'static str, Option<String>)> {
        let usual = Settings::default().lines();
        self.lines().into_iter().zip(old.lines()).zip(usual).filter(|((new, old), _)| new != old).map(|((new, _), usual)| (new.0, (new.1 != usual.1).then_some(new.1))).collect()
    }

    pub fn read(kept: &HashMap<String, String>) -> Self {
        let usual = Settings::default();
        let get = |name: &str| kept.get(name).map(String::as_str).filter(|v| !v.is_empty());
        let flag = |name: &str, usual: bool| match get(name) { Some("yes") => true, Some("no") => false, _ => usual };
        Self {
            nmap: get("nmap").map(Into::into), folder: get("report_folder").map(Into::into), kind: get("kind").map(Into::into).unwrap_or(usual.kind),
            speed: get("speed").and_then(|v| Self::SPEEDS.iter().find(|s| s.1.eq_ignore_ascii_case(v))).map_or(usual.speed, |s| s.0),
            out: get("leave_out").and_then(|v| Target::parse(v).ok()),
            ask: flag("ask_devices", usual.ask), fast: flag("find_ports", usual.fast),
            gone: get("gone_after").and_then(|v| v.parse().ok()).filter(|n| Self::GONE.contains(n)).unwrap_or(usual.gone),
            ports: get("ignore_ports").and_then(|v| Self::read_ports(v).ok()).unwrap_or_default(),
            returning: flag("returning", usual.returning), macs: flag("hardware_addresses", usual.macs), notes: flag("device_notes", usual.notes), clock24: flag("clock24", usual.clock24), updates: flag("look_for_updates", usual.updates),
            stay: flag("stay_in_tray", usual.stay), plain_icon: flag("plain_tray_icon", usual.plain_icon), tell_stays: flag("tell_stays", usual.tell_stays), tell_scans: flag("tell_scans", usual.tell_scans), tell_plans: flag("tell_plans", usual.tell_plans), tell_updates: flag("tell_updates", usual.tell_updates),
            keep: get("keep").and_then(|v| Keep::CHOICES.into_iter().find(|k| k.encode() == v)).unwrap_or(usual.keep),
            sheet: get("sheet").and_then(|v| Format::ALL.into_iter().find(|f| f.ending() == v)).unwrap_or(usual.sheet),
            size: get("size").and_then(|v| v.parse().ok()).filter(|n| Self::SIZES.contains(n)).unwrap_or(usual.size),
        }
    }

    /// Ports as typed, tidied. Nothing typed is no port.
    pub fn read_ports(text: &str) -> Result<String, String> {
        if text.trim_matches([' ', ',', '\t']).is_empty() { return Ok(String::new()) }
        Ports::parse(text).map(|p| match p { Ports::List(l) => l, _ => String::new() })
    }

    pub fn ignored(&self) -> Coverage { if self.ports.is_empty() { Coverage::default() } else { Coverage::parse(&self.ports) } }
    pub fn rules(&self) -> Rules { Rules { gone_after: self.gone, ignored: self.ignored(), returning: self.returning } }

    /// Those that come with Netsonde at the chosen speed, then those the person saved.
    pub fn types(&self, own: &[ScanType]) -> Vec<ScanType> { Profile::ALL.into_iter().map(|p| p.at(self.speed)).chain(own.iter().cloned()).collect() }
    /// What the scan button starts with. A type that was deleted since is not there any more.
    pub fn scan_type(&self, own: &[ScanType]) -> ScanType { self.types(own).into_iter().find(|t| t.name == self.kind).unwrap_or_else(|| Profile::Services.at(self.speed)) }

    /// Addresses left out of scans of `target`: its own, and those left out everywhere.
    pub fn left_out(&self, target: &Target, own: Option<Target>) -> Option<Target> {
        match (own, self.out.as_ref().and_then(|o| o.touching(target))) { (Some(a), Some(b)) => Some(a.and(b)), (a, b) => a.or(b) }
    }
}

pub fn speed(s: Speed) -> &'static str { Settings::SPEEDS.iter().find(|x| x.0 == s).map_or("", |x| x.1) }

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Cell, Log, Network, sample};
    use netsonde_core::{Change, Expected, Timeline};

    #[test] fn settings_survive_being_kept() {
        let usual = Settings::default();
        let s = Settings { nmap: Some("D:/Tools/nmap.exe".into()), kind: "Weekly".into(), speed: Speed::Gentle, ask: false, fast: false, out: Target::parse("10.0.0.5-9 10.1.0.0/24").ok(), gone: 5, ports: "80,49152-65535".into(), returning: false, keep: Keep::Latest(50), folder: Some("D:/Reports".into()), sheet: Format::Json, macs: false, notes: true, size: 125, clock24: false, updates: false, stay: false, plain_icon: true, tell_stays: false, tell_scans: false, tell_plans: false, tell_updates: false };
        let kept: HashMap<String, String> = s.changes(&usual).into_iter().map(|(n, v)| (n.to_string(), v.unwrap())).collect();
        assert_eq!((kept.len(), Settings::read(&kept)), (23, s.clone()));
        assert!(usual.changes(&s).iter().all(|c| c.1.is_none()), "back to the usual leaves nothing behind");
        assert!(s.changes(&s).is_empty());
        let odd = ["speed", "leave_out", "ask_devices", "find_ports", "gone_after", "ignore_ports", "returning", "keep", "sheet", "hardware_addresses", "device_notes", "size", "clock24", "look_for_updates", "stay_in_tray", "plain_tray_icon", "tell_scans"].map(|n| (n.to_string(), "?!".to_string())).into();
        assert_eq!(Settings::read(&odd), usual);
    }

    #[test] fn chooses_what_to_scan_with() {
        let own = [ScanType { name: "Weekly".into(), options: Profile::Quick.options() }];
        let mut s = Settings { kind: "Weekly".into(), speed: Speed::Normal, ..Default::default() };
        assert_eq!(s.scan_type(&own), own[0], "a saved type keeps its own speed");
        assert_eq!((s.scan_type(&[]).name.as_str(), s.scan_type(&[]).options.speed), ("Services and versions", Speed::Normal));
        s.out = Target::parse("10.0.0.5 192.168.1.0/24").ok();
        let net = Target::parse("10.0.0.0/24").unwrap();
        assert_eq!(s.left_out(&net, None).unwrap().to_string(), "10.0.0.5");
        assert_eq!(s.left_out(&net, Target::parse("10.0.0.9 10.0.0.5").ok()).unwrap().to_string(), "10.0.0.9 10.0.0.5");
        assert_eq!(s.left_out(&Target::this_pc(), None), None);
        assert_eq!((Settings::read_ports(" ").unwrap().as_str(), Settings::read_ports("80, 79").unwrap().as_str()), ("", "79-80"));
        assert!(Settings::read_ports("0").is_err());
    }

    #[test] fn old_scans_go_but_not_what_is_left_to_review() {
        let day = 86400;
        let starts: Vec<i64> = (0..300).map(|i| i * 2 * day).collect();
        let now = 600 * day;
        assert_eq!([Keep::All, Keep::Latest(50), Keep::Year].map(|k| k.first(&starts, None, now)), [0, 250, 118]);
        assert_eq!(Keep::Latest(50).first(&starts, Some(240), now), 240);
        assert_eq!((Keep::stays(250), Keep::stays(5)), (227, 0));
        assert_eq!(Keep::Year.first(&starts, None, 5000 * day), 299, "the latest stays however old it is");
        assert_eq!(Keep::Latest(50).first(&[], None, now), 0);
    }

    #[test] fn ignored_ports_are_no_change() {
        let scans = sample::history(22);
        let marks = sample::marks(&scans);
        let count = |s: &Settings| (Log::new(&scans, &marks, 200, &s.rules()).events.len(), Network::from_scans(&scans, &Expected::default(), &s.rules()).changes_left());
        let (all, now) = count(&Settings::default());
        let log = Log::new(&scans, &marks, 200, &Rules::default());
        let port = log.events.iter().find_map(|e| match e.change { Change::Opened(p) if e.scan == 12 => Some(p), _ => None }).unwrap();
        let of_port = log.events.iter().filter(|e| matches!(e.change, Change::Opened(p) | Change::Closed(p) if p == port)).count();
        let (fewer, now_fewer) = count(&Settings { ports: port.to_string(), ..Default::default() });
        assert_eq!(fewer, all - of_port);
        assert!(now_fewer < now);
    }

    #[test] fn a_reviewed_departure_stays_reviewed_when_the_rule_changes() {
        let mut scans = sample::history(22)[..8].to_vec();
        for (i, s) in scans.iter_mut().enumerate() { s.started = i as i64; s.complete = true; }
        let same = scans[0].hosts.clone();
        for (i, s) in scans.iter_mut().enumerate() { s.hosts = same.clone(); if i >= 2 { s.hosts.remove(5); } }
        let gone = same[5].addr;
        let found = |s: &Settings| (0..8).find(|&i| !Timeline::with(&scans, &s.rules()).compare(i).gone.is_empty());
        let rule = |gone| Settings { gone, ..Default::default() };
        assert_eq!([1, 2, 3, 5].map(|n| found(&rule(n))), [Some(2), Some(3), Some(4), Some(6)]);
        let mut marks = vec![Expected::default(); 8];
        marks[4].changes.insert((gone, Change::Gone));
        for (n, to) in [(1, 2), (5, 6)] { assert_eq!(Timeline::with(&scans, &rule(n).rules()).moved_marks(&marks), [(4, gone, to)]) }
        assert!(Timeline::with(&scans, &rule(3).rules()).moved_marks(&marks).is_empty());
        let about: Vec<_> = marks.into_iter().enumerate().map(|(i, m)| (i as i64, m)).collect();
        let log = Log::new(&scans, &about, 200, &rule(5).rules());
        assert_eq!([4, 6].map(|at| log.known(0, at)), [Cell::Yes, Cell::No]);
        assert!(log.sentence(&log.events[0], 9).contains("5 scans in a row"));
    }
}
