//! Names and notes that the person gives to devices.
use crate::{Host, Target};
use std::{collections::{HashMap, HashSet}, net::IpAddr};

pub const NAME_MOST: usize = 60;
pub const NOTE_MOST: usize = 1000;

/// What the person wrote about one device. It belongs to the hardware address if that is known, on every network, and
/// otherwise to the address on that target.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Label { pub id: i64, pub target: Target, pub addr: IpAddr, pub mac: String, pub name: String, pub note: String }

impl Label { pub fn is_empty(&self) -> bool { self.name.is_empty() && self.note.is_empty() } }

pub fn tidy_name(text: &str) -> String { text.split(|c: char| c.is_whitespace() || c.is_control()).filter(|w| !w.is_empty()).collect::<Vec<_>>().join(" ").chars().take(NAME_MOST).collect::<String>().trim_end().into() }
/// Keeps the lines as they were written.
pub fn tidy_note(text: &str) -> String {
    let lines: Vec<String> = text.lines().map(|l| l.replace('\t', " ").chars().filter(|c| !c.is_control()).collect::<String>().trim_end().to_string()).collect();
    lines.join("\n").trim().chars().take(NOTE_MOST).collect::<String>().trim_end().into()
}

/// Hardware addresses that several devices of a scan have. A Wi-Fi repeater, for one, answers for all behind it.
pub fn shared<'a>(hosts: impl IntoIterator<Item = &'a Host>) -> HashSet<String> {
    let (mut once, mut more) = (HashSet::new(), HashSet::new());
    for m in hosts.into_iter().filter_map(|h| h.mac.as_deref()) { if !once.insert(m) { more.insert(m.to_string()); } }
    more
}

#[derive(Clone, Debug, Default)]
pub struct Labels(Vec<Label>);

impl From<Vec<Label>> for Labels { fn from(list: Vec<Label>) -> Self { Self(list) } }

impl Labels {
    pub fn is_empty(&self) -> bool { self.0.is_empty() }

    fn find<'a>(&'a self, by_mac: Option<&[&'a Label]>, target: &Target, h: &Host, shared: bool) -> Option<&'a Label> {
        let same = by_mac.unwrap_or_default();
        same.iter().find(|l| l.addr == h.addr).or(same.first().filter(|_| !shared && same.len() == 1)).copied()
            .or_else(|| self.0.iter().find(|l| l.mac.is_empty() && l.addr == h.addr && l.target == *target))
    }

    /// Writes names and notes on the devices of one scan.
    pub fn apply<'a>(&self, target: &Target, hosts: impl IntoIterator<Item = &'a mut Host>) {
        let mut hosts: Vec<&mut Host> = hosts.into_iter().collect();
        let shared = if self.is_empty() { HashSet::new() } else { shared(hosts.iter().map(|h| &**h)) };
        let mut by_mac: HashMap<&str, Vec<&Label>> = HashMap::new();
        for l in self.0.iter().filter(|l| !l.mac.is_empty()) { by_mac.entry(&l.mac).or_default().push(l) }
        for h in &mut hosts {
            let mac = h.mac.as_deref().unwrap_or_default();
            let found = if self.is_empty() { None } else { self.find(by_mac.get(mac).map(Vec::as_slice), target, h, shared.contains(mac)) };
            let text = |f: fn(&Label) -> &String| found.map(f).filter(|t| !t.is_empty()).cloned();
            (h.given, h.note) = (text(|l| &l.name), text(|l| &l.note));
        }
    }

    /// What to keep when this is written about a device: a new label, or a change of the one it has.
    pub fn write(&self, target: &Target, h: &Host, shared: bool, name: &str, note: &str) -> Label {
        let mac = h.mac.clone().unwrap_or_default();
        let same: Vec<&Label> = self.0.iter().filter(|l| !mac.is_empty() && l.mac == mac).collect();
        let id = self.find(Some(&same), target, h, shared).map_or(0, |l| l.id);
        Label { id, target: target.clone(), addr: h.addr, mac, name: tidy_name(name), note: tidy_note(note) }
    }

    /// Takes in a label that was kept, under the number it has now.
    pub fn put(&mut self, l: Label) {
        self.0.retain(|x| x.id != l.id);
        if !l.is_empty() { self.0.push(l) }
    }
    pub fn next_id(&self) -> i64 { self.0.iter().map(|l| l.id).max().unwrap_or(0) + 1 }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn host(last: u8, mac: &str) -> Host { Host { mac: (!mac.is_empty()).then(|| mac.into()), ..Host::new([10, 0, 0, last].into()) } }
    fn keep(all: &mut Labels, t: &Target, hosts: &[Host], i: usize, name: &str, note: &str) {
        let shared = shared(hosts).contains(hosts[i].mac.as_deref().unwrap_or_default());
        let mut l = all.write(t, &hosts[i], shared, name, note);
        if l.id == 0 { l.id = all.next_id() }
        all.put(l);
    }
    fn names(all: &Labels, t: &Target, mut hosts: Vec<Host>) -> Vec<String> { all.apply(t, &mut hosts); hosts.iter().map(|h| h.given.clone().unwrap_or("-".into())).collect() }

    #[test] fn a_name_follows_the_hardware_not_the_address() {
        let (net, other) = (Target::parse("10.0.0.0/24").unwrap(), Target::parse("10.0.0.0/25").unwrap());
        let mut all = Labels::default();
        let seen = [host(5, "AA"), host(6, ""), host(7, "CC")];
        keep(&mut all, &net, &seen, 0, " Ada's \n phone ", "");
        keep(&mut all, &net, &seen, 1, "Behind the VPN", "x");
        assert_eq!(names(&all, &net, vec![host(9, "AA"), host(5, "BB"), host(6, "")]), ["Ada's phone", "-", "Behind the VPN"]);
        // Without hardware address, the same numbers elsewhere are another device.
        assert_eq!(names(&all, &other, vec![host(9, "AA"), host(6, "")]), ["Ada's phone", "-"]);
        // The hardware address becomes known later, and the label is the same one.
        keep(&mut all, &net, &[host(6, "DD")], 0, "Office", "");
        assert_eq!(names(&all, &net, vec![host(6, ""), host(8, "DD")]), ["-", "Office"]);
        assert_eq!(all.0.len(), 2);
        keep(&mut all, &net, &[host(8, "DD")], 0, " ", "\n");
        assert_eq!(all.0.len(), 1, "nothing written is no label");
    }

    #[test] fn devices_behind_a_repeater_stay_apart() {
        let net = Target::parse("10.0.0.0/24").unwrap();
        let mut all = Labels::default();
        keep(&mut all, &net, &[host(5, "AA")], 0, "Repeater", "");
        let three = || vec![host(5, "AA"), host(6, "AA"), host(7, "AA")];
        assert_eq!(names(&all, &net, three()), ["Repeater", "-", "-"]);
        keep(&mut all, &net, &three(), 1, "TV", "");
        assert_eq!(names(&all, &net, three()), ["Repeater", "TV", "-"]);
        assert_eq!(names(&all, &net, vec![host(9, "AA")]), ["-"], "it could be either");
    }

    #[test] fn text_is_tidied() {
        assert_eq!(tidy_note("  one \r\n\n\ttwo\u{7}  \n\n"), "one\n\n two");
        assert_eq!((tidy_name(&"é".repeat(99)).chars().count(), tidy_note(&"é".repeat(9999)).chars().count()), (NAME_MOST, NOTE_MOST));
        let mut h = Host { given: Some("Till 2".into()), note: Some("Ask Ada first".into()), name: Some("ws-9".into()), ..host(4, "") };
        assert!(h.display_name() == "Till 2" && h.usual_name() == "ws-9" && ["till", "ada", "ws-9"].iter().all(|q| h.matches(q)));
        Labels::default().apply(&Target::this_pc(), [&mut h]);
        assert_eq!((h.given, h.note), (None, None));
    }
}
