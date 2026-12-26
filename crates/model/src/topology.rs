//! The map: the router on top, and under it a branch for each kind of device. Where things go is worked out here, without
//! drawing anything. A scan sees every device one step from the router, so the branches are groups and not cables.
use crate::{GROUPS, Network};
use netsonde_core::{Cabling, Host, Kind, brand};
use std::{collections::HashMap, net::IpAddr};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum By { #[default] Type, Vendor, System,
    /// By the switch they are plugged into, if switches were asked.
    Cable,
}

impl By {
    /// The groupings that need nothing but a scan.
    pub const ALL: [By; 3] = [By::Type, By::Vendor, By::System];
    pub fn name(self) -> &'static str { match self { By::Type => "Type", By::Vendor => "Vendor", By::System => "System", By::Cable => "Cables" } }
}

/// Branches side by side. More than this is a list and not a map, so the smallest ones are put together.
const BRANCHES: usize = 9;
/// Devices drawn in one branch, with the rest a click away in the list. In a large network fewer of each, so that names
/// stay large enough to be read.
fn each(devices: usize) -> usize { if devices <= 40 { 24 } else { 8 } }
const OTHERS: &str = "Others";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Branch {
    pub name: String,
    /// Places of its devices in the network, in the order of their addresses.
    pub rows: Vec<usize>,
    /// Those there is no room for.
    pub more: Vec<usize>,
    /// How many have something to review.
    pub changed: usize,
}

impl Branch { pub fn count(&self) -> usize { self.rows.len() + self.more.len() } }

fn vendor(h: &Host) -> String {
    match h.maker.as_deref().or(h.vendor.as_deref()) { Some(v) => brand(v).into(), None if h.private() => "Private address".into(), None => "Vendor unknown".into() }
}

/// "Windows 11 Pro 26H2" is Windows, and "Linux, probably" is Linux.
fn system(h: &Host) -> String {
    let Some(os) = h.os.as_deref() else { return "Not identified".into() };
    for family in ["Windows Server", "Windows", "Android", "macOS", "iOS", "iPadOS"] { if os.starts_with(family) { return family.into() } }
    if os.contains(" or ") { return os.into() }
    let words: Vec<&str> = os.split(',').next().unwrap_or(os).split(' ').take_while(|w| !w.starts_with(|c: char| c.is_ascii_digit())).collect();
    if words.is_empty() { os.into() } else { words.join(" ") }
}

/// The device everything hangs on, a router if there is one, and the others in branches.
pub fn branches(net: &Network, by: By) -> (Option<usize>, Vec<Branch>) {
    let root = net.rows.iter().position(|r| r.host.kind == Kind::Router).or_else(|| net.rows.iter().position(|r| r.host.is_this_pc()));
    let mut list: Vec<(String, Vec<usize>)> = vec![];
    let mut at = std::collections::HashMap::new();
    for (i, r) in net.rows.iter().enumerate().filter(|(i, _)| Some(*i) != root) {
        let name = match by { By::Type => r.host.kind.group().to_string(), By::Vendor => vendor(&r.host), By::System => system(&r.host), By::Cable => String::new() };
        let k = *at.entry(name.clone()).or_insert_with(|| { list.push((name, vec![])); list.len() - 1 });
        list[k].1.push(i);
    }
    if by == By::Type { list.sort_by_key(|b| GROUPS.iter().position(|g| *g == b.0)) } else {
        let vague = |n: &str| ["Private address", "Vendor unknown", "Not identified"].contains(&n);
        list.sort_by(|a, b| vague(&a.0).cmp(&vague(&b.0)).then(b.1.len().cmp(&a.1.len())).then(a.0.cmp(&b.0)));
        if list.len() > BRANCHES {
            let (keep, rest): (Vec<_>, Vec<_>) = list.into_iter().enumerate().partition(|(i, b)| *i < BRANCHES - 3 || vague(&b.0));
            list = keep.into_iter().map(|b| b.1).collect();
            let mut rest: Vec<usize> = rest.into_iter().flat_map(|b| b.1.1).collect();
            rest.sort();
            list.push((OTHERS.into(), rest));
        }
    }
    let each = each(net.rows.len());
    let list = list.into_iter().map(|(name, mut rows)| {
        let changed = rows.iter().filter(|&&i| net.rows[i].hot()).count();
        let mut more = vec![];
        if rows.len() > each {
            // What needs a look, and what someone gave a name, is worth its place.
            rows.sort_by_key(|&i| { let r = &net.rows[i]; (!r.hot(), r.host.given.is_none(), i) });
            more = rows.split_off(each - 1);
            rows.sort();
            more.sort();
        }
        Branch { name, rows, more, changed }
    }).collect();
    (root, list)
}

const LOOSE: &str = "On no switch";

/// A branch for each switch, with the devices plugged into it in the order of its ports, and what there is to say about
/// the cable of each. The last branch is for devices that no switch sees.
pub fn cabled(net: &Network, c: &Cabling) -> (Option<usize>, Vec<Branch>, HashMap<usize, String>) {
    let root = net.rows.iter().position(|r| r.host.kind == Kind::Router);
    // "Gi1/0/5" speaks for itself, and "5" does not.
    let port = |name: &str| if name.starts_with(|c: char| c.is_ascii_digit()) { format!("Port {name}") } else { name.to_string() };
    let mut notes = HashMap::new();
    let mut on: Vec<Vec<(usize, usize)>> = vec![vec![]; c.switches.len()];
    let mut loose = vec![];
    for (i, r) in net.rows.iter().enumerate() {
        let is_switch = c.switches.iter().position(|s| IpAddr::V4(s.addr) == r.host.addr);
        let cable = r.host.mac.as_deref().and_then(|m| c.find(&m.to_uppercase()));
        if let Some(x) = cable {
            let j = &c.switches[x.switch].jacks[x.jack];
            // One cable can carry several devices, and then there is something in between that was not asked.
            notes.insert(i, if x.shared > 1 { format!("{}, shared", port(&j.name)) } else { port(&j.name) });
        }
        if let Some(s) = is_switch {
            let up = (0..c.switches[s].jacks.len()).find_map(|j| c.leads_to(s, j));
            notes.insert(i, up.map_or_else(|| "The switch itself".into(), |o| format!("To {}", c.switches[o].name)));
            // Before everything that hangs on it.
            on[s].push((0, i));
        } else if Some(i) == root { if let (Some(x), Some(n)) = (cable, notes.get_mut(&i)) { *n = format!("{n} of {}", c.switches[x.switch].name) } }
        else if let Some(x) = cable { on[x.switch].push((x.jack + 1, i)) } else { loose.push(i) }
    }
    let each = each(net.rows.len()).max(12);
    let cut = |name: String, mut rows: Vec<usize>| { let changed = rows.iter().filter(|&&i| net.rows[i].hot()).count(); let more = if rows.len() > each { rows.split_off(each - 1) } else { vec![] }; Branch { name, rows, more, changed } };
    let mut list: Vec<Branch> = on.into_iter().zip(&c.switches).filter(|(v, _)| !v.is_empty()).map(|(mut v, s)| { v.sort(); cut(s.name.clone(), v.into_iter().map(|x| x.1).collect()) }).collect();
    if !loose.is_empty() { list.push(cut(LOOSE.into(), loose)) }
    (root, list, notes)
}

/// Measures of the drawing at its usual size.
pub const TILE: f32 = 52.;
const COLUMN: f32 = 184.;
const ROW: f32 = 72.;
const GAP: f32 = 16.;
/// Names reach a little beyond their column, which shows only at the last one.
const LAST: f32 = 24.;
/// From the line that comes down to the middle of a device.
const ARM: f32 = 24. + TILE / 2.;
pub const ROOT_Y: f32 = 100.;
pub const RAIL_Y: f32 = 158.;
const FIRST_Y: f32 = RAIL_Y + 70.;

/// Where the devices of one branch go.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Spot {
    /// The lines that come down, one for each column.
    pub trunks: Vec<f32>,
    /// Middle of each device, with its line, in the order of the branch. The last one is for those without room.
    pub nodes: Vec<(f32, f32, usize)>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Layout { pub width: f32, pub height: f32, pub root: f32, pub spots: Vec<Spot> }

/// Fills a view of this size as well as possible: short branches in a wide one, long ones in a tall one.
pub fn layout(branches: &[Branch], view: (f32, f32)) -> Layout {
    let sizes: Vec<usize> = branches.iter().map(|b| b.rows.len() + !b.more.is_empty() as usize).collect();
    let longest = sizes.iter().copied().max().unwrap_or(0).max(1);
    let size = |rows: usize| {
        let columns: usize = sizes.iter().map(|n| n.div_ceil(rows)).sum();
        (columns.max(1) as f32 * (COLUMN + GAP) - GAP + LAST, FIRST_Y + (longest.min(rows) - 1) as f32 * ROW + TILE / 2. + 12.)
    };
    let fit = |rows: usize| { let (w, h) = size(rows); (view.0 / w).min(view.1 / h) };
    let rows = (2..=12.min(longest).max(2)).max_by(|&a, &b| fit(a).total_cmp(&fit(b))).unwrap_or(2);
    let (width, height) = size(rows);
    let mut x = 10.;
    let spots = sizes.iter().map(|&n| {
        let mut s = Spot::default();
        for c in 0..n.div_ceil(rows) {
            s.trunks.push(x);
            for r in 0..rows.min(n - c * rows) { s.nodes.push((x + ARM, FIRST_Y + r as f32 * ROW, c)) }
            x += COLUMN + GAP;
        }
        s
    }).collect();
    Layout { width, height, root: width / 2., spots }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sample;

    #[test] fn every_device_is_there_once_however_many() {
        for n in [22, 300, 10_000] {
            let net = sample::network(n);
            for by in By::ALL {
                let (root, list) = branches(&net, by);
                let mut all: Vec<usize> = list.iter().flat_map(|b| b.rows.iter().chain(&b.more).copied()).chain(root).collect();
                all.sort();
                assert_eq!(all, (0..net.rows.len()).collect::<Vec<_>>(), "{n} {by:?}");
                assert!(list.len() <= BRANCHES && list.iter().all(|b| b.rows.len() <= each(n) && b.changed <= b.count()));
                assert_eq!(list.iter().map(|b| b.changed).sum::<usize>(), net.rows.iter().filter(|r| r.hot()).count());
            }
        }
    }

    #[test] fn groups_read_as_people_would_say_them() {
        let net = sample::network(22);
        let names = |by| branches(&net, by).1.iter().map(|b| format!("{} {}", b.name, b.count())).collect::<Vec<_>>();
        assert_eq!(names(By::Type), ["Network 4", "Servers 6", "Printers 3", "Workstations 7", "Unknown 1"]);
        let systems = names(By::System);
        assert!(["Windows 7", "Windows Server 3", "Debian 3", "HP firmware 3", "Cisco IOS 2"].iter().all(|s| systems.iter().any(|x| x == s)), "{systems:?}");
        assert!(names(By::Vendor).contains(&"Lenovo 7".to_string()) && names(By::Vendor).last().unwrap().starts_with("Private address"));
        // The one that changed is drawn even in a crowd.
        let big = sample::network(10_000);
        for b in branches(&big, By::Type).1 { let hot = |l: &[usize]| l.iter().filter(|&&i| big.rows[i].hot()).count(); assert!(hot(&b.more) == 0 || hot(&b.rows) == each(10_000) - 1) }
    }

    #[test] fn shows_devices_on_the_ports_of_their_switch() {
        use netsonde_core::{Jack, Switch};
        let mut net = sample::network(22);
        for (i, r) in net.rows.iter_mut().enumerate() { r.host.mac = Some(format!("02:00:00:00:00:{i:02x}")) }
        let root = net.rows.iter().position(|r| r.host.kind == Kind::Router).unwrap();
        let mac = |i: usize| format!("02:00:00:00:00:{i:02X}");
        let IpAddr::V4(at) = net.rows[1].host.addr else { panic!() };
        assert_ne!(root, 1);
        let jack = |name: &str, macs: Vec<String>| Jack { name: name.into(), macs, ..Default::default() };
        let c = Cabling { at: 0, switches: vec![Switch { addr: at, name: "sw-1".into(), about: String::new(), own: vec![mac(1)], jacks: vec![jack("1", vec![mac(root)]), jack("2", vec![mac(9)]), jack("3", vec![mac(4), mac(5)])] }] };
        let (r, list, notes) = cabled(&net, &c);
        assert_eq!((r, list.len(), list[0].name.as_str(), &list[0].rows, list[1].name.as_str()), (Some(root), 2, "sw-1", &vec![1, 9, 4, 5], LOOSE));
        assert_eq!([&notes[&root], &notes[&9], &notes[&4], &notes[&1]], ["Port 1 of sw-1", "Port 2", "Port 3, shared", "The switch itself"]);
        let all: usize = list.iter().map(Branch::count).sum();
        assert_eq!(all, net.rows.len() - 1, "every device once");
    }

    #[test] fn nothing_is_drawn_on_top_of_something_else() {
        for (n, view) in [(22, (900., 700.)), (300, (900., 700.)), (10_000, (2000., 600.)), (300, (500., 1500.))] {
            let l = layout(&branches(&sample::network(n), By::Type).1, view);
            let all: Vec<(f32, f32)> = l.spots.iter().flat_map(|s| &s.nodes).map(|p| (p.0, p.1)).collect();
            for (i, a) in all.iter().enumerate() {
                assert!(a.0 > 0. && a.0 + TILE / 2. + 122. <= l.width && a.1 > RAIL_Y && a.1 < l.height, "{a:?} in {} x {}", l.width, l.height);
                for b in &all[..i] { assert!((a.0 - b.0).abs() >= COLUMN - 1. || (a.1 - b.1).abs() >= ROW - 1.) }
            }
            for s in &l.spots { for p in &s.nodes { assert_eq!(p.0, s.trunks[p.2] + ARM) } }
        }
        assert_eq!(layout(&[], (900., 700.)).spots.len(), 0);
    }
}
