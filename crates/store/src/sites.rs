//! Telling networks apart that use the same addresses, such as one at home and one at work.
use crate::Store;
use rusqlite::{Connection, OptionalExtension, Result, params};
use netsonde_core::{Role, Target, read_neighbors};
use std::collections::{BTreeMap, HashMap, HashSet};

/// A network as a place, whatever its addresses are.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Site {
    /// As Windows calls it, for Wi-Fi the name of the Wi-Fi. Empty if this PC was not on it since names are kept.
    pub name: String,
    /// Its own addresses, as they were last.
    pub net: String,
    /// Hardware address of its router.
    pub router: String,
}

/// What this PC can tell about a network it is on.
#[derive(Clone, Copy, Debug, Default)]
pub struct Sign<'a> { pub windows: Option<&'a str>, pub router: Option<&'a str>, pub name: &'a str, pub wireless: bool, pub net: &'a str }

/// Pairs of routers share made-up hardware addresses (VRRP, HSRP, GLBP), which are the same ones in many places.
fn one_of_a_kind(mac: &str) -> bool { !mac.is_empty() && !["00:00:5E:00:01:", "00:00:5E:00:02:", "00:00:0C:07:AC:", "00:00:0C:9F:F", "00:07:B4:00:"].iter().any(|p| mac.starts_with(p)) }

pub(crate) const TABLES: &str = "CREATE TABLE IF NOT EXISTS sites(id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, net TEXT NOT NULL, router TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS site_marks(mark TEXT PRIMARY KEY, site INTEGER NOT NULL);";

fn marked(c: &Connection, mark: &str) -> Result<Option<u32>> { c.query_row("SELECT site FROM site_marks WHERE mark = ?1", [mark], |r| r.get(0)).optional() }
fn add_mark(c: &Connection, mark: &str, site: u32) -> Result<()> { c.execute("INSERT OR IGNORE INTO site_marks VALUES (?1, ?2)", params![mark, site]).map(|_| ()) }
fn add_site(c: &Connection, s: &Site) -> Result<u32> { c.execute("INSERT INTO sites(name, net, router) VALUES (?1, ?2, ?3)", [&s.name, &s.net, &s.router])?; Ok(c.last_insert_rowid() as u32) }

impl Store {
    pub fn sites(&self) -> Result<HashMap<u32, Site>> {
        self.0.prepare("SELECT id, name, net, router FROM sites")?.query_map([], |r| Ok((r.get(0)?, Site { name: r.get(1)?, net: r.get(2)?, router: r.get(3)? })))?.collect()
    }

    /// The number of the network this PC is on, a new one if it was never seen. `None` as long as its router is not known,
    /// because it could turn out to be one of the others.
    pub fn recognise(&self, s: &Sign) -> Result<Option<u32>> {
        let all = self.0.unchecked_transaction()?;
        let windows = s.windows.map(|w| format!("windows {w}"));
        let router = s.router.filter(|r| one_of_a_kind(r)).map(|r| format!("router {r}"));
        // The router comes first: cable and Wi-Fi of one place are two networks to Windows.
        let mut site = None;
        for m in [&router, &windows].into_iter().flatten() { if site.is_none() { site = marked(&all, m)? } }
        let id = match site {
            Some(id) => id,
            None if s.router.is_none() || (router.is_none() && windows.is_none()) => return Ok(None),
            None => add_site(&all, &Site { name: s.name.into(), net: s.net.into(), router: s.router.unwrap_or_default().into() })?,
        };
        for m in [&router, &windows].into_iter().flatten() { add_mark(&all, m, id)? }
        // The name of the Wi-Fi says more than that of a cable, which is just "Network".
        all.execute("UPDATE sites SET name = ?2 WHERE id = ?1 AND ?2 <> '' AND name <> ?2 AND (name = '' OR ?3)", params![id, s.name, s.wireless])?;
        all.execute("UPDATE sites SET net = ?2, router = coalesce(?3, router) WHERE id = ?1 AND (net <> ?2 OR router <> coalesce(?3, router))", params![id, s.net, s.router])?;
        all.commit()?;
        Ok(Some(id))
    }

    /// Scans from before networks were told apart only have their addresses. The router each one found says where it was
    /// made. What cannot be placed stays as it is, by itself.
    pub fn place_old_scans(&self) -> Result<()> {
        struct Old { id: i64, started: i64, target: String, router: Option<String>, macs: Vec<String>, site: Option<u32> }
        let all = self.0.unchecked_transaction()?;
        let near = |t: &str| Target::parse(t).is_ok_and(|t| !t.is_public() && !t.is_local());
        let mut olds: Vec<Old> = {
            let mut q = all.prepare("SELECT id, started, target, neighbors FROM scans WHERE target NOT LIKE '% @%' ORDER BY id")?;
            let rows = q.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get::<_, String>(2)?, r.get::<_, String>(3)?)))?.collect::<Result<Vec<_>>>()?;
            rows.into_iter().filter(|r| near(&r.2)).map(|(id, started, target, n)| {
                let list = read_neighbors(&n);
                let router = list.iter().find(|n| n.role == Role::Gateway && one_of_a_kind(&n.mac)).map(|n| n.mac.clone());
                Old { id, started, target, router, macs: list.into_iter().filter(|n| n.role != Role::ThisPc && one_of_a_kind(&n.mac)).map(|n| n.mac).collect(), site: None }
            }).collect()
        };
        if olds.is_empty() { return Ok(()) }
        for o in &mut olds {
            let Some(router) = &o.router else { continue };
            let mark = format!("router {router}");
            let id = match marked(&all, &mark)? { Some(id) => id, None => { let id = add_site(&all, &Site { name: String::new(), net: o.target.clone(), router: router.clone() })?; add_mark(&all, &mark, id)?; id } };
            o.site = Some(id);
        }
        // Devices found together with a router give away where scans without it were made.
        let mut homes: HashMap<String, HashSet<u32>> = HashMap::new();
        {
            let mut q = all.prepare("SELECT target, neighbors FROM scans WHERE target LIKE '% @%'")?;
            for r in q.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))? {
                let (t, n) = r?;
                if let Some(t) = Target::from_key(&t) { for n in read_neighbors(&n).into_iter().filter(|n| n.role != Role::ThisPc && one_of_a_kind(&n.mac)) { homes.entry(n.mac).or_default().insert(t.site()); } }
            }
        }
        for o in &olds { if let Some(s) = o.site { for m in &o.macs { homes.entry(m.clone()).or_default().insert(s); } } }
        for o in olds.iter_mut().filter(|o| o.site.is_none()) {
            let found: HashSet<u32> = o.macs.iter().filter_map(|m| homes.get(m)).filter(|h| h.len() == 1).flatten().copied().collect();
            if found.len() == 1 { o.site = found.into_iter().next() }
        }
        let mut by: BTreeMap<String, Vec<&Old>> = BTreeMap::new();
        for o in &olds { by.entry(o.target.clone()).or_default().push(o) }
        for (target, scans) in by {
            let key = |s: u32| format!("{target} @{s}");
            let placed: Vec<(i64, u32)> = scans.iter().filter_map(|o| Some((o.started, o.site?))).collect();
            let Some(&(_, last)) = placed.last() else { continue };
            for o in &scans { if let Some(s) = o.site { all.execute("UPDATE scans SET target = ?2 WHERE id = ?1", params![o.id, key(s)])?; } }
            // Names and what to leave out were meant for all of them.
            for s in placed.iter().map(|p| p.1).collect::<HashSet<_>>() {
                all.execute("INSERT OR IGNORE INTO names SELECT ?2, name FROM names WHERE target = ?1", [&target, &key(s)])?;
                all.execute("INSERT OR IGNORE INTO left_out SELECT ?2, addrs FROM left_out WHERE target = ?1", [&target, &key(s)])?;
            }
            // The rest goes with the scan it was made from.
            for table in ["script_runs", "reports"] {
                let rows: Vec<(i64, i64)> = all.prepare(&format!("SELECT rowid, at FROM {table} WHERE target = ?1"))?.query_map([&target], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<Result<_>>()?;
                for (row, at) in rows {
                    let from = scans.iter().rev().find(|o| o.started <= at).or(scans.first());
                    if let Some(s) = from.and_then(|o| o.site) { all.execute(&format!("UPDATE {table} SET target = ?2 WHERE rowid = ?1"), params![row, key(s)])?; }
                }
            }
            if placed.len() == scans.len() {
                all.execute("UPDATE labels SET target = ?2 WHERE target = ?1", [&target, &key(last)])?;
                for table in ["names", "left_out"] { all.execute(&format!("DELETE FROM {table} WHERE target = ?1"), [&target])?; }
            }
        }
        all.commit()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Saved, ScriptRecord};
    use netsonde_core::{Neighbor, Plan, Profile, parse_xml};

    const HOME: &str = "98:03:8E:00:00:01";
    const WORK: &str = "3C:D9:2B:00:00:01";
    fn sign<'a>(windows: Option<&'a str>, router: Option<&'a str>, name: &'a str, wireless: bool) -> Sign<'a> { Sign { windows, router, name, wireless, net: "192.168.0.0/24" } }

    #[test] fn networks_with_the_same_addresses_are_told_apart() {
        let s = Store::in_memory().unwrap();
        let see = |w: Option<&str>, r: Option<&str>, name: &str, wireless| s.recognise(&sign(w, r, name, wireless)).unwrap();
        assert_eq!(see(Some("{A}"), None, "Home Wifi", true), None, "not before the router is known");
        let home = see(Some("{A}"), Some(HOME), "Home Wifi", true);
        let work = see(Some("{B}"), Some(WORK), "Office Wifi", true);
        assert!(home.is_some() && work.is_some() && home != work);
        // By cable at home it is the same place, and keeps the better name.
        assert_eq!(see(Some("{C}"), Some(HOME), "Network 2", false), home);
        assert_eq!(s.sites().unwrap()[&home.unwrap()].name, "Home Wifi");
        // Reconnecting, before the router answered; a new router; a renamed Wi-Fi.
        assert_eq!([see(Some("{A}"), None, "Home Wifi", true), see(Some("{A}"), Some("98:03:8E:00:00:02"), "Home 5G", true)], [home; 2]);
        assert_eq!(s.sites().unwrap()[&home.unwrap()], Site { name: "Home 5G".into(), net: "192.168.0.0/24".into(), router: "98:03:8E:00:00:02".into() });
        // The router decides, even if Windows takes one for the other.
        assert_eq!(see(Some("{A}"), Some(WORK), "Office Wifi", true), work);
        // A shared address of a pair of routers says nothing by itself.
        let (one, two) = (see(Some("{D}"), Some("00:00:5E:00:01:01"), "North", true), see(Some("{E}"), Some("00:00:5E:00:01:01"), "South", true));
        assert!(one.is_some() && two.is_some() && one != two && see(None, Some("00:00:5E:00:01:01"), "", false).is_none());
    }

    #[test] fn old_scans_go_to_the_network_of_their_router() {
        let s = Store::in_memory().unwrap();
        let net = Target::parse("192.168.0.0/24").unwrap();
        let one = Target::parse("192.168.0.9").unwrap();
        let far = Target::parse("10.9.0.0/24").unwrap();
        let at = |last: u8, mac: &str, role| Neighbor { addr: [192, 168, 0, last].into(), mac: mac.into(), vendor: String::new(), role, clues: vec![] };
        let mut t = 0;
        let mut scan = |target: &Target, list: &[Neighbor]| {
            t += 10;
            let xml = format!("<nmaprun start='{t}'><runstats><finished exit='success'/></runstats></nmaprun>").into_bytes();
            s.save(&Plan { target: target.clone(), exclude: None, options: Profile::Quick.options() }, &parse_xml(&xml).unwrap(), "Quick", &xml, list).unwrap()
        };
        let pc = at(2, "A0:00:00:00:00:02", Role::ThisPc);
        let ids = [
            scan(&net, &[at(1, HOME, Role::Gateway), pc.clone()]),
            scan(&net, &[at(1, WORK, Role::Gateway), at(9, "AC:00:00:00:00:09", Role::Device), pc.clone()]),
            scan(&one, &[at(9, "AC:00:00:00:00:09", Role::Device)]),
            scan(&one, &[pc.clone()]),
            scan(&far, &[]),
            scan(&Target::this_pc(), &[]),
        ];
        s.set_name(&net, Some("Mine")).unwrap();
        s.set_left_out(&net, Some(&one)).unwrap();
        for at in [15, 25] { s.add_script_run(&net, &ScriptRecord { at, scripts: vec![format!("s{at}")], args: String::new(), hosts: vec![], xml: vec![] }).unwrap() }
        s.add_report(&net, &Saved { path: "C:/a.csv".into(), report: "Devices".into(), at: 99 }).unwrap();
        for _ in 0..2 { s.place_old_scans().unwrap() }

        let home = s.recognise(&sign(Some("{A}"), Some(HOME), "Home Wifi", true)).unwrap().unwrap();
        let work = s.recognise(&sign(Some("{B}"), Some(WORK), "Office Wifi", true)).unwrap().unwrap();
        let (h, w) = (net.clone().at(home), net.clone().at(work));
        let list = |t: &Target| s.starts(t).unwrap().into_iter().map(|x| x.0).collect::<Vec<_>>();
        assert_eq!([list(&h), list(&w), list(&net)], [vec![ids[0]], vec![ids[1]], vec![]]);
        assert_eq!([list(&one.clone().at(work)), list(&one)], [vec![ids[2]], vec![ids[3]]], "only what is certain is moved");
        assert_eq!([list(&far), list(&Target::this_pc())], [vec![ids[4]], vec![ids[5]]]);
        assert_eq!(s.names().unwrap(), HashMap::from([(h.clone(), "Mine".to_string()), (w.clone(), "Mine".to_string())]));
        assert_eq!([s.left_out(&h).unwrap(), s.left_out(&w).unwrap(), s.left_out(&net).unwrap()], [Some(one.clone()), Some(one), None]);
        assert_eq!([s.script_runs(&h).unwrap()[0].at, s.script_runs(&w).unwrap()[0].at], [15, 25]);
        assert_eq!((s.reports(&w).unwrap().len(), s.targets().unwrap().len()), (1, 6));
        assert_eq!((s.sites().unwrap()[&home].name.as_str(), s.sites().unwrap().len()), ("Home Wifi", 2));
    }
}
