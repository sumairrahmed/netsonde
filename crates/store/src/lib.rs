//! Scan history in one local SQLite file. The original XML is kept, so nothing nmap reported is lost.
mod sites;
pub mod import;

pub use rusqlite::Error;
pub use sites::{Sign, Site};
use rusqlite::{Connection, Result, params};
use netsonde_core::{Cabling, Change, Checked, Expected, Label, Labels, Neighbor, Options, Plan, Profile, Scan, ScanType, Target, parse_xml, read_neighbors, write_neighbors, Every, Schedule};
use std::{collections::HashMap, net::IpAddr, path::{Path, PathBuf}};

pub struct Store(Connection);

pub struct Record { pub id: i64, pub profile: String, pub options: Options, pub scan: Scan }

/// A report that was saved as a file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Saved { pub path: PathBuf, pub report: String, pub at: i64 }

/// Scripts that were run on some devices of a target, and what nmap wrote.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScriptRecord { pub at: i64, pub scripts: Vec<String>, pub args: String, pub hosts: Vec<IpAddr>, pub xml: Vec<u8> }

/// The latest scan of one kind: when it started, and how many seconds it took.
pub struct Run { pub options: Options, pub started: i64, pub took: Option<i64> }

/// Scans from before options were kept have one of the first three types, known by its name.
fn options(stored: &str, name: &str) -> Options {
    Options::decode(stored).unwrap_or_else(|| Profile::named(name).unwrap_or(Profile::Quick).options())
}

fn split(text: &str) -> Vec<String> { text.split_whitespace().map(String::from).collect() }

impl Store {
    pub fn open(path: &Path) -> Result<Self> { Self::setup(Connection::open(path)?) }
    pub fn in_memory() -> Result<Self> { Self::setup(Connection::open_in_memory()?) }

    fn setup(c: Connection) -> Result<Self> {
        c.busy_timeout(std::time::Duration::from_secs(3))?;
        c.execute_batch(
            "PRAGMA foreign_keys = ON;
             CREATE TABLE IF NOT EXISTS scans(id INTEGER PRIMARY KEY, started INTEGER NOT NULL, profile TEXT NOT NULL, complete INTEGER NOT NULL, xml BLOB NOT NULL);
             CREATE TABLE IF NOT EXISTS expected(scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE, addr TEXT NOT NULL, PRIMARY KEY(scan_id, addr));
             CREATE TABLE IF NOT EXISTS expected_changes(scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE, addr TEXT NOT NULL, change TEXT NOT NULL, PRIMARY KEY(scan_id, addr, change));
             CREATE TABLE IF NOT EXISTS left_out(target TEXT PRIMARY KEY, addrs TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS reports(path TEXT PRIMARY KEY COLLATE NOCASE, target TEXT NOT NULL, report TEXT NOT NULL, at INTEGER NOT NULL);
             CREATE TABLE IF NOT EXISTS script_runs(id INTEGER PRIMARY KEY, target TEXT NOT NULL, at INTEGER NOT NULL, scripts TEXT NOT NULL, args TEXT NOT NULL, hosts TEXT NOT NULL, xml BLOB NOT NULL);
             CREATE INDEX IF NOT EXISTS script_runs_by_target ON script_runs(target, id);
             CREATE TABLE IF NOT EXISTS settings(name TEXT PRIMARY KEY, value TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS names(target TEXT PRIMARY KEY, name TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS labels(id INTEGER PRIMARY KEY, target TEXT NOT NULL, addr TEXT NOT NULL, mac TEXT NOT NULL, name TEXT NOT NULL, note TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS places(target TEXT NOT NULL, grouping TEXT NOT NULL, addr TEXT NOT NULL, x REAL NOT NULL, y REAL NOT NULL, PRIMARY KEY(target, grouping, addr));
             CREATE TABLE IF NOT EXISTS schedules(uid TEXT PRIMARY KEY, target TEXT NOT NULL, name TEXT NOT NULL, options TEXT NOT NULL, every TEXT NOT NULL, at INTEGER NOT NULL, paused INTEGER NOT NULL DEFAULT 0, last INTEGER, result TEXT NOT NULL DEFAULT '');
             CREATE TABLE IF NOT EXISTS cabling(target TEXT PRIMARY KEY, text TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS switches(target TEXT PRIMARY KEY, addrs TEXT NOT NULL, secret BLOB NOT NULL);
             CREATE TABLE IF NOT EXISTS scan_types(name TEXT PRIMARY KEY COLLATE NOCASE, options TEXT NOT NULL);",
        )?;
        // Files from before network scanning hold scans of this computer only.
        for column in ["target TEXT NOT NULL DEFAULT '127.0.0.1'", "neighbors TEXT NOT NULL DEFAULT ''", "options TEXT NOT NULL DEFAULT ''", "took INTEGER", "checked TEXT NOT NULL DEFAULT ''"] {
            let name = column.split(' ').next().unwrap();
            let there: bool = c.query_row("SELECT count(*) FROM pragma_table_info('scans') WHERE name = ?1", [name], |r| r.get::<_, i64>(0))? > 0;
            if there { continue }
            c.execute_batch(&format!("ALTER TABLE scans ADD COLUMN {column}"))?;
            if name == "took" { add_durations(&c)? }
        }
        c.execute_batch(sites::TABLES)?;
        c.execute_batch("CREATE INDEX IF NOT EXISTS scans_by_time ON scans(target, started, id)")?;
        Ok(Self(c))
    }

    pub fn save(&self, plan: &Plan, scan: &Scan, profile: &str, xml: &[u8], neighbors: &[Neighbor]) -> Result<i64> {
        self.0.execute("INSERT INTO scans(started, profile, complete, xml, target, neighbors, options, took, checked) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![scan.started, profile, scan.complete, xml, plan.target.key(), write_neighbors(neighbors), plan.options.encode(), scan.finished.map(|f| f - scan.started), scan.checked.as_ref().map(Checked::encode).unwrap_or_default()])?;
        Ok(self.0.last_insert_rowid())
    }

    pub fn path(&self) -> Option<PathBuf> { self.0.path().filter(|p| !p.is_empty()).map(Into::into) }

    pub fn count(&self, target: &Target) -> Result<usize> {
        self.0.query_row("SELECT count(*) FROM scans WHERE complete = 1 AND target = ?1", [target.key()], |r| r.get::<_, i64>(0)).map(|n| n as usize)
    }

    /// The results exactly as nmap wrote them.
    pub fn xml(&self, scan_id: i64) -> Result<Vec<u8>> { self.0.query_row("SELECT xml FROM scans WHERE id = ?1", [scan_id], |r| r.get(0)) }

    /// Removes a scan and the marks made on it, for good.
    pub fn delete(&self, scan_id: i64) -> Result<()> { self.0.execute("DELETE FROM scans WHERE id = ?1", [scan_id]).map(|_| ()) }

    /// The latest `limit` complete scans of one target, up to and including the scan `upto` if given, oldest first.
    /// Rows that no longer parse are skipped. Devices carry the names and notes they have now.
    pub fn recent(&self, target: &Target, upto: Option<i64>, limit: u32) -> Result<Vec<Record>> {
        // By the time they were made: scans can be added later, from other programs.
        self.records("complete = 1 AND target = ?1 AND (?3 = 0 OR (started, id) <= (SELECT started, id FROM scans WHERE id = ?3)) ORDER BY started DESC, id DESC LIMIT ?2", target, limit, upto.unwrap_or(0))
    }

    /// Scans that were stopped before they were finished, the latest first. They are never compared with others.
    pub fn stopped(&self, target: &Target) -> Result<Vec<Record>> { self.records("complete = 0 AND target = ?1 AND id <= ?3 ORDER BY id LIMIT ?2", target, 50, i64::MAX).map(|mut r| { r.sort_by_key(|r| -r.id); r }) }
    pub fn stopped_one(&self, target: &Target, id: i64) -> Result<Option<Record>> { self.records("complete = 0 AND target = ?1 AND id = ?3 LIMIT ?2", target, 1, id).map(|mut r| r.pop()) }
    /// The latest complete scan, to notice when another one was added from outside this window.
    pub fn newest(&self, target: &Target) -> Result<Option<i64>> { self.0.query_row("SELECT (SELECT id FROM scans WHERE complete = 1 AND target = ?1 ORDER BY started DESC, id DESC LIMIT 1)", [target.key()], |r| r.get(0)) }

    fn records(&self, which: &str, target: &Target, limit: u32, id: i64) -> Result<Vec<Record>> {
        let mut q = self.0.prepare(&format!("SELECT id, profile, xml, neighbors, options, checked FROM scans WHERE {which}"))?;
        let rows = q.query_map(params![target.key(), limit, id], |r| Ok((r.get(0)?, r.get(1)?, r.get::<_, Vec<u8>>(2)?, r.get::<_, String>(3)?, r.get::<_, String>(4)?, r.get::<_, String>(5)?)))?;
        let labels = self.labels()?;
        let mut out = Vec::new();
        for row in rows {
            let (id, profile, xml, neighbors, stored, checked): (i64, String, _, _, _, _) = row?;
            if let Ok(mut scan) = parse_xml(&xml) { if let Some(c) = Checked::decode(&checked) { scan.add_checked(c) } scan.add_neighbors(&read_neighbors(&neighbors)); labels.apply(target, &mut scan.hosts); out.push(Record { id, options: options(&stored, &profile), profile, scan }) }
        }
        out.reverse();
        Ok(out)
    }

    /// What switches said about cables, as it was read last.
    pub fn cabling(&self, target: &Target) -> Result<Option<Cabling>> {
        let mut q = self.0.prepare("SELECT text FROM cabling WHERE target = ?1")?;
        let text = q.query_map([target.key()], |r| r.get::<_, String>(0))?.next().transpose()?;
        Ok(text.and_then(|t| Cabling::decode(&t)))
    }
    pub fn set_cabling(&self, target: &Target, c: &Cabling) -> Result<()> { self.0.execute("INSERT OR REPLACE INTO cabling VALUES (?1, ?2)", params![target.key(), c.encode()]).map(|_| ()) }
    /// Which switches to ask, with their password. It has to be encrypted already.
    pub fn switches(&self, target: &Target) -> Result<Option<(String, Vec<u8>)>> {
        let mut q = self.0.prepare("SELECT addrs, secret FROM switches WHERE target = ?1")?;
        q.query_map([target.key()], |r| Ok((r.get(0)?, r.get(1)?)))?.next().transpose()
    }
    pub fn set_switches(&self, target: &Target, addrs: &str, secret: &[u8]) -> Result<()> { self.0.execute("INSERT OR REPLACE INTO switches VALUES (?1, ?2, ?3)", params![target.key(), addrs, secret]).map(|_| ()) }

    pub fn schedules(&self) -> Result<Vec<Schedule>> {
        let mut q = self.0.prepare("SELECT uid, target, name, options, every, at, paused, last, result FROM schedules ORDER BY rowid")?;
        let rows = q.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, String>(3)?, r.get::<_, String>(4)?, r.get::<_, u16>(5)?, r.get::<_, bool>(6)?, r.get::<_, Option<i64>>(7)?, r.get::<_, String>(8)?)))?;
        let mut all = vec![];
        for row in rows { let (uid, target, name, stored, every, at, paused, last, result) = row?; if let (Some(target), Some(options), Some(every)) = (Target::from_key(&target), Options::decode(&stored), Every::decode(&every)) { all.push(Schedule { uid, target, name, options, every, at, paused, last, result }) } }
        Ok(all)
    }
    /// Adds it, or changes the one with the same `uid`.
    pub fn set_schedule(&self, s: &Schedule) -> Result<()> {
        self.0.execute("INSERT INTO schedules(uid, target, name, options, every, at, paused, last, result) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9) ON CONFLICT(uid) DO UPDATE SET target = ?2, name = ?3, options = ?4, every = ?5, at = ?6, paused = ?7, last = ?8, result = ?9",
            params![s.uid, s.target.key(), s.name, s.options.encode(), s.every.encode(), s.at, s.paused, s.last, s.result]).map(|_| ())
    }
    /// Notes how it went, without touching what the person may be changing in the window.
    pub fn schedule_ran(&self, uid: &str, at: i64, result: &str) -> Result<()> { self.0.execute("UPDATE schedules SET last = ?2, result = ?3 WHERE uid = ?1", params![uid, at, result]).map(|_| ()) }
    pub fn delete_schedule(&self, uid: &str) -> Result<()> { self.0.execute("DELETE FROM schedules WHERE uid = ?1", [uid]).map(|_| ()) }

    /// Everything scanned so far with the time of its latest scan, the most recent first.
    pub fn targets(&self) -> Result<Vec<(Target, i64)>> {
        let mut q = self.0.prepare("SELECT target, max(started) FROM scans WHERE complete = 1 GROUP BY target ORDER BY max(started) DESC, max(id) DESC")?;
        let rows = q.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get(1)?)))?;
        Ok(rows.flatten().filter_map(|(t, at)| Some((Target::from_key(&t)?, at))).collect())
    }

    /// The latest scan of each kind made of one target, the most recent first.
    pub fn runs(&self, target: &Target) -> Result<Vec<Run>> {
        let mut q = self.0.prepare("SELECT options, profile, started, took FROM scans WHERE complete = 1 AND target = ?1 ORDER BY started DESC, id DESC LIMIT 500")?;
        let rows = q.query_map([target.key()], |r| Ok(Run { options: options(&r.get::<_, String>(0)?, &r.get::<_, String>(1)?), started: r.get(2)?, took: r.get(3)? }))?;
        let mut out: Vec<Run> = vec![];
        for run in rows { let run = run?; if !out.iter().any(|o| o.options == run.options) { out.push(run) } }
        Ok(out)
    }

    /// What was changed on the Settings screen, by name.
    pub fn settings(&self) -> Result<HashMap<String, String>> { self.pairs("SELECT name, value FROM settings") }
    /// `None` takes a setting back to what it was at first.
    pub fn set_setting(&self, name: &str, value: Option<&str>) -> Result<()> {
        match value {
            Some(v) => self.0.execute("INSERT OR REPLACE INTO settings VALUES (?1, ?2)", [name, v]),
            None => self.0.execute("DELETE FROM settings WHERE name = ?1", [name]),
        }.map(|_| ())
    }

    /// Names the person gave to networks.
    pub fn names(&self) -> Result<HashMap<Target, String>> { Ok(self.pairs("SELECT target, name FROM names")?.into_iter().filter_map(|(t, n)| Some((Target::from_key(&t)?, n))).collect()) }
    pub fn set_name(&self, target: &Target, name: Option<&str>) -> Result<()> {
        match name {
            Some(n) => self.0.execute("INSERT OR REPLACE INTO names VALUES (?1, ?2)", [&target.key(), n]),
            None => self.0.execute("DELETE FROM names WHERE target = ?1", [target.key()]),
        }.map(|_| ())
    }

    /// Names and notes the person gave to devices.
    pub fn labels(&self) -> Result<Labels> {
        let mut q = self.0.prepare("SELECT id, target, addr, mac, name, note FROM labels ORDER BY id")?;
        let rows = q.query_map([], |r| Ok((r.get(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get(3)?, r.get(4)?, r.get(5)?)))?.collect::<Result<Vec<_>>>()?;
        Ok(rows.into_iter().filter_map(|(id, t, a, mac, name, note)| Some(Label { id, target: Target::from_key(&t)?, addr: a.parse().ok()?, mac, name, note })).collect::<Vec<_>>().into())
    }
    /// Keeps a label, and returns the number it has. One without a name and a note is removed.
    pub fn set_label(&self, l: &Label) -> Result<i64> {
        if l.is_empty() { return self.0.execute("DELETE FROM labels WHERE id = ?1", [l.id]).map(|_| l.id) }
        self.0.execute("INSERT OR REPLACE INTO labels VALUES (?1, ?2, ?3, ?4, ?5, ?6)", params![(l.id != 0).then_some(l.id), l.target.key(), l.addr.to_string(), l.mac, l.name, l.note])?;
        Ok(if l.id != 0 { l.id } else { self.0.last_insert_rowid() })
    }

    /// How far devices were moved on the map from where they usually are, for one way of grouping them.
    pub fn places(&self, target: &Target, grouping: &str) -> Result<HashMap<IpAddr, (f32, f32)>> {
        let mut q = self.0.prepare("SELECT addr, x, y FROM places WHERE target = ?1 AND grouping = ?2")?;
        let rows = q.query_map(params![target.key(), grouping], |r| Ok((r.get::<_, String>(0)?, r.get::<_, f64>(1)? as f32, r.get::<_, f64>(2)? as f32)))?.collect::<Result<Vec<_>>>()?;
        Ok(rows.into_iter().filter_map(|(a, x, y)| Some((a.parse().ok()?, (x, y)))).collect())
    }
    pub fn set_place(&self, target: &Target, grouping: &str, addr: IpAddr, at: (f32, f32)) -> Result<()> {
        self.0.execute("INSERT OR REPLACE INTO places VALUES (?1, ?2, ?3, ?4, ?5)", params![target.key(), grouping, addr.to_string(), at.0 as f64, at.1 as f64]).map(|_| ())
    }
    pub fn clear_places(&self, target: &Target, grouping: &str) -> Result<()> { self.0.execute("DELETE FROM places WHERE target = ?1 AND grouping = ?2", params![target.key(), grouping]).map(|_| ()) }

    fn pairs(&self, sql: &str) -> Result<HashMap<String, String>> { self.0.prepare(sql)?.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?.collect() }

    /// Id and start of every scan of a target, oldest first.
    pub fn starts(&self, target: &Target) -> Result<Vec<(i64, i64)>> {
        self.0.prepare("SELECT id, started FROM scans WHERE complete = 1 AND target = ?1 ORDER BY started, id")?.query_map([target.key()], |r| Ok((r.get(0)?, r.get(1)?)))?.collect()
    }

    /// Removes every scan of a target before this one, for good.
    pub fn delete_before(&self, target: &Target, scan_id: i64) -> Result<usize> { self.0.execute("DELETE FROM scans WHERE target = ?1 AND (started, id) < (SELECT started, id FROM scans WHERE id = ?2)", params![target.key(), scan_id]) }

    /// Removes every scan of a target, the marks made on them and what scripts reported, for good. Its name stays, and so do those of its devices.
    pub fn forget(&self, target: &Target) -> Result<()> {
        let all = self.0.unchecked_transaction()?;
        for table in ["scans", "script_runs", "places", "cabling", "switches"] { all.execute(&format!("DELETE FROM {table} WHERE target = ?1"), [target.key()])?; }
        all.commit()
    }

    /// Gives the space of what was deleted back to the disk.
    pub fn shrink(&self) -> Result<()> { self.0.execute_batch("VACUUM") }
    /// Bytes in use in the file.
    pub fn size(&self) -> Result<u64> { self.0.query_row("SELECT (page_count - freelist_count) * page_size FROM pragma_page_count, pragma_freelist_count, pragma_page_size", [], |r| r.get::<_, i64>(0)).map(|n| n as u64) }

    /// Moves marks on devices that are gone to other scans: from, the address, to. All are moved, or none.
    pub fn move_gone(&self, moves: &[(i64, IpAddr, i64)]) -> Result<()> {
        let all = self.0.unchecked_transaction()?;
        for (from, addr, to) in moves {
            let (addr, gone) = (addr.to_string(), Change::Gone.encode());
            all.execute("DELETE FROM expected_changes WHERE scan_id = ?1 AND addr = ?2 AND change = ?3", params![from, addr, gone])?;
            all.execute("INSERT OR IGNORE INTO expected_changes VALUES (?1, ?2, ?3)", params![to, addr, gone])?;
        }
        all.commit()
    }

    /// Addresses that scans of this target leave out.
    pub fn left_out(&self, target: &Target) -> Result<Option<Target>> {
        let mut q = self.0.prepare("SELECT addrs FROM left_out WHERE target = ?1")?;
        let mut rows = q.query_map([target.key()], |r| r.get::<_, String>(0))?;
        Ok(rows.next().transpose()?.and_then(|t| Target::parse(&t).ok()))
    }

    pub fn set_left_out(&self, target: &Target, addrs: Option<&Target>) -> Result<()> {
        match addrs {
            Some(a) => self.0.execute("INSERT OR REPLACE INTO left_out VALUES (?1, ?2)", [target.key(), a.to_string()]),
            None => self.0.execute("DELETE FROM left_out WHERE target = ?1", [target.key()]),
        }.map(|_| ())
    }

    /// Scan types the person saved, by name.
    pub fn scan_types(&self) -> Result<Vec<ScanType>> {
        let mut q = self.0.prepare("SELECT name, options FROM scan_types ORDER BY name")?;
        let rows = q.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
        Ok(rows.flatten().filter_map(|(name, o)| Some(ScanType { name, options: Options::decode(&o)? })).collect())
    }

    /// Fails if the name is taken.
    pub fn add_scan_type(&self, t: &ScanType) -> Result<()> { self.0.execute("INSERT INTO scan_types VALUES (?1, ?2)", [&t.name, &t.options.encode()]).map(|_| ()) }
    pub fn delete_scan_type(&self, name: &str) -> Result<()> { self.0.execute("DELETE FROM scan_types WHERE name = ?1", [name]).map(|_| ()) }

    /// What scripts reported about one target, the most recent first.
    pub fn script_runs(&self, target: &Target) -> Result<Vec<ScriptRecord>> {
        let mut q = self.0.prepare("SELECT at, scripts, args, hosts, xml FROM script_runs WHERE target = ?1 ORDER BY id DESC LIMIT 300")?;
        q.query_map([target.key()], |r| Ok(ScriptRecord { at: r.get(0)?, scripts: split(&r.get::<_, String>(1)?), args: r.get(2)?, hosts: split(&r.get::<_, String>(3)?).iter().filter_map(|a| a.parse().ok()).collect(), xml: r.get(4)? }))?.collect()
    }

    /// Keeps what scripts reported. Older runs that this one repeats for the same devices are removed.
    pub fn add_script_run(&self, target: &Target, new: &ScriptRecord) -> Result<()> {
        let tx = self.0.unchecked_transaction()?;
        let old: Vec<(i64, String, String)> = {
            let mut q = tx.prepare("SELECT id, scripts, hosts FROM script_runs WHERE target = ?1 AND args = ?2")?;
            q.query_map([&target.key(), &new.args], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?.collect::<Result<_>>()?
        };
        let hosts: std::collections::HashSet<String> = new.hosts.iter().map(|h| h.to_string()).collect();
        for (id, s, h) in old {
            if split(&s).iter().all(|x| new.scripts.contains(x)) && split(&h).iter().all(|x| hosts.contains(x)) { tx.execute("DELETE FROM script_runs WHERE id = ?1", [id])?; }
        }
        tx.execute("INSERT INTO script_runs(target, at, scripts, args, hosts, xml) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![target.key(), new.at, new.scripts.join(" "), new.args, new.hosts.iter().map(|h| h.to_string()).collect::<Vec<_>>().join(" "), new.xml])?;
        tx.commit()
    }

    /// The latest reports saved of one target, the most recent first. The files themselves may be gone.
    pub fn reports(&self, target: &Target) -> Result<Vec<Saved>> {
        let mut q = self.0.prepare("SELECT path, report, at FROM reports WHERE target = ?1 ORDER BY at DESC, rowid DESC LIMIT 100")?;
        q.query_map([target.key()], |r| Ok(Saved { path: r.get::<_, String>(0)?.into(), report: r.get(1)?, at: r.get(2)? }))?.collect()
    }

    /// Remembers where a report was saved. Saving over a file replaces its entry.
    pub fn add_report(&self, target: &Target, s: &Saved) -> Result<()> {
        self.0.execute("INSERT OR REPLACE INTO reports(path, target, report, at) VALUES (?1, ?2, ?3, ?4)", params![s.path.to_string_lossy(), target.key(), s.report, s.at]).map(|_| ())
    }

    /// Takes a report off the list. The file is not touched.
    pub fn forget_report(&self, path: &Path) -> Result<()> { self.0.execute("DELETE FROM reports WHERE path = ?1", [path.to_string_lossy()]).map(|_| ()) }

    pub fn expected(&self, scan_id: i64) -> Result<Expected> {
        // Marks used to be for a whole device, and those are still kept that way.
        let mut q = self.0.prepare_cached("SELECT addr, '' FROM expected WHERE scan_id = ?1 UNION ALL SELECT addr, change FROM expected_changes WHERE scan_id = ?1")?;
        let mut out = Expected::default();
        for row in q.query_map([scan_id], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))? {
            let (addr, change) = row?;
            let Ok(addr) = addr.parse() else { continue };
            if change.is_empty() { out.devices.insert(addr); } else if let Some(ch) = Change::decode(&change) { out.changes.insert((addr, ch)); }
        }
        Ok(out)
    }

    /// Replaces the marks on these devices: for each, every change of it in that scan that is expected. All are saved, or none.
    pub fn set_expected(&self, marks: &[(i64, IpAddr, Vec<Change>)]) -> Result<()> {
        let all = self.0.unchecked_transaction()?;
        for (scan_id, addr, changes) in marks {
            let addr = addr.to_string();
            for table in ["expected", "expected_changes"] { all.execute(&format!("DELETE FROM {table} WHERE scan_id = ?1 AND addr = ?2"), params![scan_id, addr])?; }
            for ch in changes { all.execute("INSERT OR IGNORE INTO expected_changes VALUES (?1, ?2, ?3)", params![scan_id, addr, ch.encode()])?; }
        }
        all.commit()
    }
}

/// Older files do not say how long each scan took, but the results do.
fn add_durations(c: &Connection) -> Result<()> {
    let ids: Vec<i64> = c.prepare("SELECT id FROM scans WHERE complete = 1")?.query_map([], |r| r.get(0))?.collect::<Result<_>>()?;
    for id in ids {
        let xml: Vec<u8> = c.query_row("SELECT xml FROM scans WHERE id = ?1", [id], |r| r.get(0))?;
        let took = parse_xml(&xml).ok().and_then(|s| Some(s.finished? - s.started));
        c.execute("UPDATE scans SET took = ?2 WHERE id = ?1", params![id, took])?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use netsonde_core::PortId;
    fn quick(target: &Target) -> Plan { Plan { target: target.clone(), exclude: None, options: Profile::Quick.options() } }

    #[test] fn keeps_what_scripts_reported() {
        let s = Store::in_memory().unwrap();
        let t = Target::this_pc();
        let run = |at, scripts: &str, args: &str, hosts: &str| ScriptRecord { at, scripts: split(scripts), args: args.into(), hosts: split(hosts).iter().map(|h| h.parse().unwrap()).collect(), xml: vec![at as u8] };
        for r in [run(1, "a", "", "10.0.0.1 10.0.0.2"), run(2, "a", "x=1", "10.0.0.1"), run(3, "a b", "", "10.0.0.1"), run(4, "a", "", "10.0.0.1")] { s.add_script_run(&t, &r).unwrap() }
        let at = |s: &Store| s.script_runs(&t).unwrap().iter().map(|r| r.at).collect::<Vec<_>>();
        assert_eq!(at(&s), [4, 3, 2, 1], "none of these is repeated in full");
        s.add_script_run(&t, &run(5, "a b", "", "10.0.0.1 10.0.0.2")).unwrap();
        assert_eq!(at(&s), [5, 2]);
        assert_eq!(s.script_runs(&t).unwrap()[1], run(2, "a", "x=1", "10.0.0.1"));
        assert!(s.script_runs(&Target::parse("10.0.0.0/24").unwrap()).unwrap().is_empty());
    }

    #[test] fn keeps_settings_and_forgets_a_network() {
        let s = Store::in_memory().unwrap();
        let (a, b) = (Target::this_pc(), Target::parse("10.0.0.0/24").unwrap());
        s.set_setting("gone", Some("5")).unwrap();
        s.set_setting("size", Some("110")).unwrap();
        s.set_setting("size", None).unwrap();
        assert_eq!(s.settings().unwrap(), HashMap::from([("gone".into(), "5".into())]));
        s.set_name(&b, Some("Warehouse")).unwrap();
        let xml = |t| format!("<nmaprun start='{t}'><host><address addr='127.0.0.1'/></host><runstats><finished exit='success'/></runstats></nmaprun>").into_bytes();
        for (t, at) in [(&a, 1), (&b, 2), (&b, 3), (&a, 4), (&b, 5)] { s.save(&quick(t), &parse_xml(&xml(at)).unwrap(), "Quick", &xml(at), &[]).unwrap(); }
        let pc: IpAddr = "127.0.0.1".parse().unwrap();
        s.set_expected(&[(2, pc, vec![Change::Gone, Change::Opened(PortId::tcp(80))])]).unwrap();
        s.move_gone(&[(2, pc, 5)]).unwrap();
        assert!(!s.expected(2).unwrap().has(pc, Change::Gone) && s.expected(2).unwrap().has(pc, Change::Opened(PortId::tcp(80))) && s.expected(5).unwrap().has(pc, Change::Gone));
        assert_eq!(s.delete_before(&b, 3).unwrap(), 1);
        assert_eq!((s.starts(&a).unwrap(), s.starts(&b).unwrap()), (vec![(1, 1), (4, 4)], vec![(3, 3), (5, 5)]));
        s.add_script_run(&b, &ScriptRecord { at: 1, scripts: vec!["a".into()], args: String::new(), hosts: vec![pc], xml: vec![] }).unwrap();
        s.forget(&b).unwrap();
        s.shrink().unwrap();
        assert_eq!((s.count(&a).unwrap(), s.count(&b).unwrap(), s.script_runs(&b).unwrap().len(), s.names().unwrap()[&b].as_str()), (2, 0, 0, "Warehouse"));
        assert!(s.expected(5).unwrap().changes.is_empty() && s.size().unwrap() > 0);
    }

    #[test] fn keeps_names_and_notes_of_devices() {
        let s = Store::in_memory().unwrap();
        let net = Target::parse("10.0.0.0/24").unwrap();
        let xml = b"<nmaprun start='7'><host><address addr='10.0.0.2'/></host><runstats><finished exit='success'/></runstats></nmaprun>";
        let seen = Neighbor { addr: [10, 0, 0, 2].into(), mac: "AA".into(), vendor: String::new(), role: netsonde_core::Role::Device, clues: vec![] };
        for _ in 0..2 { s.save(&quick(&net), &parse_xml(xml).unwrap(), "Quick", xml, std::slice::from_ref(&seen)).unwrap(); }
        let host = |s: &Store, i: usize| s.recent(&net, None, 9).unwrap()[i].scan.hosts[0].clone();
        let l = s.labels().unwrap().write(&net, &host(&s, 0), false, "Till", "Do not\nrestart");
        let id = s.set_label(&l).unwrap();
        assert!(id > 0 && (0..2).all(|i| host(&s, i).display_name() == "Till" && host(&s, i).note.as_deref() == Some("Do not\nrestart")), "older scans too");
        let l = s.labels().unwrap().write(&net, &host(&s, 0), false, "", "x");
        assert_eq!((l.id, s.set_label(&l).unwrap(), host(&s, 1).given), (id, id, None));
        s.set_label(&s.labels().unwrap().write(&net, &host(&s, 0), false, "", "")).unwrap();
        assert!(s.labels().unwrap().is_empty());
    }

    #[test] fn remembers_where_devices_were_put_on_the_map() {
        let s = Store::in_memory().unwrap();
        let (home, work) = (Target::parse("10.0.0.0/24").unwrap().at(1), Target::parse("10.0.0.0/24").unwrap().at(2));
        let a: IpAddr = [10, 0, 0, 5].into();
        for at in [(1., 2.), (-30.5, 40.)] { s.set_place(&home, "Type", a, at).unwrap() }
        assert_eq!(s.places(&home, "Type").unwrap(), HashMap::from([(a, (-30.5, 40.))]));
        assert!(s.places(&home, "Vendor").unwrap().is_empty() && s.places(&work, "Type").unwrap().is_empty());
        s.clear_places(&home, "Type").unwrap();
        assert!(s.places(&home, "Type").unwrap().is_empty());
    }

    #[test] fn remembers_where_reports_were_saved() {
        let s = Store::in_memory().unwrap();
        let (a, b) = (Target::this_pc(), Target::parse("10.0.0.0/24").unwrap());
        let r = |path: &str, at| Saved { path: path.into(), report: "Changes".into(), at };
        s.add_report(&a, &r("C:/one.html", 1)).unwrap();
        s.add_report(&a, &r("C:/two.csv", 2)).unwrap();
        s.add_report(&b, &r("C:/three.csv", 3)).unwrap();
        s.add_report(&a, &r("c:/ONE.html", 4)).unwrap();
        assert_eq!(s.reports(&a).unwrap(), [r("c:/ONE.html", 4), r("C:/two.csv", 2)]);
        s.forget_report(Path::new("C:/two.csv")).unwrap();
        assert_eq!((s.reports(&a).unwrap().len(), s.reports(&b).unwrap().len()), (1, 1));
    }

    #[test] fn keeps_history_across_restarts() {
        let path = std::env::temp_dir().join(format!("netsonde-test-{}.db", std::process::id()));
        let xml = |t| format!("<nmaprun start='{t}'><host><address addr='127.0.0.1'/></host><runstats><finished exit='success'/></runstats></nmaprun>").into_bytes();
        let t0 = Target::this_pc();
        let pc: IpAddr = "127.0.0.1".parse().unwrap();
        {
            let s = Store::open(&path).unwrap();
            for t in 1..=3 { s.save(&quick(&t0), &parse_xml(&xml(t)).unwrap(), "Quick", &xml(t), &[]).unwrap(); }
            let cut = &xml(9)[..70];
            s.save(&quick(&t0), &parse_xml(cut).unwrap(), "Quick", cut, &[]).unwrap();
            s.0.execute("INSERT INTO expected VALUES (3, '127.0.0.1')", []).unwrap();
        }
        let s = Store::open(&path).unwrap();
        assert_eq!(s.recent(&t0, None, 2).unwrap().iter().map(|r| r.scan.started).collect::<Vec<_>>(), [2, 3]);
        let (web, ssh) = (Change::Opened(PortId::tcp(80)), Change::Closed(PortId::tcp(22)));
        assert!(s.expected(3).unwrap().has(pc, web), "a mark on the whole device, from an older file");
        s.set_expected(&[(3, pc, vec![web, Change::Gone, Change::NewDevice])]).unwrap();
        let e = s.expected(3).unwrap();
        assert!(e.has(pc, web) && e.has(pc, Change::Gone) && e.has(pc, Change::NewDevice) && !e.has(pc, ssh));
        s.set_expected(&[(3, pc, vec![])]).unwrap();
        assert_eq!(s.expected(3).unwrap(), Expected::default());
        assert_eq!(s.recent(&t0, Some(2), 9).unwrap().iter().map(|r| r.id).collect::<Vec<_>>(), [1, 2]);
        assert_eq!((s.count(&t0).unwrap(), s.xml(2).unwrap(), s.path().is_some()), (3, xml(2), true));
        s.set_expected(&[(2, pc, vec![ssh])]).unwrap();
        s.delete(2).unwrap();
        assert_eq!((s.count(&t0).unwrap(), s.expected(2).unwrap(), s.xml(2).is_err()), (2, Expected::default(), true));
        drop(s);
        std::fs::remove_file(path).unwrap();
    }

    #[test] fn keeps_networks_apart_and_opens_older_files() {
        let c = Connection::open_in_memory().unwrap();
        c.execute_batch("CREATE TABLE scans(id INTEGER PRIMARY KEY, started INTEGER NOT NULL, profile TEXT NOT NULL, complete INTEGER NOT NULL, xml BLOB NOT NULL);
            INSERT INTO scans VALUES (1, 5, 'All ports', 1, CAST('<nmaprun start=\"5\"><runstats><finished time=\"9\"/></runstats></nmaprun>' AS BLOB));").unwrap();
        let s = Store::setup(c).unwrap();
        let (pc, net) = (Target::this_pc(), Target::parse("10.0.0.0/24").unwrap());
        let old = s.recent(&pc, None, 9).unwrap();
        assert_eq!((old.len(), &old[0].options), (1, &Profile::AllPorts.options()));
        let runs = s.runs(&pc).unwrap();
        assert_eq!((runs.len(), runs[0].started, runs[0].took), (1, 5, Some(4)));
        let xml = b"<nmaprun start='7'><host><address addr='10.0.0.1'/></host><runstats><finished exit='success'/></runstats></nmaprun>";
        let quiet = Neighbor { addr: [10, 0, 0, 2].into(), mac: "AA".into(), vendor: "V".into(), role: netsonde_core::Role::Device, clues: vec![] };
        s.save(&quick(&net), &parse_xml(xml).unwrap(), "Quick", xml, &[quiet]).unwrap();
        assert_eq!(s.recent(&pc, None, 9).unwrap().len(), 1);
        let hosts = &s.recent(&net, None, 9).unwrap()[0].scan.hosts;
        assert!(hosts.len() == 2 && hosts[1].quiet && hosts[1].mac.as_deref() == Some("AA"));
        assert_eq!(s.targets().unwrap(), [(net.clone(), 7), (pc, 5)]);
        // What was found out about ports before nmap ran is part of the scan.
        let mut scan = parse_xml(xml).unwrap();
        scan.add_checked(Checked { began: 13, ports: netsonde_core::Coverage(vec![(1, 100)]), devices: [([10, 0, 0, 1].into(), vec![80]), ([10, 0, 0, 9].into(), vec![])].into() });
        s.save(&quick(&net), &scan, "Quick", xml, &[]).unwrap();
        assert_eq!(s.recent(&net, None, 1).unwrap()[0].scan, scan);
    }

    #[test] fn remembers_what_to_leave_out_and_saved_types() {
        let s = Store::in_memory().unwrap();
        let (net, other) = (Target::parse("10.0.0.0/24").unwrap(), Target::parse("10.0.1.0/24").unwrap());
        let out = Target::parse("10.0.0.30-32 10.0.0.7").unwrap();
        s.set_left_out(&net, Some(&other)).unwrap();
        s.set_left_out(&net, Some(&out)).unwrap();
        assert_eq!((s.left_out(&net).unwrap(), s.left_out(&other).unwrap()), (Some(out), None));
        s.set_left_out(&net, None).unwrap();
        assert_eq!(s.left_out(&net).unwrap(), None);
        let mine = ScanType { name: "Web".into(), options: Options { ports: netsonde_core::Ports::parse("80,443").unwrap(), ..Profile::Quick.options() } };
        s.add_scan_type(&mine).unwrap();
        assert!(s.add_scan_type(&ScanType { name: "web".into(), ..mine.clone() }).is_err());
        // The latest of each kind, whatever it was called.
        let scan = |t| parse_xml(format!("<nmaprun start='{t}'><runstats><finished time='{}'/></runstats></nmaprun>", t + 3).as_bytes()).unwrap();
        for (t, options) in [(1, &mine.options), (2, &mine.options), (3, &Profile::Quick.options())] { s.save(&Plan { options: options.clone(), ..quick(&net) }, &scan(t), "x", b"<nmaprun/>", &[]).unwrap(); }
        assert_eq!(s.runs(&net).unwrap().iter().map(|r| (r.started, r.took)).collect::<Vec<_>>(), [(3, Some(3)), (2, Some(3))]);
        assert_eq!(s.recent(&net, None, 9).unwrap()[0].options, mine.options);
        assert_eq!(s.scan_types().unwrap(), [mine]);
        s.delete_scan_type("Web").unwrap();
        assert!(s.scan_types().unwrap().is_empty());
    }

    #[test] fn stopped_scans_and_schedules_are_kept_apart() {
        let s = Store::in_memory().unwrap();
        let t = Target::parse("10.0.0.0/24").unwrap();
        let plan = Plan { target: t.clone(), exclude: None, options: Profile::Quick.options() };
        let mut part = parse_xml(b"<nmaprun start=\"70\"></nmaprun>").unwrap();
        part.hosts.push(netsonde_core::Host::new([10, 0, 0, 4].into()));
        let near = [Neighbor { addr: [10, 0, 0, 4].into(), mac: "AC:00:00:00:00:09".into(), vendor: String::new(), role: netsonde_core::Role::Device, clues: vec![] }];
        let id = s.save(&plan, &part, "Quick sweep", b"<nmaprun start=\"70\"></nmaprun>", &near).unwrap();
        assert!(s.recent(&t, None, 9).unwrap().is_empty() && s.count(&t).unwrap() == 0 && s.newest(&t).unwrap().is_none());
        assert_eq!(s.stopped(&t).unwrap().iter().map(|r| (r.id, r.scan.started, r.scan.hosts.len())).collect::<Vec<_>>(), [(id, 70, 1)]);
        assert!(s.stopped_one(&t, id).unwrap().is_some() && s.stopped_one(&t, id + 1).unwrap().is_none());
        let mut plan = Schedule { uid: "0123456789abcdef".into(), target: t.at(3), name: "Quick sweep".into(), options: Profile::Quick.options(), every: Every::Week(2), at: 450, paused: false, last: None, result: String::new() };
        s.set_schedule(&plan).unwrap();
        assert_eq!(s.schedules().unwrap(), [plan.clone()]);
        s.schedule_ran(&plan.uid, 99, "No change").unwrap();
        (plan.last, plan.result, plan.paused) = (Some(99), "No change".into(), true);
        s.set_schedule(&plan).unwrap();
        assert_eq!(s.schedules().unwrap(), [plan.clone()]);
        s.delete_schedule(&plan.uid).unwrap();
        assert!(s.schedules().unwrap().is_empty());
    }

    #[test] fn cabling_goes_with_the_history() {
        let s = Store::in_memory().unwrap();
        let t = Target::parse("10.0.0.0/24").unwrap();
        let c = Cabling { at: 5, switches: vec![] };
        s.set_cabling(&t, &c).unwrap();
        s.set_switches(&t, "10.0.0.2", &[1, 2]).unwrap();
        assert_eq!((s.cabling(&t).unwrap(), s.switches(&t).unwrap(), s.cabling(&t.clone().at(2)).unwrap()), (Some(c), Some(("10.0.0.2".into(), vec![1, 2])), None));
        s.forget(&t).unwrap();
        assert!(s.cabling(&t).unwrap().is_none() && s.switches(&t).unwrap().is_none());
    }
}
