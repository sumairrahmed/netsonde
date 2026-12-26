//! Takes in scans that Nmap or Zenmap saved: files with nmap's XML, and the file Zenmap keeps its own history in.
use crate::Store;
use netsonde_core::{Scan, ScanType, Target, parse_xml};
use rusqlite::{Connection, OpenFlags, Result, params};
use std::{fs, path::{Path, PathBuf}};

const MOST: u64 = 256 << 20;

/// A scan from elsewhere, with nmap's own text of it.
#[derive(Clone, Debug, PartialEq)]
pub struct Foreign { pub scan: Scan, pub xml: Vec<u8>, pub target: Target, pub kind: ScanType }

/// Where Zenmap keeps its history, if it has any.
pub fn zenmap() -> Option<PathBuf> { std::env::var_os("USERPROFILE").map(|h| Path::new(&h).join(".zenmap").join("zenmap.db")).filter(|p| p.is_file()) }

/// Every scan in a file, and how many of them could not be used: those that were stopped, or tell no address.
pub fn read(path: &Path) -> std::result::Result<(Vec<Foreign>, usize), String> {
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let text = |e: &dyn std::fmt::Display| format!("{name} could not be read: {e}");
    if fs::metadata(path).map_err(|e| text(&e))?.len() > MOST { return Err(format!("{name} is larger than 256 MB")) }
    let bytes = fs::read(path).map_err(|e| text(&e))?;
    let all: Vec<Vec<u8>> = if bytes.starts_with(b"SQLite format 3\0") {
        (|| -> Result<_> {
            let c = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
            let mut q = c.prepare("SELECT CAST(nmap_xml_output AS BLOB) FROM scans")?;
            q.query_map([], |r| r.get::<_, Vec<u8>>(0))?.collect()
        })().map_err(|_| format!("{name} is not the history of Zenmap"))?
    } else { vec![bytes] };
    let n = all.len();
    let good: Vec<Foreign> = all.into_iter().filter_map(|xml| { let scan = parse_xml(&xml).ok().filter(|s| s.complete && s.started > 0)?; let (target, kind) = (scan.target()?, scan.kind()); Some(Foreign { scan, xml, target, kind }) }).collect();
    if n == 1 && good.is_empty() { return Err(format!("{name} is not a finished scan in Nmap's XML format")) }
    let bad = n - good.len();
    Ok((good, bad))
}

impl Store {
    /// Adds these scans, each to the target it says. Gives how many were new; one that is there already is not added twice.
    pub fn import(&self, all: &[Foreign]) -> Result<usize> {
        let tx = self.0.unchecked_transaction()?;
        let mut new = 0;
        for f in all {
            let there: bool = tx.query_row("SELECT count(*) FROM scans WHERE target = ?1 AND started = ?2 AND length(xml) = ?3", params![f.target.key(), f.scan.started, f.xml.len() as i64], |r| r.get::<_, i64>(0))? > 0;
            if there { continue }
            tx.execute("INSERT INTO scans(started, profile, complete, xml, target, options, took) VALUES (?1, ?2, 1, ?3, ?4, ?5, ?6)",
                params![f.scan.started, f.kind.name, f.xml, f.target.key(), f.kind.options.encode(), f.scan.finished.map(|x| (x - f.scan.started).max(0))])?;
            new += 1;
        }
        tx.commit()?;
        Ok(new)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use netsonde_core::{Plan, Profile, Timeline};

    fn xml(start: i64, hosts: &[(&str, u16)]) -> String {
        let hosts: String = hosts.iter().map(|(a, p)| format!("<host><status state=\"up\"/><address addr=\"{a}\" addrtype=\"ipv4\"/><ports><port protocol=\"tcp\" portid=\"{p}\"><state state=\"open\"/></port></ports></host>")).collect();
        format!("<nmaprun args=\"nmap -T4 -F 10.0.0.0/24\" start=\"{start}\"><scaninfo type=\"connect\" protocol=\"tcp\" services=\"1-100\"/>{hosts}<runstats><finished time=\"{}\" exit=\"success\"/></runstats></nmaprun>", start + 7)
    }

    #[test] fn old_scans_go_where_they_belong_in_time() {
        let dir = std::env::temp_dir().join(format!("netsonde-import-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let s = Store::in_memory().unwrap();
        let t = Target::parse("10.0.0.0/24").unwrap();
        let now = xml(9000, &[("10.0.0.1", 80)]);
        let latest = s.save(&Plan { target: t.clone(), exclude: None, options: Profile::Quick.options() }, &parse_xml(now.as_bytes()).unwrap(), "Quick sweep", now.as_bytes(), &[]).unwrap();
        // Zenmap's own file, with one scan that was stopped.
        let db = dir.join("zenmap.db");
        let c = Connection::open(&db).unwrap();
        c.execute_batch("CREATE TABLE scans (scans_id INTEGER PRIMARY KEY AUTOINCREMENT, scan_name TEXT, nmap_xml_output TEXT, digest TEXT, date INTEGER)").unwrap();
        for x in [xml(5000, &[("10.0.0.1", 80), ("10.0.0.2", 22)]), xml(3000, &[("10.0.0.1", 21)]), "<nmaprun args=\"nmap 10.0.0.1\" start=\"6000\">".into()] { c.execute("INSERT INTO scans(scan_name, nmap_xml_output) VALUES ('x', ?1)", [x]).unwrap(); }
        drop(c);
        let (all, bad) = read(&db).unwrap();
        assert_eq!((all.len(), bad, all[0].kind.name.as_str(), &all[0].target), (2, 1, "Quick sweep", &t));
        assert_eq!((s.import(&all).unwrap(), s.import(&all).unwrap()), (2, 0), "the same ones only once");
        // The one made here stays the latest, and all are in the order they were made.
        let list = s.recent(&t, None, 10).unwrap();
        assert_eq!(list.iter().map(|r| r.scan.started).collect::<Vec<_>>(), [3000, 5000, 9000]);
        assert_eq!((s.newest(&t).unwrap(), list[2].id), (Some(latest), latest));
        assert_eq!(s.recent(&t, Some(list[1].id), 10).unwrap().iter().map(|r| r.scan.started).collect::<Vec<_>>(), [3000, 5000], "as it was then");
        assert_eq!(s.starts(&t).unwrap().iter().map(|x| x.1).collect::<Vec<_>>(), [3000, 5000, 9000]);
        let scans: Vec<Scan> = list.iter().map(|r| r.scan.clone()).collect();
        assert_eq!(Timeline::new(&scans).compare(1).count(), 3, "21 closed, 80 opened, and a new device");
        s.delete_before(&t, latest).unwrap();
        assert_eq!(s.count(&t).unwrap(), 1);
        let file = dir.join("scan.xml");
        fs::write(&file, xml(100, &[("10.0.0.1", 1)])).unwrap();
        assert_eq!(read(&file).unwrap().0[0].scan.started, 100);
        fs::write(&file, "<html>").unwrap();
        assert!(read(&file).unwrap_err().contains("not a finished scan"));
        fs::remove_dir_all(dir).unwrap();
    }
}
