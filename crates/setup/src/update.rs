//! Finds out whether there is a newer Netsonde, and gets it. Releases are read from GitHub without signing in, so only
//! public ones are seen. Nothing is sent but the question itself.
use crate::{For, Package, system};
use std::{cmp::Ordering, fs, path::{Path, PathBuf}, process::Command, sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed}};

/// The feed for news readers. GitHub's interface for programs answers only 60 questions an hour for each internet
/// address, which all PCs of an office share.
const LIST: &str = "https://github.com/sumairrahmed/netsonde/releases.atom";
/// Every page and file of a release is below this.
const HOME: &str = "https://github.com/sumairrahmed/netsonde/releases/";
/// For trying it out: a server on this PC in place of GitHub. Others are not accepted.
const TRIAL: &str = "NETSONDE_UPDATES";
const FOLDER: &str = "netsonde-update-";
const LIST_MOST: usize = 4 << 20;
const FILE_MOST: usize = 200 << 20;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Release { pub version: String, pub page: String, setup: String, sum: String }

struct Source { list: String, home: String }
impl Source {
    fn get() -> Self {
        match std::env::var(TRIAL).ok().filter(|t| t.strip_prefix("http://127.0.0.1:").is_some_and(|p| p.parse::<u16>().is_ok())) {
            Some(t) => Self { list: format!("{t}/releases.atom"), home: format!("{t}/") },
            None => Self { list: LIST.into(), home: HOME.into() },
        }
    }
}

/// Numbers, and what comes after a hyphen. None if it is not a version.
fn parts(v: &str) -> Option<([u64; 3], Vec<&str>)> {
    let v = v.trim().trim_start_matches('v').split('+').next()?;
    let (numbers, before) = v.split_once('-').map_or((v, vec![]), |(n, b)| (n, b.split('.').collect()));
    let n: Vec<u64> = numbers.split('.').map(|n| n.parse().ok()).collect::<Option<_>>()?;
    Some((n.try_into().ok()?, before))
}
/// By the rules of semver.org: alpha.2 comes before alpha.10, and both before the finished version.
fn order(a: &str, b: &str) -> Option<Ordering> {
    let ((a, x), (b, y)) = (parts(a)?, parts(b)?);
    Some(a.cmp(&b).then_with(|| match (x.is_empty(), y.is_empty()) {
        (true, true) => Ordering::Equal, (true, false) => Ordering::Greater, (false, true) => Ordering::Less,
        _ => x.iter().zip(&y).map(|(a, b)| match (a.parse::<u64>(), b.parse::<u64>()) { (Ok(a), Ok(b)) => a.cmp(&b), (Ok(_), _) => Ordering::Less, (_, Ok(_)) => Ordering::Greater, _ => a.cmp(b) }).find(|o| o.is_ne()).unwrap_or(x.len().cmp(&y.len())),
    }))
}

fn setup_name(version: &str) -> String { format!("netsonde-{version}-windows-x64-setup.exe") }

/// The versions in the feed that come after `now`, the newest first. Early versions are only for those who use one.
fn newer(feed: &str, now: &str, home: &str) -> Vec<String> {
    let Some((_, before)) = parts(now) else { return vec![] };
    let link = format!("href=\"{home}tag/v");
    // Notes in the feed cannot look like such a link, because their quotation marks are written in another way.
    let mut all: Vec<String> = feed.split(&link).skip(1).filter_map(|t| t.split('"').next()).filter(|v| v.len() < 40 && v.bytes().all(|b| b.is_ascii_alphanumeric() || b"-.".contains(&b)))
        .filter(|v| parts(v).is_some_and(|p| p.1.is_empty() || !before.is_empty()) && order(v, now) == Some(Ordering::Greater)).map(String::from).collect();
    all.sort_by(|a, b| order(b, a).unwrap_or(Ordering::Equal));
    all.dedup();
    all
}

fn look_at(s: &Source, now: &str) -> Result<Option<Release>, String> {
    let feed = system::download(&s.list, LIST_MOST, &mut |_, _| true)?;
    // A version may have been tagged without files, or its files may still be on their way.
    for version in newer(&String::from_utf8_lossy(&feed), now, &s.home).into_iter().take(3) {
        let (name, files) = (setup_name(&version), format!("{}download/v{version}/", s.home));
        let sums = match system::download(&format!("{files}SHA256SUMS.txt"), 1 << 16, &mut |_, _| true) { Ok(s) => s, Err(e) if e == system::NONE => continue, Err(e) => return Err(e) };
        if let Some(sum) = checksum(&String::from_utf8_lossy(&sums), &name) { return Ok(Some(Release { page: format!("{}tag/v{version}", s.home), setup: format!("{files}{name}"), sum: sum.into(), version })) }
    }
    Ok(None)
}

/// Asks for a newer version than this one.
pub fn look() -> Result<Option<Release>, String> { look_at(&Source::get(), crate::VERSION) }

fn checksum<'a>(sums: &'a str, name: &str) -> Option<&'a str> {
    sums.lines().find_map(|l| { let (sum, file) = l.trim().split_once(char::is_whitespace)?; (file.trim_start_matches([' ', '*']) == name && sum.len() == 64).then_some(sum) })
}

/// Gets the installer into a folder of its own. It is only kept if it is the one the release says it is. `done` and
/// `all` are bytes; `all` stays 0 as long as the size is not known.
pub fn fetch(r: &Release, done: &AtomicU64, all: &AtomicU64, stop: &AtomicBool) -> Result<PathBuf, String> {
    let name = setup_name(&r.version);
    let file = system::download(&r.setup, FILE_MOST, &mut |n, of| { done.store(n as u64, Relaxed); all.store(of, Relaxed); !stop.load(Relaxed) })?;
    if !system::sha256(&file).eq_ignore_ascii_case(&r.sum) { return Err("The download does not match its checksum, so it was not used".into()) }
    let dir = std::env::temp_dir().join(format!("{FOLDER}{}-{}", std::process::id(), system::ticks()));
    let to = dir.join(name);
    let kept = fs::create_dir(&dir).and_then(|_| fs::write(&to, file)).map_err(|e| format!("The download could not be saved: {e}")).and_then(|_| Package::read(&to).ok_or_else(|| "The download is not an installer".to_string()));
    if let Err(e) = kept { let _ = fs::remove_file(&to); let _ = fs::remove_dir(&dir); return Err(e) }
    Ok(to)
}

/// Starts the installer, which waits until this program has ended.
pub fn hand_over(setup: &Path, who: For) -> Result<(), String> {
    let mut c = Command::new(setup);
    c.arg("--update").arg(format!("--after={}", std::process::id())).current_dir(system::windows());
    if who == For::Everyone { c.arg("--all"); }
    c.spawn().map(|_| ()).map_err(|e| format!("The installer could not be started: {e}"))
}

/// The folder an update was downloaded to, if this program is one.
pub(crate) fn folder(program: &Path) -> Option<&Path> {
    program.parent().filter(|d| d.parent() == Some(std::env::temp_dir().as_path()) || d.parent().and_then(|p| p.canonicalize().ok()) == std::env::temp_dir().canonicalize().ok()).filter(|d| d.file_name().is_some_and(|n| n.to_string_lossy().starts_with(FOLDER)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{io::{Read, Write}, net::TcpListener, thread};

    #[test] fn versions_are_in_order() {
        let all = ["0.1.0-alpha.1", "0.1.0-alpha.2", "0.1.0-alpha.10", "0.1.0-beta.1", "0.1.0", "0.1.1", "0.10.0"];
        for w in all.windows(2) { assert_eq!((order(w[0], w[1]), order(w[1], w[0])), (Some(Ordering::Less), Some(Ordering::Greater)), "{w:?}") }
        assert_eq!((order("v0.1.0", "0.1.0"), order("latest", "0.1.0"), order("1.0", "0.1.0")), (Some(Ordering::Equal), None, None));
    }

    fn feed(home: &str, versions: &[&str]) -> String {
        let entry = |v: &&str| format!("<entry><id>tag:github.com,2008:Repository/1/v{v}</id><link rel=\"alternate\" type=\"text/html\" href=\"{home}tag/v{v}\"/><title>Netsonde {v}</title><content type=\"html\">&lt;a href=&quot;{home}tag/v99.0.0&quot;&gt;</content></entry>");
        format!("<feed><link type=\"text/html\" rel=\"alternate\" href=\"{home}\"/>{}</feed>", versions.iter().map(entry).collect::<String>())
    }

    #[test] fn picks_the_newest_that_fits() {
        let text = feed(HOME, &["0.1.0-alpha.3", "0.2.0-alpha.1", "0.1.0", "0.1.0-alpha.10", "0.0.1", "nightly", "0.3.0/../../x"]);
        assert_eq!(newer(&text, "0.1.0-alpha.2", HOME), ["0.2.0-alpha.1", "0.1.0", "0.1.0-alpha.10", "0.1.0-alpha.3"]);
        assert_eq!(newer(&text, "0.0.9", HOME), ["0.1.0"], "no early versions for those who do not use one");
        assert!(newer(&text, "0.2.0", HOME).is_empty() && newer("Not Found", "0.1.0", HOME).is_empty());
        assert!(newer(&feed("https://github.com/someone/else/releases/", &["9.0.0"]), "0.1.0", HOME).is_empty());
    }

    #[test] fn passes_over_versions_without_files() {
        // The address is only known once the server is there, so the feed is made for each question.
        let sums = |v: &str| format!("{}  {}\n", "a".repeat(64), setup_name(v)).into_bytes();
        let at = serve(vec![("releases.atom".into(), b"FEED".to_vec()), ("download/v0.3.0/SHA256SUMS.txt".into(), b"nothing here".to_vec()), ("download/v0.2.0/SHA256SUMS.txt".into(), sums("0.2.0"))], 4);
        let s = Source { list: format!("{at}releases.atom"), home: at.clone() };
        let r = look_at(&s, "0.1.0").unwrap().unwrap();
        assert_eq!((r.version.as_str(), r.page, r.setup), ("0.2.0", format!("{at}tag/v0.2.0"), format!("{at}download/v0.2.0/{}", setup_name("0.2.0"))));
    }

    /// Answers as many requests as there are, by their path.
    fn serve(answers: Vec<(String, Vec<u8>)>, times: usize) -> String {
        let l = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        let at = format!("http://127.0.0.1:{}/", l.local_addr().unwrap().port());
        let home = at.clone();
        thread::spawn(move || {
            let mut left = times;
            for mut s in l.incoming().flatten() {
                let mut buf = [0; 4096];
                let n = s.read(&mut buf).unwrap_or(0);
                let text = String::from_utf8_lossy(&buf[..n]).into_owned();
                // Another test may be trying ports.
                let Some(path) = text.strip_prefix("GET /").and_then(|t| t.split(' ').next()) else { continue };
                match answers.iter().find(|a| a.0 == path) {
                    Some((_, body)) => { let body = &if body == b"FEED" { feed(&home, &["0.4.0", "0.3.0", "0.2.0"]).into_bytes() } else { body.clone() }; let _ = s.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()).as_bytes()).and_then(|_| s.write_all(body)); }
                    None => { let _ = s.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"); }
                }
                left -= 1;
                if left == 0 { break }
            }
        });
        at
    }

    #[test] fn only_uses_what_matches_its_checksum() {
        assert_eq!(system::sha256(b"abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        let good = [&b"program"[..], b"licences", &7u64.to_le_bytes(), &8u64.to_le_bytes(), b"netsonde-package"].concat();
        let name = setup_name("9.0.0");
        let get = |file: &[u8], sum: String, stop: bool| {
            let at = serve(vec![("s".into(), file.to_vec())], 1);
            let r = Release { version: "9.0.0".into(), page: String::new(), setup: format!("{at}s"), sum: checksum(&format!("x\r\n{sum}  {name}\r\n"), &name).unwrap().into() };
            let (done, all) = (AtomicU64::new(0), AtomicU64::new(0));
            let got = fetch(&r, &done, &all, &AtomicBool::new(stop));
            assert!(stop || all.into_inner() == file.len() as u64);
            (got, done.into_inner())
        };
        let (file, done) = get(&good, system::sha256(&good), false);
        let file = file.unwrap();
        assert_eq!((fs::read(&file).unwrap(), done, folder(&file).is_some()), (good.clone(), good.len() as u64, true));
        fs::remove_dir_all(file.parent().unwrap()).unwrap();
        assert!(get(&good, system::sha256(b"other"), false).0.unwrap_err().contains("does not match"));
        assert!(get(b"text", system::sha256(b"text"), false).0.unwrap_err().contains("not an installer"));
        assert!(get(&good, system::sha256(&good), true).0.is_err());
        let gone = serve(vec![], 1);
        assert_eq!(system::download(&format!("{gone}x"), 99, &mut |_, _| true), Err(system::NONE.into()));
        assert!(system::download("http://example.com/", 99, &mut |_, _| true).is_err(), "nothing without encryption");
    }
}
