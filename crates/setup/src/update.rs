//! Finds out whether there is a newer Netsonde, and gets it. Releases are read from GitHub without signing in, so only
//! public ones are seen. Nothing is sent but the question itself.
use crate::{For, Package, system};
use serde_json::Value;
use std::{cmp::Ordering, fs, path::{Path, PathBuf}, process::Command, sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed}};

const LIST: &str = "https://api.github.com/repos/sumairrahmed/netsonde/releases?per_page=20";
/// Every page and file of a release is below this.
const HOME: &str = "https://github.com/sumairrahmed/netsonde/releases/";
/// For trying it out: a server on this PC in place of GitHub. Others are not accepted.
const TRIAL: &str = "NETSONDE_UPDATES";
const FOLDER: &str = "netsonde-update-";
const LIST_MOST: usize = 4 << 20;
const FILE_MOST: usize = 200 << 20;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Release { pub version: String, pub page: String, pub size: u64, setup: String, sums: String }

struct Source { list: String, home: String }
impl Source {
    fn get() -> Self {
        match std::env::var(TRIAL).ok().filter(|t| t.strip_prefix("http://127.0.0.1:").is_some_and(|p| p.parse::<u16>().is_ok())) {
            Some(t) => Self { list: format!("{t}/releases"), home: format!("{t}/") },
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

/// The newest release after `now` that has an installer and its checksum. Early versions are only for those who use one.
fn newest(list: &Value, now: &str, home: &str) -> Option<Release> {
    let early = !parts(now)?.1.is_empty();
    list.as_array()?.iter().filter(|r| r["draft"] != true && (early || (r["prerelease"] != true && r["tag_name"].as_str().and_then(parts).is_some_and(|p| p.1.is_empty())))).filter_map(|r| {
        let version = r["tag_name"].as_str()?.trim_start_matches('v');
        if order(version, now)? != Ordering::Greater { return None }
        let file = |name: &str| r["assets"].as_array()?.iter().find(|a| a["name"] == name).and_then(|a| Some((a["browser_download_url"].as_str().filter(|u| u.starts_with(home))?.to_string(), a["size"].as_u64()?)));
        let ((setup, size), (sums, _)) = (file(&setup_name(version))?, file("SHA256SUMS.txt")?);
        Some(Release { version: version.into(), page: r["html_url"].as_str().filter(|u| u.starts_with(home)).unwrap_or(home).into(), size, setup, sums })
    }).max_by(|a, b| order(&a.version, &b.version).unwrap_or(Ordering::Equal))
}

/// Asks for a newer version than this one.
pub fn look() -> Result<Option<Release>, String> {
    let s = Source::get();
    let text = system::download(&s.list, LIST_MOST, &mut |_| true)?;
    Ok(newest(&serde_json::from_slice(&text).map_err(|_| "The answer from GitHub could not be read")?, crate::VERSION, &s.home))
}

fn checksum<'a>(sums: &'a str, name: &str) -> Option<&'a str> {
    sums.lines().find_map(|l| { let (sum, file) = l.trim().split_once(char::is_whitespace)?; (file.trim_start_matches([' ', '*']) == name && sum.len() == 64).then_some(sum) })
}

/// Gets the installer into a folder of its own. It is only kept if it is the one the release says it is.
pub fn fetch(r: &Release, done: &AtomicU64, stop: &AtomicBool) -> Result<PathBuf, String> {
    let name = setup_name(&r.version);
    let sums = system::download(&r.sums, 1 << 16, &mut |_| !stop.load(Relaxed))?;
    let sums = String::from_utf8_lossy(&sums);
    let sum = checksum(&sums, &name).ok_or("The release has no checksum for the setup file, so it was not used")?;
    let file = system::download(&r.setup, FILE_MOST, &mut |n| { done.store(n as u64, Relaxed); !stop.load(Relaxed) })?;
    if !system::sha256(&file).eq_ignore_ascii_case(sum) { return Err("The download does not match its checksum, so it was not used".into()) }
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
    use serde_json::json;
    use std::{io::{Read, Write}, net::TcpListener, thread};

    #[test] fn versions_are_in_order() {
        let all = ["0.1.0-alpha.1", "0.1.0-alpha.2", "0.1.0-alpha.10", "0.1.0-beta.1", "0.1.0", "0.1.1", "0.10.0"];
        for w in all.windows(2) { assert_eq!((order(w[0], w[1]), order(w[1], w[0])), (Some(Ordering::Less), Some(Ordering::Greater)), "{w:?}") }
        assert_eq!((order("v0.1.0", "0.1.0"), order("latest", "0.1.0"), order("1.0", "0.1.0")), (Some(Ordering::Equal), None, None));
    }

    fn release(v: &str, early: bool, home: &str) -> Value {
        let file = |n: String| json!({ "name": n, "size": 5, "browser_download_url": format!("{home}download/v{v}/{n}") });
        json!({ "tag_name": format!("v{v}"), "draft": false, "prerelease": early, "html_url": format!("{home}tag/v{v}"), "assets": [file(setup_name(v)), file("SHA256SUMS.txt".into())] })
    }

    #[test] fn picks_the_newest_that_fits() {
        let mut list = json!([release("0.1.0", false, HOME), release("0.2.0-alpha.1", true, HOME), release("0.1.0-alpha.3", true, HOME)]);
        let v = |list: &Value, now: &str| newest(list, now, HOME).map(|r| r.version);
        assert_eq!(v(&list, "0.1.0-alpha.2").as_deref(), Some("0.2.0-alpha.1"));
        assert_eq!((v(&list, "0.0.9").as_deref(), v(&list, "0.1.0"), v(&list, "0.2.0")), (Some("0.1.0"), None, None), "no early versions for those who do not use one");
        // Drafts, releases without an installer, and files from elsewhere do not count.
        list[1]["draft"] = true.into();
        list[0]["assets"] = json!([]);
        assert_eq!(v(&list, "0.1.0-alpha.2").as_deref(), Some("0.1.0-alpha.3"));
        list[2]["assets"][0]["browser_download_url"] = "https://github.com/someone/else/setup.exe".into();
        assert_eq!((v(&list, "0.1.0-alpha.2"), v(&json!({ "message": "Not Found" }), "0.1.0")), (None, None));
    }

    /// Answers as many requests as there are, by their path.
    fn serve(answers: Vec<(String, Vec<u8>)>, times: usize) -> String {
        let l = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        let at = format!("http://127.0.0.1:{}/", l.local_addr().unwrap().port());
        thread::spawn(move || {
            let mut left = times;
            for mut s in l.incoming().flatten() {
                let mut buf = [0; 4096];
                let n = s.read(&mut buf).unwrap_or(0);
                let text = String::from_utf8_lossy(&buf[..n]).into_owned();
                // Another test may be trying ports.
                let Some(path) = text.strip_prefix("GET /").and_then(|t| t.split(' ').next()) else { continue };
                match answers.iter().find(|a| a.0 == path) {
                    Some((_, body)) => { let _ = s.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()).as_bytes()).and_then(|_| s.write_all(body)); }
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
            let at = serve(vec![("s".into(), file.to_vec()), ("c".into(), format!("{sum}  {name}\r\n").into_bytes())], 2);
            let r = Release { version: "9.0.0".into(), page: String::new(), size: file.len() as u64, setup: format!("{at}s"), sums: format!("{at}c") };
            let done = AtomicU64::new(0);
            (fetch(&r, &done, &AtomicBool::new(stop)), done.into_inner())
        };
        let (file, done) = get(&good, system::sha256(&good), false);
        let file = file.unwrap();
        assert_eq!((fs::read(&file).unwrap(), done, folder(&file).is_some()), (good.clone(), good.len() as u64, true));
        fs::remove_dir_all(file.parent().unwrap()).unwrap();
        assert!(get(&good, system::sha256(b"other"), false).0.unwrap_err().contains("does not match"));
        assert!(get(b"text", system::sha256(b"text"), false).0.unwrap_err().contains("not an installer"));
        assert!(get(&good, system::sha256(&good), true).0.is_err());
        let gone = serve(vec![], 1);
        assert_eq!(system::download(&format!("{gone}x"), 99, &mut |_| true), Err(system::NONE.into()));
        assert!(system::download("http://example.com/", 99, &mut |_| true).is_err(), "nothing without encryption");
    }
}
