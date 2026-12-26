//! Nmap's scripts: what each one does, which devices it is for, and the command that runs chosen ones.
//! Read from the files of the installed Nmap, so the list is always the one it really has.
use crate::Port;
use std::{collections::BTreeMap, ffi::OsString, net::Ipv4Addr, path::Path};

/// Where a script has something to look at.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Fits {
    /// The network as a whole; it takes no addresses.
    Network,
    /// Any device, whatever its ports.
    Device,
    /// Only ports checked over UDP, which needs administrator rights.
    Udp,
    Ports { numbers: Vec<u16>, services: Vec<String> },
    /// Nmap decides with rules that cannot be told from the file.
    AnyPort,
}

const HTTP: (&[u16], &[&str]) = (&[80, 443, 631, 7080, 8080, 8443, 8088, 5800, 3872, 8180, 8000], &["http", "https", "ipp", "http-alt", "https-alt", "vnc-http", "oem-agent", "soap", "http-proxy", "caldav", "carddav", "webdav"]);
const TLS: (&[u16], &[&str]) = (&[443, 465, 636, 853, 989, 990, 992, 993, 994, 995, 3269, 3389, 5061, 5986, 6679, 6697, 8443, 8883, 9001], &["https", "https-alt", "ftps", "imaps", "pop3s", "smtps", "ldapssl", "ldaps", "ircs", "telnets", "sip-tls", "ms-wbt-server"]);

impl Fits {
    pub fn ports(numbers: &[u16], services: &[&str]) -> Self { Fits::Ports { numbers: numbers.to_vec(), services: services.iter().map(|s| s.to_string()).collect() } }
    pub fn http() -> Self { Self::ports(HTTP.0, HTTP.1) }
    pub fn tls() -> Self { Self::ports(TLS.0, TLS.1) }
    /// Without Remote Desktop, whose certificate Windows makes itself.
    pub fn tls_sites() -> Self {
        let Fits::Ports { mut numbers, mut services } = Self::tls() else { unreachable!() };
        numbers.retain(|&n| n != 3389);
        services.retain(|s| s != "ms-wbt-server");
        Fits::Ports { numbers, services }
    }

    /// Whether an open port is one the script looks at.
    pub fn takes(&self, p: &Port) -> bool {
        // Scripts run over TCP here.
        if p.is_udp() { return false }
        match self { Fits::Ports { numbers, services } => numbers.contains(&p.number) || services.contains(&p.service), Fits::AnyPort | Fits::Device => true, Fits::Network | Fits::Udp => false }
    }
    /// Known only by the service found there, so nmap has to identify it again.
    pub fn by_service(&self, port: u16) -> bool { matches!(self, Fits::Ports { numbers, .. } if !numbers.contains(&port)) }
}

/// The worst a script may do, from the groups nmap puts it in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Effect { Crash, Exploit, Guess, Outside, Disturb, Safe, Unrated }

impl Effect {
    pub fn label(self) -> &'static str {
        match self { Effect::Crash => "Can crash a device", Effect::Exploit => "Uses the hole", Effect::Guess => "Guesses passwords", Effect::Outside => "Tells an outside service", Effect::Disturb => "May disturb", Effect::Safe => "Safe", Effect::Unrated => "Not rated" }
    }
    /// What to know before running it, if it has to be agreed to first.
    pub fn risk(self) -> Option<&'static str> {
        match self {
            Effect::Crash => Some("This script can crash the device or the service it tests."),
            Effect::Exploit => Some("This script uses the hole it looks for, which can change or damage the device."),
            Effect::Guess => Some("Many wrong passwords in a row can lock an account."),
            Effect::Outside => Some("This script can send addresses, names or versions to a service on the internet."),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Script {
    pub name: String,
    pub groups: Vec<String>,
    /// Nmap's own description, as plain text.
    pub about: String,
    /// Settings it takes: name and what it is for.
    pub args: Vec<(String, String)>,
    pub fits: Fits,
    /// It works from the versions of services, so nmap has to find those first.
    pub versions: bool,
}

/// Only names that can be nothing but a script: no path, no option, no rule.
fn plain(name: &str) -> bool { !name.is_empty() && !name.starts_with(['-', '.']) && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)) }

/// Names and groups from nmap's `script.db`.
pub fn read_script_list(db: &str) -> Vec<(String, Vec<String>)> {
    db.lines().filter_map(|l| {
        let (_, rest) = l.split_once("filename = \"")?;
        let (file, rest) = rest.split_once('"')?;
        let name = file.strip_suffix(".nse").filter(|n| plain(n))?;
        let (_, groups) = rest.split_once("categories = {")?;
        Some((name.to_string(), groups.split('"').skip(1).step_by(2).map(String::from).collect()))
    }).collect()
}

fn squeeze(text: &str) -> String { text.split_whitespace().collect::<Vec<_>>().join(" ") }

/// The text between `[[` and `]]`, or quotes, after `description =`.
fn description(text: &str) -> String {
    let Some(at) = text.lines().scan(0, |n, l| { let s = *n; *n += l.len() + 1; Some((s, l)) }).find(|(_, l)| l.starts_with("description")).map(|x| x.0) else { return String::new() };
    let rest = &text[at..];
    let body = match (rest.find("[["), rest.find('"')) {
        (Some(a), q) if q.is_none_or(|q| a < q) => rest[a + 2..].split("]]").next(),
        (_, Some(q)) => rest[q + 1..].split('"').next(),
        _ => None,
    }.unwrap_or_default();
    let mut out = body.to_string();
    for tag in ["<code>", "</code>", "<b>", "</b>", "<i>", "</i>", "<ul>", "</ul>", "<li>", "</li>"] { out = out.replace(tag, if tag == "<li>" { " - " } else { "" }) }
    // Paragraphs stay apart.
    out.split("\n\n").map(squeeze).filter(|p| !p.is_empty()).collect::<Vec<_>>().join("\n")
}

fn settings(text: &str) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = vec![];
    let mut open = false;
    for line in text.lines() {
        let Some(line) = line.trim_start().strip_prefix("--") else { open = false; continue };
        let line = line.trim_start_matches('-').trim();
        if let Some(rest) = line.strip_prefix("@args").or(line.strip_prefix("@arg")) {
            let (name, about) = rest.trim().split_once(char::is_whitespace).unwrap_or((rest.trim(), ""));
            let name = name.trim_matches(['.', ':', ',']);
            open = plain(name) && !out.iter().any(|o| o.0 == name);
            if open { out.push((name.into(), squeeze(about))) }
        } else if line.starts_with('@') || line.is_empty() { open = false } else if open && let Some(last) = out.last_mut() { last.1 = format!("{} {}", last.1, squeeze(line)).trim().into() }
    }
    out
}

/// The rule's own lines: up to an empty one, or the function that does the work.
fn rule<'a>(code: &'a str, name: &str) -> Option<&'a str> {
    let at = code.match_indices(name).map(|m| m.0).find(|&i| {
        let line = code[..i].rsplit('\n').next().unwrap_or_default();
        (line.trim().is_empty() || line.trim() == "function") && code[i + name.len()..].trim_start().starts_with(['=', '('])
    })?;
    let rest = &code[at..];
    let end = [rest.find("\n\n"), rest.find("\naction"), rest.find("\nlocal ")].into_iter().flatten().min().unwrap_or(rest.len());
    Some(&rest[..end])
}

fn fits(code: &str) -> Fits {
    if code.contains("smb.get_port") { return Fits::ports(&[445, 139], &["microsoft-ds", "netbios-ssn"]) }
    let Some(port) = rule(code, "portrule") else {
        return if rule(code, "hostrule").is_some() { Fits::Device } else if rule(code, "prerule").is_some() { Fits::Network } else { Fits::AnyPort };
    };
    if port.contains("shortport.http") { return Fits::http() }
    // Since Nmap 7.9x. Before, each script named the port itself.
    if port.contains("shortport.ssh") { return Fits::ports(&[22], &["ssh"]) }
    if port.contains("shortport.ssl") || port.contains("sslcert") { return Fits::tls() }
    let quoted: Vec<&str> = port.split(['"', '\'']).skip(1).step_by(2).collect();
    if quoted.contains(&"udp") && !quoted.contains(&"tcp") { return Fits::Udp }
    if !port.contains("shortport.") { return Fits::AnyPort }
    let mut numbers = vec![];
    // Numbers inside quotes belong to names.
    for outside in port.split(['"', '\'']).step_by(2) { for word in outside.split(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '.') { if let Ok(n) = word.parse::<u16>() && n > 0 && !numbers.contains(&n) { numbers.push(n) } } }
    let services: Vec<String> = quoted.into_iter().filter(|q| !["tcp", "udp", "sctp", "open", "open|filtered", "ssl", ""].contains(q)).map(String::from).collect();
    if numbers.is_empty() && services.is_empty() { Fits::AnyPort } else { Fits::Ports { numbers, services } }
}

/// A line that reads what nmap found out about a service, and does not only write to it.
fn uses_version(line: &str) -> bool {
    ["version.cpe", "port.version.version", "port.version.product"].iter().any(|w| line.match_indices(w).any(|(i, _)| {
        let rest = line[i + w.len()..].trim_start();
        !rest.starts_with('=') || rest.starts_with("==")
    }))
}

impl Script {
    /// Reads one `.nse` file.
    pub fn read(name: String, groups: Vec<String>, text: &str) -> Self {
        let text = text.replace("\r\n", "\n");
        let code: String = text.lines().filter(|l| !l.trim_start().starts_with("--")).collect::<Vec<_>>().join("\n");
        // The descriptions often mention versions too, so only the code counts.
        let body = code.split_once("]]").map_or(code.as_str(), |b| b.1);
        Self { about: description(&text), args: settings(&text), fits: fits(body), versions: groups.iter().any(|g| g == "version") || body.lines().any(uses_version), name, groups }
    }

    pub fn effect(&self) -> Effect {
        let has = |g: &str| self.groups.iter().any(|x| x == g);
        // It signs in with known passwords, though nmap does not count that as guessing.
        if has("dos") || has("fuzzer") { Effect::Crash } else if has("exploit") { Effect::Exploit } else if has("brute") || self.name == "http-default-accounts" { Effect::Guess }
        else if has("external") { Effect::Outside } else if has("intrusive") { Effect::Disturb } else if has("safe") { Effect::Safe } else { Effect::Unrated }
    }

    /// The first sentence of the description.
    pub fn short(&self) -> &str {
        let first = self.about.lines().next().unwrap_or_default();
        let end = first.match_indices(". ").map(|m| m.0).find(|&i| !first[..i].ends_with("e.g") && !first[..i].ends_with("i.e") && !first[..i].ends_with("etc"));
        first[..end.unwrap_or(first.len())].trim_end_matches('.')
    }
}

/// Scripts to run, on devices already known to be there.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScriptRun {
    pub scripts: Vec<String>,
    pub args: Vec<(String, String)>,
    /// None for scripts that ask the network as a whole.
    pub hosts: Vec<Ipv4Addr>,
    pub ports: Vec<u16>,
    pub versions: bool,
}

/// A setting that holds a secret, which is neither shown nor kept.
pub fn is_secret(name: &str) -> bool { let n = name.to_lowercase(); ["pass", "secret", "hash", "token", "community", "key"].iter().any(|w| n.contains(w)) }

fn quote(value: &str) -> String {
    if !value.is_empty() && value.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-/:@".contains(&b)) { value.into() } else { format!("\"{}\"", value.replace('\\', "\\\\").replace('"', "\\\"")) }
}

/// Numbers with neighbours joined: `1-5,20`.
fn joined(list: impl IntoIterator<Item = u32>) -> String {
    let mut n: Vec<u32> = list.into_iter().collect();
    n.sort();
    n.dedup();
    let mut out: Vec<(u32, u32)> = vec![];
    for x in n { match out.last_mut() { Some(l) if l.1 + 1 == x => l.1 = x, _ => out.push((x, x)) } }
    out.iter().map(|&(a, b)| if a == b { a.to_string() } else { format!("{a}-{b}") }).collect::<Vec<_>>().join(",")
}

impl ScriptRun {
    fn addresses(&self) -> Vec<String> {
        let mut nets: BTreeMap<[u8; 3], Vec<u32>> = BTreeMap::new();
        for h in &self.hosts { let [a, b, c, d] = h.octets(); nets.entry([a, b, c]).or_default().push(d.into()) }
        nets.into_iter().map(|([a, b, c], d)| format!("{a}.{b}.{c}.{}", joined(d))).collect()
    }

    /// The settings as text, without secrets.
    pub fn told(&self) -> String { self.settings(true) }
    fn settings(&self, hide: bool) -> String { self.args.iter().map(|(k, v)| format!("{k}={}", if hide && is_secret(k) { "***".into() } else { quote(v) })).collect::<Vec<_>>().join(",") }

    fn flags(&self, hide: bool) -> Vec<String> {
        let mut out: Vec<String> = vec![];
        if !self.hosts.is_empty() {
            if self.ports.is_empty() { out.push("-sn".into()) } else { out.extend(["-sT".into(), "-p".into(), joined(self.ports.iter().map(|&p| p as u32))]) }
            if self.versions && !self.ports.is_empty() { out.push("-sV".into()) }
        }
        out.extend(["--script".into(), self.scripts.join(",")]);
        if !self.args.is_empty() { out.extend(["--script-args".into(), self.settings(hide)]) }
        // The devices answered before, so nmap does not look for them again.
        if !self.hosts.is_empty() { out.extend(["-T4", "-Pn", "-n"].map(String::from)) }
        out
    }

    /// Why nmap cannot be given this, if so.
    pub fn problem(&self) -> Option<&'static str> {
        if self.scripts.is_empty() || !self.scripts.iter().all(|s| plain(s)) || !self.args.iter().all(|a| plain(&a.0)) { return Some("This is not one of Nmap's scripts") }
        if self.args.iter().any(|a| a.1.chars().any(char::is_control)) { return Some("A setting has a character that cannot be used") }
        let long = self.flags(false).iter().chain(&self.addresses()).map(|w| w.len() + 3).sum::<usize>();
        // Windows takes 32,767 characters at most.
        (long > 30_000).then_some("That is too much for one command. Choose fewer devices")
    }

    /// Arguments for nmap as a list, never a shell string.
    pub fn args(&self, xml: &Path) -> Vec<OsString> {
        let mut out: Vec<OsString> = self.flags(false).into_iter().map(Into::into).collect();
        out.extend(["-v", "--stats-every", "1s", "-oX"].map(Into::into));
        out.push(xml.into());
        out.extend(self.addresses().into_iter().map(Into::into));
        out
    }

    /// The command as it could be typed, without secrets.
    pub fn command(&self) -> String {
        let shown = |w: String| if w.contains(['"', ' ', '*']) { format!("\"{}\"", w.replace('"', "\\\"")) } else { w };
        std::iter::once("nmap".to_string()).chain(self.flags(true).into_iter().map(shown)).chain(self.addresses()).collect::<Vec<_>>().join(" ")
    }
}

/// Takes the recorded command out of nmap's results, because a setting in it may be a password.
pub fn without_command(xml: &[u8]) -> Vec<u8> {
    let text = String::from_utf8_lossy(xml);
    let mut out = text.into_owned();
    if let Some(a) = out.find("<!-- Nmap ") && let Some(b) = out[a..].find("-->") { out.replace_range(a..a + b + 3, "") }
    if let Some(root) = out.find("<nmaprun ") && let Some(a) = out[root..].find(" args=\"").map(|i| root + i + 7) && let Some(b) = out[a..].find('"') { out.replace_range(a..a + b, "") }
    out.into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    const FILE: &str = "local shortport = require \"shortport\"\r\n\r\ndescription = [[\r\nShows the <code>title</code> of a page, e.g. a site. It follows\r\nredirects.\r\n\r\nMore here.\r\n]]\r\n\r\n---\r\n-- @args http-title.url The page to\r\n--       fetch.\r\n-- @args a;b bad\r\n--\r\n-- @output\r\n-- portrule = shortport.http\r\n\r\nportrule = shortport.port_or_service({8009, 22}, {\"ajp13\", \"ssh2\"}, \"tcp\")\r\n\r\naction = function() end\r\n";
    fn read(rule: &str) -> Script { Script::read("x".into(), vec![], &format!("description = [[A.]]\n\n{rule}\n\naction = function(host, port) return 99 end\n")) }

    #[test] fn reads_a_script_file() {
        let s = Script::read("http-title".into(), vec!["safe".into()], FILE);
        assert_eq!(s.about, "Shows the title of a page, e.g. a site. It follows redirects.\nMore here.");
        assert_eq!(s.short(), "Shows the title of a page, e.g. a site");
        assert_eq!(s.args, [("http-title.url".to_string(), "The page to fetch.".to_string())]);
        assert_eq!(s.fits, Fits::ports(&[8009, 22], &["ajp13", "ssh2"]));
        assert_eq!(s.effect(), Effect::Safe);
        let list = read_script_list("Entry { filename = \"a-b.nse\", categories = { \"dos\", \"safe\", } }\nEntry { filename = \"../x.nse\", categories = { \"safe\", } }\nEntry { filename = \"-x.nse\", categories = { } }\n");
        assert_eq!(list, [("a-b".to_string(), vec!["dos".to_string(), "safe".to_string()])]);
    }

    #[test] fn tells_what_a_script_looks_at() {
        assert_eq!(read("portrule = shortport.http").fits, Fits::http());
        assert_eq!(read("portrule = shortport.ssh").fits, Fits::ports(&[22], &["ssh"]));
        assert_eq!(read("portrule = function(host, port)\n  return shortport.ssl(host, port)\nend").fits, Fits::tls());
        assert_eq!(read("portrule = shortport.portnumber(161, \"udp\", {\"open\", \"open|filtered\"})").fits, Fits::Udp);
        assert_eq!(read("hostrule = function(host) return smb.get_port(host) ~= nil end").fits, Fits::ports(&[445, 139], &["microsoft-ds", "netbios-ssn"]));
        assert_eq!(read("hostrule = function() return true end").fits, Fits::Device);
        assert_eq!(read("prerule = function() return true end").fits, Fits::Network);
        assert_eq!(read("function portrule(host, port)\n  return port.version.cpe ~= nil\nend").fits, Fits::AnyPort);
        assert!(read("portrule = shortport.http\naction = function()\n  if port.version.product == nil then return end").versions);
        assert!(!read("portrule = shortport.http\nlocal x = 1\nport.version.product = \"a\"").versions);
        let odd = Port { number: 8888, service: "http".into(), state: "open".into(), ..Default::default() };
        assert!(Fits::http().takes(&odd) && Fits::http().by_service(8888) && !Fits::http().by_service(80));
    }

    #[test] fn the_worst_a_script_may_do_comes_first() {
        let e = |g: &[&str]| Script::read("x".into(), g.iter().map(|s| s.to_string()).collect(), "").effect();
        assert_eq!([e(&["safe", "external"]), e(&["intrusive", "brute"]), e(&["vuln", "exploit", "dos"]), e(&["safe"]), e(&["version"])], [Effect::Outside, Effect::Guess, Effect::Crash, Effect::Safe, Effect::Unrated]);
        assert!(Effect::Outside.risk().is_some() && Effect::Disturb.risk().is_none());
    }

    #[test] fn builds_the_command() {
        let run = ScriptRun { scripts: vec!["ssl-cert".into()], args: vec![], hosts: ["10.0.0.3", "10.0.0.1", "10.0.0.2", "10.0.1.9"].map(|a| a.parse().unwrap()).into(), ports: vec![8443, 443], versions: false };
        assert_eq!(run.command(), "nmap -sT -p 443,8443 --script ssl-cert -T4 -Pn -n 10.0.0.1-3 10.0.1.9");
        assert_eq!(run.problem(), None);
        let net = ScriptRun { scripts: vec!["broadcast-ping".into()], ..Default::default() };
        assert_eq!(net.command(), "nmap --script broadcast-ping");
        let set = ScriptRun { args: vec![("url".into(), "/a b\",x=1".into()), ("smbpassword".into(), "hunter2".into())], ports: vec![], ..run.clone() };
        assert!(set.command().contains("-sn --script ssl-cert --script-args") && !set.command().contains("hunter2") && !set.told().contains("hunter2"));
        // The value stays one value: quotes in it are escaped.
        assert!(set.args(Path::new("x.xml")).contains(&"url=\"/a b\\\",x=1\",smbpassword=hunter2".into()));
        for bad in ["--script", "a b", "../x", "safe,dos", "", "x;y"] { assert!(ScriptRun { scripts: vec![bad.into()], ..run.clone() }.problem().is_some(), "{bad}") }
        assert!(ScriptRun { args: vec![("a".into(), "x\ny".into())], ..run.clone() }.problem().is_some());
        let many = ScriptRun { hosts: (0..20_000u32).map(|i| Ipv4Addr::from(0x0a00_0000 + i * 2)).collect(), ..run };
        assert!(many.problem().is_some());
    }

    #[test] fn the_recorded_command_is_taken_out() {
        let xml = b"<?xml version=\"1.0\"?>\n<!-- Nmap 7.80 scan as: nmap --script-args p=hunter2 -->\n<nmaprun scanner=\"nmap\" args=\"nmap p=&quot;hunter2&quot;\" start=\"5\"><host/></nmaprun>";
        let out = String::from_utf8(without_command(xml)).unwrap();
        assert!(!out.contains("hunter2") && out.contains("args=\"\" start=\"5\"><host/>"), "{out}");
    }
}
