//! The ready checks: which scripts answer a question, and what their output means in plain words.
//! Anything that cannot be read is said to be unanswered, never fine.
use crate::{now, report::thousands};
use chrono::{Datelike, NaiveDate};
use netsonde_core::{Fits, Host, Scan};
use std::{collections::{HashMap, HashSet}, net::IpAddr};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Check { Certificates, Encryption, FileSharing, EternalBlue, RemoteDesktop, Ssh, WebPages, FactoryPasswords, MySql }

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level { Attention, Unclear, Said, Fine }

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Answer { pub level: Level, pub text: String }

fn answer(level: Level, text: impl Into<String>) -> Answer { Answer { level, text: text.into() } }

/// Scripts that were run, and what came back.
pub struct Asked { pub at: i64, pub scripts: Vec<String>, pub args: String, pub hosts: HashSet<IpAddr>, pub scan: Scan }

impl Check {
    pub const ALL: [Check; 9] = [Check::Certificates, Check::Encryption, Check::FileSharing, Check::EternalBlue, Check::RemoteDesktop, Check::Ssh, Check::WebPages, Check::FactoryPasswords, Check::MySql];

    pub fn name(self) -> &'static str {
        match self { Check::Certificates => "Certificates", Check::Encryption => "Encryption strength", Check::FileSharing => "File sharing", Check::EternalBlue => "EternalBlue", Check::RemoteDesktop => "Remote Desktop", Check::Ssh => "SSH", Check::WebPages => "Web pages", Check::FactoryPasswords => "Factory passwords", Check::MySql => "MySQL" }
    }
    pub fn about(self) -> &'static str {
        match self {
            Check::Certificates => "Who issued them, and which run out soon",
            Check::Encryption => "Old versions and weak ciphers that are still accepted",
            Check::FileSharing => "Old SMB 1, and sharing without signatures",
            Check::EternalBlue => "The Windows hole that WannaCry used",
            Check::RemoteDesktop => "Whether people must sign in before they see the desktop",
            Check::Ssh => "Old key exchange and ciphers",
            Check::WebPages => "Page titles and security headers",
            Check::FactoryPasswords => "Devices that still have the password they came with",
            Check::MySql => "Version, and if encryption is on",
        }
    }
    /// What it does to a device.
    pub fn how(self) -> &'static str {
        match self {
            Check::Certificates => "Reads the certificate each device shows to every visitor.",
            Check::Encryption => "Tries each kind of encryption in turn, so each device gets a few hundred short connections.",
            Check::FileSharing => "Asks which versions of Windows file sharing are accepted and if messages must be signed.",
            Check::EternalBlue => "Asks in a way that an unpatched device answers differently. It does not use the hole.",
            Check::RemoteDesktop => "Asks which kinds of protection Remote Desktop accepts, without signing in.",
            Check::Ssh => "Reads the list of algorithms that each SSH server offers.",
            Check::WebPages => "Opens the front page of each web server.",
            Check::FactoryPasswords => "Signs in to web pages it recognises with the passwords that makers set.",
            Check::MySql => "Reads what the database says before anyone signs in.",
        }
    }
    pub fn scripts(self) -> &'static [&'static str] {
        match self {
            Check::Certificates => &["ssl-cert"], Check::Encryption => &["ssl-enum-ciphers"], Check::FileSharing => &["smb-protocols", "smb2-security-mode"], Check::EternalBlue => &["smb-protocols", "smb-vuln-ms17-010"],
            Check::RemoteDesktop => &["rdp-enum-encryption"], Check::Ssh => &["ssh2-enum-algos"], Check::WebPages => &["http-title", "http-security-headers"], Check::FactoryPasswords => &["http-default-accounts"], Check::MySql => &["mysql-info"],
        }
    }
    /// Without this, nmap keeps quiet about a device that is not vulnerable, as it does about one that did not answer.
    pub fn args(self) -> &'static [(&'static str, &'static str)] { if self == Check::EternalBlue { &[("vulns.showall", "1")] } else { &[] } }
    pub fn fits(self) -> Fits {
        match self {
            Check::Certificates | Check::Encryption => Fits::tls_sites(),
            Check::FileSharing | Check::EternalBlue => Fits::ports(&[445], &["microsoft-ds"]),
            Check::RemoteDesktop => Fits::ports(&[3389], &["ms-wbt-server"]),
            Check::Ssh => Fits::ports(&[22], &["ssh"]),
            Check::WebPages | Check::FactoryPasswords => Fits::http(),
            Check::MySql => Fits::ports(&[3306], &["mysql"]),
        }
    }
    pub fn risk(self) -> Option<&'static str> { (self == Check::FactoryPasswords).then_some("Many wrong passwords in a row can lock an account.") }

    /// The latest answer of each device, from runs with the newest first.
    pub fn answers(self, runs: &[Asked]) -> HashMap<IpAddr, (i64, Answer)> {
        let args = self.args().iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join(",");
        let mut out = HashMap::new();
        for run in runs.iter().filter(|r| r.args == args && self.scripts().iter().all(|s| r.scripts.iter().any(|o| o == s))) {
            for h in run.scan.hosts.iter().filter(|h| run.hosts.contains(&h.addr)) { out.entry(h.addr).or_insert_with(|| (run.at, self.read(h, now()))); }
            for &a in &run.hosts { out.entry(a).or_insert_with(|| (run.at, answer(Level::Unclear, "Did not answer"))); }
        }
        out
    }

    /// What the scripts said about one device.
    pub fn read(self, h: &Host, now: i64) -> Answer {
        let fits = self.fits();
        if !h.open_ports().any(|p| fits.takes(p)) { return answer(Level::Unclear, "The port did not answer this time") }
        let of = |name: &str| -> Vec<(u16, &str)> {
            h.ports.iter().flat_map(|p| p.scripts.iter().map(move |s| (p.number, s))).chain(h.scripts.iter().map(|s| (0, s))).filter(|(_, s)| s.0 == name).map(|(p, s)| (p, s.1.as_str())).collect()
        };
        let each = |name: &str, f: &dyn Fn(&str) -> Answer| join(of(name).into_iter().map(|(p, t)| (p, f(t))).collect());
        match self {
            Check::Certificates => each("ssl-cert", &|t| certificate(t, now)),
            Check::Encryption => each("ssl-enum-ciphers", &encryption),
            Check::FileSharing => {
                let (versions, signing) = (of("smb-protocols"), of("smb2-security-mode"));
                let (versions, signing) = (versions.first().map(|v| v.1), signing.first().map(|v| v.1.to_lowercase()));
                let old = versions.is_some_and(smb1);
                let loose = signing.as_ref().is_some_and(|s| s.contains("not required") || s.contains("disabled"));
                match (old, loose) {
                    (true, true) => answer(Level::Attention, "Accepts SMB 1 and does not require signatures"),
                    (true, _) => answer(Level::Attention, "Accepts SMB 1"),
                    (_, true) => answer(Level::Attention, "Does not require signatures"),
                    _ => match (versions, signing.filter(|s| s.contains("required"))) {
                        (Some(_), Some(_)) => answer(Level::Fine, "No SMB 1, and messages must be signed"),
                        (Some(_), None) => answer(Level::Said, "No SMB 1. Did not say if messages must be signed"),
                        (None, Some(_)) => answer(Level::Said, "Messages must be signed. Did not say which versions it accepts"),
                        _ => silent(),
                    },
                }
            }
            Check::EternalBlue => {
                let state = of("smb-vuln-ms17-010").into_iter().find_map(|(_, t)| t.lines().find_map(|l| l.trim().strip_prefix("State: ")).map(str::to_string));
                match (state.as_deref(), of("smb-protocols").first().map(|v| smb1(v.1))) {
                    (Some(s), _) if s.starts_with("NOT VULNERABLE") => answer(Level::Fine, "Not vulnerable"),
                    (Some(s), _) if s.contains("VULNERABLE") => answer(Level::Attention, "Vulnerable. Install the Windows update MS17-010"),
                    // The hole is in SMB 1.
                    (_, Some(false)) => answer(Level::Fine, "Not affected, because it does not accept SMB 1"),
                    (_, Some(true)) => answer(Level::Unclear, "Accepts SMB 1, but did not answer the check"),
                    _ => silent(),
                }
            }
            Check::RemoteDesktop => each("rdp-enum-encryption", &|t| {
                let yes = |name: &str| t.lines().any(|l| l.trim().strip_prefix(name).is_some_and(|r| r.trim() == ": SUCCESS" || r.trim() == "SUCCESS"));
                if yes("Native RDP") || yes("SSL") { answer(Level::Attention, "Shows the sign-in screen to anyone. Network Level Authentication is not required") }
                else if yes("CredSSP (NLA)") || yes("CredSSP with Early User Auth") { answer(Level::Fine, "Network Level Authentication is required") } else { silent() }
            }),
            Check::Ssh => each("ssh2-enum-algos", &ssh),
            Check::WebPages => {
                let headers = of("http-security-headers");
                join(of("http-title").into_iter().map(|(p, t)| {
                    let title = t.lines().next().unwrap_or_default();
                    let title = if title.starts_with("Site doesn't have a title") { "No title".into() } else { title.replace("Did not follow redirect to", "Leads to") };
                    let missing: Vec<&str> = headers.iter().find(|h| h.0 == p).map(|h| [("X-Frame-Options", "X_Frame_Options"), ("Content-Security-Policy", "Content_Security_Policy"), ("X-Content-Type-Options", "X_Content_Type_Options")]
                        .into_iter().filter(|(a, b)| !h.1.contains(&format!("{a}: ")) && !h.1.contains(&format!("{b}:"))).map(|x| x.0).collect()).unwrap_or_default();
                    (p, answer(Level::Said, if missing.is_empty() { title } else { format!("{title}. Not set: {}", missing.join(", ")) }))
                }).collect())
            }
            Check::FactoryPasswords => {
                let found = of("http-default-accounts");
                if found.is_empty() { return answer(Level::Said, "No factory password found") }
                join(found.into_iter().map(|(p, t)| {
                    let which = t.lines().next().unwrap_or_default().trim();
                    let product = which.strip_prefix('[').and_then(|w| w.split_once(']')).map(|w| w.0);
                    (p, answer(Level::Attention, match product { Some(n) => format!("Opens with the factory password of {n}"), None => "Opens with a factory password".into() }))
                }).collect())
            }
            Check::MySql => each("mysql-info", &|t| {
                let field = |name: &str| t.lines().find_map(|l| l.trim().strip_prefix(name)).map(str::trim);
                if t.contains("is not allowed to connect") { return answer(Level::Said, "Does not accept this PC") }
                let Some(version) = field("Version:") else { return silent() };
                match field("Some Capabilities:") {
                    Some(k) if k.contains("SwitchToSSLAfterHandshake") => answer(Level::Fine, format!("{version}, encryption on")),
                    Some(_) => answer(Level::Attention, format!("{version}, no encryption")),
                    None => answer(Level::Said, version),
                }
            }),
        }
    }
}

/// How a check stands for the devices it fits.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Tally { pub devices: usize, pub answered: usize, pub attention: usize, pub unclear: usize, pub fine: usize, pub at: Option<i64> }

impl Tally {
    pub fn of(fitting: &[IpAddr], answers: &HashMap<IpAddr, (i64, Answer)>) -> Self {
        let got: Vec<&(i64, Answer)> = fitting.iter().filter_map(|a| answers.get(a)).collect();
        let n = |l: Level| got.iter().filter(|a| a.1.level == l).count();
        Self { devices: fitting.len(), answered: got.len(), attention: n(Level::Attention), unclear: n(Level::Unclear), fine: n(Level::Fine), at: got.iter().map(|a| a.0).max() }
    }
    /// Fine only if every device that was asked is known to be.
    pub fn text(&self) -> String {
        if self.answered == 0 { "Not run yet".into() }
        else if self.attention > 0 { format!("{} {} attention", thousands(self.attention), if self.attention == 1 { "needs" } else { "need" }) }
        else if self.unclear > 0 { format!("{} did not answer", thousands(self.unclear)) }
        else if self.fine == self.answered { if self.fine == 1 { "Fine".into() } else { "All fine".into() } }
        else { format!("{} {}", thousands(self.answered), if self.answered == 1 { "answer" } else { "answers" }) }
    }
}

fn silent() -> Answer { answer(Level::Unclear, "No answer to this check") }
fn smb1(versions: &str) -> bool { versions.contains("SMBv1") || versions.contains("NT LM 0.12") }

/// One answer for a device with several ports: the worst first, with the port when they differ.
fn join(mut list: Vec<(u16, Answer)>) -> Answer {
    list.sort_by_key(|a| (a.1.level, a.0));
    match list.as_slice() {
        [] => silent(),
        [first, rest @ ..] if rest.iter().all(|r| r.1 == first.1) => first.1.clone(),
        many => answer(many[0].1.level, many.iter().map(|(p, a)| format!("{p}: {}", a.text)).collect::<Vec<_>>().join(". ")),
    }
}

fn date(d: NaiveDate) -> String { d.format("%-d %B %Y").to_string() }

fn certificate(t: &str, now: i64) -> Answer {
    let field = |name: &str| t.lines().find_map(|l| l.trim().strip_prefix(name)).map(str::trim);
    let day = |name: &str| field(name).and_then(|v| NaiveDate::parse_from_str(v.get(..10)?, "%Y-%m-%d").ok());
    let today = crate::local(now).map(|t| NaiveDate::from_ymd_opt(t.year(), t.month(), t.day()).unwrap_or_default());
    let (Some(end), Some(today)) = (day("Not valid after:"), today) else { return silent() };
    let left = (end - today).num_days();
    if left < 0 { return answer(Level::Attention, format!("Ran out on {}", date(end))) }
    if left <= 30 { return answer(Level::Attention, format!("Runs out on {}, {}", date(end), match left { 0 => "today".into(), 1 => "tomorrow".into(), n => format!("in {n} days") })) }
    if let Some(start) = day("Not valid before:").filter(|s| *s > today) { return answer(Level::Attention, format!("Not valid until {}", date(start))) }
    if field("Signature Algorithm:").is_some_and(|s| s.to_lowercase().contains("sha1") || s.to_lowercase().contains("md5")) { return answer(Level::Attention, format!("Signed with an old method, valid until {}", date(end))) }
    if field("Public Key type:") == Some("rsa") && let Some(bits) = field("Public Key bits:").and_then(|b| b.parse::<u32>().ok()).filter(|&b| b < 2048) { return answer(Level::Attention, format!("Short key of {bits} bits, valid until {}", date(end))) }
    let (subject, issuer) = (field("Subject:"), field("Issuer:"));
    // Names run together with slashes: commonName=R3/organizationName=Let's Encrypt/countryName=US
    let part = |s: &str, k: &str| s.split_once(k).map(|r| r.1.split("/").next().unwrap_or_default().to_string()).filter(|s| !s.is_empty());
    let by = match issuer { Some(i) if Some(i) == subject => "Self-signed".into(), Some(i) => part(i, "organizationName=").or(part(i, "commonName=")).map(|n| format!("Issued by {n}")).unwrap_or("Issuer has no name".into()), None => return answer(Level::Fine, format!("Valid until {}", date(end))) };
    answer(Level::Fine, format!("{by}, valid until {}", date(end)))
}

fn encryption(t: &str) -> Answer {
    let versions: Vec<&str> = t.lines().filter_map(|l| l.trim().strip_suffix(':')).filter(|l| l.starts_with("SSLv") || l.starts_with("TLSv1.")).collect();
    if versions.is_empty() { return silent() }
    let mut old: Vec<String> = versions.iter().filter(|v| v.starts_with("SSLv") || matches!(**v, "TLSv1.0" | "TLSv1.1")).map(|v| v.replace("SSLv", "SSL ").replace("TLSv", "TLS ")).collect();
    let ciphers: Vec<&str> = t.lines().map(str::trim).filter(|l| l.starts_with("TLS_") || l.starts_with("SSL_") || l.starts_with("SSL2_")).collect();
    for (mark, name) in [("RC4", "RC4"), ("3DES", "3DES"), ("_NULL_", "connections without encryption"), ("EXPORT", "export ciphers"), ("anon", "ciphers without a certificate")] { if ciphers.iter().any(|x| x.split(' ').next().is_some_and(|x| x.contains(mark))) { old.push(name.into()) } }
    if old.is_empty() { return answer(Level::Fine, "Nothing older than TLS 1.2") }
    answer(Level::Attention, format!("Accepts {}", listed(&old)))
}

fn listed(items: &[String]) -> String { match items { [] => String::new(), [one] => one.clone(), [first @ .., last] => format!("{} and {last}", first.join(", ")) } }

fn ssh(t: &str) -> Answer {
    // Only the names: a run without details lists nothing but how many there are.
    let names: Vec<&str> = t.lines().map(str::trim).filter(|l| !l.contains(['(', ':']) && !l.is_empty()).collect();
    if names.is_empty() { return silent() }
    let has = |f: &dyn Fn(&str) -> bool| names.iter().any(|n| f(n));
    let mut old = vec![];
    if has(&|n| n.starts_with("diffie-hellman") && n.ends_with("sha1")) { old.push("SHA-1 key exchange".to_string()) }
    if has(&|n| n == "ssh-dss") { old.push("DSA keys".into()) }
    if has(&|n| n.starts_with("3des")) { old.push("3DES".into()) }
    if has(&|n| n.starts_with("arcfour")) { old.push("RC4".into()) }
    if has(&|n| n.starts_with("blowfish") || n.starts_with("cast128")) { old.push("other old ciphers".into()) }
    if old.is_empty() { answer(Level::Fine, "No old algorithms") } else { answer(Level::Attention, format!("Offers {}", listed(&old))) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use netsonde_core::Port;

    const NOW: i64 = 1_798_200_000; // 25 December 2026
    fn port(n: u16, scripts: &[(&str, &str)]) -> Port { Port { number: n, protocol: "tcp".into(), state: "open".into(), scripts: scripts.iter().map(|(a, b)| (a.to_string(), b.to_string())).collect(), ..Default::default() } }
    fn host(ports: Vec<Port>, scripts: &[(&str, &str)]) -> Host { let mut h = Host::new("10.0.0.1".parse().unwrap()); h.ports = ports; h.scripts = scripts.iter().map(|(a, b)| (a.to_string(), b.to_string())).collect(); h }
    fn on(c: Check, n: u16, name: &str, text: &str) -> (Level, String) { let a = c.read(&host(vec![port(n, &[(name, text)])], &[]), NOW); (a.level, a.text) }
    fn is(got: (Level, String), level: Level, text: &str) { assert_eq!(got, (level, text.to_string())) }
    fn cert(from: &str, to: &str, issuer: &str) -> String { format!("Subject: commonName=web/organizationName=Us\nSubject Alternative Name: DNS:web\nIssuer: {issuer}\nPublic Key type: rsa\nPublic Key bits: 2048\nSignature Algorithm: sha256WithRSAEncryption\nNot valid before: {from}T00:00:00\nNot valid after:  {to}T23:59:59\nMD5:   aa") }

    #[test] fn certificates() {
        let read = |t: &str| on(Check::Certificates, 443, "ssl-cert", t);
        is(read(&cert("2026-01-01", "2027-06-01", "commonName=R3/organizationName=Let's Encrypt/countryName=US")), Level::Fine, "Issued by Let's Encrypt, valid until 1 June 2027");
        is(read(&cert("2026-01-01", "2031-06-01", "commonName=web/organizationName=Us")), Level::Fine, "Self-signed, valid until 1 June 2031");
        is(read(&cert("2026-01-01", "2027-01-14", "commonName=R3")), Level::Attention, "Runs out on 14 January 2027, in 20 days");
        is(read(&cert("2020-01-01", "2025-03-02", "commonName=R3")), Level::Attention, "Ran out on 2 March 2025");
        is(read(&cert("2027-01-01", "2028-03-02", "commonName=R3")), Level::Attention, "Not valid until 1 January 2027");
        is(read(&cert("2026-01-01", "2028-03-02", "commonName=R3").replace("sha256", "sha1")), Level::Attention, "Signed with an old method, valid until 2 March 2028");
        assert_eq!(read("Not valid after: é-01-01xxxxx").0, Level::Unclear);
        // Two ports that differ, the worse one first.
        let h = host(vec![port(443, &[("ssl-cert", &cert("2026-01-01", "2031-06-01", "commonName=R3"))]), port(8443, &[("ssl-cert", &cert("2020-01-01", "2025-03-02", "x"))])], &[]);
        let a = Check::Certificates.read(&h, NOW);
        is((a.level, a.text), Level::Attention, "8443: Ran out on 2 March 2025. 443: Issued by R3, valid until 1 June 2031");
    }

    #[test] fn encryption_and_ssh() {
        let tls = |t: &str| on(Check::Encryption, 443, "ssl-enum-ciphers", t);
        is(tls("TLSv1.2:\n    ciphers:\n      TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 (secp256r1) - A\n    compressors:\n      NULL\n  least strength: A"), Level::Fine, "Nothing older than TLS 1.2");
        is(tls("TLSv1.0:\n    ciphers:\n      TLS_RSA_WITH_3DES_EDE_CBC_SHA (rsa 2048) - C\n  TLSv1.1:\n  TLSv1.2:"), Level::Attention, "Accepts TLS 1.0, TLS 1.1 and 3DES");
        assert_eq!(tls("least strength: A").0, Level::Unclear);
        let ssh = |t: &str| on(Check::Ssh, 22, "ssh2-enum-algos", t);
        is(ssh("kex_algorithms: (2)\n      curve25519-sha256\n      diffie-hellman-group14-sha1\n  encryption_algorithms: (2)\n      aes256-ctr\n      3des-cbc"), Level::Attention, "Offers SHA-1 key exchange and 3DES");
        is(ssh("kex_algorithms: (1)\n      diffie-hellman-group14-sha256\n  mac_algorithms: (1)\n      hmac-sha1"), Level::Fine, "No old algorithms");
        assert_eq!(ssh("kex_algorithms: (2)\n  encryption_algorithms: (2)").0, Level::Unclear);
    }

    #[test] fn windows_checks() {
        let smb = |c: Check, scripts: &[(&str, &str)]| { let a = c.read(&host(vec![port(445, &[])], scripts), NOW); (a.level, a.text) };
        let (old, new) = (("smb-protocols", "dialects:\n    NT LM 0.12 (SMBv1) [dangerous, but default]\n    2.02"), ("smb-protocols", "dialects:\n    2.02\n    3.11"));
        let (must, may) = (("smb2-security-mode", "2.02:\n    Message signing enabled and required"), ("smb2-security-mode", "2.02:\n    Message signing enabled but not required"));
        is(smb(Check::FileSharing, &[new, must]), Level::Fine, "No SMB 1, and messages must be signed");
        is(smb(Check::FileSharing, &[old, may]), Level::Attention, "Accepts SMB 1 and does not require signatures");
        is(smb(Check::FileSharing, &[new, may]), Level::Attention, "Does not require signatures");
        assert_eq!(smb(Check::FileSharing, &[new]).0, Level::Said);
        assert_eq!(smb(Check::FileSharing, &[]).0, Level::Unclear);
        is(smb(Check::EternalBlue, &[old, ("smb-vuln-ms17-010", "NOT VULNERABLE:\n  Remote Code\n    State: NOT VULNERABLE")]), Level::Fine, "Not vulnerable");
        assert_eq!(smb(Check::EternalBlue, &[old, ("smb-vuln-ms17-010", "VULNERABLE:\n  Remote Code\n    State: VULNERABLE\n    Risk factor: HIGH")]).0, Level::Attention);
        assert_eq!(smb(Check::EternalBlue, &[old]).0, Level::Unclear);
        is(smb(Check::EternalBlue, &[new]), Level::Fine, "Not affected, because it does not accept SMB 1");
        let rdp = |t: &str| on(Check::RemoteDesktop, 3389, "rdp-enum-encryption", t).0;
        assert_eq!(rdp("Security layer\n    CredSSP (NLA): SUCCESS\n    CredSSP with Early User Auth: SUCCESS\n    RDSTLS: SUCCESS"), Level::Fine);
        assert_eq!(rdp("Security layer\n    CredSSP (NLA): SUCCESS\n    SSL: SUCCESS"), Level::Attention);
        assert_eq!(rdp("Security layer\n    Native RDP: Unknown"), Level::Unclear);
    }

    #[test] fn web_and_database() {
        let h = host(vec![port(80, &[("http-title", "Intranet"), ("http-security-headers", "X_Frame_Options:\n    Header: X-Frame-Options: DENY")]), port(9100, &[])], &[]);
        assert_eq!(Check::WebPages.read(&h, NOW).text, "Intranet. Not set: Content-Security-Policy, X-Content-Type-Options");
        assert_eq!(on(Check::WebPages, 80, "http-title", "Site doesn't have a title (text/html).").1, "No title");
        is(on(Check::FactoryPasswords, 80, "http-default-accounts", "[Cacti] at /\n    admin:admin"), Level::Attention, "Opens with the factory password of Cacti");
        // Not a clean bill of health: a device it does not recognise was not tried.
        assert_eq!(Check::FactoryPasswords.read(&host(vec![port(80, &[])], &[]), NOW).level, Level::Said);
        let sql = |t: &str| on(Check::MySql, 3306, "mysql-info", t);
        is(sql("Protocol: 10\n  Version: 8.0.40\n  Some Capabilities: SwitchToSSLAfterHandshake, FoundRows"), Level::Fine, "8.0.40, encryption on");
        is(sql("Protocol: 10\n  Version: 5.5.5\n  Some Capabilities: FoundRows"), Level::Attention, "5.5.5, no encryption");
        assert_eq!(Check::MySql.read(&host(vec![], &[]), NOW).text, "The port did not answer this time");
    }

    #[test] fn the_newest_answer_of_each_device_counts() {
        let run = |at, args: &str, addrs: &[&str], after: &str| {
            let hosts: Vec<Host> = addrs.iter().map(|a| { let mut h = host(vec![port(443, &[("ssl-cert", &cert("2020-01-01", after, "x"))])], &[]); h.addr = a.parse().unwrap(); h }).collect();
            Asked { at, scripts: vec!["ssl-cert".into()], args: args.into(), hosts: hosts.iter().map(|h| h.addr).chain(["10.0.0.9".parse().unwrap()]).collect(), scan: Scan { started: at, finished: None, args: String::new(), nmap_version: String::new(), coverage: Default::default(), udp: Default::default(), hosts, complete: true, checked: None, scripts: vec![] } }
        };
        let runs = [run(3, "x=1", &["10.0.0.1"], "2021-01-01"), run(2, "", &["10.0.0.1"], "2022-01-01"), run(1, "", &["10.0.0.1", "10.0.0.2"], "2023-01-01")];
        let a = Check::Certificates.answers(&runs);
        let text = |x: &str| a[&x.parse::<IpAddr>().unwrap()].clone();
        assert_eq!((text("10.0.0.1").1.text.as_str(), text("10.0.0.2").1.text.as_str()), ("Ran out on 1 January 2022", "Ran out on 1 January 2023"));
        assert_eq!((text("10.0.0.9").0, text("10.0.0.9").1.level), (2, Level::Unclear));
        assert!(Check::Encryption.answers(&runs).is_empty());
        let list = |l: &[&str]| l.iter().map(|x| x.parse().unwrap()).collect::<Vec<IpAddr>>();
        let t = Tally::of(&list(&["10.0.0.1", "10.0.0.9", "10.0.0.50"]), &a);
        assert_eq!((t.devices, t.answered, t.at, t.text().as_str()), (3, 2, Some(2), "1 needs attention"));
        assert_eq!(Tally::of(&list(&["10.0.0.9"]), &a).text(), "1 did not answer");
        assert_eq!(Tally::of(&list(&["10.0.0.50"]), &a).text(), "Not run yet");
    }
}
