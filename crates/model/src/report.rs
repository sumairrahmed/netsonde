//! Reports to hand to someone else: what is in each, and how it is written as a file.
//! Names, versions and script output come from devices, so every file type treats them as plain text.
use crate::{Cell, Log, Network, local, what};
use netsonde_core::{Change, Host, Port, PortId};
use std::{collections::{BTreeMap, HashSet}, fmt::Write as _, net::IpAddr};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Report { #[default] Changes, Devices, Ports, Access, Everything }

impl Report {
    pub const ALL: [Report; 5] = [Report::Changes, Report::Devices, Report::Ports, Report::Access, Report::Everything];
    pub fn name(self) -> &'static str { match self { Report::Changes => "Changes", Report::Devices => "Device list", Report::Ports => "Open ports", Report::Access => "Remote access", Report::Everything => "Everything" } }
    pub fn about(self) -> &'static str {
        match self {
            Report::Changes => "What opened, closed, appeared or left since a date",
            Report::Devices => "Name, address, maker, model, type and system",
            Report::Ports => "Every open port and what is behind it, a line each",
            Report::Access => "Devices with SSH, Telnet, Remote Desktop or VNC open",
            Report::Everything => "Summary, changes, open ports, devices and how it was scanned",
        }
    }
    /// The file type most people want it in.
    pub fn usual(self) -> Format { match self { Report::Devices | Report::Ports => Format::Sheet, _ => Format::Web } }
    /// Says what changed since an earlier scan.
    pub fn dated(self) -> bool { matches!(self, Report::Changes | Report::Everything) }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format { Web, Sheet, Markdown, Json }

impl Format {
    pub const ALL: [Format; 4] = [Format::Web, Format::Sheet, Format::Markdown, Format::Json];
    pub fn name(self) -> &'static str { match self { Format::Web => "Web page", Format::Sheet => "Spreadsheet", Format::Markdown => "Markdown", Format::Json => "JSON" } }
    pub fn ending(self) -> &'static str { match self { Format::Web => "html", Format::Sheet => "csv", Format::Markdown => "md", Format::Json => "json" } }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    Text(String),
    Port(PortId),
    Ports(Vec<PortId>),
    Number(usize),
    /// Not known, and how to say so.
    Missing(&'static str),
}

impl Value {
    fn some(text: Option<&str>, missing: &'static str) -> Self { text.filter(|t| !t.is_empty()).map_or(Value::Missing(missing), |t| Value::Text(clean(t))) }
    pub fn text(&self) -> String {
        match self {
            Value::Text(t) => t.clone(),
            Value::Port(p) => p.to_string(),
            Value::Ports(p) if p.is_empty() => "None found".into(),
            Value::Ports(p) => p.iter().map(PortId::to_string).collect::<Vec<_>>().join(", "),
            Value::Number(n) => n.to_string(),
            Value::Missing(m) => m.to_string(),
        }
    }
}

fn clean(t: &str) -> String { t.split(|c: char| c.is_control() || c.is_whitespace()).filter(|w| !w.is_empty()).collect::<Vec<_>>().join(" ") }

pub struct Table { pub title: &'static str, pub heads: Vec<&'static str>, pub rows: Vec<Vec<Value>>,
    /// The three columns that say the most, for the small page beside the list.
    pub main: [usize; 3],
}

impl Table {
    fn leave_out(&mut self, head: &str) {
        let Some(at) = self.heads.iter().position(|h| *h == head) else { return };
        self.heads.remove(at);
        for r in &mut self.rows { r.remove(at); }
        for m in &mut self.main { if *m > at { *m -= 1 } }
    }
}

/// A report, before it is written as one of the file types.
pub struct Doc { pub title: String, pub network: String, pub scanned: i64, pub summary: String, pub tables: Vec<Table>, pub command: Option<String> }

/// What a report is made from: one scan, and the history up to it.
pub struct Source<'a> {
    pub net: &'a Network,
    pub log: &'a Log,
    /// Places in the log of the earlier scan and of the one reported, if there is an earlier one.
    pub span: Option<(usize, usize)>,
    pub name: String,
    pub range: String,
    /// Only these devices, or all of them.
    pub only: Option<HashSet<IpAddr>>,
    /// Hardware addresses go in too.
    pub macs: bool,
    /// What the person wrote about devices goes in too.
    pub notes: bool,
}

pub(crate) fn thousands(n: usize) -> String { let s = n.to_string(); s.char_indices().flat_map(|(i, ch)| (i > 0 && (s.len() - i) % 3 == 0).then_some(',').into_iter().chain([ch])).collect() }
fn plural(n: usize, one: &str) -> String { format!("{} {one}{}", thousands(n), if n == 1 { "" } else { "s" }) }
/// "This PC" means nothing to someone who reads the report elsewhere.
/// What the device says about its maker is better than who made its network part.
fn maker(h: &Host) -> Value { if h.private() && h.maker.is_none() { Value::Missing("Private address") } else { Value::some(h.maker.as_deref().or(h.vendor.as_deref()), "") } }
fn note(h: &Host) -> Value { Value::some(h.note.as_ref().map(|n| n.lines().map(str::trim).filter(|l| !l.is_empty()).collect::<Vec<_>>().join("; ")).as_deref(), "") }
fn name(h: &Host) -> String { if h.is_this_pc() { h.given.clone().or(h.name.clone()).unwrap_or_else(|| SCANNER.into()) } else { h.display_name() } }
const SCANNER: &str = "The PC that scanned";
/// "25 December 2026 at 09:14". A file is read long after it was made, so never "today".
pub fn full_date(ts: i64) -> String { local(ts).map(|t| format!("{} at {}", t.format("%-d %B %Y"), crate::clock(&t))).unwrap_or("an unknown time".into()) }

/// How someone could sign in through this port, if it is one for that.
/// A number, or text for a port that is not over TCP.
fn port_json(p: &PortId) -> String { if p.udp { json(&p.to_string()) } else { p.to_string() } }

fn access(p: &Port) -> Option<&'static str> {
    if p.is_udp() { return None }
    match (p.service.as_str(), p.number) {
        ("ssh", _) => Some("SSH"),
        ("telnet", _) => Some("Telnet"),
        ("ms-wbt-server" | "rdp", _) => Some("Remote Desktop"),
        (s, _) if s == "vnc" || s.starts_with("vnc-") => Some("VNC"),
        // A port whose service nmap did not name, or only guessed from the number.
        ("" | "unknown", 22) => Some("SSH"),
        ("" | "unknown", 23) => Some("Telnet"),
        ("" | "unknown", 3389) => Some("Remote Desktop"),
        ("" | "unknown", 5900..=5903) => Some("VNC"),
        _ => None,
    }
}

impl Source<'_> {
    fn has(&self, a: IpAddr) -> bool { self.only.as_ref().is_none_or(|o| o.contains(&a)) }
    fn rows(&self) -> impl Iterator<Item = &crate::Row> { self.net.rows.iter().filter(|r| self.has(r.host.addr)) }
    fn ports(&self) -> impl Iterator<Item = (&crate::Row, &Port)> { self.rows().flat_map(|r| r.host.open_ports().map(move |p| (r, p))) }

    /// Tracks that differ between the two scans.
    fn changed(&self) -> Vec<usize> {
        let Some((from, to)) = self.span else { return vec![] };
        (0..self.log.tracks.len()).filter(|&t| { let k = &self.log.tracks[t]; (self.has(k.addr) || k.now.is_some_and(|a| self.has(a))) && self.log.differs(t, from, to) }).collect()
    }

    /// Why a report would have nothing to say, if so.
    pub fn missing(&self, report: Report) -> Option<&'static str> {
        match report {
            _ if self.net.rows.is_empty() => Some("No devices to report"),
            Report::Changes if self.span.is_none() => Some("There is no earlier scan to compare with"),
            Report::Ports | Report::Access if self.net.ports_checked == 0 => Some("This scan did not check ports"),
            _ => None,
        }
    }

    pub fn size(&self, report: Report) -> String {
        match report {
            _ if self.missing(report).is_some() => "Nothing to report".into(),
            Report::Changes => plural(self.changed().len(), "change"),
            Report::Devices | Report::Everything => plural(self.rows().count(), "device"),
            Report::Ports => plural(self.ports().count(), "open port"),
            Report::Access => plural(self.reachable(), "device"),
        }
    }

    fn reachable(&self) -> usize { self.rows().filter(|r| r.host.open_ports().any(|p| access(p).is_some())).count() }

    /// "3 ports opened, 1 port closed and 1 new device since ..., 5 of them still to review".
    fn changes_sentence(&self) -> String {
        let Some((from, to)) = self.span else { return "There is no earlier scan to compare with.".into() };
        let changed = self.changed();
        let since = full_date(self.log.scans[from].1);
        if changed.is_empty() { return format!("Nothing changed since {since}.") }
        let count = |port: bool, yes: bool| changed.iter().filter(|&&t| self.log.tracks[t].port.is_some() == port && (self.log.known(t, to) == Cell::Yes) == yes).count();
        let parts: Vec<String> = [(count(true, true), "port opened", "ports opened"), (count(true, false), "port closed", "ports closed"), (count(false, true), "new device", "new devices"), (count(false, false), "device gone", "devices gone")]
            .into_iter().filter(|p| p.0 > 0).map(|(n, one, many)| format!("{} {}", thousands(n), if n == 1 { one } else { many })).collect();
        let list = match parts.as_slice() { [one] => one.clone(), [first @ .., last] => format!("{} and {last}", first.join(", ")), [] => String::new() };
        let left = changed.iter().filter(|&&t| self.to_review(t)).count();
        format!("{list} since {since}.{}", if left == 0 { if changed.len() == 1 { " It was expected.".into() } else { " All were expected.".into() } } else { format!(" {} still to review.", thousands(left)) })
    }

    /// Any change of it between the two scans that nobody has marked as expected.
    fn to_review(&self, track: usize) -> bool {
        let Some((from, to)) = self.span else { return false };
        self.log.tracks[track].events.iter().map(|&e| &self.log.events[e]).any(|e| e.scan > from && e.scan <= to && !e.expected)
    }

    /// What the scan looked at, so that a port missing from the report is not taken for a closed one.
    fn looked(&self) -> String {
        let quiet = self.rows().filter(|r| r.host.quiet).count();
        let checked = match self.net.ports_checked { 0 => return "The scan did not check ports.".into(), 65_535.. => "All ports were checked on each device".to_string(), 1 => "1 port was checked on each device".into(), n => format!("{} ports were checked on each device", thousands(n)) };
        format!("{checked}{}.", match quiet { 0 => String::new(), 1 => ", except 1 that did not answer".into(), n => format!(", except {n} that did not answer") })
    }

    fn change_table(&self, most: usize) -> Table {
        let mut rows = vec![];
        if let Some((from, to)) = self.span {
            for t in self.changed().into_iter().take(most) {
                let k = &self.log.tracks[t];
                // The latest change between the two scans is the one that explains the difference.
                let event = k.events.iter().map(|&e| &self.log.events[e]).find(|e| e.scan > from && e.scan <= to);
                let change = match (k.port, self.log.known(t, to)) { (Some(p), Cell::Yes) => Change::Opened(p), (Some(p), _) => Change::Closed(p), (None, Cell::Yes) => Change::NewDevice, (None, _) => Change::Gone };
                rows.push(vec![Value::some(Some(if k.name == "This PC" { SCANNER } else { &k.name }), ""), Value::Text(k.addr.to_string()), Value::Text(what(change)), Value::some(Some(&k.service), ""), Value::some(event.map(|e| e.detail.as_str()), ""),
                    event.map_or(Value::Missing(""), |e| Value::Text(full_date(self.log.scans[e.scan].1))), Value::Text(if self.to_review(t) { "To review" } else { "Expected" }.into())]);
            }
        }
        Table { title: "Changes", heads: vec!["Device", "Address", "Change", "Service", "Details", "Found on", "Review"], rows, main: [0, 1, 2] }
    }

    fn device_table(&self, most: usize) -> Table {
        let rows = self.rows().take(most).map(|r| {
            let h = &r.host;
            let ports = if self.net.ports_checked == 0 || h.quiet { Value::Missing("Not checked") } else { Value::Ports(h.open_ports().map(Port::id).collect()) };
            vec![Value::some(Some(&name(h)), ""), Value::Text(h.addr.to_string()), Value::some(h.hostname.as_deref(), ""), Value::some(h.mac.as_deref(), ""), maker(h), Value::some(h.model.as_deref(), ""), Value::Text(h.kind.label().into()), Value::some(h.os.as_deref(), "Not identified"), ports, note(h)]
        }).collect();
        Table { title: "Devices", heads: vec!["Device", "Address", "Hostname", "Hardware address", "Maker", "Model", "Type", "System", "Open ports", "Note"], rows, main: [0, 1, 8] }
    }

    fn port_table(&self, most: usize) -> Table {
        let rows = self.ports().take(most).map(|(r, p)| vec![Value::some(Some(&name(&r.host)), ""), Value::Text(r.host.addr.to_string()), Value::Port(PortId::tcp(p.number)), Value::some(Some(&p.protocol), ""), Value::some(Some(&p.service), ""), Value::some(Some(&p.product), ""), Value::some(Some(&p.version), "")]).collect();
        Table { title: "Open ports", heads: vec!["Device", "Address", "Port", "Protocol", "Service", "Product", "Version"], rows, main: [0, 1, 2] }
    }

    fn access_table(&self, most: usize) -> Table {
        let rows = self.ports().filter_map(|(r, p)| Some((r, p, access(p)?))).take(most)
            .map(|(r, p, how)| vec![Value::some(Some(&name(&r.host)), ""), Value::Text(r.host.addr.to_string()), Value::Text(how.into()), Value::Port(p.id()), Value::some(Some(&p.product), ""), Value::some(Some(&p.version), "")]).collect();
        Table { title: "Remote access", heads: vec!["Device", "Address", "Access", "Port", "Product", "Version"], rows, main: [0, 1, 2] }
    }

    /// Each open port once, with the devices that have it: the most common first.
    fn service_table(&self) -> Table {
        let mut by: BTreeMap<PortId, (&str, usize)> = BTreeMap::new();
        for (_, p) in self.ports() { let e = by.entry(p.id()).or_insert((&p.service, 0)); e.1 += 1; if e.0.is_empty() { e.0 = &p.service } }
        let mut list: Vec<_> = by.into_iter().collect();
        list.sort_by_key(|(p, (_, n))| (usize::MAX - n, *p));
        Table { title: "Open ports", heads: vec!["Port", "Service", "Devices"], rows: list.into_iter().map(|(p, (s, n))| vec![Value::Port(p), Value::some(Some(s), ""), Value::Number(n)]).collect(), main: [0, 1, 2] }
    }

    /// A spreadsheet is one table, so everything becomes a line for each open port, and one for a device without any.
    fn all_in_one(&self, most: usize) -> Table {
        let rows = self.rows().flat_map(|r| {
            let h = &r.host;
            let device = vec![Value::some(Some(&name(h)), ""), Value::Text(h.addr.to_string()), Value::some(h.hostname.as_deref(), ""), Value::some(h.mac.as_deref(), ""), maker(h), Value::some(h.model.as_deref(), ""), Value::Text(h.kind.label().into()), Value::some(h.os.as_deref(), "Not identified")];
            let mut lines: Vec<Vec<Value>> = h.open_ports().map(|p| { let mut l = device.clone(); l.extend([Value::Port(p.id()), Value::some(Some(&p.service), ""), Value::some(Some(&p.product), ""), Value::some(Some(&p.version), "")]); l }).collect();
            if lines.is_empty() { let mut l = device; l.extend([Value::Missing(if self.net.ports_checked == 0 || h.quiet { "Not checked" } else { "None found" }), Value::Missing(""), Value::Missing(""), Value::Missing("")]); lines.push(l) }
            for l in &mut lines { l.push(note(h)) }
            lines
        }).take(most).collect();
        Table { title: "Devices and open ports", heads: vec!["Device", "Address", "Hostname", "Hardware address", "Maker", "Model", "Type", "System", "Port", "Service", "Product", "Version", "Note"], rows, main: [0, 1, 8] }
    }

    /// Tables stop at `most` lines, so that a small preview of a large network is quick.
    pub fn doc(&self, report: Report, format: Format, most: usize) -> Doc {
        let devices = plural(self.rows().count(), "device");
        let looked = || self.looked();
        let (summary, mut tables) = match report {
            Report::Changes => (self.changes_sentence(), vec![self.change_table(most)]),
            Report::Devices => (format!("{devices} in this scan."), vec![self.device_table(most)]),
            Report::Ports => (format!("{} on {devices}. {}", plural(self.ports().count(), "open port"), looked()), vec![self.port_table(most)]),
            Report::Access => (format!("{} of {devices} with SSH, Telnet, Remote Desktop or VNC open. {}", self.reachable(), looked()), vec![self.access_table(most)]),
            Report::Everything if format == Format::Sheet => (format!("{devices}. A spreadsheet holds one table, so changes are left out."), vec![self.all_in_one(most)]),
            Report::Everything => {
                let mut tables = vec![];
                if self.span.is_some() { tables.push(self.change_table(most)) }
                if self.net.ports_checked > 0 { tables.push(self.service_table()) }
                tables.push(self.device_table(most));
                let found = if self.net.ports_checked > 0 { format!(" with {}", plural(self.ports().count(), "open port")) } else { String::new() };
                (format!("{devices}{found}. {} {}", looked(), self.changes_sentence()), tables)
            }
        };
        if !self.macs { for t in &mut tables { t.leave_out("Hardware address") } }
        if !self.notes { for t in &mut tables { t.leave_out("Note") } }
        let part = self.only.is_some().then_some(", chosen devices only").unwrap_or_default();
        let network = if self.name == self.range { format!("{}{part}", self.range) } else { format!("{}, {}{part}", self.name, self.range) };
        Doc { title: if report == Report::Everything { "Network report".into() } else { report.name().into() }, network: clean(&network), scanned: self.net.started.unwrap_or_default(), summary, tables,
            command: self.net.command.clone().filter(|_| report == Report::Everything) }
    }
}

fn html(t: &str) -> String { t.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;").replace('\'', "&#39;") }
fn markdown(t: &str) -> String { let mut out = String::new(); for c in t.chars() { if matches!(c, '\\' | '|' | '*' | '_' | '`' | '[' | ']' | '<' | '>' | '#' | '~' | '&' | '!') { out.push('\\') } out.push(c) } out }
fn json(t: &str) -> String {
    let mut out = String::from("\"");
    for c in t.chars() { match c { '"' => out.push_str("\\\""), '\\' => out.push_str("\\\\"), c if (c as u32) < 0x20 => { let _ = write!(out, "\\u{:04x}", c as u32); } c => out.push(c) } }
    out.push('"');
    out
}
fn csv(t: &str) -> String {
    // A spreadsheet runs a cell that starts like a formula, and a device chooses its own name.
    let t = if t.starts_with(['=', '+', '-', '@']) { format!("'{t}") } else { t.to_string() };
    if t.contains([',', '"', ';', '\'']) { format!("\"{}\"", t.replace('"', "\"\"")) } else { t }
}

const STYLE: &str = "body{margin:0;background:#eceef0;color:#1b1d21;font:14px/21px 'Segoe UI',system-ui,sans-serif;font-variant-numeric:tabular-nums}\
main{max-width:1000px;margin:32px auto;padding:44px 48px 48px;background:#fbfbfa;border-radius:4px;box-sizing:border-box}\
h1{margin:0;font-size:28px;line-height:36px;font-weight:600}h2{margin:32px 0 8px;font-size:17px;line-height:24px;font-weight:600}\
p{margin:6px 0 0}.soft{color:#565d67}.lead{margin-top:20px;font-size:16px;line-height:25px;max-width:70ch}\
table{width:100%;margin-top:20px;border-collapse:collapse}h2+table{margin-top:0}th,td{padding:6px 12px 6px 0;text-align:left;vertical-align:top;border-bottom:1px solid #dcdfe3;overflow-wrap:anywhere}\
th{color:#565d67;font-weight:400;border-color:#aeb4bc}td:first-child{font-weight:600}.hot{color:#a83a08}code{font:13px/20px 'Cascadia Mono',Consolas,monospace;overflow-wrap:anywhere}\
@media(max-width:700px){main{margin:0;padding:24px 16px;overflow-x:auto}}\
@media print{body{background:none}main{max-width:none;margin:0;padding:0;background:none}thead{display:table-header-group}tr{break-inside:avoid}h2{break-after:avoid}}";

impl Doc {
    pub fn write(&self, format: Format) -> String {
        match format { Format::Web => self.web(), Format::Sheet => self.sheet(), Format::Markdown => self.markdown(), Format::Json => self.json() }
    }

    fn web(&self) -> String {
        let mut o = format!("<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width\">\n<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">\n<title>{0}, {1}</title>\n<style>{STYLE}</style>\n</head>\n<body>\n<main>\n<h1>{0}</h1>\n<p class=\"soft\">{1}. Scanned on {2}</p>\n<p class=\"lead\">{3}</p>\n", html(&self.title), html(&self.network), full_date(self.scanned), html(&self.summary));
        for t in &self.tables {
            if self.tables.len() > 1 { let _ = writeln!(o, "<h2>{}</h2>", t.title); }
            if t.rows.is_empty() { o.push_str("<p class=\"soft\">None</p>\n"); continue }
            o.push_str("<table>\n<thead><tr>");
            for h in &t.heads { let _ = write!(o, "<th scope=\"col\">{h}</th>"); }
            o.push_str("</tr></thead>\n<tbody>\n");
            for r in &t.rows {
                o.push_str("<tr>");
                for v in r { let v = v.text(); let _ = write!(o, "<td{}>{}</td>", if v == "To review" { " class=\"hot\"" } else { "" }, html(&v)); }
                o.push_str("</tr>\n");
            }
            o.push_str("</tbody>\n</table>\n");
        }
        if let Some(c) = &self.command { let _ = write!(o, "<h2>How it was scanned</h2>\n<p><code>{}</code></p>\n", html(c)); }
        o.push_str("</main>\n</body>\n</html>\n");
        o
    }

    fn sheet(&self) -> String {
        // The mark at the start tells Excel that the file is UTF-8.
        let mut o = String::from("\u{feff}");
        for t in self.tables.iter().take(1) {
            o.push_str(&t.heads.join(",")); o.push_str("\r\n");
            for r in &t.rows { o.push_str(&r.iter().map(|v| csv(&if let Value::Ports(p) = v && !p.is_empty() { p.iter().map(PortId::to_string).collect::<Vec<_>>().join(" ") } else { v.text() })).collect::<Vec<_>>().join(",")); o.push_str("\r\n") }
        }
        o
    }

    fn markdown(&self) -> String {
        let mut o = format!("# {}\n\n{}. Scanned on {}\n\n{}\n", markdown(&self.title), markdown(&self.network), full_date(self.scanned), markdown(&self.summary));
        for t in &self.tables {
            if self.tables.len() > 1 { let _ = write!(o, "\n## {}\n", t.title); }
            if t.rows.is_empty() { o.push_str("\nNone\n"); continue }
            let _ = write!(o, "\n| {} |\n|{}\n", t.heads.join(" | "), " --- |".repeat(t.heads.len()));
            for r in &t.rows { let _ = writeln!(o, "| {} |", r.iter().map(|v| markdown(&v.text())).collect::<Vec<_>>().join(" | ")); }
        }
        // Four backticks, since the command could hold fewer.
        if let Some(c) = &self.command { let _ = write!(o, "\n## How it was scanned\n\n````\n{c}\n````\n"); }
        o
    }

    fn json(&self) -> String {
        let key = |h: &str| json(&h.to_lowercase().replace(' ', "_"));
        let mut o = format!("{{\n  \"report\": {},\n  \"network\": {},\n  \"scanned\": {},\n  \"summary\": {}", json(&self.title), json(&self.network), json(&local(self.scanned).map(|t| t.to_rfc3339()).unwrap_or_default()), json(&self.summary));
        if let Some(c) = &self.command { let _ = write!(o, ",\n  \"command\": {}", json(c)); }
        for t in &self.tables {
            let _ = write!(o, ",\n  {}: [", key(t.title));
            for (i, r) in t.rows.iter().enumerate() {
                let cells: Vec<String> = t.heads.iter().zip(r).map(|(h, v)| format!("{}: {}", key(h), match v {
                    Value::Text(t) => json(t), Value::Port(p) => port_json(p), Value::Number(n) => n.to_string(), Value::Missing(_) => "null".into(),
                    Value::Ports(p) => format!("[{}]", p.iter().map(port_json).collect::<Vec<_>>().join(", ")),
                })).collect();
                let _ = write!(o, "{}\n    {{ {} }}", if i > 0 { "," } else { "" }, cells.join(", "));
            }
            o.push_str(if t.rows.is_empty() { "]" } else { "\n  ]" });
        }
        o.push_str("\n}\n");
        o
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sample;
    use netsonde_core::{Coverage, Expected, Rules};

    fn made(f: impl Fn(&Source)) {
        let scans = sample::history(22);
        let log = Log::new(&scans, &sample::marks(&scans), 200, &Rules::default());
        let net = Network::from_scans(&scans, &Expected::default(), &Rules::default());
        f(&Source { net: &net, log: &log, span: Some((11, 12)), name: "Office".into(), range: "192.168.10.0/24".into(), only: None, macs: true, notes: true });
    }

    #[test] fn reports_agree_with_the_screens() {
        made(|s| {
            assert_eq!(Report::ALL.map(|r| s.size(r)), ["5 changes", "22 devices", "58 open ports", "13 devices", "22 devices"]);
            let d = s.doc(Report::Changes, Format::Web, usize::MAX);
            assert!(d.summary.starts_with("3 ports opened, 1 port closed and 1 new device since "), "{}", d.summary);
            assert!(d.summary.ends_with(". 5 still to review."), "{}", d.summary);
            assert_eq!((d.tables[0].rows.len(), s.doc(Report::Ports, Format::Sheet, 4).tables[0].rows.len()), (5, 4));
            let long = Source { span: Some((3, 12)), only: None, name: s.name.clone(), range: s.range.clone(), ..*s };
            let d = long.doc(Report::Changes, Format::Web, usize::MAX);
            assert_eq!(d.tables[0].rows.iter().filter(|r| r[6].text() == "Expected").count(), d.tables[0].rows.len() - 5);
            assert!(d.tables[0].rows.len() > 5);
        });
    }

    #[test] fn every_row_is_as_wide_as_its_heading() {
        made(|s| for r in Report::ALL { for f in Format::ALL {
            let d = s.doc(r, f, usize::MAX);
            for t in &d.tables { assert!(t.rows.iter().all(|r| r.len() == t.heads.len()) && t.main.iter().all(|&m| m < t.heads.len()), "{}", t.title) }
            let text = d.write(f);
            match f {
                Format::Json => assert_eq!((text.matches('{').count(), text.matches('[').count()), (text.matches('}').count(), text.matches(']').count())),
                Format::Sheet => assert_eq!(text.lines().count(), d.tables[0].rows.len() + 1),
                Format::Web => assert_eq!(text.matches("<tr>").count(), d.tables.iter().map(|t| t.rows.len() + 1).sum::<usize>()),
                Format::Markdown => assert!(text.starts_with("# ")),
            }
        } });
    }

    #[test] fn only_the_chosen_devices_are_reported() {
        made(|s| {
            let only = ["192.168.10.22", "192.168.10.30"].iter().map(|a| a.parse().unwrap()).collect();
            let s = Source { only: Some(only), name: s.name.clone(), range: s.range.clone(), ..*s };
            assert_eq!(Report::ALL.map(|r| s.size(r)), ["1 change", "2 devices", "5 open ports", "1 device", "2 devices"]);
            assert!(s.doc(Report::Devices, Format::Web, 9).network.ends_with("chosen devices only"));
        });
    }

    #[test] fn what_a_device_calls_itself_stays_text() {
        let mut scans = sample::scans(22);
        scans[1].hosts[0].name = Some("=cmd|' /C calc'!A0\n<script>alert(\"1\")</script>".into());
        let net = Network::from_scans(&scans, &Expected::default(), &Rules::default());
        let s = Source { net: &net, log: &Log::default(), span: None, name: "<b>".into(), range: "10.0.0.0/24".into(), only: None, macs: true, notes: true };
        let of = |f| s.doc(Report::Devices, f, 1).write(f);
        assert!(!of(Format::Web).contains("<script") && !of(Format::Web).contains("<b>"));
        assert!(of(Format::Sheet).lines().nth(1).unwrap().starts_with("\"'=cmd|"));
        assert_eq!(of(Format::Sheet).lines().count(), 2);
        assert!(of(Format::Markdown).contains("\\<script\\>") && of(Format::Markdown).contains("=cmd\\|"));
        assert!(of(Format::Json).contains("alert(\\\"1\\\")"));
        assert_eq!(s.missing(Report::Changes), Some("There is no earlier scan to compare with"));
    }

    #[test] fn notes_go_in_only_if_wanted() {
        let mut scans = sample::scans(22);
        (scans[1].hosts[0].given, scans[1].hosts[0].note) = (Some("Till 2".into()), Some("Ask Ada\n\nbehind <the> bar".into()));
        let net = Network::from_scans(&scans, &Expected::default(), &Rules::default());
        let mut s = Source { net: &net, log: &Log::default(), span: None, name: "N".into(), range: "10.0.0.0/24".into(), only: None, macs: true, notes: true };
        for (notes, report) in [(true, Report::Devices), (true, Report::Everything), (false, Report::Devices), (false, Report::Everything)] {
            s.notes = notes;
            for f in Format::ALL {
                let text = s.doc(report, f, usize::MAX).write(f);
                assert!(text.contains("Till 2"));
                assert_eq!(text.contains("Ask Ada; behind"), notes, "{report:?} {f:?}");
            }
        }
    }

    #[test] fn ports_that_were_not_checked_are_not_called_closed() {
        let mut scans = sample::scans(22);
        scans[1].hosts[0].this_pc = true;
        scans[1].hosts[0].name = None;
        scans[1].hosts[1].quiet = true;
        scans[1].hosts[1].ports.clear();
        let net = Network::from_scans(&scans, &Expected::default(), &Rules::default());
        let log = Log::default();
        let s = Source { net: &net, log: &log, span: None, name: String::new(), range: String::new(), only: None, macs: true, notes: true };
        let d = s.doc(Report::Devices, Format::Json, 2);
        assert_eq!(d.tables[0].rows[1][8], Value::Missing("Not checked"));
        assert_eq!((d.tables[0].rows[0][0].text().as_str(), plural(10_000, "device").as_str()), (SCANNER, "10,000 devices"));
        assert!(d.write(Format::Json).contains("\"open_ports\": null"));
        assert!(s.doc(Report::Ports, Format::Web, 2).summary.ends_with("except 1 that did not answer."));
        scans[1].coverage = Coverage::default();
        let net = Network::from_scans(&scans, &Expected::default(), &Rules::default());
        let s = Source { net: &net, log: &log, span: None, name: String::new(), range: String::new(), only: None, macs: true, notes: true };
        assert_eq!((s.missing(Report::Ports), s.missing(Report::Devices)), (Some("This scan did not check ports"), None));
        assert!(!s.doc(Report::Everything, Format::Web, 2).summary.contains("open port"), "0 open ports would be a claim");
    }

    #[test] fn hardware_addresses_can_stay_out() {
        let scans = sample::history(22);
        let net = Network::from_scans(&scans, &Expected::default(), &Rules::default());
        let mac = net.rows.iter().find_map(|r| r.host.mac.clone()).unwrap();
        let log = Log::default();
        let mut s = Source { net: &net, log: &log, span: None, name: "Office".into(), range: "192.168.10.0/24".into(), only: None, macs: true, notes: true };
        for (macs, report) in [(true, Report::Devices), (false, Report::Devices), (true, Report::Everything), (false, Report::Everything)] {
            s.macs = macs;
            for f in Format::ALL {
                let doc = s.doc(report, f, usize::MAX);
                assert!(doc.tables.iter().all(|t| t.rows.iter().all(|r| r.len() == t.heads.len())));
                assert_eq!(doc.write(f).contains(&mac), macs, "{report:?} {f:?}");
            }
            assert_eq!(s.doc(Report::Devices, Format::Web, 9).tables[0].heads[s.doc(Report::Devices, Format::Web, 9).tables[0].main[2]], "Open ports");
        }
    }
}
