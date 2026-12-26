//! Finds nmap, runs it, reports progress and can stop it.
mod answers;
mod ask;
mod live;
pub mod snmp;
mod net;
mod ports;
pub mod rights;
pub use net::{LocalNet, local_networks, sweepable};

use netsonde_core::{use_vendors, Checked, Coverage, Neighbor, Role, Plan, Scan, Script, Request, ScriptRun, parse_xml, read_script_list, tidy_command, without_command};
use std::{
    collections::{BTreeSet, HashMap}, env, fs,
    io::{BufRead, BufReader, Read},
    net::{IpAddr, Ipv4Addr},
    path::{Path, PathBuf},
    process::{Child, ChildStdout, Command, Stdio},
    sync::{Arc, Mutex, atomic::{AtomicBool, AtomicU64, Ordering}, mpsc::{Receiver, Sender, channel}},
    thread,
    time::{Duration, Instant, SystemTime},
};

#[derive(Debug)]
pub enum Event {
    /// A line nmap printed, as plain text.
    Line(String),
    Progress { phase: String, percent: f32 },
    OpenPort(IpAddr, u16),
    /// The exact command, once nmap has recorded it.
    Command(String),
    /// Everything known by now, while the scan goes on. It is not complete, and nothing can be concluded from what is missing.
    SoFar(Box<Scan>),
    /// The scan ended. The XML is returned as well so that it can be stored unchanged.
    Finished(Result<Finished, String>),
}

#[derive(Debug)]
pub struct Finished { pub scan: Scan, pub xml: Vec<u8>, pub neighbors: Vec<Neighbor>, pub cancelled: bool }

/// Dropping the handle stops the scan, so closing the window never leaves nmap running.
pub struct ScanHandle { child: Arc<Mutex<Option<Child>>>, cancelled: Arc<AtomicBool> }

impl ScanHandle {
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
        if let Some(child) = self.child.lock().unwrap().as_mut() { let _ = child.kill(); }
    }
}
impl Drop for ScanHandle {
    fn drop(&mut self) { self.cancel() }
}

/// The installed nmap. Only fixed install folders and PATH are searched, never the current folder.
pub fn find_nmap() -> Option<PathBuf> {
    let fixed = ["ProgramFiles(x86)", "ProgramFiles"].iter()
        .filter_map(|v| env::var_os(v)).map(|d| PathBuf::from(d).join("Nmap"));
    let path: Vec<PathBuf> = env::var_os("PATH").map(|p| env::split_paths(&p).collect()).unwrap_or_default();
    fixed.chain(path).filter(|d| d.is_absolute()).map(|d| d.join("nmap.exe")).find(|p| p.is_file())
}

/// The driver that lets nmap send packets of its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Driver { Works, Broken, Missing }

/// The version of nmap, and whether its driver works. Fails if the program is not nmap.
pub fn about_nmap(nmap: &Path) -> Result<(String, Driver), String> {
    let mut cmd = Command::new(nmap);
    cmd.arg("--version").stdin(Stdio::null());
    #[cfg(windows)]
    { use std::os::windows::process::CommandExt; cmd.creation_flags(0x0800_0000); }
    let out = cmd.output().map_err(|e| format!("Nmap could not be started: {e}"))?;
    let text = format!("{}\n{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    let version = nmap_version(&text).ok_or("That program does not say it is Nmap")?;
    let there = || env::var_os("SystemRoot").map(PathBuf::from).is_some_and(|w| ["System32", "SysWOW64"].iter().any(|d| w.join(d).join("Npcap/wpcap.dll").is_file() || w.join(d).join("wpcap.dll").is_file()));
    Ok((version, if !text.contains("Could not import all necessary Npcap") { Driver::Works } else if there() { Driver::Broken } else { Driver::Missing }))
}

fn nmap_version(text: &str) -> Option<String> { text.lines().find_map(|l| l.trim().strip_prefix("Nmap version ")?.split_whitespace().next().map(String::from)) }

/// Takes the names of hardware vendors from this nmap's own list. Without it, devices are found all the same.
pub fn load_vendors(nmap: &Path) {
    let file = nmap.with_file_name("nmap-mac-prefixes");
    if fs::metadata(&file).is_ok_and(|m| m.len() < 32 << 20) && let Ok(bytes) = fs::read(&file) { use_vendors(&String::from_utf8_lossy(&bytes)) }
}

/// On a network this computer is connected to, Netsonde finds the devices and nmap checks them. Elsewhere nmap does both.
/// With `ask`, devices are also asked for their name, model and system. With `fast`, Netsonde finds the open ports itself
/// and nmap only looks at those.
pub fn start(nmap: &Path, plan: &Plan, ask: bool, fast: bool) -> Result<(ScanHandle, Receiver<Event>), String> {
    if !nmap.is_file() { return Err("Nmap could not be started: it is no longer where it was".into()) }
    if plan.count() == 0 { return Err("Every address is left out, so there is nothing to scan".into()) }
    if plan.options.needs_rights() && !rights::trusts(nmap) { return Err(capital(rights::NOT_TRUSTED)) }
    let (tx, rx) = channel();
    let job = Job { process: Process { nmap: nmap.into(), child: Default::default(), cancelled: Default::default(), tx: tx.clone() }, plan: plan.clone(), ask, fast };
    let handle = ScanHandle { child: job.process.child.clone(), cancelled: job.process.cancelled.clone() };
    thread::spawn(move || { let _ = tx.send(Event::Finished(with_file(|xml| job.nmap(xml)))); });
    Ok((handle, rx))
}

/// Runs chosen scripts on devices already found.
pub fn start_scripts(nmap: &Path, run: &ScriptRun) -> Result<(ScanHandle, Receiver<Event>), String> {
    if !nmap.is_file() { return Err("Nmap could not be started: it is no longer where it was".into()) }
    if let Some(why) = run.problem() { return Err(why.into()) }
    let (tx, rx) = channel();
    let job = Process { nmap: nmap.into(), child: Default::default(), cancelled: Default::default(), tx: tx.clone() };
    let handle = ScanHandle { child: job.child.clone(), cancelled: job.cancelled.clone() };
    let run = run.clone();
    thread::spawn(move || { let _ = tx.send(Event::Finished(with_file(|xml| job.scripts(&run, xml)))); });
    Ok((handle, rx))
}

/// Every script the installed nmap has, by name.
pub fn scripts(nmap: &Path) -> Result<Vec<Script>, String> {
    let dir = nmap.parent().unwrap_or(Path::new("")).join("scripts");
    let text = |file: &Path| fs::read(file).map(|b| String::from_utf8_lossy(&b).into_owned());
    let list = text(&dir.join("script.db")).map_err(|e| format!("Nmap's list of scripts could not be read: {e}"))?;
    let mut out: Vec<Script> = read_script_list(&list).into_iter().filter_map(|(name, groups)| { let t = text(&dir.join(format!("{name}.nse"))).ok()?; Some(Script::read(name, groups, &t)) }).collect();
    out.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(out)
}

/// A new name for nmap's results, and the file is gone afterwards.
fn with_file<T>(f: impl FnOnce(&Path) -> T) -> T {
    static N: AtomicU64 = AtomicU64::new(0);
    let xml = env::temp_dir().join(format!("netsonde-{}-{}.xml", std::process::id(), N.fetch_add(1, Ordering::Relaxed)));
    let result = f(&xml);
    let _ = fs::remove_file(&xml);
    result
}

/// A running nmap.
struct Process { nmap: PathBuf, child: Arc<Mutex<Option<Child>>>, cancelled: Arc<AtomicBool>, tx: Sender<Event> }

impl Process {
    /// Starts nmap. Gives its output, and a thread that ends with the last error it printed.
    fn spawn(&self, args: Vec<std::ffi::OsString>) -> Result<(ChildStdout, thread::JoinHandle<String>), String> {
        let mut cmd = Command::new(&self.nmap);
        cmd.args(args).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
        }
        let (out, err) = {
            // Held while starting, so that a cancel either stops this or finds the process to stop.
            let mut slot = self.child.lock().unwrap();
            if self.cancelled.load(Ordering::SeqCst) { return Err("The scan was cancelled".into()) }
            let mut child = cmd.spawn().map_err(|e| format!("Nmap could not be started: {e}"))?;
            let pipes = (child.stdout.take().unwrap(), child.stderr.take().unwrap());
            *slot = Some(child);
            pipes
        };
        let tx = self.tx.clone();
        Ok((out, thread::spawn(move || {
            let mut last = String::new();
            each_line(err, |line| { last = line.clone(); let _ = tx.send(Event::Line(line)); });
            last
        })))
    }

    fn wait(&self) { if let Some(child) = self.child.lock().unwrap().as_mut() { let _ = child.wait(); } }

    fn scripts(&self, run: &ScriptRun, xml: &Path) -> Result<Finished, String> {
        let (out, errors) = self.spawn(run.args(xml))?;
        each_line(out, |line| {
            if let Some(event) = read_line(&line) { let _ = self.tx.send(event); }
            let _ = self.tx.send(Event::Line(line));
        });
        let last_error = errors.join().unwrap_or_default();
        self.wait();
        let explain = |e: String| if last_error.is_empty() { e } else { last_error.clone() };
        let xml = without_command(&fs::read(xml).map_err(|e| explain(e.to_string()))?);
        let scan = parse_xml(&xml).map_err(|e| explain(e.to_string()))?;
        Ok(Finished { scan, xml, neighbors: vec![], cancelled: self.cancelled.load(Ordering::SeqCst) })
    }
}

/// All of the network is part of the scan and nothing on it is left out.
fn whole(plan: &Plan, net: &net::LocalNet) -> bool { net.target().is_some_and(|t| net::usable(&t, net).into_iter().all(|a| plan.includes(a))) }

struct Job { process: Process, plan: Plan, ask: bool, fast: bool }

fn capital(t: &str) -> String { let mut c = t.chars(); c.next().map(|f| f.to_uppercase().chain(c).collect()).unwrap_or_default() }

/// Networks this computer is not on are searched for devices by trying ports, which takes long on large ones.
const FAR: u64 = 1024;
/// How often a quick scan looks again for devices that did not answer at first, before it calls them absent. It goes on
/// as long as that finds more, up to the second number.
const MORE_ROUNDS: (u64, u64) = (2, 6);

impl Job {
    fn nmap(&self, xml: &Path) -> Result<Finished, String> {
        let live = Arc::new(live::Live::default());
        let began = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64);
        let nets = if self.plan.target.is_this_pc() { vec![] } else { local_networks(false) };
        let teller = live.tell(self.plan.clone(), began, nets.clone(), xml.into(), self.process.tx.clone());
        let result = self.scan(xml, &live, began, nets.clone());
        live.end();
        // So that nothing about it comes after its end.
        let _ = teller.join();
        // A scan that was stopped gives what it had by then.
        if self.process.cancelled.load(Ordering::SeqCst) && !result.as_ref().is_ok_and(|f| f.scan.complete) && let Some(part) = live.part(&self.plan, began, &nets, xml) { return Ok(part) }
        result
    }

    fn scan(&self, xml: &Path, live: &live::Live, began: i64, nets: Vec<LocalNet>) -> Result<Finished, String> {
        let begun = Instant::now();
        let target = &self.plan.target;
        let mut seen: HashMap<Ipv4Addr, String> = HashMap::new();
        let sweep = sweepable(target, &nets).map(|net| {
            let mut all = net::usable(target, net);
            all.retain(|&a| self.plan.includes(a));
            (net, all)
        });
        // Asked before anything else, so that nobody has to wait for the question.
        let rights = if self.plan.options.needs_rights() && !rights::have() {
            let _ = self.process.tx.send(Event::Progress { phase: "Waiting for administrator rights".into(), percent: 0. });
            Some(rights::Rights::ask()?)
        } else { None };
        let near = sweep.is_some() || target.is_local();
        // Gentle scans, and large networks elsewhere, are left to nmap altogether.
        let quick = if self.fast && self.plan.options.ports_first() && (near || self.plan.count() <= FAR) { ports::Pace::of(self.plan.options.speed).zip(ports::wanted(&self.process.nmap, &self.plan.options.ports)) } else { None };
        // Twice, because phones that are saving power often miss the first time. A quick scan looks at the ports of the
        // first ones meanwhile.
        let rounds = if quick.is_some() { 1 } else { 2 };
        if let Some((net, all)) = &sweep {
            for round in 0..rounds {
                let (before, missing) = (seen.len(), missing(all, &seen));
                seen.extend(net::sweep(&missing, net, &self.process.cancelled, |share, found, new| {
                    if let Some((a, mac)) = new { live.saw(a, mac) }
                    let _ = self.process.tx.send(Event::Progress { phase: format!("Looking for devices, {} found", before + found), percent: (round as f32 + share) * 100. / rounds as f32 });
                }));
            }
        }
        // Windows forgets addresses on large networks, so its table is read again and again while nmap runs.
        let age = || begun.elapsed().as_millis().min(u32::MAX as u128 / 2) as u32 + 1000;
        let (mut looked, mut shown) = (begun, false);
        // Whether looking again for missing devices found no more.
        let settled = AtomicBool::new(false);
        let mut checked: Option<Checked> = None;
        let mut names = ask::Names::default();
        let (seen, over) = (Mutex::new(seen), AtomicBool::new(false));
        let own: Vec<Ipv4Addr> = nets.iter().map(|n| n.addr).collect();
        // Asking aloud reaches everyone on the network, so only if all of it is part of the scan.
        let aloud = sweep.as_ref().map(|s| s.0).filter(|net| whole(&self.plan, net));
        let told = Mutex::new(ask::Clues::new());
        let ask_new = |more: Vec<Ipv4Addr>| {
            let new: Vec<Ipv4Addr> = { let told = told.lock().unwrap(); more.into_iter().filter(|a| !told.contains_key(a) && !own.contains(a) && !a.is_loopback() && self.plan.includes(*a)).collect() };
            let mut answers = ask::ask(&new, aloud, &self.process.cancelled);
            let mut told = told.lock().unwrap();
            for a in new { told.insert(a, answers.remove(&a).unwrap_or_default()); }
            *live.clues.lock().unwrap() = told.clone();
        };
        if self.ask && !target.is_this_pc() { let _ = self.process.tx.send(Event::Line("Netsonde also asks the devices what they are, apart from Nmap: mDNS, UPnP, NetBIOS, LLMNR, a ping and the title of web pages".into())); }
        let (xml, last_error) = thread::scope(|s| {
        // Keeps looking for the devices still missing, so that one waking up late is not reported as gone.
        if let Some((net, all)) = &sweep { s.spawn(|| { let mut round = 0; while !over.load(Ordering::SeqCst) {
            let missing = missing(all, &seen.lock().unwrap());
            let late = net::sweep(&missing, net, &over, |_, _, new| if let Some((a, mac)) = new { live.saw(a, mac) });
            round += 1;
            if round >= MORE_ROUNDS.1 || (round >= MORE_ROUNDS.0 && late.is_empty()) { settled.store(true, Ordering::SeqCst) }
            seen.lock().unwrap().extend(late);
            // Not at once again: a phone that sleeps now may be awake in a moment.
            for _ in 0..if quick.is_some() { 15 } else { 50 } { if over.load(Ordering::SeqCst) { break } thread::sleep(Duration::from_millis(100)) }
        } }); }
        // At the same time as nmap, so that it takes no longer. Those that turn up later are asked then.
        if self.ask && sweep.is_some() { s.spawn(|| while !over.load(Ordering::SeqCst) {
            let now: Vec<Ipv4Addr> = seen.lock().unwrap().keys().copied().collect();
            ask_new(now);
            for _ in 0..20 { if over.load(Ordering::SeqCst) { break } thread::sleep(Duration::from_millis(100)) }
        }); }
        let result = (|| {
        let request = match &quick {
            Some((pace, wanted)) => {
                let c = Checked { began, ports: Coverage::of(wanted), devices: Default::default() };
                let c = self.find_ports(*pace, wanted, c, sweep.is_none(), live, &mut names, || {
                    // Asked first, so that what the last round found is in the list.
                    let done = sweep.is_none() || settled.load(Ordering::SeqCst);
                    (seen.lock().unwrap().keys().copied().collect(), done)
                });
                let busy: Vec<Ipv4Addr> = c.devices.iter().filter(|d| !d.1.is_empty()).map(|d| *d.0).collect();
                // Over UDP every device is asked, whatever it has open otherwise.
                let list = if busy.is_empty() || self.plan.options.udp { c.devices.keys().copied().collect() } else { busy };
                let request = if list.is_empty() { Request { plan: self.plan.clone(), devices: vec![], ports: None } } else {
                    let mut ports = c.open();
                    // How a closed port answers says as much about the system as an open one.
                    if self.plan.options.system && !ports.is_empty() { ports.extend(wanted.iter().filter(|p| !c.open().contains(p)).take(3)); ports.sort() }
                    checked = Some(c);
                    Request { plan: self.plan.clone(), devices: list, ports: Some(Coverage::of(&ports)) }
                };
                let _ = self.process.tx.send(Event::Progress { phase: "Nmap looks at the open ports".into(), percent: 0. });
                request
            }
            None => {
                let mut found: Vec<Ipv4Addr> = seen.lock().unwrap().keys().copied().collect();
                found.sort();
                // With nothing found, nmap has a look of its own, so that an empty result is not Netsonde's mistake.
                // The number of ports in a scan type is meant for TCP. Nmap would ask as many over UDP, which takes hours.
                let ports = if self.plan.options.udp && !found.is_empty() { ports::wanted(&self.process.nmap, &self.plan.options.ports).map(|p| Coverage::of(&p)) } else { None };
                Request { plan: self.plan.clone(), devices: found, ports }
            }
        };
        // Those that turned up while nmap was busy have their ports looked at too.
        let mut look_late = |checked: &mut Option<Checked>| -> Vec<Ipv4Addr> {
            let (Some((pace, wanted)), Some(c)) = (&quick, checked.as_mut()) else { return vec![] };
            if sweep.is_none() || self.process.cancelled.load(Ordering::SeqCst) { return vec![] }
            let had: Vec<Ipv4Addr> = c.devices.keys().copied().collect();
            *c = self.find_ports(*pace, wanted, c.clone(), false, live, &mut names, || (seen.lock().unwrap().keys().copied().collect(), true));
            c.devices.iter().filter(|d| !d.1.is_empty() && !had.contains(d.0)).map(|d| *d.0).collect()
        };
        let ports_told = checked.is_some();
        let mut line = |line: String| {
            if !target.is_this_pc() && looked.elapsed().as_secs() >= 1 { seen.lock().unwrap().extend(net::seen(target, age())); looked = Instant::now() }
            // Open ports were told already if they were found first.
            if let Some(event) = read_line(&line).filter(|e| !ports_told || !matches!(e, Event::OpenPort(..))) { let _ = self.process.tx.send(event); }
            let _ = self.process.tx.send(Event::Line(line));
        };
        let command = |c| { let _ = self.process.tx.send(Event::Command(c)); };
        if let Some(rights) = rights {
            let mut last = String::new();
            let xml = rights.run(&request, &self.process.cancelled, &mut |t| match t { rights::Told::Line(l) => line(l), rights::Told::Command(c) => command(c), rights::Told::Error(e) => { last = e.clone(); let _ = self.process.tx.send(Event::Line(e)); } })?;
            // Windows would have to ask for the rights again, so nmap does not look at these.
            look_late(&mut checked);
            return Ok((Ok(xml), last));
        }
        let (out, errors) = self.process.spawn(request.args(xml))?;
        each_line(out, |l| {
            if !shown && let Some(c) = recorded(xml) { shown = true; command(c) }
            line(l);
        });
        let last = errors.join().unwrap_or_default();
        // Both pipes are closed, so the process has ended or is about to.
        self.process.wait();
        let mut result = fs::read(xml).map_err(|e| e.to_string());
        let late = look_late(&mut checked);
        if !late.is_empty() && let (Ok(first), Some(c)) = (&mut result, &checked) {
            let ports = Coverage::of(&late.iter().flat_map(|a| c.devices[a].iter().copied()).collect::<BTreeSet<u16>>().into_iter().collect::<Vec<_>>());
            // Without this, their open ports are listed all the same.
            let _ = with_file(|xml| {
                let (out, errors) = self.process.spawn(Request { plan: self.plan.clone(), devices: late, ports: Some(ports) }.args(xml))?;
                each_line(out, &mut line);
                let _ = errors.join();
                self.process.wait();
                add_devices(first, &fs::read(xml).map_err(|e| e.to_string())?);
                Ok::<_, String>(())
            });
        }
        Ok::<_, String>((result, last))
        })();
        over.store(true, Ordering::SeqCst);
        result
        })?;
        let mut seen = seen.into_inner().unwrap();
        if !target.is_this_pc() { seen.extend(net::seen(target, age())) }
        let mut neighbors = net::describe(target, seen, &nets);
        // Windows may know devices that were left out; they stay out of the results too.
        neighbors.retain(|n| self.plan.includes(n.addr));
        let explain = |e: String| if last_error.is_empty() { e } else { last_error.clone() };
        let xml = xml.map_err(explain)?;
        let mut scan = parse_xml(&xml).map_err(|e| explain(e.to_string()))?;
        if let Some(c) = checked {
            for (a, clues) in names.finish(&self.process.cancelled) { told.lock().unwrap().entry(a).or_default().extend(clues) }
            scan.add_checked(c);
        }
        if self.ask && !self.process.cancelled.load(Ordering::SeqCst) {
            if !target.is_this_pc() { let _ = self.process.tx.send(Event::Progress { phase: "Asking devices what they are".into(), percent: 99. }); }
            ask_new(scan.hosts.iter().filter_map(|h| ask::v4(h.addr)).chain(neighbors.iter().map(|n| n.addr)).collect());
            let pages: Vec<(Ipv4Addr, u16)> = scan.hosts.iter().filter_map(|h| Some((ask::v4(h.addr).filter(|a| !a.is_loopback() && !own.contains(a))?, h.open_ports().find(|p| ask::web(p))?.number))).collect();
            let titles = ask::titles(&pages, &self.process.cancelled);
            let mut told = told.lock().unwrap();
            for (a, c) in titles { told.entry(a).or_default().extend(c) }
            drop(told);
            if target.is_this_pc() { neighbors.push(Neighbor { addr: Ipv4Addr::LOCALHOST, mac: String::new(), vendor: String::new(), role: Role::ThisPc, clues: vec![] }) }
            for n in &mut neighbors { if n.role == Role::ThisPc { n.clues = ask::this_pc() } }
        }
        // Devices on other networks have no line of their own yet.
        for (addr, clues) in told.into_inner().unwrap() {
            if clues.is_empty() { continue }
            match neighbors.iter_mut().find(|n| n.addr == addr) { Some(n) if n.role != Role::ThisPc => n.clues = clues, Some(_) => {}, None => neighbors.push(Neighbor { addr, mac: String::new(), vendor: String::new(), role: Role::Device, clues }) }
        }
        scan.add_neighbors(&neighbors);
        Ok(Finished { scan, xml, neighbors, cancelled: self.process.cancelled.load(Ordering::SeqCst) })
    }

    /// Tries the ports of every device found so far, and again of those that turn up meanwhile. `found` gives them, and
    /// whether the search for more has been all the way round.
    fn find_ports(&self, pace: ports::Pace, wanted: &[u16], mut c: Checked, far: bool, live: &live::Live, names: &mut ask::Names, found: impl Fn() -> (Vec<Ipv4Addr>, bool)) -> Checked {
        let stop = || self.process.cancelled.load(Ordering::SeqCst);
        let tell = |e: Event| { let _ = self.process.tx.send(e); };
        let begun = Instant::now();
        let before = c.devices.len();
        let mut waiting = false;
        let mut start: Vec<Ipv4Addr> = vec![];
        if far {
            let all: Vec<Ipv4Addr> = self.plan.target.addresses().filter(|a| self.plan.includes(*a)).collect();
            start = if self.plan.target.is_local() { all } else { ports::who_answers(&all, pace, &stop, &mut |share| tell(Event::Progress { phase: "Looking for devices".into(), percent: share * 100. })) };
        }
        loop {
            let (more, whole_round) = found();
            let mut new: Vec<Ipv4Addr> = start.drain(..).chain(more).filter(|a| self.plan.includes(*a) && !c.devices.contains_key(a)).collect();
            new.sort(); new.dedup();
            if stop() || (new.is_empty() && whole_round) { break }
            if new.is_empty() {
                if !waiting { waiting = true; tell(Event::Progress { phase: "Looking for more devices".into(), percent: 100. }) }
                thread::sleep(Duration::from_millis(100));
                continue
            }
            waiting = false;
            names.look_up(&new);
            *live.checked.lock().unwrap() = Some(c.clone());
            c.devices.extend(ports::find(&new, wanted, pace, &stop, &mut |share, open| {
                if let Some((a, p)) = open { if let Some(c) = live.checked.lock().unwrap().as_mut() { c.devices.entry(a).or_default().push(p) } tell(Event::OpenPort(a.into(), p)) } else { tell(Event::Progress { phase: "Looking for open ports".into(), percent: share * 100. }) }
            }));
        }
        // Stopped in the middle, the last round gives nothing, but what it had found by then is there already.
        if !stop() { *live.checked.lock().unwrap() = Some(c.clone()); }
        if before > 0 { return c }
        let open: usize = c.devices.values().map(Vec::len).sum();
        tell(Event::Line(format!("Netsonde tried {} ports on each of {} devices and found {open} open, in {:.1} seconds. Nmap looks at those now", wanted.len(), c.devices.len(), begun.elapsed().as_secs_f32())));
        c
    }
}

fn missing(all: &[Ipv4Addr], seen: &HashMap<Ipv4Addr, String>) -> Vec<Ipv4Addr> {
    all.iter().filter(|a| !seen.contains_key(a)).copied().collect()
}

/// Puts the devices of a second look by nmap into the results of the first. Neither text can hold such a tag by itself,
/// because nmap writes `<` as `&lt;` everywhere else.
fn add_devices(first: &mut Vec<u8>, second: &[u8]) {
    let find = |text: &[u8], what: &[u8], from: usize| text[from..].windows(what.len()).position(|w| w == what).map(|i| i + from);
    let start = [&b"<host>"[..], b"<host "].iter().filter_map(|t| find(second, t, 0)).min();
    let end = second.windows(7).rposition(|w| w == b"</host>").map(|i| i + 7);
    if let (Some(a), Some(b), Some(at)) = (start, end, find(first, b"<runstats>", 0)) && a < b { first.splice(at..at, [&second[a..b], b"\n"].concat()); }
}

/// nmap writes its command line at the top of the results file as soon as it starts.
fn recorded(xml: &Path) -> Option<String> {
    let mut head = Vec::new();
    fs::File::open(xml).ok()?.take(64 * 1024).read_to_end(&mut head).ok()?;
    tidy_command(&parse_xml(&head).ok()?.args)
}

fn each_line(pipe: impl Read, mut f: impl FnMut(String)) {
    let mut reader = BufReader::new(pipe);
    let mut buf = Vec::new();
    while reader.read_until(b'\n', &mut buf).is_ok_and(|n| n > 0) {
        let line: String = String::from_utf8_lossy(&buf).chars().filter(|c| !c.is_control()).collect();
        if !line.trim().is_empty() { f(line) }
        buf.clear();
    }
}

/// Live hints from nmap's console text. The wording may change between versions, so a miss is harmless.
fn read_line(line: &str) -> Option<Event> {
    if let Some((phase, rest)) = line.split_once(" Timing: About ") {
        let percent = rest.split('%').next()?.trim().parse().ok()?;
        return Some(Event::Progress { phase: phase.trim().into(), percent });
    }
    let rest = line.strip_prefix("Discovered open port ")?;
    let (port, addr) = rest.split_once("/tcp on ")?;
    Some(Event::OpenPort(addr.trim().parse().ok()?, port.parse().ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use netsonde_core::{Fits, Options, Ports, Profile, Scripts, Speed, Target};

    fn plan(target: Target, options: Options) -> Plan { Plan { target, exclude: None, options } }
    /// Asking aloud would also reach devices that must be left alone.
    #[test] fn asks_aloud_only_if_nothing_is_left_out() {
        let net = net::LocalNet { name: "T".into(), addr: [192, 0, 2, 9].into(), prefix: 24, gateway: None, mac: String::new(), interface: 0, hardware: String::new(), wireless: false, network: None, router: None, site: 0 };
        let with = |target: &str, out: Option<&str>| whole(&Plan { target: Target::parse(target).unwrap(), exclude: out.map(|o| Target::parse(o).unwrap()), options: Profile::Quick.options() }, &net);
        assert!(with("192.0.2.0/24", None) && with("192.0.0.0/16", None) && with("192.0.2.0/24", Some("10.0.0.1")));
        assert!(!with("192.0.2.0/24", Some("192.0.2.77")) && !with("192.0.2.1-100", None) && !with("192.0.2.77", None));
    }

    fn run(plan: &Plan) -> Option<Finished> { run_with(plan, false) }
    fn run_with(plan: &Plan, fast: bool) -> Option<Finished> {
        let Some(nmap) = find_nmap() else { eprintln!("nmap not installed, skipped"); return None };
        let (_h, rx) = start(&nmap, plan, true, fast).unwrap();
        Some(rx.iter().find_map(|e| match e { Event::Finished(r) => Some(r), _ => None }).unwrap().unwrap())
    }

    #[test] fn understands_console_lines() {
        assert!(matches!(read_line("Connect Scan Timing: About 45.50% done; ETC: 09:14 (0:00:30 remaining)"),
            Some(Event::Progress { phase, percent }) if phase == "Connect Scan" && percent == 45.5));
        assert!(matches!(read_line("Discovered open port 445/tcp on 127.0.0.1"), Some(Event::OpenPort(a, 445)) if a.is_loopback()));
        assert!(read_line("Discovered open port").is_none());
        assert!(read_line("Nmap scan report for localhost").is_none());
    }

    #[test] fn missing_nmap_is_an_error_not_a_crash() {
        assert!(start(Path::new("C:/nowhere/nmap.exe"), &plan(Target::this_pc(), Profile::Quick.options()), true, true).is_err());
        let all = plan(Target::this_pc(), Profile::Quick.options());
        let nothing = Plan { exclude: Some(all.target.clone()), ..all };
        assert!(start(&std::env::current_exe().unwrap(), &nothing, true, true).is_err());
    }

    // The next ones run the installed nmap against this computer only.
    #[test] fn quick_scan_of_this_pc() {
        let Some(end) = run(&plan(Target::this_pc(), Profile::Quick.options())) else { return };
        assert!(end.scan.complete && !end.cancelled);
        assert_eq!(end.scan.hosts.len(), 1);
        assert!(end.scan.hosts[0].is_this_pc() && end.scan.coverage.contains(445));
    }

    #[test] fn finding_ports_first_gives_the_same_answers() {
        let p = plan(Target::parse("127.0.0.2-4").unwrap(), Options { versions: false, ..Profile::Quick.options() });
        let p = Plan { exclude: Target::parse("127.0.0.3").ok(), ..p };
        let ((Some(slow), slow_took), (Some(fast), took)) = (timed(|| run(&p)), timed(|| run_with(&p, true))) else { return };
        println!("nmap alone {slow_took:?}, ports first {took:?}");
        let short = |f: &Finished| (f.scan.complete, f.scan.coverage.clone(), f.scan.hosts.iter().map(|h| (h.addr, h.name.clone(), h.quiet, h.open_ports().map(|p| (p.number, p.service.clone())).collect::<Vec<_>>())).collect::<Vec<_>>());
        assert_eq!(short(&slow), short(&fast));
        assert!(fast.scan.checked.is_some() && slow.scan.checked.is_none() && netsonde_core::left_out(&fast.scan.args) == p.exclude);
        // With no port open anywhere, there is still a result.
        let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let none = run_with(&plan(Target::this_pc(), Options { ports: Ports::parse(&closed.to_string()).unwrap(), ..Profile::Services.options() }), true).unwrap();
        assert!(none.scan.complete && none.scan.hosts.len() == 1 && none.scan.hosts[0].open_ports().count() == 0 && none.scan.coverage.count() == 1);
    }
    fn timed<T>(f: impl FnOnce() -> T) -> (T, Duration) { let t = Instant::now(); (f(), t.elapsed()) }

    #[test] fn network_scan_finds_several_devices() {
        // Still this computer: all of 127.x is.
        let Some(end) = run(&plan(Target::parse("127.0.0.2-3").unwrap(), Profile::Quick.options())) else { return };
        assert!(end.scan.complete);
        assert_eq!(end.scan.hosts.iter().map(|h| h.addr.to_string()).collect::<Vec<_>>(), ["127.0.0.2", "127.0.0.3"]);
        assert!(tidy_command(&end.scan.args).unwrap().ends_with(" 127.0.0.2-3"), "{}", end.scan.args);
        assert!(end.scan.hosts.iter().all(|h| !h.is_this_pc() && h.open_ports().count() > 0));
    }

    #[test] fn left_out_addresses_and_own_options_reach_nmap() {
        let options = Options { ports: Ports::parse("135,445").unwrap(), versions: false, scripts: Scripts::Standard, speed: Speed::Normal, system: false, half_open: false, udp: false };
        let p = Plan { exclude: Target::parse("127.0.0.3 127.0.0.9-12").ok(), ..plan(Target::parse("127.0.0.2-4").unwrap(), options) };
        let Some(end) = run(&p) else { return };
        assert!(end.scan.complete);
        assert_eq!(end.scan.hosts.iter().map(|h| h.addr.to_string()).collect::<Vec<_>>(), ["127.0.0.2", "127.0.0.4"]);
        assert_eq!(end.scan.coverage.count(), 2);
        assert_eq!(netsonde_core::left_out(&end.scan.args), p.exclude);
    }

    #[test] fn a_stopped_scan_gives_what_it_had() {
        let Some(nmap) = find_nmap() else { eprintln!("nmap not installed, skipped"); return };
        let (h, rx) = start(&nmap, &plan(Target::parse("127.0.0.2-3").unwrap(), Profile::Services.options()), true, true).unwrap();
        let (mut had, mut end) = (0, None);
        for e in rx { match e { Event::SoFar(s) => { had = s.hosts.len(); if s.hosts.iter().any(|h| h.open_ports().count() > 0) { h.cancel() } } Event::Finished(r) => end = Some(r), _ => {} } }
        let f = end.unwrap().unwrap();
        assert!(f.cancelled && !f.scan.complete && had > 0 && f.scan.hosts.len() >= had && f.scan.started > 0);
        // It can be read back from the file, with the devices that only Netsonde had found.
        let mut again = parse_xml(&f.xml).unwrap();
        again.add_checked(f.scan.checked.clone().unwrap());
        assert!(!again.complete && again.started == f.scan.started && again.hosts.len() == f.scan.hosts.len());
    }

    #[test] fn two_looks_become_one() {
        let one = |addr: &str, port: u16| format!("<?xml version=\"1.0\"?>\n<nmaprun scanner=\"nmap\" args=\"nmap {addr}\" start=\"5\"><hosthint><address addr=\"{addr}\" addrtype=\"ipv4\"/></hosthint>\n<host starttime=\"5\"><status state=\"up\"/><address addr=\"{addr}\" addrtype=\"ipv4\"/><ports><port protocol=\"tcp\" portid=\"{port}\"><state state=\"open\"/><service name=\"http\" product=\"&lt;host&gt;\"/></port></ports></host>\n<runstats><finished time=\"9\" exit=\"success\"/></runstats></nmaprun>").into_bytes();
        let mut all = one("10.0.0.1", 80);
        add_devices(&mut all, &one("10.0.0.2", 81));
        let s = parse_xml(&all).unwrap();
        assert!(s.complete && s.args.ends_with("10.0.0.1"));
        assert_eq!(s.hosts.iter().map(|h| (h.addr.to_string(), h.open_ports().next().unwrap().number)).collect::<Vec<_>>(), [("10.0.0.1".to_string(), 80), ("10.0.0.2".to_string(), 81)]);
        // A second look that found nothing changes nothing.
        let before = all.clone();
        add_devices(&mut all, b"<nmaprun><runstats></runstats></nmaprun>");
        assert_eq!(all, before);
    }

    #[test] fn tells_what_it_knows_while_it_runs() {
        let Some(nmap) = find_nmap() else { eprintln!("nmap not installed, skipped"); return };
        let (_h, rx) = start(&nmap, &plan(Target::parse("127.0.0.2-3").unwrap(), Profile::Services.options()), true, true).unwrap();
        let (mut parts, mut end) = (vec![], None);
        for e in rx { match e { Event::SoFar(s) => { assert!(end.is_none()); parts.push(*s) } Event::Finished(r) => end = Some(r.unwrap()), _ => {} } }
        let end = end.unwrap();
        assert!(!parts.is_empty() && end.scan.complete);
        for p in &parts { assert!(!p.complete && p.finished.is_none() && p.started == end.scan.started && p.hosts.iter().all(|h| end.scan.hosts.iter().any(|e| e.addr == h.addr))) }
        // Open ports come before nmap knows what they are.
        let open = |s: &Scan| s.hosts.iter().map(|h| h.open_ports().count()).sum::<usize>();
        assert!(open(parts.last().unwrap()) == open(&end.scan) && open(&end.scan) > 0);
    }

    #[test] fn finding_devices_checks_no_ports() {
        let Some(end) = run(&plan(Target::parse("127.0.0.2-3").unwrap(), Profile::Find.options())) else { return };
        assert_eq!((end.scan.complete, end.scan.hosts.len(), end.scan.coverage.count()), (true, 2, 0));
        assert!(end.scan.hosts.iter().all(|h| h.ports.is_empty()) && tidy_command(&end.scan.args).unwrap().starts_with("nmap -sn "));
    }

    #[test] fn the_weakness_checks_are_accepted() {
        let options = Options { ports: Ports::parse("445").unwrap(), versions: false, scripts: Scripts::Weaknesses, speed: Speed::Fast, system: false, half_open: false, udp: false };
        let Some(end) = run(&plan(Target::parse("127.0.0.2").unwrap(), options)) else { return };
        assert!(end.scan.complete && end.scan.hosts.len() == 1);
        assert!(tidy_command(&end.scan.args).unwrap().contains("not (external or dos)"));
    }

    #[test] fn the_installed_scripts_can_be_read() {
        let Some(nmap) = find_nmap() else { eprintln!("nmap not installed, skipped"); return };
        let all = scripts(&nmap).unwrap();
        assert!(all.len() > 500, "{}", all.len());
        let one = |n: &str| all.iter().find(|s| s.name == n).unwrap_or_else(|| panic!("no {n}"));
        assert!(all.iter().all(|s| !s.about.is_empty()), "{:?}", all.iter().filter(|s| s.about.is_empty()).map(|s| &s.name).collect::<Vec<_>>());
        assert_eq!((&one("http-title").fits, &one("ssl-cert").fits, &one("ssh2-enum-algos").fits), (&Fits::http(), &Fits::tls(), &Fits::ports(&[22], &["ssh"])));
        assert_eq!((&one("snmp-info").fits, &one("broadcast-ping").fits), (&Fits::Udp, &Fits::Network));
        assert!(one("vulners").versions && one("vulners").args.iter().any(|a| a.0 == "vulners.mincvss"));
        // Those the ready checks use have to be there.
        for s in ["ssl-cert", "ssl-enum-ciphers", "smb-protocols", "smb2-security-mode", "smb-vuln-ms17-010", "rdp-enum-encryption", "ssh2-enum-algos", "http-title", "http-security-headers", "http-default-accounts", "mysql-info"] { one(s); }
    }

    #[test] fn scripts_run_on_chosen_devices() {
        let Some(nmap) = find_nmap() else { eprintln!("nmap not installed, skipped"); return };
        let run = ScriptRun { scripts: vec!["smb-protocols".into(), "smb2-security-mode".into()], args: vec![("smbpassword".into(), "not a \"real\", one".into())], hosts: ["127.0.0.2", "127.0.0.3"].map(|a| a.parse().unwrap()).into(), ports: vec![445], versions: false };
        let (_h, rx) = start_scripts(&nmap, &run).unwrap();
        let end = rx.iter().find_map(|e| match e { Event::Finished(r) => Some(r), _ => None }).unwrap().unwrap();
        assert!(end.scan.complete && end.scan.hosts.len() == 2);
        assert!(!String::from_utf8_lossy(&end.xml).contains("real"));
        assert!(start_scripts(&nmap, &ScriptRun { scripts: vec!["--iflist".into()], ..run }).is_err());
    }

    #[test] fn cancel_stops_quickly() {
        let Some(nmap) = find_nmap() else { eprintln!("nmap not installed, skipped"); return };
        let (h, rx) = start(&nmap, &plan(Target::this_pc(), Profile::AllPorts.options()), true, true).unwrap();
        thread::sleep(Duration::from_millis(1500));
        let t = Instant::now();
        h.cancel();
        let end = rx.iter().find_map(|e| match e { Event::Finished(r) => Some(r), _ => None }).unwrap();
        assert!(t.elapsed() < Duration::from_secs(3), "took {:?}", t.elapsed());
        if let Ok(f) = end { assert!(f.cancelled && !f.scan.complete); }
    }

    #[test] fn says_which_nmap_it_is() {
        assert_eq!(nmap_version("Nmap version 7.80 ( https://nmap.org )\nPlatform: x"), Some("7.80".into()));
        assert_eq!(nmap_version("Python 3.13"), None);
        if let Some(nmap) = find_nmap() { assert!(about_nmap(&nmap).unwrap().0.starts_with(|c: char| c.is_ascii_digit())) }
    }
}
