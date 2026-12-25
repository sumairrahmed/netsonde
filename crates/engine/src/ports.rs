//! Finds open ports quickly. Windows tries a closed port three times, half a second apart, before it says so, and nmap's
//! connect scan waits for that. Here each port is tried once and those that stay silent once more, many at the same time.
use netsonde_core::{Coverage, Ports, Speed};
use std::{collections::{BTreeMap, VecDeque}, fs, mem::size_of, net::Ipv4Addr, path::Path, ptr, sync::Once, thread, time::{Duration, Instant}};
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, FIONBIO, INVALID_SOCKET, IPPROTO_TCP, LINGER, POLLERR, POLLHUP, POLLNVAL, POLLWRNORM, SO_ERROR, SO_LINGER, SOCK_STREAM, SOCKADDR_IN, SOCKET, SOL_SOCKET,
    WSADATA, WSAECONNREFUSED, WSAEWOULDBLOCK, WSAGetLastError, WSAIoctl, WSAPOLLFD, WSAPoll, WSAStartup, closesocket, connect, getsockopt, ioctlsocket, setsockopt, socket,
};

/// How many ports are tried at the same time, on all devices together and on one.
#[derive(Clone, Copy)]
pub struct Pace { all: usize, each: usize }

impl Pace {
    /// `None` for gentle scans: those stay with nmap, which then sends one thing at a time.
    pub fn of(speed: Speed) -> Option<Self> { match speed { Speed::Gentle => None, Speed::Normal => Some(Self { all: 400, each: 40 }), Speed::Fast => Some(Self { all: 1200, each: 120 }) } }
}

/// How long a device gets to answer: the first time, and once more for ports that stayed silent, as answers get lost.
const WAIT: [Duration; 2] = [Duration::from_millis(700), Duration::from_millis(1500)];
/// A device that answered none of this many ports drops what it does not want, so asking faster does it no harm.
const SILENT_AFTER: usize = 100;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Answer { Open, Closed, Silent }

/// The ports nmap would check, from its own list for the most common ones. `None` if that list cannot be read.
pub fn wanted(nmap: &Path, ports: &Ports) -> Option<Vec<u16>> {
    let common = |n: usize| {
        let text = String::from_utf8_lossy(&fs::read(nmap.with_file_name("nmap-services")).ok()?).into_owned();
        let list = most_common(&text, n);
        (list.len() == n).then_some(list)
    };
    match ports {
        Ports::None => None,
        Ports::Common100 => common(100),
        Ports::Common1000 => common(1000),
        Ports::All => Some((1..=u16::MAX).collect()),
        Ports::List(l) => { let c = Coverage::parse(l); Some(c.0.iter().flat_map(|&(a, b)| a..=b).collect()) }
    }
}

/// Lines are "http 80/tcp 0.484143 # comment", where the number says how often the port was found open.
fn most_common(services: &str, n: usize) -> Vec<u16> {
    let mut all: Vec<(f64, u16)> = services.lines().filter(|l| !l.starts_with('#')).filter_map(|l| {
        let mut f = l.split_whitespace().skip(1);
        Some((f.next()?.strip_suffix("/tcp")?.parse().ok()?, f.next()?.parse::<f64>().ok()?)).map(|(p, r): (u16, f64)| (r, p))
    }).collect();
    all.sort_by(|a, b| b.0.total_cmp(&a.0));
    all.truncate(n);
    let mut out: Vec<u16> = all.into_iter().map(|p| p.1).collect();
    out.sort();
    out
}

/// A connection being made. Closed when dropped, without keeping its port busy.
struct Try { s: SOCKET, device: usize, port: u16, round: usize, until: Instant }
impl Drop for Try {
    fn drop(&mut self) {
        let now = LINGER { l_onoff: 1, l_linger: 0 };
        // SAFETY: `s` is an open socket that only this holds.
        unsafe { setsockopt(self.s, SOL_SOCKET, SO_LINGER, (&raw const now).cast(), size_of::<LINGER>() as i32); closesocket(self.s); }
    }
}

struct Device { addr: Ipv4Addr, next: usize, again: VecDeque<u16>, busy: usize, tried: usize, answered: bool, open: Vec<u16> }

fn ready() {
    static ONCE: Once = Once::new();
    // SAFETY: only fills `data`. Never taken down, because the rest of the program uses sockets too.
    ONCE.call_once(|| { let mut data = WSADATA::default(); unsafe { WSAStartup(0x202, &mut data); } });
}

/// Starts a connection that gives up at the first "no". `Err(true)` if Windows has no room for another one now.
fn begin(addr: Ipv4Addr, port: u16) -> Result<Result<SOCKET, Answer>, ()> {
    #[repr(C)]
    struct InitialRto { rtt: u16, retries: u8 }
    const SIO_TCP_INITIAL_RTO: u32 = 0x9800_0011;
    const NO_RETRIES: u8 = 0xFE;
    // SAFETY: every pointer is to a local of the size given, and the socket is closed on each way out that does not return it.
    unsafe {
        let s = socket(AF_INET as i32, SOCK_STREAM, IPPROTO_TCP);
        if s == INVALID_SOCKET { return Err(()) }
        let (mut on, mut got, once) = (1u32, 0u32, InitialRto { rtt: 3000, retries: NO_RETRIES });
        ioctlsocket(s, FIONBIO, &mut on);
        WSAIoctl(s, SIO_TCP_INITIAL_RTO, (&raw const once).cast(), size_of::<InitialRto>() as u32, ptr::null_mut(), 0, &mut got, ptr::null_mut(), None);
        let mut to = SOCKADDR_IN { sin_family: AF_INET, sin_port: port.to_be(), ..Default::default() };
        to.sin_addr.S_un.S_addr = u32::from_ne_bytes(addr.octets());
        if connect(s, (&raw const to).cast(), size_of::<SOCKADDR_IN>() as i32) == 0 { closesocket(s); return Ok(Err(Answer::Open)) }
        match WSAGetLastError() {
            WSAEWOULDBLOCK => Ok(Ok(s)),
            WSAECONNREFUSED => { closesocket(s); Ok(Err(Answer::Closed)) }
            10055 | 10048 => { closesocket(s); Err(()) } // no buffers or no free port of its own
            _ => { closesocket(s); Ok(Err(Answer::Silent)) }
        }
    }
}

/// Ports that nmap also tries to see whether a device is there at all.
const KNOCK: [u16; 11] = [22, 53, 80, 135, 139, 443, 445, 515, 3389, 8080, 9100];

/// Devices that answer at one of the usual ports, if only with a no. For networks this computer is not on itself.
pub fn who_answers(all: &[Ipv4Addr], pace: Pace, stop: &dyn Fn() -> bool, report: &mut dyn FnMut(f32)) -> Vec<Ipv4Addr> {
    run(all, &KNOCK, pace, stop, &mut |share, _| report(share)).into_iter().filter(|d| d.answered).map(|d| d.addr).collect()
}

/// Tries every port on every device. `report` gets the share done, and each open port as it is found. The result has a
/// line for each device, also for those without an open port; it is empty if `stop` said so before the end.
pub fn find(devices: &[Ipv4Addr], ports: &[u16], pace: Pace, stop: &dyn Fn() -> bool, report: &mut dyn FnMut(f32, Option<(Ipv4Addr, u16)>)) -> BTreeMap<Ipv4Addr, Vec<u16>> {
    run(devices, ports, pace, stop, report).into_iter().map(|mut d| { d.open.sort(); (d.addr, d.open) }).collect()
}

fn run(devices: &[Ipv4Addr], ports: &[u16], pace: Pace, stop: &dyn Fn() -> bool, report: &mut dyn FnMut(f32, Option<(Ipv4Addr, u16)>)) -> Vec<Device> {
    ready();
    let mut list: Vec<Device> = devices.iter().map(|&addr| Device { addr, next: 0, again: VecDeque::new(), busy: 0, tried: 0, answered: false, open: vec![] }).collect();
    let total = (devices.len() * ports.len()).max(1);
    let (mut tries, mut polls): (Vec<Try>, Vec<WSAPOLLFD>) = (vec![], vec![]);
    let (mut done, mut turn, mut room, mut told) = (0usize, 0usize, pace.all, Instant::now());
    let settle = |d: &mut Device, port: u16, round: usize, a: Answer, done: &mut usize, report: &mut dyn FnMut(f32, Option<(Ipv4Addr, u16)>)| {
        d.tried += 1;
        match a {
            Answer::Open => { d.answered = true; d.open.push(port); *done += 1; report(*done as f32 / total as f32, Some((d.addr, port))) }
            Answer::Closed => { d.answered = true; *done += 1 }
            Answer::Silent if round + 1 < WAIT.len() => d.again.push_back(port),
            Answer::Silent => *done += 1,
        }
    };
    loop {
        if stop() { return vec![] }
        // One port of each device in turn, so that no single one gets everything at once.
        let mut idle = 0;
        while tries.len() < room && idle < list.len() {
            let i = turn % list.len();
            turn += 1;
            let d = &mut list[i];
            let most = if !d.answered && d.tried >= SILENT_AFTER { pace.each * 4 } else { pace.each };
            let (port, round) = if d.busy >= most { idle += 1; continue } else if d.next < ports.len() { (ports[d.next], 0) } else if let Some(p) = d.again.pop_front() { (p, 1) } else { idle += 1; continue };
            match begin(d.addr, port) {
                Err(()) => {
                    if round == 1 { d.again.push_front(port) }
                    // With nothing under way there is nothing to wait for, so this port cannot be tried.
                    room = (tries.len() * 3 / 4).max(16);
                    if tries.is_empty() { thread::sleep(Duration::from_millis(50)) }
                    break;
                }
                Ok(r) => {
                    if round == 0 { d.next += 1 }
                    idle = 0;
                    match r { Ok(s) => { d.busy += 1; tries.push(Try { s, device: i, port, round, until: Instant::now() + WAIT[round] }) } Err(a) => settle(d, port, round, a, &mut done, report) }
                }
            }
        }
        if tries.is_empty() { if list.iter().all(|d| d.next >= ports.len() && d.again.is_empty()) { break } continue }
        polls.clear();
        polls.extend(tries.iter().map(|t| WSAPOLLFD { fd: t.s, events: POLLWRNORM, revents: 0 }));
        // SAFETY: `polls` holds as many entries as given, all of open sockets.
        unsafe { WSAPoll(polls.as_mut_ptr(), polls.len() as u32, 20) };
        let now = Instant::now();
        for k in (0..tries.len()).rev() {
            let seen = polls[k].revents;
            let answer = if seen & (POLLERR | POLLHUP | POLLNVAL) != 0 {
                let (mut e, mut n) = (0i32, size_of::<i32>() as i32);
                // SAFETY: `e` has the size given.
                unsafe { getsockopt(tries[k].s, SOL_SOCKET, SO_ERROR, (&raw mut e).cast(), &mut n) };
                if e == WSAECONNREFUSED { Answer::Closed } else { Answer::Silent }
            } else if seen & POLLWRNORM != 0 { Answer::Open } else if now >= tries[k].until { Answer::Silent } else { continue };
            let t = tries.swap_remove(k);
            let d = &mut list[t.device];
            d.busy -= 1;
            settle(d, t.port, t.round, answer, &mut done, report);
        }
        room = (room + 8).min(pace.all);
        if told.elapsed().as_millis() > 150 { told = now; report(done as f32 / total as f32, None) }
    }
    list
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{TcpListener, TcpStream};

    const PC: Ipv4Addr = Ipv4Addr::LOCALHOST;

    #[test] fn finds_the_open_ones_and_only_those() {
        let open: Vec<TcpListener> = (0..12).map(|_| TcpListener::bind((PC, 0)).unwrap()).collect();
        let mut want: Vec<u16> = open.iter().map(|l| l.local_addr().unwrap().port()).collect();
        want.sort();
        // Ports next to them, of which others may be in use by this PC.
        let mut ports: Vec<u16> = want.iter().flat_map(|&p| p.saturating_sub(20)..=p.saturating_add(20)).collect();
        ports.sort(); ports.dedup();
        let (begun, mut events, mut last) = (Instant::now(), vec![], 0.);
        let found = find(&[PC], &ports, Pace::of(Speed::Fast).unwrap(), &|| false, &mut |share, p| { assert!(share >= last); last = share; events.extend(p) });
        assert!(want.iter().all(|p| found[&PC].contains(p)), "{want:?} {found:?}");
        for p in &found[&PC] { assert!(want.contains(p) || TcpStream::connect((PC, *p)).is_ok(), "{p} is not open") }
        assert_eq!(events.len(), found[&PC].len());
        assert!(begun.elapsed().as_secs() < 8, "{:?}", begun.elapsed());
    }

    #[test] fn silence_ends_and_stopping_works() {
        // Reserved for documentation, so nothing is there to answer.
        let nobody = Ipv4Addr::new(192, 0, 2, 1);
        let begun = Instant::now();
        let stopped = find(&[nobody], &[80; 3], Pace::of(Speed::Normal).unwrap(), &|| begun.elapsed().as_millis() > 200, &mut |_, _| {});
        assert!(stopped.is_empty() && begun.elapsed().as_millis() < 1500);
        assert_eq!(who_answers(&[nobody, PC], Pace::of(Speed::Fast).unwrap(), &|| false, &mut |_| {}), [PC]);
        assert!(find(&[], &[80], Pace::of(Speed::Fast).unwrap(), &|| false, &mut |_, _| {}).is_empty());
        assert!(Pace::of(Speed::Gentle).is_none());
    }

    #[test] fn reads_the_most_common_ports() {
        let text = "# c\nhttp\t80/tcp\t0.48\t# web\nntp 123/udp 0.9\nssh 22/tcp 0.18\nbad\nx 7/tcp y\ntelnet\t23/tcp\t0.22\n";
        assert_eq!((most_common(text, 2), most_common(text, 9)), (vec![23, 80], vec![22, 23, 80]));
    }

    /// The same ports as nmap itself, and the same answers. Prints how long each takes.
    #[test] fn agrees_with_nmap_on_this_pc() {
        let Some(nmap) = crate::find_nmap() else { return };
        let ports = wanted(&nmap, &Ports::Common100).unwrap();
        let begun = Instant::now();
        let found = find(&[PC], &ports, Pace::of(Speed::Fast).unwrap(), &|| false, &mut |_, _| {});
        let (mine, begun) = (begun.elapsed(), Instant::now());
        let out = std::process::Command::new(&nmap).args(["-sT", "-F", "-T4", "-Pn", "-n", "-oX", "-", "127.0.0.1"]).output().unwrap();
        let scan = netsonde_core::parse_xml(&out.stdout).unwrap();
        println!("{} ports: {mine:?}, nmap {:?}", ports.len(), begun.elapsed());
        assert_eq!(scan.coverage.0.iter().flat_map(|&(a, b)| a..=b).collect::<Vec<u16>>(), ports);
        assert_eq!(scan.hosts[0].open_ports().map(|p| p.number).collect::<Vec<_>>(), found[&PC]);
        let (all, begun) = (wanted(&nmap, &Ports::Common1000).unwrap(), Instant::now());
        find(&[PC], &all, Pace::of(Speed::Fast).unwrap(), &|| false, &mut |_, _| {});
        println!("{} ports: {:?}", all.len(), begun.elapsed());
    }
}
