//! Asks devices what they are, with the messages that phones, printers and televisions use to find each other. Only
//! devices that are part of the scan are asked, there is no signing in, and nothing leaves the network.
use crate::{answers::*, net::LocalNet};
use netsonde_core::{About, Clue, MOST_CLUES};
use std::{
    collections::{HashMap, HashSet}, ffi::c_void, io::{ErrorKind, Read, Write}, net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, UdpSocket}, ptr,
    sync::{Arc, Mutex, atomic::{AtomicBool, AtomicUsize, Ordering}}, thread, time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::INVALID_HANDLE_VALUE,
    NetworkManagement::IpHelper::{ICMP_ECHO_REPLY, IcmpCloseHandle, IcmpCreateFile, IcmpSendEcho},
    System::Registry::{HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ, RegGetValueW},
};

pub type Clues = HashMap<Ipv4Addr, Vec<Clue>>;
const MDNS: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
const LLMNR: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 252);
const UPNP: Ipv4Addr = Ipv4Addr::new(239, 255, 255, 250);
/// Descriptions and front pages are small.
const MOST_BYTES: u64 = 256 * 1024;

fn add(all: &mut Clues, addr: Ipv4Addr, new: impl IntoIterator<Item = Clue>) {
    let list = all.entry(addr).or_default();
    for c in new { if list.len() < MOST_CLUES && !list.contains(&c) { list.push(c) } }
}

/// Asks each of `devices`. With `everyone`, also asks aloud on that network, which more devices answer; that reaches
/// all of them, so it must not be used when some are to be left alone.
pub fn ask(devices: &[Ipv4Addr], everyone: Option<&LocalNet>, stop: &AtomicBool) -> Clues {
    let all = Mutex::new(Clues::new());
    if devices.is_empty() { return Clues::new() }
    thread::scope(|s| {
        s.spawn(|| for (a, c) in talk(devices, everyone, stop) { add(&mut all.lock().unwrap(), a, c) });
        s.spawn(|| each(devices, 32, stop, |a| if let Some(c) = ping(a) { add(&mut all.lock().unwrap(), a, [c]) }));
    });
    all.into_inner().unwrap()
}

fn each<T: Copy + Sync>(list: &[T], threads: usize, stop: &AtomicBool, f: impl Fn(T) + Sync) {
    let next = AtomicUsize::new(0);
    thread::scope(|s| for _ in 0..list.len().min(threads) {
        let _ = thread::Builder::new().stack_size(256 * 1024).spawn_scoped(s, || while !stop.load(Ordering::Relaxed) { let Some(&t) = list.get(next.fetch_add(1, Ordering::Relaxed)) else { break }; f(t) });
    });
}

/// Short messages without a connection: one port for all questions, and answers are told apart by the port they come from.
fn talk(devices: &[Ipv4Addr], everyone: Option<&LocalNet>, stop: &AtomicBool) -> Clues {
    let mut out = Clues::new();
    let mut places: HashSet<(Ipv4Addr, u16, String)> = HashSet::new();
    let own = everyone.map_or(Ipv4Addr::UNSPECIFIED, |n| n.addr);
    let Ok(socket) = UdpSocket::bind((own, 0)) else { return out };
    let _ = (socket.set_read_timeout(Some(Duration::from_millis(50))), socket.set_multicast_ttl_v4(1));
    let known: HashSet<Ipv4Addr> = devices.iter().copied().collect();
    let mut hear = |time: Duration| {
        let (end, mut buf) = (Instant::now() + time, vec![0u8; 9000]);
        while Instant::now() < end && !stop.load(Ordering::Relaxed) {
            let (n, from, port) = match socket.recv_from(&mut buf) {
                Ok((n, SocketAddr::V4(a))) => (n, *a.ip(), a.port()),
                // Windows also reports here that a device refused an earlier question.
                Err(e) if e.kind() == ErrorKind::ConnectionReset => continue,
                Err(e) if !matches!(e.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) => break,
                _ => continue,
            };
            if !known.contains(&from) { continue }
            match port {
                5353 => add(&mut out, from, read_mdns(&buf[..n])),
                137 => add(&mut out, from, read_netbios(&buf[..n])),
                5355 => add(&mut out, from, read_llmnr(&buf[..n], from)),
                // UPnP may answer from any port.
                _ => { let (clues, place) = read_upnp(&buf[..n], from); add(&mut out, from, clues); if let Some((port, path)) = place && places.iter().filter(|p| p.0 == from).count() < 4 { places.insert((from, port, path)); } }
            }
        }
    };
    // Twice, because these messages get lost, and phones that save power sleep through them.
    for _ in 0..2 {
        if everyone.is_some() {
            for q in mdns_questions(None) { let _ = socket.send_to(&q, (MDNS, 5353)); }
            let _ = socket.send_to(&upnp_question(UPNP), (UPNP, 1900));
        }
        for some in devices.chunks(16) {
            for &a in some {
                for q in mdns_questions(Some(a)) { let _ = socket.send_to(&q, (a, 5353)); }
                let q = llmnr_question(a);
                let _ = socket.send_to(&q, (a, 5355));
                if everyone.is_some() { let _ = socket.send_to(&q, (LLMNR, 5355)); }
                let _ = (socket.send_to(&netbios_question(), (a, 137)), socket.send_to(&upnp_question(a), (a, 1900)));
            }
            // Listening in between keeps answers from piling up, and the network from being flooded.
            hear(Duration::from_millis(20));
        }
        hear(Duration::from_millis(1200));
    }
    let (places, found) = (places.into_iter().collect::<Vec<_>>(), Mutex::new(out));
    each(&places.iter().collect::<Vec<_>>(), 16, stop, |(a, port, path)| if let Some(t) = page(*a, *port, path) { add(&mut found.lock().unwrap(), *a, read_description(&t)) });
    found.into_inner().unwrap()
}

/// Reads one page over plain HTTP. Being sent elsewhere is not followed.
fn page(addr: Ipv4Addr, port: u16, path: &str) -> Option<String> {
    let end = Instant::now() + Duration::from_secs(3);
    let mut s = TcpStream::connect_timeout(&(addr, port).into(), Duration::from_millis(1500)).ok()?;
    s.set_read_timeout(Some(Duration::from_millis(1000))).ok()?;
    s.set_write_timeout(Some(Duration::from_millis(1000))).ok()?;
    s.write_all(format!("GET {path} HTTP/1.1\r\nHost: {addr}:{port}\r\nUser-Agent: Netsonde\r\nAccept: */*\r\nConnection: close\r\n\r\n").as_bytes()).ok()?;
    let (mut all, mut buf) = (vec![], [0u8; 8192]);
    while Instant::now() < end && (all.len() as u64) < MOST_BYTES { match s.read(&mut buf) { Ok(0) | Err(_) => break, Ok(n) => all.extend_from_slice(&buf[..n]) } }
    read_web(&all)
}

/// The titles of web pages behind ports that nmap found open.
pub fn titles(open: &[(Ipv4Addr, u16)], stop: &AtomicBool) -> Clues {
    let all = Mutex::new(Clues::new());
    each(open, 32, stop, |(a, port)| if let Some(c) = page(a, port, "/").and_then(|t| read_title(&t)) { add(&mut all.lock().unwrap(), a, [c]) });
    all.into_inner().unwrap()
}

/// How far an answer could still have gone tells systems apart: Windows starts at 128, most others at 64.
fn ping(addr: Ipv4Addr) -> Option<Clue> {
    let mut reply = [0u64; 16];
    // SAFETY: the reply buffer is aligned, larger than one reply with 4 bytes of data, and outlives the call.
    unsafe {
        let h = IcmpCreateFile();
        if h == INVALID_HANDLE_VALUE { return None }
        let data = *b"ping";
        let n = (0..2).find_map(|_| Some(IcmpSendEcho(h, u32::from_ne_bytes(addr.octets()), data.as_ptr().cast::<c_void>(), 4, ptr::null(), reply.as_mut_ptr().cast(), size_of_val(&reply) as u32, 700)).filter(|&n| n > 0));
        IcmpCloseHandle(h);
        n?;
        let r = &*reply.as_ptr().cast::<ICMP_ECHO_REPLY>();
        (r.Status == 0 && r.Address == u32::from_ne_bytes(addr.octets())).then(|| Clue::new(About::Hops, "Ping", &r.Options.Ttl.to_string()))?
    }
}

fn registry(path: &str, name: &str) -> Option<String> {
    let wide = |t: &str| t.encode_utf16().chain([0]).collect::<Vec<u16>>();
    let (mut buf, mut size) = ([0u16; 256], 512u32);
    // SAFETY: both names end in zero, and `size` is the size of the buffer in bytes.
    let ok = unsafe { RegGetValueW(HKEY_LOCAL_MACHINE, wide(path).as_ptr(), wide(name).as_ptr(), RRF_RT_REG_SZ, ptr::null_mut(), buf.as_mut_ptr().cast(), &mut size) } == 0;
    ok.then(|| String::from_utf16_lossy(&buf[..(size as usize / 2).min(256)]).trim_end_matches('\0').trim().to_string()).filter(|t| !t.is_empty())
}

/// What Windows knows about this computer itself.
pub fn this_pc() -> Vec<Clue> {
    const BIOS: &str = r"HARDWARE\DESCRIPTION\System\BIOS";
    const NT: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
    // Boards sold without a computer around them carry a filler here.
    let real = |t: &String| !["system manufacturer", "system product name", "to be filled by o.e.m.", "default string"].contains(&t.to_lowercase().as_str());
    let system = registry(NT, "ProductName").map(|n| {
        // Windows 11 still calls itself 10 there.
        let n = if registry(NT, "CurrentBuild").and_then(|b| b.parse::<u32>().ok()).is_some_and(|b| b >= 22000) { n.replace("Windows 10", "Windows 11") } else { n };
        match registry(NT, "DisplayVersion") { Some(v) => format!("{n} {v}"), None => n }
    });
    [(About::Name, std::env::var("COMPUTERNAME").ok()), (About::Maker, registry(BIOS, "SystemManufacturer").filter(real)), (About::Model, registry(BIOS, "SystemProductName").filter(real)), (About::System, system)]
        .into_iter().filter_map(|(a, t)| Clue::new(a, "Windows", &t?)).collect()
}

/// Names that the DNS server knows, looked up while the rest of the scan goes on. A server that does not answer keeps
/// each lookup waiting for many seconds, so they are not waited for that long.
#[derive(Default)]
pub struct Names { found: Arc<Mutex<Clues>>, open: Arc<AtomicUsize>, asked: HashSet<Ipv4Addr>, last: Option<Instant> }

impl Names {
    const PATIENCE: Duration = Duration::from_secs(3);

    pub fn look_up(&mut self, list: &[Ipv4Addr]) {
        let new: Vec<Ipv4Addr> = list.iter().copied().filter(|a| !a.is_loopback() && self.asked.insert(*a)).collect();
        if new.is_empty() { return }
        self.last = Some(Instant::now());
        let (new, next) = (Arc::new(new), Arc::new(AtomicUsize::new(0)));
        for _ in 0..new.len().min(48) {
            let (new, next, found, open) = (new.clone(), next.clone(), self.found.clone(), self.open.clone());
            open.fetch_add(1, Ordering::SeqCst);
            // Not waited for by anyone, so one that hangs keeps nothing from ending.
            let begun = Instant::now();
            let made = thread::Builder::new().stack_size(256 * 1024).spawn({ let open = open.clone(); move || {
                while begun.elapsed() < Self::PATIENCE { let Some(&a) = new.get(next.fetch_add(1, Ordering::SeqCst)) else { break }; if let Some(c) = dns_name(a) { add(&mut found.lock().unwrap(), a, [c]) } }
                open.fetch_sub(1, Ordering::SeqCst);
            } });
            if made.is_err() { open.fetch_sub(1, Ordering::SeqCst); }
        }
    }

    /// What is known by now, or once everything is answered or has had its time.
    pub fn finish(self, stop: &AtomicBool) -> Clues {
        while self.open.load(Ordering::SeqCst) > 0 && self.last.is_some_and(|l| l.elapsed() < Self::PATIENCE) && !stop.load(Ordering::Relaxed) { thread::sleep(Duration::from_millis(20)) }
        std::mem::take(&mut *self.found.lock().unwrap())
    }
}

fn dns_name(addr: Ipv4Addr) -> Option<Clue> {
    use windows_sys::Win32::Networking::WinSock::{AF_INET, GetNameInfoW, NI_NAMEREQD, SOCKADDR_IN};
    let mut from = SOCKADDR_IN { sin_family: AF_INET, ..Default::default() };
    from.sin_addr.S_un.S_addr = u32::from_ne_bytes(addr.octets());
    let mut name = [0u16; 256];
    // SAFETY: both pointers are to locals of the sizes given. Sockets were set up when ports were looked for.
    let ok = unsafe { GetNameInfoW((&raw const from).cast(), size_of::<SOCKADDR_IN>() as i32, name.as_mut_ptr(), 256, ptr::null_mut(), 0, NI_NAMEREQD as i32) } == 0;
    let end = name.iter().position(|&c| c == 0)?;
    ok.then(|| Clue::new(About::Name, "DNS", &String::from_utf16_lossy(&name[..end])))?
}

/// Ports where a web page without encryption is to be expected.
pub fn web(p: &netsonde_core::Port) -> bool { !p.is_udp() && (matches!(p.number, 80 | 81 | 5000 | 8000 | 8008 | 8080 | 8081 | 8888) || p.service == "http") }

pub fn v4(a: IpAddr) -> Option<Ipv4Addr> { match a { IpAddr::V4(a) => Some(a), _ => None } }

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test] fn this_pc_knows_itself() {
        let all = this_pc();
        assert!(all.iter().any(|c| c.about == About::Name) && all.iter().any(|c| c.about == About::System && c.text.contains("Windows")));
        assert_eq!(ping(Ipv4Addr::LOCALHOST).map(|c| c.text.parse::<u32>().is_ok()), Some(true));
    }

    #[test] fn reads_a_page_and_gives_up_on_silence() {
        // An address of its own: other tests try every port of 127.0.0.1 and would use up the one answer.
        let at = Ipv4Addr::new(127, 0, 0, 77);
        let l = TcpListener::bind((at, 0)).unwrap();
        let port = l.local_addr().unwrap().port();
        thread::spawn(move || for (i, s) in l.incoming().flatten().enumerate() {
            let mut s = s;
            let _ = s.read(&mut [0; 1024]);
            if i == 0 { let _ = s.write_all(b"HTTP/1.0 200 OK\r\n\r\n<title>Router X1</title>"); } else { thread::sleep(Duration::from_secs(5)) }
        });
        let stop = AtomicBool::new(false);
        assert_eq!(titles(&[(at, port)], &stop)[&at][0].text, "Router X1");
        let begun = Instant::now();
        assert!(titles(&[(at, port)], &stop).is_empty() && begun.elapsed().as_secs() < 4);
    }
}
