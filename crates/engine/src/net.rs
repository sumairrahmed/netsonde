//! What Windows knows about the networks this computer is on. Reading it sends nothing and needs no administrator rights.
use netsonde_core::{Neighbor, Role, Target, vendor};
use std::{collections::HashMap, net::Ipv4Addr, ptr, sync::{Mutex, atomic::{AtomicBool, AtomicUsize, Ordering}}, thread, time::{Duration, Instant}};
use windows_sys::Win32::{
    NetworkManagement::IpHelper::{FreeMibTable, GetAdaptersAddresses, GetIpNetEntry2, GetIpNetTable2, IP_ADAPTER_ADDRESSES_LH, MIB_IPNET_ROW2, MIB_IPNET_TABLE2, ResolveIpNetEntry2},
    Networking::WinSock::{AF_INET, NlnsDelay, NlnsProbe, NlnsReachable, NlnsStale, SOCKADDR, SOCKADDR_IN},
};

/// A network this computer is connected to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalNet {
    /// What Windows calls the connection, such as "Wi-Fi 2".
    pub name: String, pub addr: Ipv4Addr, pub prefix: u8, pub gateway: Option<Ipv4Addr>, pub mac: String, pub interface: u32,
    /// The adapter as its driver names it.
    pub hardware: String,
    pub wireless: bool,
    /// The network it is connected to: the number and the name Windows gave it. For Wi-Fi that is the name of the Wi-Fi.
    pub network: Option<(String, String)>,
    /// Hardware address of the router.
    pub router: Option<String>,
    /// Number of the network in the store, once it is recognised.
    pub site: u32,
}

impl LocalNet {
    pub fn target(&self) -> Option<Target> { Target::parse(&format!("{}/{}", self.addr, self.prefix)).ok().map(|t| t.at(self.site)) }
}

fn mac_text(bytes: &[u8]) -> String { bytes.iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(":") }

/// SAFETY: `sa` must be null or point at a socket address Windows filled in.
unsafe fn ipv4(sa: *const SOCKADDR) -> Option<Ipv4Addr> {
    if sa.is_null() || unsafe { (*sa).sa_family } != AF_INET { return None }
    let raw = unsafe { (*(sa as *const SOCKADDR_IN)).sin_addr.S_un.S_addr };
    Some(Ipv4Addr::from(raw.to_ne_bytes()))
}

/// Names and numbers of the networks that adapters are connected to, by adapter.
fn names() -> HashMap<String, (String, String)> {
    use windows::{Win32::{Networking::NetworkListManager::{INetworkListManager, NetworkListManager}, System::Com::{CLSCTX_ALL, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx, CoUninitialize}}, core::GUID};
    let text = |g: GUID| format!("{{{g:?}}}").to_uppercase();
    let read = move || {
        let mut out = HashMap::new();
        // SAFETY: COM is set up on this thread, and everything it gave is released before it is taken down.
        let _ = unsafe { (|| -> windows::core::Result<()> {
            let all = CoCreateInstance::<_, INetworkListManager>(&NetworkListManager, None, CLSCTX_ALL)?.GetNetworkConnections()?;
            for _ in 0..64 {
                let mut one = [None];
                all.Next(&mut one, None)?;
                let Some(c) = one[0].take() else { break };
                let Ok(n) = c.GetNetwork() else { continue };
                if let (Ok(adapter), Ok(id), Ok(name)) = (c.GetAdapterId(), n.GetNetworkId(), n.GetName()) { out.insert(text(adapter), (text(id), name.to_string())); }
            }
            Ok(())
        })() };
        out
    };
    // On a thread of its own, because the window's thread uses COM in another way.
    thread::spawn(move || unsafe {
        if CoInitializeEx(None, COINIT_MULTITHREADED).is_err() { return HashMap::new() }
        let out = read();
        CoUninitialize();
        out
    }).join().unwrap_or_default()
}

/// "Intel(R) Wi-Fi 6 AX201 160MHz #2": the number only says how often Windows has set it up.
fn hardware(name: String) -> String { match name.rsplit_once(" #") { Some((n, d)) if !n.is_empty() && !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()) => n.into(), _ => name } }

/// Connected networks, the ones with a gateway first. With `ask`, a router whose hardware address Windows does not
/// have at hand is asked for it, which can take a few seconds.
pub fn local_networks(ask: bool) -> Vec<LocalNet> {
    const FLAGS: u32 = 0x2 | 0x4 | 0x8 | 0x80; // skip anycast, multicast and DNS servers; include gateways
    let mut size = 32 * 1024u32;
    let mut out = vec![];
    for _ in 0..4 {
        // u64 gives the alignment the structures need.
        let mut buf = vec![0u64; (size as usize).div_ceil(8)];
        let first = buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH;
        // SAFETY: the buffer is `size` bytes long and outlives every pointer read below.
        match unsafe { GetAdaptersAddresses(AF_INET as u32, FLAGS, ptr::null(), first, &mut size) } {
            0 => {}
            111 => continue, // too small; `size` now holds what is needed
            _ => return out,
        }
        let mut at = first;
        let networks = names();
        // SAFETY: Windows filled the list; every `Next` is null or points inside the buffer.
        while let Some(a) = unsafe { at.as_ref() } {
            at = a.Next;
            if a.OperStatus != 1 || a.IfType == 24 { continue } // only connected ones, not loopback
            let name = unsafe { wide(a.FriendlyName) };
            let gateway = unsafe { a.FirstGatewayAddress.as_ref().and_then(|g| ipv4(g.Address.lpSockaddr)) };
            let network = unsafe { a.AdapterName.as_ref() }.and_then(|_| networks.get(&unsafe { std::ffi::CStr::from_ptr(a.AdapterName.cast()) }.to_string_lossy().to_uppercase())).cloned();
            let interface = unsafe { a.Anonymous1.Anonymous.IfIndex };
            let router = gateway.and_then(|g| known(g, interface).or_else(|| if ask { resolve(g, interface) } else { None }));
            let mac = mac_text(&a.PhysicalAddress[..(a.PhysicalAddressLength as usize).min(8)]);
            let mut u = a.FirstUnicastAddress;
            while let Some(n) = unsafe { u.as_ref() } {
                u = n.Next;
                let Some(addr) = (unsafe { ipv4(n.Address.lpSockaddr) }) else { continue };
                if addr.is_link_local() || !(16..=30).contains(&n.OnLinkPrefixLength) { continue }
                out.push(LocalNet { name: name.clone(), addr, prefix: n.OnLinkPrefixLength, gateway, mac: mac.clone(), interface, hardware: hardware(unsafe { wide(a.Description) }), wireless: a.IfType == 71, network: network.clone(), router: router.clone(), site: 0 });
            }
        }
        out.sort_by_key(|n| n.gateway.is_none());
        break;
    }
    out
}

/// SAFETY: `p` must be null or a zero-terminated UTF-16 string.
unsafe fn wide(p: *const u16) -> String {
    if p.is_null() { return String::new() }
    let mut len = 0;
    while unsafe { *p.add(len) } != 0 { len += 1 }
    String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(p, len) })
}

/// Devices in `target` that answered on the local network within the last `max_age_ms`. A device has to answer
/// this even when its firewall drops everything else, so it finds the ones nmap reports as down.
pub fn seen(target: &Target, max_age_ms: u32) -> Vec<(Ipv4Addr, String)> {
    let mut table: *mut MIB_IPNET_TABLE2 = ptr::null_mut();
    // SAFETY: on success Windows sets `table`, which holds NumEntries rows and is freed once below.
    unsafe {
        if GetIpNetTable2(AF_INET, &mut table) != 0 || table.is_null() { return vec![] }
        let rows = std::slice::from_raw_parts(ptr::addr_of!((*table).Table).cast::<MIB_IPNET_ROW2>(), (*table).NumEntries as usize);
        let out = rows.iter().filter_map(|r| {
            let addr = Ipv4Addr::from(r.Address.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes());
            let mac = &r.PhysicalAddress[..(r.PhysicalAddressLength as usize).min(32)];
            let alive = [NlnsReachable, NlnsStale, NlnsDelay, NlnsProbe].contains(&r.State) && r.ReachabilityTime.LastReachable <= max_age_ms;
            let device = mac.len() == 6 && mac[0] & 1 == 0 && mac.iter().any(|&b| b != 0);
            (alive && device && target.contains(addr)).then(|| (addr, mac_text(mac)))
        }).collect();
        FreeMibTable(table.cast());
        out
    }
}

/// The connected network that holds every address of `target`, if Netsonde can look for its devices itself.
pub fn sweepable<'a>(target: &Target, nets: &'a [LocalNet]) -> Option<&'a LocalNet> {
    if target.count() > 4096 { return None }
    let same = |n: &LocalNet| target.site() == 0 || n.site == 0 || n.site == target.site();
    nets.iter().find(|n| same(n) && n.target().is_some_and(|net| target.addresses().all(|a| net.contains(a))))
}

/// The addresses in `target` a device can have: not the network's own address or its broadcast address,
/// which Windows answers for itself.
pub fn usable(target: &Target, net: &LocalNet) -> Vec<Ipv4Addr> {
    let host = u32::MAX >> net.prefix;
    target.addresses().filter(|&a| { let h = u32::from(a) & host; h != 0 && h != host }).collect()
}

/// The time between two questions. Wi-Fi passes these on to everyone at its lowest speed and drops what is too much at
/// once: on a home network, 254 at the same time found 7 devices, and spread over three seconds 12.
const GAP: Duration = Duration::from_millis(12);

/// Lets one after the other go, however many threads there are.
struct Turns(Mutex<Instant>);
impl Turns {
    fn new() -> Self { Self(Mutex::new(Instant::now())) }
    fn wait(&self) {
        let mine = { let mut next = self.0.lock().unwrap(); let mine = (*next).max(Instant::now()); *next = mine + GAP; mine };
        thread::sleep(mine.saturating_duration_since(Instant::now()));
    }
}

/// Asks for the hardware address of every address in `all`. Devices have to answer that to be on the network at
/// all, so this finds the ones whose firewall ignores everything else. `report` gets the share done, the number found, and
/// the one that was just found.
pub fn sweep(all: &[Ipv4Addr], net: &LocalNet, stop: &AtomicBool, report: impl Fn(f32, usize, Option<(Ipv4Addr, &str)>) + Sync) -> HashMap<Ipv4Addr, String> {
    let (next, done, found) = (AtomicUsize::new(0), AtomicUsize::new(0), Mutex::new(HashMap::new()));
    let turns = Turns::new();
    // Each unanswered address takes Windows a few seconds, nearly all of it waiting.
    thread::scope(|s| for _ in 0..all.len().min(256) {
        let _ = thread::Builder::new().stack_size(128 * 1024).spawn_scoped(s, || while !stop.load(Ordering::Relaxed) {
            let Some(&addr) = all.get(next.fetch_add(1, Ordering::Relaxed)) else { break };
            let mac = if addr == net.addr { Some(net.mac.clone()) } else { turns.wait(); resolve(addr, net.interface) };
            let mut list = found.lock().unwrap();
            if let Some(mac) = &mac { list.insert(addr, mac.clone()); }
            report((done.fetch_add(1, Ordering::Relaxed) + 1) as f32 / all.len() as f32, list.len(), mac.as_deref().map(|m| (addr, m)));
        });
    });
    found.into_inner().unwrap()
}

fn entry(addr: Ipv4Addr, interface: u32) -> MIB_IPNET_ROW2 {
    let mut row = MIB_IPNET_ROW2 { InterfaceIndex: interface, ..Default::default() };
    row.Address.Ipv4.sin_family = AF_INET;
    row.Address.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(addr.octets());
    row
}

/// The hardware address Windows has at hand. Sends nothing.
fn known(addr: Ipv4Addr, interface: u32) -> Option<String> {
    let mut row = entry(addr, interface);
    // SAFETY: `row` is a valid entry for an IPv4 address.
    if unsafe { GetIpNetEntry2(&mut row) } != 0 || ![NlnsReachable, NlnsStale, NlnsDelay, NlnsProbe].contains(&row.State) { return None }
    device(&row)
}

fn resolve(addr: Ipv4Addr, interface: u32) -> Option<String> {
    let mut row = entry(addr, interface);
    // SAFETY: `row` is a valid entry for an IPv4 address; no source address is given.
    if unsafe { ResolveIpNetEntry2(&mut row, ptr::null()) } != 0 { return None }
    device(&row)
}

fn device(row: &MIB_IPNET_ROW2) -> Option<String> {
    let mac = &row.PhysicalAddress[..(row.PhysicalAddressLength as usize).min(32)];
    // Network and broadcast addresses resolve to a group address, which is not a device.
    (mac.len() == 6 && mac[0] & 1 == 0 && mac.iter().any(|&b| b != 0)).then(|| mac_text(mac))
}

/// Puts together what was seen, this computer and the gateways, with vendors.
pub fn describe(target: &Target, seen: HashMap<Ipv4Addr, String>, nets: &[LocalNet]) -> Vec<Neighbor> {
    if target.is_this_pc() { return vec![] }
    let mut list: Vec<Neighbor> = seen.into_iter().map(|(addr, mac)| {
        let role = if nets.iter().any(|n| n.gateway == Some(addr)) { Role::Gateway } else { Role::Device };
        Neighbor { addr, vendor: vendor(&mac).unwrap_or_default().into(), mac, role, clues: vec![] }
    }).collect();
    list.retain(|d| nets.iter().all(|n| n.addr != d.addr));
    list.extend(nets.iter().filter(|n| target.contains(n.addr)).map(|n| Neighbor { addr: n.addr, mac: n.mac.clone(), vendor: vendor(&n.mac).unwrap_or_default().into(), role: Role::ThisPc, clues: vec![] }));
    list.sort_by_key(|n| n.addr);
    list
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test] fn reads_this_computers_networks_without_sending_anything() {
        for n in local_networks(false) {
            println!("{n:?}");
            assert!(!n.hardware.is_empty() && n.network.as_ref().is_none_or(|w| w.0.len() == 38 && !w.1.is_empty()));
            let t = n.target().expect("a connected network is a valid target");
            assert!(t.contains(n.addr) && !t.is_this_pc());
            assert!(n.gateway.is_none_or(|g| !g.is_unspecified()));
            for (addr, mac) in seen(&t, u32::MAX) { assert!(t.contains(addr) && mac.len() == 17) }
        }
        assert!(seen(&Target::this_pc(), u32::MAX).is_empty());
    }

    #[test] fn sweeps_only_connected_networks() {
        let net = LocalNet { name: "T".into(), addr: [192, 0, 2, 9].into(), prefix: 24, gateway: None, mac: String::new(), interface: 0, hardware: String::new(), wireless: false, network: None, router: None, site: 0 };
        let place = |site| sweepable(&Target::parse("192.0.2.0/24").unwrap().at(site), &[LocalNet { site: 2, ..net.clone() }]).is_some();
        assert!(place(2) && place(0) && !place(1), "the same addresses elsewhere are not this network");
        assert_eq!([hardware("Card 160MHz #2".into()), hardware("C# 7".into()), hardware("#2".into())], ["Card 160MHz", "C# 7", "#2"]);
        let ok = |t: &str| sweepable(&Target::parse(t).unwrap(), std::slice::from_ref(&net)).is_some();
        assert!(ok("192.0.2.0/24") && ok("192.0.2.4-9"));
        assert!(!ok("192.0.2.1 192.0.3.1") && !ok("127.0.0.1") && !ok("192.0.0.0/16"));
    }

    #[test] fn broadcast_is_not_a_device() {
        let mut net = LocalNet { name: "T".into(), addr: [192, 0, 2, 9].into(), prefix: 24, gateway: None, mac: String::new(), interface: 0, hardware: String::new(), wireless: false, network: None, router: None, site: 0 };
        let list = usable(&Target::parse("192.0.2.0/24").unwrap(), &net);
        assert_eq!((list.len(), list[0], list[253]), (254, [192, 0, 2, 1].into(), [192, 0, 2, 254].into()));
        net.prefix = 23;
        assert_eq!(usable(&Target::parse("192.0.2.254-255").unwrap(), &net).len(), 2);
    }

    #[test] fn describes_roles_and_vendors() {
        let ip = |n| Ipv4Addr::new(192, 0, 2, n);
        netsonde_core::use_vendors("3CD92B Hewlett Packard\n00005E Icann, Iana Department\n");
        let nets = [LocalNet { name: "Test".into(), addr: ip(9), prefix: 24, gateway: Some(ip(1)), mac: "3C:D9:2B:00:00:09".into(), interface: 0, hardware: String::new(), wireless: false, network: None, router: None, site: 0 }];
        let t = Target::parse("192.0.2.0/24").unwrap();
        let seen = HashMap::from([(ip(1), "00:00:5E:00:00:01".into()), (ip(7), "DA:00:00:00:00:07".into())]);
        let list = describe(&t, seen, &nets);
        assert_eq!(list.iter().map(|n| (n.addr, n.role, n.vendor.as_str())).collect::<Vec<_>>(),
            [(ip(1), Role::Gateway, "Icann, Iana Department"), (ip(7), Role::Device, ""), (ip(9), Role::ThisPc, "Hewlett Packard")]);
        assert!(describe(&Target::this_pc(), HashMap::new(), &nets).is_empty());
    }

    #[test] fn questions_are_spread_out() {
        let (turns, begun) = (Turns::new(), Instant::now());
        thread::scope(|s| for _ in 0..8 { s.spawn(|| for _ in 0..3 { turns.wait() }); });
        assert!(begun.elapsed() >= GAP * 23, "{:?}", begun.elapsed());
    }
}
