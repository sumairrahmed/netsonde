//! Reads tables from managed switches over SNMP version 2c. It only ever asks and never changes anything. The password
//! (community) is the one the person typed; none is guessed. It goes over the network unencrypted, as this version does.
use netsonde_core::{Jack, Switch};
use std::{collections::{BTreeMap, HashMap}, net::{Ipv4Addr, SocketAddr, UdpSocket}, sync::atomic::{AtomicBool, Ordering}, thread, time::Duration};

type Oid = Vec<u32>;
#[derive(Clone, Debug, PartialEq, Eq)]
enum Value { Int(i64), Bytes(Vec<u8>), Other, End }

/// Rows read from one table. The largest switches know some ten thousand devices.
const MOST_ROWS: usize = 60_000;
const AT_ONCE: u8 = 30;
const WAIT: [u64; 3] = [1200, 2000, 3000];

fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let n = body.len();
    let mut out = vec![tag];
    match n { 0..=127 => out.push(n as u8), 128..=255 => out.extend([0x81, n as u8]), _ => out.extend([0x82, (n >> 8) as u8, n as u8]) }
    out.extend(body);
    out
}
fn int(n: i32) -> Vec<u8> {
    let mut b = n.to_be_bytes().to_vec();
    while b.len() > 1 && (b[0] == 0 && b[1] < 128 || b[0] == 255 && b[1] >= 128) { b.remove(0); }
    tlv(2, &b)
}
fn oid(o: &[u32]) -> Vec<u8> {
    let mut b = vec![];
    for n in [&[o[0] * 40 + o[1]], &o[2..]].concat() {
        let mut part = vec![(n & 127) as u8];
        let mut n = n >> 7;
        while n > 0 { part.push((n & 127) as u8 | 128); n >>= 7 }
        part.reverse();
        b.extend(part);
    }
    tlv(6, &b)
}
/// Asks for the rows after this one, many at a time.
fn question(password: &str, id: i32, after: &[u32]) -> Vec<u8> {
    let row = tlv(0x30, &[oid(after), vec![5, 0]].concat());
    let ask = tlv(0xa5, &[int(id), int(0), int(AT_ONCE as i32), tlv(0x30, &row)].concat());
    tlv(0x30, &[int(1), tlv(4, password.as_bytes()), ask].concat())
}

/// The next element: its tag, what is in it, and what follows. None for anything that does not add up.
fn part(b: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = b.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (len, rest) = if first < 128 { (first as usize, rest) } else {
        let k = (first & 127) as usize;
        if k == 0 || k > 3 || rest.len() < k { return None }
        (rest[..k].iter().fold(0, |n, &x| n << 8 | x as usize), &rest[k..])
    };
    (rest.len() >= len).then(|| (tag, &rest[..len], &rest[len..]))
}
fn number(b: &[u8]) -> Option<i64> { if b.is_empty() || b.len() > 8 { return None } Some(b.iter().fold(if b[0] >= 128 { -1i64 } else { 0 }, |n, &x| n << 8 | x as i64)) }
fn read_oid(b: &[u8]) -> Option<Oid> {
    let mut all: Oid = vec![];
    let mut n: u32 = 0;
    for &x in b { n = n.checked_mul(128)? | (x & 127) as u32; if x < 128 { all.push(n); n = 0 } }
    let first = *all.first()?;
    let a = (first / 40).min(2);
    Some([&[a, first - a * 40], &all[1..]].concat())
}
/// The rows of an answer to question `id`.
fn answer(b: &[u8], id: i32) -> Option<Vec<(Oid, Value)>> {
    let (0x30, all, _) = part(b)? else { return None };
    let (2, _, rest) = part(all)? else { return None };
    let (4, _, rest) = part(rest)? else { return None };
    let (0xa2, pdu, _) = part(rest)? else { return None };
    let (2, got, rest) = part(pdu)? else { return None };
    if number(got)? != id as i64 { return None }
    let (2, error, rest) = part(rest)? else { return None };
    let (2, _, rest) = part(rest)? else { return None };
    if number(error)? != 0 { return Some(vec![]) }
    let (0x30, mut rows, _) = part(rest)? else { return None };
    let mut out = vec![];
    while !rows.is_empty() {
        let (0x30, row, next) = part(rows)? else { return None };
        let (6, name, value) = part(row)? else { return None };
        let (tag, v, _) = part(value)?;
        out.push((read_oid(name)?, match tag { 2 | 0x41..=0x43 | 0x46 => Value::Int(number(v)?), 4 | 0x40 => Value::Bytes(v.to_vec()), 0x80..=0x82 => Value::End, _ => Value::Other }));
        rows = next;
    }
    Some(out)
}

struct Agent<'a> { socket: UdpSocket, password: &'a str, id: i32, stop: &'a AtomicBool }

impl<'a> Agent<'a> {
    fn new(at: SocketAddr, password: &'a str, stop: &'a AtomicBool) -> Result<Self, String> {
        let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).and_then(|s| { s.connect(at)?; Ok(s) }).map_err(|e| e.to_string())?;
        // Not the same for every run, so that a late answer to an earlier one is not taken for a new one.
        let id = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(1, |d| d.subsec_nanos() as i32 & 0x3fff_ffff);
        Ok(Self { socket, password, id, stop })
    }

    /// None if it does not answer.
    fn ask(&mut self, after: &[u32]) -> Option<Vec<(Oid, Value)>> {
        let mut buf = vec![0; 65_535];
        self.id += 1;
        let q = question(self.password, self.id, after);
        for wait in WAIT {
            if self.stop.load(Ordering::Relaxed) { return None }
            let _ = (self.socket.set_read_timeout(Some(Duration::from_millis(wait))), self.socket.send(&q));
            // A device that refuses is reported as an error, and then there is no use in waiting.
            loop { match self.socket.recv(&mut buf) { Ok(n) => if let Some(a) = answer(&buf[..n], self.id) { return Some(a) }, Err(_) => break } }
        }
        None
    }

    /// Everything below `base`, with the rest of each name.
    fn walk(&mut self, base: &[u32]) -> Option<Vec<(Oid, Value)>> {
        let (mut out, mut at) = (vec![], base.to_vec());
        loop {
            let rows = self.ask(&at)?;
            let before = out.len();
            for (name, value) in rows {
                // Names have to go up, or a faulty switch would keep this going for ever.
                if !name.starts_with(base) || name <= at || value == Value::End { return Some(out) }
                out.push((name[base.len()..].to_vec(), value));
                at = name;
            }
            if out.len() == before || out.len() > MOST_ROWS { return Some(out) }
        }
    }
    fn texts(&mut self, base: &[u32]) -> Option<BTreeMap<Oid, String>> { Some(self.walk(base)?.into_iter().filter_map(|(k, v)| if let Value::Bytes(b) = v { Some((k, text(&b))) } else { None }).collect()) }
}

fn text(b: &[u8]) -> String { String::from_utf8_lossy(b).chars().map(|c| if c.is_control() { ' ' } else { c }).collect::<String>().split_whitespace().collect::<Vec<_>>().join(" ") }
fn mac(b: &[u8]) -> Option<String> { (b.len() == 6 && b[0] & 1 == 0 && b.iter().any(|&x| x != 0)).then(|| b.iter().map(|x| format!("{x:02X}")).collect::<Vec<_>>().join(":")) }
fn mac_in(name: &[u32]) -> Option<String> { let b: Vec<u8> = name.iter().map(|&n| u8::try_from(n).ok()).collect::<Option<_>>()?; mac(&b) }
/// Hardware addresses arrive as six bytes, names as text.
fn neighbor_text(b: &[u8]) -> String { if b.iter().all(|x| (32..127).contains(x)) { text(b) } else { mac(b).unwrap_or_else(|| text(b)) } }

const SYSTEM: [u32; 7] = [1, 3, 6, 1, 2, 1, 1];
const IF_NAME: [u32; 11] = [1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 1];
const IF_DESCR: [u32; 10] = [1, 3, 6, 1, 2, 1, 2, 2, 1, 2];
const IF_MAC: [u32; 10] = [1, 3, 6, 1, 2, 1, 2, 2, 1, 6];
const BRIDGE_MAC: [u32; 9] = [1, 3, 6, 1, 2, 1, 17, 1, 1];
const BRIDGE_IF: [u32; 11] = [1, 3, 6, 1, 2, 1, 17, 1, 4, 1, 2];
const SEEN: [u32; 11] = [1, 3, 6, 1, 2, 1, 17, 4, 3, 1, 2];
const SEEN_VLAN: [u32; 13] = [1, 3, 6, 1, 2, 1, 17, 7, 1, 2, 2, 1, 2];
const LLDP_LOCAL: [u32; 11] = [1, 0, 8802, 1, 1, 2, 1, 3, 7, 1, 3];
const LLDP_LOCAL_TEXT: [u32; 11] = [1, 0, 8802, 1, 1, 2, 1, 3, 7, 1, 4];
const LLDP: [u32; 10] = [1, 0, 8802, 1, 1, 2, 1, 4, 1, 1];

fn read_switch(addr: Ipv4Addr, port: u16, password: &str, stop: &AtomicBool) -> Result<Switch, String> {
    let mut a = Agent::new((addr, port).into(), password, stop)?;
    let silent = || "It does not answer over SNMP. Check the password, that SNMP version 2c is on, and that this PC may ask".to_string();
    let system = a.walk(&SYSTEM).filter(|s| !s.is_empty()).ok_or_else(silent)?;
    let of = |n: u32| system.iter().find(|(k, _)| k.first() == Some(&n)).and_then(|(_, v)| if let Value::Bytes(b) = v { Some(text(b)) } else { None }).unwrap_or_default();
    let (name, about) = (of(5), of(1));
    let lost = || "It stopped answering in the middle".to_string();
    // Where each hardware address was seen last, once for each virtual network or once for all.
    let mut seen: BTreeMap<u32, Vec<String>> = BTreeMap::new();
    for (base, skip) in [(&SEEN_VLAN[..], 1), (&SEEN[..], 0)] {
        for (k, v) in a.walk(base).ok_or_else(lost)? {
            // Port 0 means that it does not know, and its own addresses are there too.
            if let (Value::Int(p), Some(m)) = (v, k.get(skip..).and_then(mac_in)) && p > 0 { let list = seen.entry(p as u32).or_default(); if !list.contains(&m) { list.push(m) } }
        }
    }
    if seen.is_empty() { return Err("It answers, but has no list of what is plugged into it. Some need another password for each virtual network".into()) }
    let bridge: HashMap<u32, u32> = a.walk(&BRIDGE_IF).ok_or_else(lost)?.into_iter().filter_map(|(k, v)| if let Value::Int(i) = v { Some((*k.first()?, i as u32)) } else { None }).collect();
    let (short, long) = (a.texts(&IF_NAME).ok_or_else(lost)?, a.texts(&IF_DESCR).ok_or_else(lost)?);
    let mut own: Vec<String> = a.walk(&IF_MAC).ok_or_else(lost)?.into_iter().chain(a.walk(&BRIDGE_MAC).unwrap_or_default()).filter_map(|(_, v)| if let Value::Bytes(b) = v { mac(&b) } else { None }).collect();
    own.sort(); own.dedup();
    let named = |p: u32| { let i = bridge.get(&p).copied().unwrap_or(p); short.get(&vec![i]).filter(|n| !n.is_empty()).or_else(|| long.get(&vec![i]).filter(|n| !n.is_empty())).cloned().unwrap_or_else(|| p.to_string()) };
    let mut jacks: BTreeMap<u32, Jack> = seen.into_iter().map(|(p, macs)| (p, Jack { name: named(p), macs: macs.into_iter().filter(|m| own.binary_search(m).is_err()).collect(), ..Default::default() })).collect();
    // What is at the other end, as it says itself. Not every switch asks for that, so it is fine if there is nothing.
    let (ids, texts) = (a.texts(&LLDP_LOCAL).unwrap_or_default(), a.texts(&LLDP_LOCAL_TEXT).unwrap_or_default());
    let mut others: BTreeMap<Oid, [Vec<u8>; 3]> = BTreeMap::new();
    for (k, v) in a.walk(&LLDP).unwrap_or_default() {
        let (Some(&column), Value::Bytes(b)) = (k.first(), v) else { continue };
        let place = match column { 9 => 0, 5 => 1, 7 => 2, _ => continue };
        others.entry(k[1..].to_vec()).or_default()[place] = b;
    }
    for (k, [who, chassis, port]) in others {
        let Some(&local) = k.get(1) else { continue };
        let says = |t: &BTreeMap<Oid, String>| t.get(&vec![local]).cloned().unwrap_or_default();
        let (id, long_id) = (says(&ids), says(&texts));
        let matching = (1..=4096).chain(jacks.keys().copied().collect::<Vec<_>>()).find(|&p| { let i = bridge.get(&p).copied().unwrap_or(0); i > 0 && [&short, &long].iter().any(|t| t.get(&vec![i]).is_some_and(|n| !n.is_empty() && (*n == id || *n == long_id))) }).unwrap_or(local);
        let j = jacks.entry(matching).or_insert_with(|| Jack { name: named(matching), ..Default::default() });
        (j.neighbor, j.neighbor_mac, j.neighbor_port) = (text(&who), mac(&chassis).unwrap_or_default(), neighbor_text(&port));
    }
    jacks.retain(|_, j| !j.macs.is_empty() || !j.neighbor.is_empty() || !j.neighbor_mac.is_empty());
    Ok(Switch { addr, name: if name.is_empty() { addr.to_string() } else { name }, about, own, jacks: jacks.into_values().collect() })
}

/// Reads several switches at the same time.
pub fn read_switches(list: &[Ipv4Addr], password: &str, stop: &AtomicBool) -> Vec<(Ipv4Addr, Result<Switch, String>)> { read_on(list, 161, password, stop) }
fn read_on(list: &[Ipv4Addr], port: u16, password: &str, stop: &AtomicBool) -> Vec<(Ipv4Addr, Result<Switch, String>)> {
    let mut out = vec![];
    for some in list.chunks(16) { out.extend(thread::scope(|s| some.iter().map(|&a| (a, s.spawn(move || read_switch(a, port, password, stop)))).collect::<Vec<_>>().into_iter().map(|(a, t)| (a, t.join().unwrap_or_else(|_| Err("It could not be read".into())))).collect::<Vec<_>>())) }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test] fn speaks_the_language() {
        // Checked by hand: version 2c, "public", get-bulk 1, 0 and 30, everything after 1.3.6.1.2.1.1.
        let q = question("public", 1, &SYSTEM[..7]);
        assert_eq!(q[..14], [0x30, 36, 2, 1, 1, 4, 6, b'p', b'u', b'b', b'l', b'i', b'c', 0xa5]);
        assert_eq!(q[14..26], [23, 2, 1, 1, 2, 1, 0, 2, 1, 30, 0x30, 12]);
        assert!(q.ends_with(&[0x30, 0x0a, 6, 6, 0x2b, 6, 1, 2, 1, 1, 5, 0]), "{q:02x?}");
        assert_eq!((int(127), int(128), int(-1), int(0)), (vec![2, 1, 127], vec![2, 2, 0, 128], vec![2, 1, 255], vec![2, 1, 0]));
        assert_eq!(oid(&LLDP[..4]), [6, 4, 0x28, 0xc4, 0x62, 1]);
        for o in [&LLDP[..], &SEEN_VLAN[..], &[2, 100, 4_294_967_295]] { assert_eq!(read_oid(part(&oid(o)).unwrap().1).as_deref(), Some(o)) }
    }

    #[test] fn nonsense_is_not_an_answer() {
        let good = tlv(0x30, &[int(1), tlv(4, b"x"), tlv(0xa2, &[int(7), int(0), int(0), tlv(0x30, &tlv(0x30, &[oid(&SYSTEM), tlv(4, b"name")].concat()))].concat())].concat());
        assert_eq!(answer(&good, 7), Some(vec![(SYSTEM.to_vec(), Value::Bytes(b"name".to_vec()))]));
        assert_eq!(answer(&good, 8), None, "to another question");
        for cut in 0..good.len() { assert_eq!(answer(&good[..cut], 7), None) }
        // Whatever arrives, it must not crash.
        for i in 0..good.len() { for x in [0, 1, 0x30, 0x7f, 0x80, 0x84, 0xff] { let mut b = good.clone(); b[i] = x; let _ = answer(&b, 7); } }
    }

    /// A switch on this PC, with these rows. It answers only to its password.
    fn pretend(rows: Vec<(Oid, Vec<u8>)>, password: &'static str) -> u16 {
        let s = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let at = s.local_addr().unwrap().port();
        s.set_read_timeout(Some(Duration::from_secs(8))).unwrap();
        thread::spawn(move || {
            let rows: BTreeMap<Oid, Vec<u8>> = rows.into_iter().collect();
            let mut buf = [0; 2000];
            while let Ok((n, from)) = s.recv_from(&mut buf) {
                let (_, all, _) = part(&buf[..n]).unwrap();
                let (_, _, rest) = part(all).unwrap();
                let (_, said, rest) = part(rest).unwrap();
                if said != password.as_bytes() { continue }
                let (_, pdu, _) = part(rest).unwrap();
                let (_, id, rest) = part(pdu).unwrap();
                let (_, _, rest) = part(rest).unwrap();
                let (_, _, rest) = part(rest).unwrap();
                let (_, list, _) = part(rest).unwrap();
                let after = read_oid(part(part(list).unwrap().1).unwrap().1).unwrap();
                let mut some: Vec<u8> = rows.range((std::ops::Bound::Excluded(after.clone()), std::ops::Bound::Unbounded)).take(7).flat_map(|(k, v)| tlv(0x30, &[oid(k), v.clone()].concat())).collect();
                if some.is_empty() { some = tlv(0x30, &[oid(&after), vec![0x82, 0]].concat()) }
                let _ = s.send_to(&tlv(0x30, &[int(1), tlv(4, said), tlv(0xa2, &[tlv(2, id), int(0), int(0), tlv(0x30, &some)].concat())].concat()), from);
            }
        });
        at
    }

    #[test] fn reads_what_is_plugged_in() {
        let at = |base: &[u32], rest: &[u32]| [base, rest].concat();
        let words = |t: &str| tlv(4, t.as_bytes());
        let mut rows = vec![(at(&SYSTEM, &[1, 0]), words("Pretend switch\r\nVersion 1")), (at(&SYSTEM, &[5, 0]), words("floor-2")), (at(&BRIDGE_MAC, &[0]), tlv(4, &[2, 0, 0, 0, 0, 0x20]))];
        for p in 1..=30u32 {
            // Interfaces are numbered in another way than the ports of the bridge.
            rows.extend([(at(&IF_NAME, &[100 + p]), words(&format!("Gi0/{p}"))), (at(&IF_DESCR, &[100 + p]), words(&format!("GigabitEthernet0/{p}"))), (at(&BRIDGE_IF, &[p]), int(100 + p as i32)), (at(&SEEN_VLAN, &[1, 2, 0, 0, 0, 1, p]), int(p as i32))]);
        }
        rows.extend([(at(&SEEN_VLAN, &[7, 2, 0, 0, 0, 9, 9]), int(5)), (at(&SEEN_VLAN, &[7, 2, 0, 0, 0, 0, 0x20]), int(5)), (at(&SEEN, &[2, 0, 0, 0, 1, 5]), int(5)), (at(&SEEN, &[1, 0, 0x5e, 0, 0, 1]), int(6)),
            (at(&LLDP_LOCAL, &[31]), words("Gi0/24")), (at(&LLDP, &[9, 0, 31, 1]), words("core")), (at(&LLDP, &[5, 0, 31, 1]), tlv(4, &[2, 0, 0, 0, 0, 1])), (at(&LLDP, &[7, 0, 31, 1]), words("48"))]);
        let port = pretend(rows, "secret");
        let stop = AtomicBool::new(false);
        let all = read_on(&[Ipv4Addr::LOCALHOST], port, "secret", &stop);
        let s = all[0].1.as_ref().unwrap();
        assert_eq!((s.name.as_str(), s.about.as_str(), s.jacks.len(), &s.own), ("floor-2", "Pretend switch Version 1", 30, &vec!["02:00:00:00:00:20".to_string()]));
        assert_eq!((s.jacks[4].name.as_str(), &s.jacks[4].macs), ("Gi0/5", &vec!["02:00:00:00:01:05".to_string(), "02:00:00:00:09:09".into()]), "once each, and not its own");
        let up = &s.jacks[23];
        assert_eq!((up.neighbor.as_str(), up.neighbor_mac.as_str(), up.neighbor_port.as_str()), ("core", "02:00:00:00:00:01", "48"));
        assert!(read_on(&[Ipv4Addr::LOCALHOST], port, "wrong", &stop)[0].1.as_ref().unwrap_err().contains("password"));
    }
}
