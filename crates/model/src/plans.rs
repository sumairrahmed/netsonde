//! Words and times for scans that start by themselves.
use crate::{Network, local};
use chrono::{Datelike, Days, Local, NaiveTime, TimeZone};
use netsonde_core::{Change, Every, Schedule};

fn slots(s: &Schedule) -> Vec<NaiveTime> {
    let time = |h: u16, m: u16| NaiveTime::from_hms_opt(h.min(23) as u32, m.min(59) as u32, 0).unwrap_or_default();
    match s.every { Every::Hours(n) => (0..24).step_by(n.max(1) as usize).map(|h| time(h, s.at % 60)).collect(), _ => vec![time(s.at / 60, s.at % 60)] }
}

/// When it starts next.
pub fn next(s: &Schedule, now: i64) -> Option<i64> {
    let today = local(now)?.date_naive();
    (0..9).filter_map(|d| today.checked_add_days(Days::new(d))).filter(|d| s.every.on(d.weekday().num_days_from_monday() as u8))
        // A time that is skipped when the clocks change has no such moment.
        .flat_map(|d| slots(s).into_iter().filter_map(move |t| Local.from_local_datetime(&d.and_time(t)).earliest())).map(|t| t.timestamp()).find(|&t| t > now)
}

/// Such as "every day at 02:00".
pub fn rhythm(every: Every, at: u16) -> String {
    let time = NaiveTime::from_hms_opt(at as u32 / 60 % 24, at as u32 % 60, 0).and_then(|t| Local.from_local_datetime(&chrono::NaiveDate::from_ymd_opt(2026, 1, 5)?.and_time(t)).earliest()).map(|t| crate::clock(&t)).unwrap_or_default();
    match every {
        Every::Hours(1) => "every hour".into(),
        Every::Hours(n) => format!("every {n} hours"),
        Every::Day => format!("every day at {time}"),
        Every::Workdays => format!("Monday to Friday at {time}"),
        Every::Week(d) => format!("every {} at {time}", Every::DAYS[d.min(6) as usize]),
    }
}

/// What a scan that ran by itself found: a line for the list, and more about it if there is something to tell.
pub fn outcome(net: &Network) -> (String, Option<String>) {
    let some = |n: usize, one: &str, many: &str| match n { 0 => None, 1 => Some(format!("1 {one}")), n => Some(format!("{n} {many}")) };
    if net.before.is_none() { return (format!("First scan, {}", some(net.rows.len(), "device", "devices").unwrap_or("no devices".into())), None) }
    let parts: Vec<String> = [some(net.new_devices, "new device", "new devices"), some(net.opened, "port opened", "ports opened"), some(net.closed, "port closed", "ports closed"), some(net.gone, "device gone", "devices gone")].into_iter().flatten().collect();
    if parts.is_empty() { return ("No change".into(), None) }
    let mut all: Vec<String> = vec![];
    for r in &net.rows { let name = r.host.table_name(); for ch in &r.changes { match ch { Change::NewDevice => all.push(format!("New: {name} ({})", r.host.addr)), Change::Opened(p) => all.push(format!("Port {p} opened on {name}")), Change::Closed(p) => all.push(format!("Port {p} closed on {name}")), Change::Gone => {} } } }
    all.extend(net.gone_hosts.iter().map(|h| format!("Gone: {}", h.table_name())));
    // New things first: they matter most.
    all.sort_by_key(|t| !t.starts_with("New"));
    let more = all.len().saturating_sub(3);
    all.truncate(3);
    let text = all.join("\n") + &if more > 0 { format!("\nand {more} more") } else { String::new() };
    (parts.join(", "), Some(text))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sample;
    use netsonde_core::{Expected, Profile, Rules, Target};

    #[test] fn knows_when_a_plan_is_due() {
        let at = |d, h, m| Local.with_ymd_and_hms(2026, 7, d, h, m, 0).unwrap().timestamp(); // 1 July 2026 is a Wednesday
        let plan = |every, at| Schedule { uid: String::new(), target: Target::this_pc(), name: String::new(), options: Profile::Quick.options(), every, at, paused: false, last: None, result: String::new() };
        let due = |every, time, now| next(&plan(every, time), now).unwrap();
        assert_eq!(due(Every::Day, 120, at(1, 1, 59)), at(1, 2, 0));
        assert_eq!(due(Every::Day, 120, at(1, 2, 0)), at(2, 2, 0));
        assert_eq!(due(Every::Workdays, 120, at(3, 9, 0)), at(6, 2, 0));
        assert_eq!(due(Every::Week(2), 120, at(1, 9, 0)), at(8, 2, 0));
        assert_eq!((due(Every::Hours(6), 15, at(1, 6, 15)), due(Every::Hours(1), 15, at(1, 23, 30))), (at(1, 12, 15), at(2, 0, 15)));
        assert!(rhythm(Every::Week(0), 450).starts_with("every Monday at ") && rhythm(Every::Hours(1), 0) == "every hour");
    }

    #[test] fn tells_what_is_worth_a_notification() {
        let scans = sample::scans(22);
        let net = |n: usize| outcome(&Network::from_scans(&scans[..n], &Expected::default(), &Rules::default()));
        assert!(net(1).0.starts_with("First scan, ") && net(1).1.is_none());
        let (line, more) = net(2);
        assert!(line.contains("1 new device") && line.contains("ports opened"), "{line}");
        let more = more.unwrap();
        assert!(more.starts_with("New: ") && more.lines().count() == 4 && more.ends_with(" more"), "{more}");
        let same = [scans[1].clone(), scans[1].clone()];
        assert_eq!(outcome(&Network::from_scans(&same, &Expected::default(), &Rules::default())), ("No change".into(), None));
    }
}
