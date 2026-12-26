//! Scans that start by themselves are tasks of Windows' own Task Scheduler, so nothing of Netsonde has to stay open. They
//! run as the person who made them, without administrator rights and only while they are signed in.
use netsonde_core::Every;
use std::path::Path;
use windows::{Win32::System::{Com::{CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx, CoUninitialize}, TaskScheduler::{ITaskFolder, ITaskService, TASK_CREATE_OR_UPDATE, TASK_LOGON_INTERACTIVE_TOKEN, TaskScheduler}, Variant::VARIANT}, core::BSTR};

const NAME: &str = "Netsonde scan ";

fn safe(t: &str) -> String { t.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;") }

fn describe(program: &Path, args: &str, every: Every, at: u16) -> String {
    let (hour, minute) = (at / 60, at % 60);
    let days = |all: &[u8]| all.iter().map(|&d| format!("<{}/>", Every::DAYS[d as usize])).collect::<String>();
    let weekly = |all: &[u8]| format!("<ScheduleByWeek><WeeksInterval>1</WeeksInterval><DaysOfWeek>{}</DaysOfWeek></ScheduleByWeek>", days(all));
    let daily = "<ScheduleByDay><DaysInterval>1</DaysInterval></ScheduleByDay>".to_string();
    let (hour, again, which) = match every {
        Every::Hours(n) => (0, format!("<Repetition><Interval>PT{n}H</Interval><Duration>P1D</Duration></Repetition>"), daily),
        Every::Day => (hour, String::new(), daily),
        Every::Workdays => (hour, String::new(), weekly(&[0, 1, 2, 3, 4])),
        Every::Week(d) => (hour, String::new(), weekly(&[d.min(6)])),
    };
    let home = program.parent().unwrap_or(program);
    format!("<?xml version=\"1.0\" encoding=\"UTF-16\"?><Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\
<RegistrationInfo><Author>Netsonde</Author><Description>Starts a scan that was planned in Netsonde. Change or delete it there, under Scans.</Description></RegistrationInfo>\
<Triggers><CalendarTrigger>{again}<StartBoundary>2026-01-01T{hour:02}:{minute:02}:00</StartBoundary><Enabled>true</Enabled>{which}</CalendarTrigger></Triggers>\
<Principals><Principal id=\"Author\"><LogonType>InteractiveToken</LogonType><RunLevel>LeastPrivilege</RunLevel></Principal></Principals>\
<Settings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries><StopIfGoingOnBatteries>false</StopIfGoingOnBatteries><StartWhenAvailable>true</StartWhenAvailable><ExecutionTimeLimit>PT12H</ExecutionTimeLimit><Enabled>true</Enabled></Settings>\
<Actions Context=\"Author\"><Exec><Command>{}</Command><Arguments>{}</Arguments><WorkingDirectory>{}</WorkingDirectory></Exec></Actions></Task>",
        safe(&program.to_string_lossy()), safe(args), safe(&home.to_string_lossy()))
}

fn with<T>(f: impl FnOnce(&ITaskFolder) -> windows::core::Result<T>) -> Result<T, String> {
    let none = VARIANT::default;
    // SAFETY: COM is set up on this thread, and taken down only if it was set up here, after everything made with it is gone.
    unsafe {
        let com = CoInitializeEx(None, COINIT_MULTITHREADED).is_ok();
        let result = (|| {
            let s: ITaskService = CoCreateInstance(&TaskScheduler, None, CLSCTX_INPROC_SERVER)?;
            s.Connect(&none(), &none(), &none(), &none())?;
            f(&s.GetFolder(&BSTR::from("\\"))?)
        })();
        if com { CoUninitialize() }
        result.map_err(|e| format!("Windows' Task Scheduler said: {}", e.message().trim()))
    }
}

/// Makes the task, or changes the one that is there.
pub fn plan(uid: &str, program: &Path, args: &str, every: Every, at: u16) -> Result<(), String> {
    let xml = describe(program, args, every, at);
    let none = VARIANT::default;
    // SAFETY: as in `with`.
    with(|f| unsafe { f.RegisterTask(&BSTR::from(format!("{NAME}{uid}")), &BSTR::from(xml), TASK_CREATE_OR_UPDATE.0, &none(), &none(), TASK_LOGON_INTERACTIVE_TOKEN, &none()).map(|_| ()) })
}

pub fn planned(uid: &str) -> bool { with(|f| unsafe { f.GetTask(&BSTR::from(format!("{NAME}{uid}"))).map(|_| ()) }).is_ok() }

/// Not being there is as good as being deleted.
pub fn cancel(uid: &str) -> Result<(), String> { if !planned(uid) { return Ok(()) } with(|f| unsafe { f.DeleteTask(&BSTR::from(format!("{NAME}{uid}")), 0) }) }

/// Deletes the tasks that start this program, when it is uninstalled. Other copies keep theirs.
pub fn cancel_all(program: &Path) {
    let mine = format!("<Command>{}</Command>", safe(&program.to_string_lossy())).to_lowercase();
    // SAFETY: as in `with`. The list counts from 1.
    let _ = with(|f| unsafe {
        let all = f.GetTasks(0)?;
        let mut names = vec![];
        for i in 1..=all.Count()? { let t = all.get_Item(&VARIANT::from(i))?; let name = t.Name()?.to_string(); if name.starts_with(NAME) && t.Xml()?.to_string().to_lowercase().contains(&mine) { names.push(name) } }
        for n in names { let _ = f.DeleteTask(&BSTR::from(n), 0); }
        Ok(())
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Makes a task in Windows for a moment. It is for Sundays at a time that has just passed and starts a program that is not there.
    #[test] fn windows_takes_every_kind_of_plan() {
        let uid = format!("test{:012x}", std::process::id());
        let dir = std::env::temp_dir().join(format!("Netsonde & <test> {}", std::process::id()));
        let (program, other) = (dir.join("netsonde.exe"), dir.join("other.exe"));
        for (every, at) in [(Every::Hours(1), 5), (Every::Hours(12), 0), (Every::Day, 1439), (Every::Workdays, 450), (Every::Week(6), 0)] { plan(&uid, &program, "--scheduled=x \"--data=C:\\a & b\"", every, at).unwrap_or_else(|e| panic!("{every:?}: {e}")) }
        assert!(planned(&uid));
        cancel_all(&other);
        assert!(planned(&uid), "that of another copy");
        cancel_all(&program);
        assert!(!planned(&uid));
        assert_eq!(cancel(&uid), Ok(()));
    }
}
