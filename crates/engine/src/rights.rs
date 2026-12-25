//! Runs nmap with administrator rights while the window stays without them. Windows asks the person, and then a second,
//! invisible copy of this program starts nmap. The two talk through a pipe that ends with the scan.
//!
//! The copy with the rights trusts nothing it is told: it takes a `Request`, not a command, runs only an nmap that lies
//! in Program Files, where programs without rights cannot change it, and keeps nmap from loading scripts from elsewhere.
use crate::{each_line, recorded};
use netsonde_core::Request;
use std::{
    fs, hash::{BuildHasher, Hasher, RandomState}, io::{Read, Write}, os::windows::{fs::OpenOptionsExt, io::{AsRawHandle, FromRawHandle, OwnedHandle}, process::CommandExt},
    path::{Path, PathBuf}, process::{Command, Stdio}, ptr, sync::{Mutex, atomic::{AtomicBool, Ordering}}, thread, time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{ERROR_CANCELLED, ERROR_PIPE_CONNECTED, GetLastError, HANDLE, INVALID_HANDLE_VALUE, WAIT_TIMEOUT},
    Security::{GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation},
    Storage::FileSystem::{FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX, SECURITY_IDENTIFICATION, WriteFile, ReadFile},
    System::{Com::{COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE, CoInitializeEx, CoTaskMemFree, CoUninitialize}, Pipes::{ConnectNamedPipe, CreateNamedPipeW, GetNamedPipeClientProcessId, PIPE_NOWAIT, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT, PeekNamedPipe, SetNamedPipeHandleState}, SystemInformation::GetSystemWindowsDirectoryW, Threading::{GetCurrentProcess, GetProcessId, OpenProcessToken, WaitForSingleObject}},
    UI::{Shell::{FOLDERID_ProgramFiles, FOLDERID_ProgramFilesX86, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, SHGetKnownFolderPath, ShellExecuteExW}, WindowsAndMessaging::{GetForegroundWindow, SW_HIDE}},
};

/// The first word on the command line of the copy with the rights. The second is the name of the pipe.
pub const FLAG: &str = "--with-rights";
const PIPE: &str = r"\\.\pipe\netsonde-";
const REQUEST_MOST: usize = 1 << 20;
const PART_MOST: usize = 256 << 20;

/// What comes back: a line of nmap's output, one of its errors, its command, or the results.
pub enum Told { Line(String), Error(String), Command(String) }

fn wide(t: &str) -> Vec<u16> { t.encode_utf16().chain([0]).collect() }
/// Hard to guess: the keys of each hasher are random.
fn unique() -> String { (0..2).map(|_| { let mut h = RandomState::new().build_hasher(); h.write_u32(std::process::id()); format!("{:016x}", h.finish()) }).collect() }

/// Whether this process has administrator rights itself.
pub fn have() -> bool {
    let (mut token, mut e, mut n): (HANDLE, _, _) = (ptr::null_mut(), TOKEN_ELEVATION { TokenIsElevated: 0 }, 0);
    // SAFETY: the token is closed by its owner, and `e` has the size given.
    unsafe {
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 { return false }
        let token = OwnedHandle::from_raw_handle(token);
        GetTokenInformation(token.as_raw_handle(), TokenElevation, (&raw mut e).cast(), size_of::<TOKEN_ELEVATION>() as u32, &mut n) != 0 && e.TokenIsElevated != 0
    }
}

/// The nmap that may get the rights. Windows is asked for the folder, because the environment can be changed by anyone.
pub fn trusted_nmap() -> Option<PathBuf> {
    [FOLDERID_ProgramFilesX86, FOLDERID_ProgramFiles].iter().find_map(|id| {
        let mut p = ptr::null_mut();
        // SAFETY: on success `p` is a zero-terminated text that is freed once.
        let dir = unsafe {
            let ok = SHGetKnownFolderPath(id, 0, ptr::null_mut(), &mut p) == 0;
            let dir = if ok { let len = (0..).take_while(|&i| *p.add(i) != 0).count(); Some(String::from_utf16_lossy(std::slice::from_raw_parts(p, len))) } else { None };
            CoTaskMemFree(p.cast());
            dir
        }?;
        Some(PathBuf::from(dir).join("Nmap").join("nmap.exe")).filter(|p| p.is_file())
    })
}

/// Whether this is that one.
pub fn trusts(nmap: &Path) -> bool { trusted_nmap().is_some_and(|t| matches!((fs::canonicalize(t), fs::canonicalize(nmap)), (Ok(a), Ok(b)) if a == b)) }

/// The person said no.
pub const REFUSED: u32 = ERROR_CANCELLED;

/// Starts this program again with these words, without a window but with administrator rights, if the person agrees.
/// Otherwise gives the number of the error.
pub fn start_with(args: &str) -> Result<OwnedHandle, u32> {
    let me = std::env::current_exe().map_err(|e| e.raw_os_error().unwrap_or(0) as u32)?;
    let (verb, file, args) = (wide("runas"), wide(&me.to_string_lossy()), wide(args));
    let mut info = SHELLEXECUTEINFOW { cbSize: size_of::<SHELLEXECUTEINFOW>() as u32, fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC, lpVerb: verb.as_ptr(), lpFile: file.as_ptr(), lpParameters: args.as_ptr(), nShow: SW_HIDE, ..Default::default() };
    // SAFETY: all texts outlive the call, and COM is taken down only if it was set up here.
    unsafe {
        // Without a window of its own, the question could stay hidden in the task bar.
        info.hwnd = GetForegroundWindow();
        let com = CoInitializeEx(ptr::null(), (COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) as u32) >= 0;
        let ok = ShellExecuteExW(&mut info) != 0;
        let why = GetLastError();
        if com { CoUninitialize() }
        if ok && !info.hProcess.is_null() { Ok(OwnedHandle::from_raw_handle(info.hProcess)) } else { Err(why) }
    }
}

/// Permission that was given, for one scan.
pub struct Rights { pipe: OwnedHandle, _helper: OwnedHandle }

impl Rights {
    /// Lets Windows ask. Waits for the answer.
    pub fn ask() -> Result<Self, String> {
        Self::with(|name| start_with(&format!("{FLAG} {name}")).map_err(|why| if why == REFUSED { "administrator rights were not given, so nothing was scanned".into() } else { format!("Windows could not ask for administrator rights (error {why})") }))
    }

    /// `launch` starts the other side and gives a handle of its process.
    fn with(launch: impl FnOnce(&str) -> Result<OwnedHandle, String>) -> Result<Self, String> {
        let name = format!("{PIPE}{}", unique());
        // SAFETY: the name outlives the call. Only one may exist, so nobody else can have made it first.
        let pipe = unsafe { CreateNamedPipeW(wide(&name).as_ptr(), PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_REJECT_REMOTE_CLIENTS | PIPE_NOWAIT, 1, 1 << 16, 1 << 20, 0, ptr::null()) };
        if pipe == INVALID_HANDLE_VALUE { return Err("The connection to Nmap could not be made".into()) }
        let pipe = unsafe { OwnedHandle::from_raw_handle(pipe) };
        let helper = launch(&name)?;
        let begun = Instant::now();
        // SAFETY: both handles are open, and what is written to is on this stack.
        unsafe {
            loop {
                if ConnectNamedPipe(pipe.as_raw_handle(), ptr::null_mut()) != 0 || GetLastError() == ERROR_PIPE_CONNECTED {
                    let mut pid = 0;
                    // Someone else who found the name is not who was asked for.
                    if GetNamedPipeClientProcessId(pipe.as_raw_handle(), &mut pid) != 0 && pid == GetProcessId(helper.as_raw_handle()) { break }
                    if pid != 0 { return Err("Another program got in between, so nothing was scanned".into()) }
                }
                if WaitForSingleObject(helper.as_raw_handle(), 20) != WAIT_TIMEOUT || begun.elapsed() > Duration::from_secs(20) { return Err("The part of Netsonde that runs Nmap with administrator rights did not start".into()) }
            }
            SetNamedPipeHandleState(pipe.as_raw_handle(), &(PIPE_READMODE_BYTE | PIPE_WAIT), ptr::null(), ptr::null());
        }
        Ok(Self { pipe, _helper: helper })
    }

    /// Has the scan done, and gives nmap's results. Leaving early closes the pipe, which stops nmap over there.
    pub fn run(self, request: &Request, stop: &AtomicBool, tell: &mut dyn FnMut(Told)) -> Result<Vec<u8>, String> {
        let text = request.encode();
        let message = [&(text.len() as u32).to_le_bytes(), text.as_bytes()].concat();
        let (h, mut n) = (self.pipe.as_raw_handle(), 0);
        // SAFETY: the buffers have the sizes given and outlive each call.
        if unsafe { WriteFile(h, message.as_ptr(), message.len() as u32, &mut n, ptr::null_mut()) } == 0 { return Err("Nmap could not be reached".into()) }
        let (mut buf, mut part) = (Vec::new(), vec![0u8; 1 << 16]);
        loop {
            while buf.len() >= 5 {
                let size = u32::from_le_bytes(buf[1..5].try_into().unwrap()) as usize;
                if size > PART_MOST { return Err("The answer could not be read".into()) }
                if buf.len() < 5 + size { break }
                let rest = buf.split_off(5 + size);
                let (kind, body) = (buf[0], buf[5..].to_vec());
                buf = rest;
                let text = || String::from_utf8_lossy(&body).into_owned();
                match kind { b'L' => tell(Told::Line(text())), b'E' => tell(Told::Error(text())), b'C' => tell(Told::Command(text())), b'X' => return Ok(body), b'F' => return Err(text()), _ => return Err("The answer could not be read".into()) }
            }
            if stop.load(Ordering::SeqCst) { return Err("The scan was cancelled".into()) }
            let mut there = 0;
            if unsafe { PeekNamedPipe(h, ptr::null_mut(), 0, ptr::null_mut(), &mut there, ptr::null_mut()) } == 0 { return Err("Nmap ended before it gave its results".into()) }
            if there == 0 { thread::sleep(Duration::from_millis(20)); continue }
            if unsafe { ReadFile(h, part.as_mut_ptr(), part.len() as u32, &mut n, ptr::null_mut()) } == 0 { return Err("Nmap ended before it gave its results".into()) }
            buf.extend_from_slice(&part[..n as usize]);
        }
    }
}

/// The other side, with the rights. Does one scan and ends.
pub fn serve(pipe: &str) {
    if !pipe.strip_prefix(PIPE).is_some_and(|id| id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit())) { return }
    // Whoever is at the other end must not be able to act with the rights of this side.
    let Ok(mut pipe) = fs::OpenOptions::new().read(true).write(true).security_qos_flags(SECURITY_IDENTIFICATION).open(pipe) else { return };
    let mut size = [0; 4];
    if pipe.read_exact(&mut size).is_err() { return }
    let size = u32::from_le_bytes(size) as usize;
    if size > REQUEST_MOST { return }
    let mut text = vec![0; size];
    if pipe.read_exact(&mut text).is_err() { return }
    let pipe = Mutex::new(pipe);
    let send = |kind: u8, body: &[u8]| { let mut p = pipe.lock().unwrap(); p.write_all(&[&[kind][..], &(body.len() as u32).to_le_bytes()].concat()).and_then(|_| p.write_all(body)).is_ok() };
    let result = match (String::from_utf8(text).ok().and_then(|t| Request::decode(&t)), trusted_nmap()) {
        (None, _) => Err("What to scan was not understood".to_string()),
        (_, None) => Err(NOT_TRUSTED.to_string()),
        (Some(r), Some(nmap)) => scan(&r, &nmap, &send),
    };
    match result { Ok(xml) => send(b'X', &xml), Err(e) => send(b'F', e.as_bytes()) };
}

pub const NOT_TRUSTED: &str = "with administrator rights, only an Nmap in Program Files is used, because any program could change one elsewhere";

fn scan(request: &Request, nmap: &Path, send: &(dyn Fn(u8, &[u8]) -> bool + Sync)) -> Result<Vec<u8>, String> {
    let mut windows = [0u16; 260];
    // SAFETY: the length is that of the buffer.
    let n = unsafe { GetSystemWindowsDirectoryW(windows.as_mut_ptr(), 260) } as usize;
    let windows = PathBuf::from(String::from_utf16_lossy(&windows[..n.min(260)]));
    // Not the person's own temporary folder, where others could have a file waiting under this name.
    let dir = windows.join("Temp").join(format!("netsonde-{}", unique()));
    fs::create_dir(&dir).map_err(|e| format!("No place for the results: {e}"))?;
    let xml = dir.join("scan.xml");
    let home = nmap.parent().unwrap_or(nmap);
    let run = || {
        // Nmap also looks for scripts in the person's profile and where the environment says, which others can write to.
        let mut child = Command::new(nmap).arg("--datadir").arg(home).args(request.args(&xml)).env_clear().env("SystemRoot", &windows).env("windir", &windows).env("PATH", windows.join("System32")).env("TEMP", &dir).env("TMP", &dir)
            .current_dir(home).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).creation_flags(0x0800_0000).spawn().map_err(|e| format!("Nmap could not be started: {e}"))?;
        let (out, err) = (child.stdout.take().unwrap(), child.stderr.take().unwrap());
        let (child, mut shown, last) = (Mutex::new(child), false, Mutex::new(String::new()));
        // Nmap prints something every second, so a closed pipe is noticed soon.
        let told = |kind, text: &str| if !send(kind, text.as_bytes()) { let _ = child.lock().unwrap().kill(); };
        thread::scope(|s| {
            s.spawn(|| each_line(err, |l| { told(b'E', &l); *last.lock().unwrap() = l }));
            each_line(out, |l| {
                if !shown && let Some(c) = recorded(&xml) { shown = true; told(b'C', &c) }
                told(b'L', &l);
            });
        });
        let _ = child.lock().unwrap().wait();
        fs::read(&xml).map_err(|e| { let l = last.lock().unwrap().clone(); if l.is_empty() { e.to_string() } else { l } })
    };
    let result = run();
    let _ = fs::remove_dir_all(&dir);
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use netsonde_core::{Coverage, Plan, Profile, Target, parse_xml};
    use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE};

    /// Both sides in this process, without any rights and without asking anyone.
    fn here() -> Rights {
        Rights::with(|name| {
            let name = name.to_string();
            thread::spawn(move || serve(&name));
            Ok(unsafe { OwnedHandle::from_raw_handle(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE, 0, std::process::id())) })
        }).unwrap()
    }
    fn plan() -> Plan { Plan { target: Target::this_pc(), exclude: None, options: Profile::Quick.options() } }

    #[test] fn a_scan_goes_there_and_back() {
        let Some(nmap) = trusted_nmap() else { eprintln!("nmap not installed, skipped"); return };
        assert!(nmap.is_absolute() && !have());
        let request = Request { plan: plan(), devices: vec![[127, 0, 0, 1].into()], ports: Some(Coverage(vec![(135, 135), (445, 445)])) };
        let (mut lines, mut command) = (0, String::new());
        let xml = here().run(&request, &AtomicBool::new(false), &mut |t| match t { Told::Line(_) => lines += 1, Told::Command(c) => command = c, Told::Error(_) => {} }).unwrap();
        let scan = parse_xml(&xml).unwrap();
        assert!(scan.complete && scan.hosts[0].open_ports().any(|p| p.number == 445) && lines > 3);
        assert!(command.starts_with("nmap -sT -p 135,445") && !command.contains("datadir"), "{command}");
        assert!(scan.args.contains("--datadir"));
    }

    #[test] fn stopping_ends_it_there_too() {
        if trusted_nmap().is_none() { return }
        let (stop, begun) = (AtomicBool::new(false), Instant::now());
        let request = Request { plan: Plan { options: Profile::AllPorts.options(), ..plan() }, devices: vec![], ports: None };
        let e = here().run(&request, &stop, &mut |_| stop.store(true, Ordering::SeqCst)).unwrap_err();
        assert!(e.contains("cancelled") && begun.elapsed().as_secs() < 10);
    }

    #[test] fn strangers_are_turned_away() {
        serve("C:/Windows/win.ini");
        serve(&format!("{PIPE}../../x"));
        // The process that was asked for has another number than the one that came.
        let other = Command::new("cmd").args(["/c", "ping -n 3 127.0.0.1 >nul"]).creation_flags(0x0800_0000).spawn().unwrap();
        let r = Rights::with(|name| { let name = name.to_string(); thread::spawn(move || serve(&name)); Ok(other.into()) });
        assert!(r.is_err_and(|e| e.contains("in between")));
    }
}
