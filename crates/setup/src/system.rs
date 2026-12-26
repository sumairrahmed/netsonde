//! The parts of Windows an installer needs: its folders, the registry, shortcuts and the list of programs that run.
use std::{ffi::{OsString, c_void}, io, os::windows::{ffi::{OsStrExt, OsStringExt}, io::{AsRawHandle, FromRawHandle, OwnedHandle}}, path::{Path, PathBuf}, ptr};
use windows_sys::Win32::{
    Foundation::{ERROR_FILE_NOT_FOUND, GetLastError, INVALID_HANDLE_VALUE},
    Storage::FileSystem::{MOVEFILE_DELAY_UNTIL_REBOOT, MoveFileExW},
    System::{Com::CoTaskMemFree, Diagnostics::ToolHelp::{CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS},
        Registry::{HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, REG_DWORD, REG_SZ, RRF_RT_REG_DWORD, RRF_RT_REG_SZ, RegDeleteTreeW, RegGetValueW, RegSetKeyValueW},
        SystemInformation::GetSystemWindowsDirectoryW, Threading::{GetExitCodeProcess, INFINITE, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, QueryFullProcessImageNameW, WaitForSingleObject}},
    UI::Shell::{FOLDERID_CommonPrograms, FOLDERID_Desktop, FOLDERID_LocalAppData, FOLDERID_ProgramFiles, FOLDERID_Programs, FOLDERID_PublicDesktop, FOLDERID_UserProgramFiles, KF_FLAG_CREATE, SHGetKnownFolderPath},
};

pub(crate) fn wide(t: impl AsRef<std::ffi::OsStr>) -> Vec<u16> { t.as_ref().encode_wide().chain([0]).collect() }

#[derive(Clone, Copy)]
pub enum Folder { Local, MyPrograms, MyMenu, MyDesktop, Programs, Menu, Desktop }

/// Asks Windows, because the environment can be changed by anyone, and a desktop may be in OneDrive.
pub fn folder(f: Folder) -> Option<PathBuf> {
    let id = match f { Folder::Local => &FOLDERID_LocalAppData, Folder::MyPrograms => &FOLDERID_UserProgramFiles, Folder::MyMenu => &FOLDERID_Programs, Folder::MyDesktop => &FOLDERID_Desktop, Folder::Programs => &FOLDERID_ProgramFiles, Folder::Menu => &FOLDERID_CommonPrograms, Folder::Desktop => &FOLDERID_PublicDesktop };
    let mut p = ptr::null_mut();
    // SAFETY: on success `p` is a zero-terminated text that is freed once.
    unsafe {
        let ok = SHGetKnownFolderPath(id, KF_FLAG_CREATE as u32, ptr::null_mut(), &mut p) == 0;
        let dir = ok.then(|| { let len = (0..).take_while(|&i| *p.add(i) != 0).count(); PathBuf::from(OsString::from_wide(std::slice::from_raw_parts(p, len))) });
        CoTaskMemFree(p.cast());
        dir
    }
}

pub fn windows() -> PathBuf {
    let mut buf = [0u16; 260];
    // SAFETY: the length is that of the buffer.
    let n = unsafe { GetSystemWindowsDirectoryW(buf.as_mut_ptr(), 260) } as usize;
    PathBuf::from(OsString::from_wide(&buf[..n.min(260)]))
}

/// A folder for a file that is about to go.
pub fn temp(whole_pc: bool) -> PathBuf { if whole_pc { windows().join("Temp") } else { std::env::temp_dir() } }
/// Needs administrator rights. If it fails, a file stays in the temporary folder.
pub fn delete_at_restart(file: &Path) { unsafe { MoveFileExW(wide(file).as_ptr(), ptr::null(), MOVEFILE_DELAY_UNTIL_REBOOT) }; }

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Hive { Me, Pc }
impl Hive { fn key(self) -> HKEY { match self { Hive::Me => HKEY_CURRENT_USER, Hive::Pc => HKEY_LOCAL_MACHINE } } }
fn worked(code: u32) -> io::Result<()> { if code == 0 { Ok(()) } else { Err(io::Error::from_raw_os_error(code as i32)) } }

pub fn read(hive: Hive, key: &str, name: &str) -> Option<String> {
    let (mut buf, mut size) = (vec![0u16; 2048], 4096u32);
    // SAFETY: both names end in zero, and `size` is the size of the buffer in bytes.
    let code = unsafe { RegGetValueW(hive.key(), wide(key).as_ptr(), wide(name).as_ptr(), RRF_RT_REG_SZ, ptr::null_mut(), buf.as_mut_ptr().cast(), &mut size) };
    if code != 0 { return None }
    buf.truncate((size as usize / 2).saturating_sub(1));
    Some(String::from_utf16_lossy(&buf))
}
pub fn read_number(hive: Hive, key: &str, name: &str) -> Option<u32> {
    let (mut n, mut size) = (0u32, 4u32);
    // SAFETY: both names end in zero, and `size` is the size of the number in bytes.
    let code = unsafe { RegGetValueW(hive.key(), wide(key).as_ptr(), wide(name).as_ptr(), RRF_RT_REG_DWORD, ptr::null_mut(), (&raw mut n).cast(), &mut size) };
    (code == 0).then_some(n)
}
pub fn write(hive: Hive, key: &str, name: &str, text: &str) -> io::Result<()> {
    let text = wide(text);
    // SAFETY: all texts outlive the call, and the size is that of the text in bytes.
    worked(unsafe { RegSetKeyValueW(hive.key(), wide(key).as_ptr(), wide(name).as_ptr(), REG_SZ, text.as_ptr().cast(), text.len() as u32 * 2) })
}
pub fn write_number(hive: Hive, key: &str, name: &str, n: u32) -> io::Result<()> {
    // SAFETY: as above, with a number of four bytes.
    worked(unsafe { RegSetKeyValueW(hive.key(), wide(key).as_ptr(), wide(name).as_ptr(), REG_DWORD, (&raw const n).cast(), 4) })
}
/// Deletes the key itself with everything in it.
pub fn forget(hive: Hive, key: &str) -> io::Result<()> {
    debug_assert!(key.contains("Netsonde"));
    match unsafe { RegDeleteTreeW(hive.key(), wide(key).as_ptr()) } { ERROR_FILE_NOT_FOUND => Ok(()), code => worked(code) }
}

/// Whether this program is open, not counting the processes in `besides`.
pub fn running(program: &Path, besides: &[u32]) -> bool {
    // SAFETY: the snapshot and each process are closed by their owners, and every structure has the size it says.
    unsafe {
        let list = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if list == INVALID_HANDLE_VALUE { return false }
        let list = OwnedHandle::from_raw_handle(list);
        let mut e = PROCESSENTRY32W { dwSize: size_of::<PROCESSENTRY32W>() as u32, ..Default::default() };
        let mut more = Process32FirstW(list.as_raw_handle(), &mut e) != 0;
        while more {
            if !besides.contains(&e.th32ProcessID) {
                let p = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, e.th32ProcessID);
                if !p.is_null() {
                    let p = OwnedHandle::from_raw_handle(p);
                    let (mut buf, mut n) = ([0u16; 1024], 1024u32);
                    if QueryFullProcessImageNameW(p.as_raw_handle(), 0, buf.as_mut_ptr(), &mut n) != 0 {
                        let other = PathBuf::from(OsString::from_wide(&buf[..n as usize]));
                        // The same folder can be written in more than one way, so files of this name are compared as such.
                        let named = |a: &Path, b: &Path| a.to_string_lossy().to_lowercase() == b.to_string_lossy().to_lowercase();
                        if named(&other, program) || (other.file_name().is_some_and(|f| f.eq_ignore_ascii_case("netsonde.exe")) && matches!((other.canonicalize(), program.canonicalize()), (Ok(a), Ok(b)) if named(&a, &b))) { return true }
                    }
                }
            }
            more = Process32NextW(list.as_raw_handle(), &mut e) != 0;
        }
        false
    }
}

/// Waits for a process and gives what it ended with.
pub fn wait(process: &OwnedHandle) -> i32 {
    let mut code = 1u32;
    // SAFETY: the handle is open.
    unsafe { WaitForSingleObject(process.as_raw_handle(), INFINITE); GetExitCodeProcess(process.as_raw_handle(), &mut code) };
    code as i32
}

/// Makes a shortcut, or replaces it.
pub fn link(at: &Path, program: &Path) -> io::Result<()> {
    use windows::{Win32::{System::Com::{CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx, CoUninitialize, IPersistFile}, UI::Shell::{IShellLinkW, ShellLink}}, core::{HSTRING, Interface, w}};
    let make = || -> windows::core::Result<()> {
        // SAFETY: COM is set up on this thread, and all texts outlive the calls.
        unsafe {
            let l: IShellLinkW = CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER)?;
            l.SetPath(&HSTRING::from(program))?;
            l.SetWorkingDirectory(&HSTRING::from(program.parent().unwrap_or(program)))?;
            l.SetIconLocation(&HSTRING::from(program), 0)?;
            l.SetDescription(w!("See and check your network"))?;
            l.cast::<IPersistFile>()?.Save(&HSTRING::from(at), true)
        }
    };
    // SAFETY: taken down only if it was set up here, after everything made with it is gone.
    unsafe {
        let com = CoInitializeEx(None, COINIT_APARTMENTTHREADED).is_ok();
        let result = make();
        if com { CoUninitialize() }
        result.map_err(|e| io::Error::other(format!("the shortcut could not be made: {}", e.message())))
    }
}

pub const NONE: &str = "Netsonde has no public releases yet";

/// Gets a file with Windows' own functions, which know the proxy of the company and check certificates. Only encrypted,
/// but for servers on this PC. `going` gets the bytes so far and all there
/// are, or 0 if that is not known, and says whether to go on.
pub fn download(url: &str, most: usize, going: &mut dyn FnMut(usize, u64) -> bool) -> Result<Vec<u8>, String> {
    use windows_sys::Win32::Networking::WinHttp::*;
    struct Handle(*mut c_void);
    impl Drop for Handle { fn drop(&mut self) { if !self.0.is_null() { unsafe { WinHttpCloseHandle(self.0) }; } } }
    let (secure, rest) = match (url.strip_prefix("https://"), url.strip_prefix("http://")) { (Some(r), _) => (true, r), (_, Some(r)) if r.starts_with("127.0.0.1:") => (false, r), _ => return Err("The address of the download is not a safe one".into()) };
    let (host, path) = rest.split_once('/').unwrap_or((rest, ""));
    let (host, port) = match host.split_once(':') { Some((h, p)) => (h, p.parse().map_err(|_| "The address of the download is not a safe one")?), None => (host, 443) };
    let failed = || match unsafe { GetLastError() } {
        ERROR_WINHTTP_NAME_NOT_RESOLVED | ERROR_WINHTTP_CANNOT_CONNECT => "GitHub could not be reached".to_string(),
        ERROR_WINHTTP_TIMEOUT => "GitHub did not answer in time".into(),
        ERROR_WINHTTP_SECURE_FAILURE => "The connection to GitHub is not safe, so it was not used".into(),
        n => format!("The connection to GitHub failed (error {n})"),
    };
    let ok = |yes: bool| if yes { Ok(()) } else { Err(failed()) };
    let made = |h: *mut c_void| if h.is_null() { Err(failed()) } else { Ok(Handle(h)) };
    // SAFETY: every text outlives its call, handles are closed in reverse order, and buffers have the sizes given.
    unsafe {
        let session = made(WinHttpOpen(wide("Netsonde").as_ptr(), if secure { WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY } else { WINHTTP_ACCESS_TYPE_NO_PROXY }, ptr::null(), ptr::null(), 0))?;
        WinHttpSetTimeouts(session.0, 10_000, 10_000, 15_000, 20_000);
        let server = made(WinHttpConnect(session.0, wide(host).as_ptr(), port, 0))?;
        let request = made(WinHttpOpenRequest(server.0, wide("GET").as_ptr(), wide(format!("/{path}")).as_ptr(), ptr::null(), ptr::null(), ptr::null(), if secure { WINHTTP_FLAG_SECURE } else { 0 }))?;
        ok(WinHttpSendRequest(request.0, ptr::null(), 0, ptr::null(), 0, 0, 0) != 0)?;
        ok(WinHttpReceiveResponse(request.0, ptr::null_mut()) != 0)?;
        let (mut status, mut size) = (0u32, 4u32);
        ok(WinHttpQueryHeaders(request.0, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, ptr::null(), (&raw mut status).cast(), &mut size, ptr::null_mut()) != 0)?;
        match status { 200 => {} 404 => return Err(NONE.into()), 403 | 429 => return Err("GitHub wants to be asked again later".into()), n => return Err(format!("GitHub answered with an error ({n})")) }
        let (mut length, mut size) = (0u32, 4u32);
        let known = WinHttpQueryHeaders(request.0, WINHTTP_QUERY_CONTENT_LENGTH | WINHTTP_QUERY_FLAG_NUMBER, ptr::null(), (&raw mut length).cast(), &mut size, ptr::null_mut()) != 0;
        let of = if known { length as u64 } else { 0 };
        let (mut all, mut part) = (vec![], vec![0u8; 1 << 16]);
        loop {
            if !going(all.len(), of) { return Err("Cancelled".into()) }
            let mut n = 0;
            ok(WinHttpReadData(request.0, part.as_mut_ptr().cast(), part.len() as u32, &mut n) != 0)?;
            if n == 0 { return Ok(all) }
            all.extend_from_slice(&part[..n as usize]);
            if all.len() > most { return Err("The download is larger than it should be".into()) }
        }
    }
}

pub fn sha256(data: &[u8]) -> String {
    use windows_sys::Win32::Security::Cryptography::{BCRYPT_SHA256_ALG_HANDLE, BCryptHash};
    let mut out = [0u8; 32];
    // SAFETY: both buffers have the sizes given. A failure leaves zeros, which match nothing.
    unsafe { BCryptHash(BCRYPT_SHA256_ALG_HANDLE, ptr::null(), 0, data.as_ptr(), data.len() as u32, out.as_mut_ptr(), 32) };
    out.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn ticks() -> u128 { std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos()) }

/// Waits for another process to end, but not for ever.
pub fn wait_for(pid: u32) {
    // SAFETY: the handle is closed by its owner.
    unsafe { let p = OpenProcess(PROCESS_SYNCHRONIZE, 0, pid); if !p.is_null() { let p = OwnedHandle::from_raw_handle(p); WaitForSingleObject(p.as_raw_handle(), 20_000); } }
}
