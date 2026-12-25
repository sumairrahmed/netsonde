//! The parts of Windows an installer needs: its folders, the registry, shortcuts and the list of programs that run.
use std::{ffi::OsString, io, os::windows::{ffi::{OsStrExt, OsStringExt}, io::{AsRawHandle, FromRawHandle, OwnedHandle}}, path::{Path, PathBuf}, ptr};
use windows_sys::Win32::{
    Foundation::{ERROR_FILE_NOT_FOUND, INVALID_HANDLE_VALUE},
    Storage::FileSystem::{MOVEFILE_DELAY_UNTIL_REBOOT, MoveFileExW},
    System::{Com::CoTaskMemFree, Diagnostics::ToolHelp::{CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS},
        Registry::{HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, REG_DWORD, REG_SZ, RRF_RT_REG_SZ, RegDeleteTreeW, RegGetValueW, RegSetKeyValueW},
        SystemInformation::GetSystemWindowsDirectoryW, Threading::{GetExitCodeProcess, INFINITE, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW, WaitForSingleObject}},
    UI::Shell::{FOLDERID_CommonPrograms, FOLDERID_Desktop, FOLDERID_LocalAppData, FOLDERID_ProgramFiles, FOLDERID_Programs, FOLDERID_PublicDesktop, FOLDERID_UserProgramFiles, KF_FLAG_CREATE, SHGetKnownFolderPath},
};

fn wide(t: impl AsRef<std::ffi::OsStr>) -> Vec<u16> { t.as_ref().encode_wide().chain([0]).collect() }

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
