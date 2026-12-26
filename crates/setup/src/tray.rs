//! The icon beside the clock, and what keeps Netsonde to one window. Both hang on an invisible window of their own: it
//! gets the clicks on the icon, and a Netsonde that is started while this one runs finds it and hands over what it was
//! started for. It lives on its own thread, so that the menu answers while the main window works.
use crate::system::{self, Hive, wide};
use std::{cell::RefCell, path::PathBuf, ptr, rc::Rc, sync::{Arc, Mutex, atomic::{AtomicBool, Ordering}, mpsc}, time::{Duration, Instant}};
use windows_sys::Win32::{
    Foundation::{ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, GetLastError, HWND, LPARAM, LRESULT, POINT, SetLastError, WPARAM},
    System::{DataExchange::COPYDATASTRUCT, LibraryLoader::GetModuleHandleW, Threading::CreateMutexW},
    UI::{HiDpi::{GetDpiForWindow, GetSystemMetricsForDpi}, Shell::*, WindowsAndMessaging::*},
};

const CLASS: &str = "Netsonde.Tray";
/// Marks a message as one of ours.
const HELLO: usize = 0x4E53_4F31;
const LONGEST: usize = 4096;
/// The icon was chosen with the keyboard. The bindings leave this one out.
const NIN_KEYSELECT: u32 = NIN_SELECT + 1;
const CLICKED: u32 = WM_APP + 1;
const LOOK: u32 = WM_APP + 2;
const OPEN: u32 = WM_APP + 3;
const REMOVE: u32 = WM_APP + 4;
/// The icons in the program file.
const COLORED: usize = 1;
const WHITE: usize = 2;
const BLACK: usize = 3;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// The window was brought to the front.
    Opened,
    Settings,
    Quit,
    /// Netsonde was started again, from this program, for this word. The window is in front already.
    Again { word: String, program: PathBuf },
}

// ---- only one

/// Held for as long as Netsonde runs.
#[derive(Debug)]
pub struct Only(#[allow(dead_code)] isize);

#[derive(Debug)]
pub enum Start {
    First(Only),
    /// Another one runs, and it took over.
    Handed,
    /// Another one runs, but it does not answer.
    Stuck,
}

/// Whether this is the first Netsonde of this person. If not, the other one is told. `which` keeps copies apart that
/// were given another folder for their data.
pub fn start(which: &str, word: &str, patience: Duration) -> Start {
    let began = Instant::now();
    let name = wide(format!(r"Local\Netsonde.Only.{which}"));
    loop {
        // SAFETY: the name ends in zero. The handle of a first one is kept until the process ends, which releases it.
        unsafe {
            SetLastError(0);
            let m = CreateMutexW(ptr::null(), 0, name.as_ptr());
            let e = GetLastError();
            if !m.is_null() && e != ERROR_ALREADY_EXISTS { return Start::First(Only(m as isize)) }
            if !m.is_null() { windows_sys::Win32::Foundation::CloseHandle(m); }
            // Without a name from Windows there is nothing to go by, and not starting at all would be worse. One with
            // administrator rights refuses access, so it is there.
            else if e != ERROR_ACCESS_DENIED { return Start::First(Only(0)) }
        }
        // It may only just be starting, or about to end.
        if hand_over(which, word) { return Start::Handed }
        if began.elapsed() > patience { return Start::Stuck }
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn hand_over(which: &str, word: &str) -> bool {
    let program = std::env::current_exe().map(|p| p.display().to_string()).unwrap_or_default();
    let text = format!("{word}\n{program}");
    let data = COPYDATASTRUCT { dwData: HELLO, cbData: text.len() as u32, lpData: text.as_ptr() as *mut _ };
    // SAFETY: the texts end in zero, and `data` and `text` outlive the call, which copies them.
    unsafe {
        let other = FindWindowW(wide(CLASS).as_ptr(), wide(which).as_ptr());
        if other.is_null() { return false }
        let mut pid = 0;
        GetWindowThreadProcessId(other, &mut pid);
        // This one was just started by the person, so it may put a window in front, and passes that on.
        AllowSetForegroundWindow(pid);
        let mut answer = 0;
        SendMessageTimeoutW(other, WM_COPYDATA, 0, &raw const data as LPARAM, SMTO_ABORTIFHUNG, 3000, &mut answer) != 0 && answer == 1
    }
}

/// For the one case where there is no window to say it in.
pub fn say_stuck() {
    // SAFETY: both texts end in zero.
    unsafe { MessageBoxW(ptr::null_mut(), wide("Netsonde is running already but does not answer. End it in Task Manager, then start it again.").as_ptr(), wide("Netsonde").as_ptr(), MB_OK | MB_ICONWARNING) };
}

// ---- the main window

pub fn hide(main: isize) { unsafe { ShowWindowAsync(main as HWND, SW_HIDE) }; }
/// Whether the person is looking at it.
pub fn in_front(main: isize) -> bool { unsafe { GetForegroundWindow() as isize == main && IsIconic(main as HWND) == 0 } }

/// Only from the thread of the icon: the main window answers these calls while it is not busy with anything else.
fn bring(main: HWND) {
    // SAFETY: a window that is gone makes these calls fail, nothing more.
    unsafe { ShowWindow(main, if IsIconic(main) != 0 { SW_RESTORE } else { SW_SHOW }); SetForegroundWindow(main) };
}

// ---- the icon

#[derive(Clone, PartialEq, Eq)]
struct Look { plain: bool, tip: String }
struct Shared { look: Mutex<Look>, there: AtomicBool }

pub struct Tray { window: isize, shared: Arc<Shared> }

impl Tray {
    /// `plain` is the icon in one colour. `tell` is called on another thread.
    pub fn start(which: &str, main: isize, plain: bool, tell: impl Fn(Event) + Send + 'static) -> Option<Self> {
        let shared = Arc::new(Shared { look: Mutex::new(Look { plain, tip: "Netsonde".into() }), there: AtomicBool::new(false) });
        let (which, theirs, (ready, window)) = (which.to_string(), shared.clone(), mpsc::channel());
        std::thread::Builder::new().name("tray".into()).spawn(move || live(&which, main, theirs, Box::new(tell), ready)).ok()?;
        window.recv().ok().map(|window| Self { window, shared })
    }

    /// Whether the person can see it. Without an icon, a hidden window could not be found again.
    pub fn there(&self) -> bool { self.shared.there.load(Ordering::Relaxed) }

    pub fn look(&self, plain: bool, tip: String) {
        let new = Look { plain, tip };
        let mut old = self.shared.look.lock().unwrap();
        if *old != new { *old = new; self.post(LOOK) }
    }
    /// Brings the main window to the front.
    pub fn open(&self) { self.post(OPEN) }
    /// Before the program ends. Otherwise the icon stays until the mouse passes over it.
    pub fn remove(&self) { let mut r = 0; unsafe { SendMessageTimeoutW(self.window as HWND, REMOVE, 0, 0, SMTO_ABORTIFHUNG, 1000, &mut r) }; }
    fn post(&self, what: u32) { unsafe { PostMessageW(self.window as HWND, what, 0, 0) }; }
}

struct Inner { main: HWND, shared: Arc<Shared>, tell: Box<dyn Fn(Event)>, taskbar: u32 }
thread_local! { static INNER: RefCell<Option<Rc<Inner>>> = const { RefCell::new(None) }; }

fn live(which: &str, main: isize, shared: Arc<Shared>, tell: Box<dyn Fn(Event)>, ready: mpsc::Sender<isize>) {
    // SAFETY: names end in zero and outlive the calls. The window belongs to this thread, which runs until it is gone.
    unsafe {
        let (class, module) = (wide(CLASS), GetModuleHandleW(ptr::null()));
        RegisterClassW(&WNDCLASSW { lpfnWndProc: Some(on_message), hInstance: module, lpszClassName: class.as_ptr(), ..std::mem::zeroed() });
        // Explorer says this to every window when it starts again, and has forgotten all icons then.
        let taskbar = RegisterWindowMessageW(wide("TaskbarCreated").as_ptr());
        INNER.set(Some(Rc::new(Inner { main: main as HWND, shared, tell, taskbar })));
        let window = CreateWindowExW(WS_EX_TOOLWINDOW, class.as_ptr(), wide(which).as_ptr(), WS_POPUP, 0, 0, 0, 0, ptr::null_mut(), ptr::null_mut(), module, ptr::null());
        if window.is_null() { return }
        // With administrator rights, Windows would keep these from programs without.
        for m in [WM_COPYDATA, taskbar] { ChangeWindowMessageFilterEx(window, m, MSGFLT_ALLOW, ptr::null_mut()); }
        place(window, NIM_ADD);
        if ready.send(window as isize).is_err() { return }
        let mut m = std::mem::zeroed();
        while GetMessageW(&mut m, ptr::null_mut(), 0, 0) > 0 { TranslateMessage(&m); DispatchMessageW(&m); }
    }
}

fn icon_data(window: HWND) -> NOTIFYICONDATAW { NOTIFYICONDATAW { cbSize: size_of::<NOTIFYICONDATAW>() as u32, hWnd: window, uID: 1, ..Default::default() } }

/// Cuts a text to what fits, with the zero at the end, and never through the middle of a letter.
fn fill(to: &mut [u16], text: &str) {
    to.fill(0);
    let mut at = 0;
    for ch in text.chars() {
        let mut two = [0; 2];
        let units = ch.encode_utf16(&mut two);
        if at + units.len() >= to.len() { break }
        to[at..at + units.len()].copy_from_slice(units);
        at += units.len();
    }
}

/// The taskbar has a colour scheme of its own, apart from that of windows.
fn light_taskbar() -> bool { system::read_number(Hive::Me, r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize", "SystemUsesLightTheme") == Some(1) }

/// Adds the icon, or brings it up to date.
fn place(window: HWND, how: u32) {
    let Some(inner) = INNER.with_borrow(|i| i.clone()) else { return };
    let look = inner.shared.look.lock().unwrap().clone();
    let which = match look.plain { false => COLORED, true if light_taskbar() => BLACK, true => WHITE };
    // SAFETY: the structure says its size, and the picture is freed after the shell has copied it.
    unsafe {
        let side = GetSystemMetricsForDpi(SM_CXSMICON, GetDpiForWindow(window).max(96));
        let picture = LoadImageW(GetModuleHandleW(ptr::null()), which as *const u16, IMAGE_ICON, side, side, LR_DEFAULTCOLOR);
        let mut d = icon_data(window);
        d.uFlags = NIF_MESSAGE | NIF_TIP | NIF_SHOWTIP | if picture.is_null() { 0 } else { NIF_ICON };
        (d.uCallbackMessage, d.hIcon) = (CLICKED, picture);
        fill(&mut d.szTip, &look.tip);
        let mut done = Shell_NotifyIconW(how, &d) != 0;
        // Explorer was too busy to answer, but may have taken it.
        if !done && how == NIM_ADD { done = Shell_NotifyIconW(NIM_MODIFY, &d) != 0 }
        if how == NIM_ADD {
            d.Anonymous.uVersion = NOTIFYICON_VERSION_4;
            if done { Shell_NotifyIconW(NIM_SETVERSION, &d); }
            inner.shared.there.store(done, Ordering::Relaxed);
        }
        if !picture.is_null() { DestroyIcon(picture); }
    }
}

fn menu(window: HWND, inner: &Inner) {
    const OPEN_IT: usize = 1;
    const SETTINGS: usize = 2;
    const QUIT: usize = 3;
    // SAFETY: the menu is destroyed at the end, and texts outlive the calls that copy them.
    let picked = unsafe {
        let m = CreatePopupMenu();
        for (id, text) in [(OPEN_IT, "Open Netsonde"), (SETTINGS, "Settings"), (0, ""), (QUIT, "Quit Netsonde")] {
            AppendMenuW(m, if id == 0 { MF_SEPARATOR } else { MF_STRING }, id, wide(text).as_ptr());
        }
        SetMenuDefaultItem(m, OPEN_IT as u32, 0);
        let mut p = POINT { x: 0, y: 0 };
        GetCursorPos(&mut p);
        // Otherwise the menu would not close by a click somewhere else.
        SetForegroundWindow(window);
        let picked = TrackPopupMenu(m, TPM_RETURNCMD | TPM_NONOTIFY | TPM_RIGHTBUTTON, p.x, p.y, 0, window, ptr::null());
        PostMessageW(window, WM_NULL, 0, 0);
        DestroyMenu(m);
        picked as usize
    };
    match picked {
        OPEN_IT => { bring(inner.main); (inner.tell)(Event::Opened) }
        SETTINGS => { bring(inner.main); (inner.tell)(Event::Settings) }
        QUIT => (inner.tell)(Event::Quit),
        _ => {}
    }
}

fn read_hello(bytes: &[u8]) -> Option<Event> {
    let (word, program) = std::str::from_utf8(bytes).ok()?.split_once('\n')?;
    Some(Event::Again { word: word.into(), program: program.into() })
}

unsafe extern "system" fn on_message(window: HWND, what: u32, w: WPARAM, l: LPARAM) -> LRESULT {
    // A copy, because showing a menu or a window brings further messages here before it returns.
    let Some(inner) = INNER.with_borrow(|i| i.clone()) else { return unsafe { DefWindowProcW(window, what, w, l) } };
    match what {
        CLICKED => match (l as u32) & 0xFFFF {
            NIN_SELECT | NIN_KEYSELECT => { bring(inner.main); (inner.tell)(Event::Opened) }
            WM_CONTEXTMENU => menu(window, &inner),
            _ => {}
        },
        LOOK => place(window, NIM_MODIFY),
        OPEN => bring(inner.main),
        REMOVE => { inner.shared.there.store(false, Ordering::Relaxed); unsafe { Shell_NotifyIconW(NIM_DELETE, &icon_data(window)) }; }
        WM_COPYDATA => {
            // SAFETY: Windows copied the structure and what it points to into this program for as long as the call lasts.
            let read = unsafe { (l as *const COPYDATASTRUCT).as_ref().filter(|d| d.dwData == HELLO && !d.lpData.is_null() && d.cbData as usize <= LONGEST).and_then(|d| read_hello(std::slice::from_raw_parts(d.lpData.cast(), d.cbData as usize))) };
            let Some(event) = read else { return 0 };
            bring(inner.main);
            (inner.tell)(event);
            return 1
        }
        // The colour scheme may have changed, or the size of the icon.
        WM_SETTINGCHANGE | WM_DPICHANGED | WM_DISPLAYCHANGE => if inner.shared.there.load(Ordering::Relaxed) { place(window, NIM_MODIFY) },
        t if t == inner.taskbar && t != 0 => place(window, NIM_ADD),
        _ => return unsafe { DefWindowProcW(window, what, w, l) },
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test] fn a_second_one_hands_over_and_ends() {
        let which = format!("test-{}", std::process::id());
        let first = start(&which, "", Duration::ZERO);
        assert!(matches!(first, Start::First(_)));
        assert!(matches!(start(&which, "", Duration::ZERO), Start::Stuck), "it has no window yet");
        // Another folder for data is another Netsonde.
        assert!(matches!(start(&format!("{which}-other"), "", Duration::ZERO), Start::First(_)));
        let (send, got) = mpsc::channel();
        let window = {
            // Without the icon: tests leave the taskbar alone.
            let shared = Arc::new(Shared { look: Mutex::new(Look { plain: false, tip: String::new() }), there: AtomicBool::new(false) });
            let (which, (ready, window)) = (which.clone(), mpsc::channel());
            std::thread::spawn(move || unsafe {
                RegisterClassW(&WNDCLASSW { lpfnWndProc: Some(on_message), hInstance: GetModuleHandleW(ptr::null()), lpszClassName: wide(CLASS).as_ptr(), ..std::mem::zeroed() });
                INNER.set(Some(Rc::new(Inner { main: ptr::null_mut(), shared, tell: Box::new(move |e| send.send(e).unwrap()), taskbar: 0 })));
                let w = CreateWindowExW(0, wide(CLASS).as_ptr(), wide(&which).as_ptr(), WS_POPUP, 0, 0, 0, 0, ptr::null_mut(), ptr::null_mut(), GetModuleHandleW(ptr::null()), ptr::null());
                ready.send(w as isize).unwrap();
                let mut m = std::mem::zeroed();
                while GetMessageW(&mut m, ptr::null_mut(), 0, 0) > 0 { DispatchMessageW(&m); }
            });
            window.recv().unwrap()
        };
        assert!(matches!(start(&which, "0123456789abcdef", Duration::from_secs(3)), Start::Handed));
        assert_eq!(got.recv_timeout(Duration::from_secs(3)).unwrap(), Event::Again { word: "0123456789abcdef".into(), program: std::env::current_exe().unwrap() });
        // Anything else that is sent there is not taken.
        let odd = COPYDATASTRUCT { dwData: 7, cbData: 1, lpData: b"x".as_ptr() as *mut _ };
        assert_eq!(unsafe { SendMessageW(window as HWND, WM_COPYDATA, 0, &raw const odd as LPARAM) }, 0);
        assert!(got.try_recv().is_err());
    }

    #[test] fn long_words_are_cut() {
        let mut t = [9u16; 6];
        fill(&mut t, "abcd😀");
        assert_eq!(t, [97, 98, 99, 100, 0, 0], "half a letter is none");
        fill(&mut t, "abcdefgh");
        assert_eq!(t, [97, 98, 99, 100, 101, 0]);
        assert_eq!((read_hello(b"no line"), read_hello(&[0xFF, 10])), (None, None));
    }
}
