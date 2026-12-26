//! Installs, updates and uninstalls Netsonde. The installer is the program itself with a package behind it: the length
//! of the program, the licence texts, and a mark at the very end. Nothing is downloaded, and nothing is deleted that
//! was not put there by an installer.
pub mod notify;
pub mod secret;
mod system;
pub mod tasks;
pub mod tray;
pub mod update;

pub use system::running;
use netsonde_engine::rights;
use std::{ffi::OsString, fmt, fs::{self, File}, io::{self, Read, Seek, SeekFrom, Write}, os::windows::process::CommandExt, path::{Path, PathBuf}, process::Command};
use system::{Folder, Hive, folder};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
const MARK: &[u8; 16] = b"netsonde-package";
const PROGRAM: &str = "netsonde.exe";
const LICENCES: &str = "Licences.txt";
const PORTABLE: &str = "portable.txt";
const LINK: &str = "Netsonde.lnk";
/// The picture in notifications, kept beside the history.
pub const ICON: &str = "notification.png";
/// Everything goes into this folder instead, so that the installer can be tried without changing the PC.
const TRIAL: &str = "NETSONDE_SETUP_TRIAL";

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum For { Me, Everyone }

#[derive(Debug, PartialEq, Eq)]
pub enum Fail { Open, NoRights, Refused, Portable, NotInstalled, Other(String) }

impl Fail {
    /// What the program ends with when it asks nothing.
    pub fn code(&self) -> i32 { match self { Fail::Other(_) => 1, Fail::Open => 2, Fail::NoRights => 3, Fail::Portable => 4, Fail::NotInstalled => 5, Fail::Refused => 6 } }
    fn from_code(code: i32) -> Self { match code { 2 => Fail::Open, 3 => Fail::NoRights, 4 => Fail::Portable, 5 => Fail::NotInstalled, 6 => Fail::Refused, n => Fail::Other(format!("The part with administrator rights stopped (code {n})")) } }
}
impl fmt::Display for Fail {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(match self {
            Fail::Open => "Netsonde is open, perhaps only as an icon beside the clock. Right-click that and quit it, then try again",
            Fail::NoRights => "This needs administrator rights",
            Fail::Refused => "Administrator rights were not given, so nothing was changed",
            Fail::Portable => "There is a portable Netsonde in this folder. Choose another one",
            Fail::NotInstalled => "Netsonde is not installed here",
            Fail::Other(why) => why,
        })
    }
}
impl From<io::Error> for Fail { fn from(e: io::Error) -> Self { Fail::Other(format!("Windows did not allow a change: {e}")) } }

/// What is behind the program in the installer.
#[derive(Clone, Debug)]
pub struct Package { file: PathBuf, program: u64, licences: u64 }

impl Package {
    pub fn read(file: &Path) -> Option<Self> {
        let mut f = File::open(file).ok()?;
        let end = f.seek(SeekFrom::End(-32)).ok()?;
        let mut last = [0; 32];
        f.read_exact(&mut last).ok()?;
        let number = |at: usize| u64::from_le_bytes(last[at..at + 8].try_into().unwrap());
        let (program, licences) = (number(0), number(8));
        (&last[16..] == MARK && program.checked_add(licences) == Some(end)).then(|| Self { file: file.into(), program, licences })
    }
    /// In bytes, once installed.
    pub fn size(&self) -> u64 { self.program + self.licences }
    fn put(&self, from: u64, size: u64, to: &Path) -> io::Result<()> {
        let mut f = File::open(&self.file)?;
        f.seek(SeekFrom::Start(from))?;
        let mut out = File::create(to)?;
        if io::copy(&mut f.take(size), &mut out)? != size { return Err(io::Error::other("the installer is not complete")) }
        out.flush()?;
        out.sync_all()
    }
}

/// Where things go, for one person or for everyone.
#[derive(Clone, Debug)]
pub struct Places { pub who: For, pub program: PathBuf, menu: PathBuf, desktop: PathBuf, history: PathBuf, hive: Hive, key: String }

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Installed { pub dir: PathBuf, pub version: String }

impl Default for Places {
    /// Leads nowhere. For showing why there is none.
    fn default() -> Self { Self { who: For::Me, program: PathBuf::new(), menu: PathBuf::new(), desktop: PathBuf::new(), history: PathBuf::new(), hive: Hive::Me, key: String::new() } }
}

impl Places {
    pub fn of(who: For) -> Result<Self, Fail> {
        // Ignored with administrator rights, because anyone can set it.
        if let Some(dir) = std::env::var_os(TRIAL).filter(|_| !rights::have()) { return Ok(Self::trial(Path::new(&dir), who, r"Software\Netsonde-Trial")) }
        let of = |f| folder(f).ok_or_else(|| Fail::Other("Windows did not say where programs go".into()));
        let key = r"Software\Microsoft\Windows\CurrentVersion\Uninstall\Netsonde".to_string();
        let history = of(Folder::Local)?.join("Netsonde");
        Ok(match who {
            For::Me => Self { who, program: of(Folder::MyPrograms)?.join("Netsonde"), menu: of(Folder::MyMenu)?, desktop: of(Folder::MyDesktop)?, history, hive: Hive::Me, key },
            For::Everyone => Self { who, program: of(Folder::Programs)?.join("Netsonde"), menu: of(Folder::Menu)?, desktop: of(Folder::Desktop)?, history, hive: Hive::Pc, key },
        })
    }

    fn trial(dir: &Path, who: For, key: &str) -> Self {
        let name = match who { For::Me => "me", For::Everyone => "everyone" };
        let at = dir.join(name);
        Self { who, program: at.join("programs").join("Netsonde"), menu: at.join("menu"), desktop: at.join("desktop"), history: dir.join("history"), hive: Hive::Me, key: format!(r"{key}\{name}") }
    }

    pub fn installed(&self) -> Option<Installed> {
        let dir = PathBuf::from(system::read(self.hive, &self.key, "InstallLocation")?);
        (dir.is_absolute() && dir.join(PROGRAM).is_file()).then(|| Installed { dir, version: system::read(self.hive, &self.key, "DisplayVersion").unwrap_or_default() })
    }
    pub fn on_desktop(&self) -> bool { self.desktop.join(LINK).exists() }
    pub fn history(&self) -> &Path { &self.history }
    /// Whether Windows has to ask before anything can be changed there.
    pub fn asks(&self) -> bool { self.hive == Hive::Pc && !rights::have() }

    /// Puts the program in `dir`, over an older one if there is one. Until the new files are complete, the old ones stay.
    pub fn install(&self, package: &Package, dir: &Path, desktop: bool) -> Result<(), Fail> {
        if self.asks() { return Err(Fail::NoRights) }
        if dir.join(PORTABLE).exists() { return Err(Fail::Portable) }
        if !dir.is_absolute() { return Err(Fail::Other("Choose a folder on this PC".into())) }
        let program = dir.join(PROGRAM);
        if running(&program, &[]) { return Err(Fail::Open) }
        let made = !dir.exists();
        fs::create_dir_all(dir)?;
        let files = [(PROGRAM, 0, package.program), (LICENCES, package.program, package.licences)];
        let new = |name: &str| dir.join(format!("{name}.new"));
        let put = || -> io::Result<()> {
            for (name, from, size) in files { package.put(from, size, &new(name))? }
            for (name, ..) in files { fs::rename(new(name), dir.join(name))? }
            Ok(())
        };
        if let Err(e) = put() {
            for (name, ..) in files { let _ = fs::remove_file(new(name)); }
            if made { let _ = fs::remove_dir(dir); }
            return Err(e.into());
        }
        // Before the shortcuts, so that it can be uninstalled even if something goes wrong from here on.
        let all = if self.who == For::Everyone { " --all" } else { "" };
        let command = format!("\"{}\" --uninstall{all}", program.display());
        let home = dir.to_string_lossy();
        for (name, text) in [("DisplayName", "Netsonde"), ("DisplayVersion", VERSION), ("DisplayIcon", &program.to_string_lossy()), ("InstallLocation", &home), ("UninstallString", &command), ("QuietUninstallString", &format!("{command} --quiet"))] {
            system::write(self.hive, &self.key, name, text)?;
        }
        for (name, n) in [("EstimatedSize", (package.size() / 1024) as u32), ("NoModify", 1), ("NoRepair", 1)] { system::write_number(self.hive, &self.key, name, n)? }
        fs::create_dir_all(&self.menu)?;
        system::link(&self.menu.join(LINK), &program)?;
        let icon = self.desktop.join(LINK);
        if desktop { fs::create_dir_all(&self.desktop)?; system::link(&icon, &program)? } else if icon.exists() { fs::remove_file(icon)? }
        Ok(())
    }

    /// Takes the program away again. `besides` are copies of it that may be open: those that show the uninstaller.
    pub fn uninstall(&self, besides: &[u32]) -> Result<Leftover, Fail> {
        if self.asks() { return Err(Fail::NoRights) }
        let dir = self.installed().ok_or(Fail::NotInstalled)?.dir;
        let program = dir.join(PROGRAM);
        if running(&program, besides) { return Err(Fail::Open) }
        // Windows does not delete a program that is running, and this may be the one. It can be moved out of the way though.
        let left = if fs::remove_file(&program).is_ok() { None } else {
            let away = system::temp(self.hive == Hive::Pc).join(format!("netsonde-removed-{}.exe", std::process::id()));
            Some(match fs::rename(&program, &away) { Ok(()) => away, Err(_) => program })
        };
        for link in [self.menu.join(LINK), self.desktop.join(LINK), dir.join(LICENCES)] { if link.exists() { fs::remove_file(link)? } }
        // Planned scans would start a program that is not there any more.
        tasks::cancel_all(&dir.join(PROGRAM));
        notify::forget(&dir.join(PROGRAM));
        // Only goes if nobody else has put anything into it.
        let _ = fs::remove_dir(&dir);
        system::forget(self.hive, &self.key)?;
        if self.hive == Hive::Pc && let Some(l) = &left { system::delete_at_restart(l) }
        Ok(Leftover { file: left, dir })
    }

    /// Deletes the scan history of the person who is signed in, with names, notes and settings.
    pub fn forget(&self) -> Result<(), Fail> {
        for name in ["netsonde.db", "netsonde.db-journal", "netsonde.db-wal", "netsonde.db-shm", ICON] {
            match fs::remove_file(self.history.join(name)) { Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(Fail::Other(format!("The scan history could not be deleted: {e}"))), _ => {} }
        }
        let _ = fs::remove_dir(&self.history);
        Ok(())
    }
}

/// The program that was still running while it was uninstalled.
#[derive(Debug, Default)]
pub struct Leftover { file: Option<PathBuf>, dir: PathBuf }
impl Leftover {
    /// The installer itself, if it was only downloaded for an update.
    pub fn downloaded() -> Option<Self> { let file = std::env::current_exe().ok()?; let dir = update::folder(&file)?.to_path_buf(); Some(Self { file: Some(file), dir }) }
    /// Has it deleted a few seconds after this program has ended.
    pub fn clean(self) {
        let Some(file) = self.file else { return };
        // The paths go in as variables, so that nothing in them is read as a command.
        let _ = Command::new(system::windows().join(r"System32\cmd.exe")).raw_arg(r#"/d /v:off /c "ping -n 4 127.0.0.1 >nul & del /q "%NETSONDE_LEFT%" & rmdir "%NETSONDE_HOME%"""#)
            .env("NETSONDE_LEFT", file).env("NETSONDE_HOME", self.dir).current_dir(system::windows()).creation_flags(0x0800_0000).spawn();
    }
}

/// What the program was started for, if not to scan.
pub enum Task { Install(Package), Uninstall, Broken }

#[derive(Default, Debug, PartialEq, Eq)]
pub struct Wishes { pub quiet: bool, pub all: bool, pub desktop: bool, pub uninstall: bool, pub update: bool, besides: Option<u32>, after: Option<u32> }

impl Wishes {
    pub fn read(args: &[String]) -> Self {
        let has = |name: &str| args.iter().any(|a| a == name);
        let number = |name: &str| args.iter().find_map(|a| a.strip_prefix(name)?.parse().ok());
        Self { quiet: has("--quiet"), all: has("--all"), desktop: has("--desktop"), uninstall: has("--uninstall"), update: has("--update"), besides: number("--besides="), after: number("--after=") }
    }
    /// Waits until the Netsonde that wants to be updated is closed.
    pub fn wait(&self) { if let Some(pid) = self.after { system::wait_for(pid) } }
    pub fn who(&self) -> For { if self.all { For::Everyone } else { For::Me } }
}

pub fn task(program: &Path, wishes: &Wishes) -> Option<Task> {
    if wishes.uninstall { return Some(Task::Uninstall) }
    if let Some(p) = Package::read(program) { return Some(Task::Install(p)) }
    // A download that broke off has no package. Without this it would just start.
    program.file_stem().is_some_and(|n| n.to_string_lossy().to_lowercase().contains("-setup")).then_some(Task::Broken)
}

/// Does it without a window. Gives what the program is to end with.
pub fn quietly(task: Task, wishes: &Wishes) -> i32 {
    let run = || -> Result<(), Fail> {
        let places = Places::of(wishes.who())?;
        match task {
            Task::Broken => Err(Fail::Other("The installer is not complete".into())),
            Task::Uninstall => {
                let mut besides = vec![std::process::id()];
                besides.extend(wishes.besides);
                // If the window that asked for this is open longer, Windows deletes the rest at the next start.
                places.uninstall(&besides)?.clean();
                Ok(())
            }
            Task::Install(p) => {
                // One for everyone is there already, and a second one would only confuse.
                if places.who == For::Me && Places::of(For::Everyone)?.installed().is_some() { return Err(Fail::NoRights) }
                let old = places.installed();
                let desktop = wishes.desktop || (old.is_some() && places.on_desktop());
                places.install(&p, &old.map_or(places.program.clone(), |o| o.dir), desktop)
            }
        }
    };
    run().map_or_else(|e| e.code(), |()| 0)
}

/// Does it for everyone, after Windows has asked. The window itself stays without the rights.
pub fn with_rights(uninstall: bool, desktop: bool) -> Result<(), Fail> {
    let args = if uninstall { format!("--uninstall --all --quiet --besides={}", std::process::id()) } else { format!("--all --quiet{}", if desktop { " --desktop" } else { "" }) };
    match rights::start_with(&args) {
        Ok(p) => match system::wait(&p) { 0 => Ok(()), n => Err(Fail::from_code(n)) },
        Err(rights::REFUSED) => Err(Fail::Refused),
        Err(n) => Err(Fail::Other(format!("Windows could not ask for administrator rights (error {n})"))),
    }
}

/// Starts the installed program, without administrator rights even if the installer has them.
pub fn open(dir: &Path) -> io::Result<()> {
    let program: OsString = dir.join(PROGRAM).into();
    let mut c = if rights::have() { let mut c = Command::new(system::windows().join("explorer.exe")); c.arg(program); c } else { Command::new(program) };
    c.current_dir(dir).spawn().map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A folder and a registry key of its own, both gone at the end.
    struct Trial(PathBuf, String);
    impl Trial {
        fn new(name: &str) -> Self { let t = Self(std::env::temp_dir().join(format!("netsonde setup {name} {}", std::process::id())), format!(r"Software\Netsonde-Test-{name}-{}", std::process::id())); fs::create_dir_all(&t.0).unwrap(); t }
        fn places(&self, who: For) -> Places { Places::trial(&self.0, who, &self.1) }
        fn package(&self, program: &[u8]) -> Package {
            let file = self.0.join("netsonde-9-setup.exe");
            let all = [program, b"licences", &(program.len() as u64).to_le_bytes(), &8u64.to_le_bytes(), MARK].concat();
            fs::write(&file, all).unwrap();
            Package::read(&file).unwrap()
        }
    }
    impl Drop for Trial { fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); let _ = system::forget(Hive::Me, &self.1); } }

    #[test] fn installs_updates_and_leaves_nothing() {
        let t = Trial::new("whole");
        for who in [For::Me, For::Everyone] {
            let p = t.places(who);
            assert_eq!((p.installed(), p.uninstall(&[]).unwrap_err()), (None, Fail::NotInstalled));
            p.install(&t.package(b"first"), &p.program, true).unwrap();
            assert_eq!(p.installed(), Some(Installed { dir: p.program.clone(), version: VERSION.into() }));
            assert!(p.on_desktop() && p.menu.join(LINK).metadata().unwrap().len() > 100);
            let uninstall = system::read(p.hive, &p.key, "UninstallString").unwrap();
            assert_eq!(uninstall, format!("\"{}\" --uninstall{}", p.program.join(PROGRAM).display(), if who == For::Me { "" } else { " --all" }));
            p.install(&t.package(b"second one"), &p.program, false).unwrap();
            assert_eq!((fs::read(p.program.join(PROGRAM)).unwrap(), fs::read(p.program.join(LICENCES)).unwrap()), (b"second one".to_vec(), b"licences".to_vec()));
            assert!(!p.on_desktop() && fs::read_dir(&p.program).unwrap().count() == 2);
            assert!(p.uninstall(&[]).unwrap().file.is_none());
            assert!(!p.program.exists() && !p.menu.join(LINK).exists() && p.installed().is_none() && system::read(p.hive, &p.key, "DisplayName").is_none());
        }
    }

    #[test] fn keeps_what_it_did_not_put_there() {
        let t = Trial::new("others");
        let p = t.places(For::Me);
        let dir = t.0.join("Mine & yours");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("letter.txt"), "dear").unwrap();
        p.install(&t.package(b"x"), &dir, false).unwrap();
        fs::create_dir_all(p.history()).unwrap();
        for f in ["netsonde.db", "netsonde.db-wal", ICON, "other.txt"] { fs::write(p.history().join(f), "h").unwrap() }
        p.uninstall(&[]).unwrap();
        assert!(fs::read_dir(&dir).unwrap().count() == 1 && p.history().join("netsonde.db").exists());
        p.forget().unwrap();
        assert_eq!(fs::read_dir(p.history()).unwrap().map(|f| f.unwrap().file_name()).collect::<Vec<_>>(), ["other.txt"]);
        // A portable copy would lose its data beside it.
        fs::write(dir.join(PORTABLE), "").unwrap();
        assert_eq!(p.install(&t.package(b"x"), &dir, false), Err(Fail::Portable));
    }

    #[test] fn an_open_program_is_left_alone() {
        let t = Trial::new("open");
        let p = t.places(For::Me);
        // Any program that waits will do.
        let waits = fs::read(system::windows().join(r"System32\PING.EXE")).unwrap();
        p.install(&t.package(&waits), &p.program, false).unwrap();
        let mut run = Command::new(p.program.join(PROGRAM)).args(["-n", "60", "127.0.0.1"]).stdout(std::process::Stdio::null()).spawn().unwrap();
        assert_eq!((p.install(&t.package(b"new"), &p.program, false), p.uninstall(&[]).unwrap_err()), (Err(Fail::Open), Fail::Open));
        assert_eq!(fs::read(p.program.join(PROGRAM)).unwrap(), waits);
        // The uninstaller is such a program itself: it goes away although it runs, and the rest is deleted once it ends.
        let left = p.uninstall(&[run.id()]).unwrap();
        assert!(!p.program.exists() && p.installed().is_none());
        let file = left.file.clone().unwrap();
        assert!(file.exists());
        run.kill().unwrap(); run.wait().unwrap();
        left.clean();
        let begun = std::time::Instant::now();
        while file.exists() && begun.elapsed().as_secs() < 15 { std::thread::sleep(std::time::Duration::from_millis(100)) }
        assert!(!file.exists());
    }

    #[test] fn knows_what_it_was_started_for() {
        let t = Trial::new("task");
        let none = Wishes::default();
        let setup = t.package(b"program").file;
        assert!(matches!(task(&setup, &none), Some(Task::Install(p)) if p.size() == 15));
        let all = fs::read(&setup).unwrap();
        fs::write(&setup, &all[..all.len() - 1]).unwrap();
        assert!(matches!(task(&setup, &none), Some(Task::Broken)));
        let plain = t.0.join("netsonde.exe");
        fs::write(&plain, "short").unwrap();
        assert!(task(&plain, &none).is_none());
        let w = Wishes::read(&["--uninstall", "--all", "--besides=12"].map(String::from));
        assert!(matches!(task(&plain, &w), Some(Task::Uninstall)) && w.who() == For::Everyone && w.besides == Some(12) && !w.quiet);
        for f in [Fail::Open, Fail::NoRights, Fail::Portable, Fail::NotInstalled, Fail::Refused] { assert_eq!(Fail::from_code(f.code()), f) }
    }
}
