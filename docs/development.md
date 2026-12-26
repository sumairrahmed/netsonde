# Building and testing Netsonde

## Run

```powershell
cargo run --release -p netsonde
```

Nmap must be installed; Netsonde finds it in Program Files or on PATH. Scans use `-sT`, so neither administrator rights nor Npcap is needed, except for operating systems and half-open scans. For those, `crates/engine/src/rights.rs` starts a second copy with `--with-rights`; its tests run both sides without any rights.

| Option | Effect |
|---|---|
| `--sample` | Shows a made-up office network of 22 devices. Nothing is scanned |
| `--sample=10000` | The same with 10,000 devices, to check large lists |
| `--view=map`, `--view=services`, `--view=changes`, `--view=scans`, `--view=scripts`, `--view=reports`, `--view=settings` or `--view=new` | Opens on that view |

Scan history is kept in `%LOCALAPPDATA%\Netsonde\netsonde.db`. Set `NETSONDE_DATA` or add `--data=` and a folder to use another one. If a file called `portable.txt` is beside the program, everything is kept in the folder `data` next to it instead.

Planned scans are tasks in Windows' Task Scheduler called "Netsonde scan" and an id. They start the program with `--scheduled=` and that id, which scans without a window (`crates/app/src/scheduled.rs`). A click on a notification opens `netsonde:` and the id, or one of the words in `crates/app/src/tray.rs`; nothing else is taken from such a link.

Only one Netsonde runs at a time: a second one finds the first by a mutex, hands over what it was started for and ends (`crates/setup/src/tray.rs`). `--sample` and each folder given with `--data=` or `NETSONDE_DATA` count separately, so a test copy can run beside your own. Closing the window hides it; quit from the icon beside the clock.

## Test

```powershell
cargo test --workspace
```

Six engine tests run the installed Nmap against addresses inside this computer (127.0.0.1 to 127.0.0.4), never the network. They are skipped if Nmap is missing. One test makes a task in Task Scheduler for a moment and deletes it again.

## Layout

| Crate | Holds |
|---|---|
| `core` | Types, command builder, XML parser, change detection |
| `engine` | Finds, runs and stops Nmap |
| `store` | Scan history in SQLite |
| `model` | What the window shows, without drawing it; sample data |
| `app` | The window |

Icons are from [Lucide](https://lucide.dev) (ISC licence, included beside the icons). `crates/app/assets/licences.txt` lists the licence of every library in the program; make it again from `cargo metadata` when libraries change. Nothing of Nmap may be added to the program, not even data files: its licence would then apply to all of Netsonde.

## Releases

```powershell
pwsh release\build.ps1
```

This makes the installer and the portable zip in `release\out`, with checksums. The first run compiles every library again, because the program for other PCs is built differently: the C runtime is part of it, so that a new Windows needs nothing else, and file paths of the PC it was built on are left out. The script stops if it still finds the user or computer name in the program. It works offline once the libraries are there.

`Licences.txt` goes into the zip and the installer. It begins with Netsonde's own [licence](../LICENSE), Apache-2.0. `release\licences.ps1` collects it from the libraries that are really in the program.

**Installer.** `release\setup.ps1` makes it from the program and the licence texts. It is `netsonde.exe` itself with a package behind it, which `crates/setup` reads and `crates/app/src/setup_view.rs` shows, so there is no second program and nothing is downloaded. It installs for one person without administrator rights, or for everyone in Program Files, in which case Windows asks and an invisible copy does the work. The uninstaller is the installed program with `--uninstall`.

| Words | What for |
|---|---|
| `--quiet` | Asks and shows nothing. Ends with 0, or 1 other errors, 2 Netsonde is open, 3 needs administrator rights, 4 a portable copy is in the folder, 5 not installed |
| `--all` | For everyone on the PC. With `--quiet`, start it with administrator rights |
| `--desktop` | Puts an icon on the desktop |
| `--uninstall` | Of the installed program. Quietly, the scan history always stays |

To try it without changing the PC, set `NETSONDE_SETUP_TRIAL` to a folder: everything goes in there, and the registry entry goes to `HKCU\Software\Netsonde-Trial`. A signature would come after the package and hide it, so signing needs a change to `Package::read` first.

**Releases and updates.** `crates/setup/src/update.rs` reads the feed of the repository's releases on GitHub without signing in, so installed copies see a release only once the repository is public. To publish one:

1. Raise `version` in `Cargo.toml` and run `pwsh release\build.ps1`.
2. Commit, and make a release with the tag `v` and the version, such as `v0.1.0-alpha.2`. Set it as the latest release, not as a pre-release, or GitHub does not show it on the front page. Versions with `alpha` or `beta` in the name are only offered to people who already use one.
3. Attach the setup file, the portable zip and `SHA256SUMS.txt` under the names the script gave them. A release without the setup file or its checksum is passed over.

An update is only used if it comes from the release page and matches its checksum. That protects against a broken or swapped download, but not against someone who can change the releases themselves; a signature would.

To try it, set `NETSONDE_UPDATES` to `http://127.0.0.1:` and a port, where `/releases.atom` and the files below `/download/` answer like GitHub. Other addresses are not accepted.

**Before publishing.** The files are not signed, so Windows SmartScreen warns people who download them. Signing them would end that.

## Name and logo

The files in [`brand`](../brand) are the source of the logo: `icon.svg` for 32 pixels and up, `icon-small.svg` and `icon-tiny.svg` below that, and one-colour versions. `netsonde.ico` holds nine sizes and is built into the program by `crates/app/build.rs`. `python brand/tray.py` makes the one-colour icons for the tray. The lettering is set in DM Sans (SIL Open Font License) and kept as outlines.

`python brand/pictures.py` draws the banner of the README and the picture that GitHub shows with links (`docs/images/social-preview.png`). GitHub takes that one only by hand: Settings, General, Social preview.

Before December 2026 the program was called Sonde. On its first start, Netsonde moves `%LOCALAPPDATA%\Sonde\sonde.db` to its own folder. While the old program is still open, the file is used where it is.
