# Building and testing Netsonde

## Run

```powershell
cargo run --release -p netsonde
```

Nmap must be installed; Netsonde finds it in Program Files or on PATH. Scans use `-sT`, so neither administrator rights nor Npcap is needed.

| Option | Effect |
|---|---|
| `--sample` | Shows a made-up office network of 22 devices. Nothing is scanned |
| `--sample=10000` | The same with 10,000 devices, to check large lists |
| `--view=map`, `--view=services`, `--view=changes`, `--view=scans`, `--view=scripts`, `--view=reports`, `--view=settings` or `--view=new` | Opens on that view |

Scan history is kept in `%LOCALAPPDATA%\Netsonde\netsonde.db`. Set `NETSONDE_DATA` to use another folder. If a file called `portable.txt` is beside the program, everything is kept in the folder `data` next to it instead.

## Test

```powershell
cargo test --workspace
```

Six engine tests run the installed Nmap against addresses inside this computer (127.0.0.1 to 127.0.0.4), never the network. They are skipped if Nmap is missing.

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

This makes the portable zip in `release\out`, with checksums. The first run compiles every library again, because the program for other PCs is built differently: the C runtime is part of it, so that a new Windows needs nothing else, and file paths of the PC it was built on are left out. The script stops if it still finds the user or computer name in the program. It works offline once the libraries are there.

`Licences.txt` goes into the zip. `release\licences.ps1` collects it from the libraries that are really in the program.

**Installer.** `release\netsonde.iss` is written for [Inno Setup](https://jrsoftware.org/isinfo.php) but has not been built or tried yet. If Inno Setup is installed, the script makes the installer as well. It installs for one user without administrator rights and keeps the scan history when uninstalling, unless told otherwise.

**Before publishing.** The files are not signed, so Windows SmartScreen warns people who download them. The licence question in [PLAN.md](../PLAN.md) has to be settled first.

## Name and logo

The files in [`brand`](../brand) are the source of the logo: `icon.svg` for 32 pixels and up, `icon-small.svg` and `icon-tiny.svg` below that, and one-colour versions. `netsonde.ico` holds nine sizes and is built into the program by `crates/app/build.rs`. The lettering is set in DM Sans (SIL Open Font License) and kept as outlines.

Before December 2026 the program was called Sonde. On its first start, Netsonde moves `%LOCALAPPDATA%\Sonde\sonde.db` to its own folder. While the old program is still open, the file is used where it is.
