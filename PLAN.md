# Netsonde: a modern native GUI for Nmap

The name joins "net" and "sonde", a probe. It keeps clear of "Nmap", which is a trademark. Until 25 December 2026 it was called Sonde.

Status: M0 is built and runs. It scans this PC and the networks you choose. Written 2026-12-24, updated 2026-12-25.

## 1. Goal

A fast, good-looking desktop app that does everything Zenmap does, then goes further: live results, scan history, change tracking and readable reports. Native code only, with no webview, Chromium or bundled runtime.

Windows first. The stack is cross-platform, so Linux and macOS stay possible later.

### Targets

| Measure | Target | M0, on this PC |
|---|---|---|
| App size | one .exe under 15 MB | **19.2 MB, missed** |
| Cold start | under 0.5 s | **0.7 to 1.1 s after a rebuild, missed**; 0.2 to 0.3 s on repeat starts |
| Idle memory | under 150 MB | 93 to 112 MB private |
| Idle CPU | about 0% | 0 to 3% of one core |
| Large result | 10,000 hosts, table still scrolls smoothly | About 4 ms of CPU per wheel step. Frame rate was not measured |

## 2. Stack

| Part | Choice | Why |
|---|---|---|
| Language | Rust | Memory-safe parsing of untrusted scan output. Toolchain already installed. |
| UI | GPUI 0.3 through gpui-kit 1.1 | By the makers of the Zed editor. The kit adds tables, sidebar, docking, charts, themes and accessibility. |
| Icons | Lucide, drawn from the SVGs in gpui-kit-assets | The requested `lucide-icons` 1.96 crate ships the set as a font. In a GPUI 0.3 test window the font loaded but its icons drew blank (cause not found); the kit's Lucide SVGs drew correctly. The kit has Lucide 1.43, so any newer icon is added as an SVG. |
| Storage | SQLite through rusqlite (bundled) | One local file, searchable history |
| XML | quick-xml | Streaming parser, copes with partial files |

### How the framework was chosen

Test app in each: a window with 10,000 rows, release build, three runs on this PC, 2026-12-24.

| | GPUI | Slint | iced |
|---|---|---|---|
| App size | 13.5 MB | 12.6 MB | 8.3 MB |
| Window appears, first run | 560 ms | 304 ms | 410 ms |
| Window appears, later runs | about 255 ms | 43 to 54 ms | 41 to 55 ms |
| Private memory | 101 to 105 MB | 47 MB | 434 to 457 MB |
| Idle CPU | 0 to 2.6% | 0 to 2.6% | 0 to 1% |
| Ready-made data table | Yes: sorting, resizing, virtual rows | Not tested | Not in the test |
| Licence | Apache-2.0 | GPLv3, royalty-free or paid | MIT |

The apps are not identical: GPUI used its full table component, Slint a simple list, and iced a plain column that builds every row, which explains its memory. Scrolling smoothness was not measured.

- **GPUI wins** because the design is mostly tables, side panels, icons and views, and the kit already has them.
- **Slint is the fallback**: lightest here, but more of the interface would be ours to build.
- **iced** calls itself experimental and would need the most work.

**Costs accepted:** GPUI is already at the memory target before any features, so the target moves to 150 MB. GPUI is pre-1.0 and gpui-kit releases almost weekly, so versions are pinned and upgraded on purpose.

## 3. Licence: Apache-2.0

Section 3 of the Nmap Public Source License counts a program as a derivative work if it "is designed specifically to execute Covered Software and parse the results". Nmap's [notes on that section](https://nmap.org/npsl/npsl-annotated.html) limit this to those who need the rights it grants, such as passing on Nmap or its files. They list graphical front ends that run the user's own copy among the programs that often fall outside, depending on the circumstances.

- **So nothing of Nmap goes into Netsonde.** It runs the installed copy and reads its results, its scripts and its vendor list. It does not include, download or install any of it. An installer must not fetch Nmap either: section 3 names that too.
- **Netsonde's own licence:** Apache-2.0, like GPUI, chosen on 26 December 2026. No library in it has terms that clash with that.
- **Open:** a letter to the Nmap Project asks whether they agree, and whether "a native Windows app for Nmap" is fine as a description.
- **If they disagree:** Netsonde would have to be under the terms of the NPSL, which is based on GPL version 2 and widely considered incompatible with GPUI's Apache-2.0. Then it needs their permission, a commercial (OEM) licence, or another interface library.
- **Npcap** may not be bundled without permission. The app detects it and links to the official download.
- We do not bundle Nmap either; we use the installed copy.

- **Signing:** the SignPath Foundation signs open source for free, but not tools that look for open ports or missing passwords, so not Netsonde (its terms, read on 26 December 2026).
- **Vendor list:** read from the installed Nmap since 25 December 2026. The lists of the IEEE would be more current, but their terms have to be checked first, and the site refuses automated downloads.
- **Libraries:** Settings lists the name of each library's licence. The full texts go into the zip as `Licences.txt`; 14 libraries name a licence but come without its text.

This is a reading of the licence text, not legal advice.

## 4. Architecture

```
crates/
  core/     types, nmap command builder, XML parser, diff engine (no UI)
  engine/   find nmap, run/cancel scans, stream progress
  store/    SQLite: scans (original XML) and expected changes, where reports were saved; later notes, tags, profiles
  model/    what the window shows, without drawing it; sample data
  app/      GPUI interface, theme, views
  helper/   small elevated process for admin-only scans (M4)
```

How a scan runs:

1. The command builder produces an argument list, never a shell string, so a target cannot inject a command.
2. Nmap runs on a background thread with `-oX <file> -v --stats-every 1s`.
3. Console text gives live progress and "discovered open port" events. The XML file gives the full result.
4. Results go to SQLite, and the UI redraws only when something arrives.
5. Cancel stops the process and keeps whatever hosts were completed.

Rules:

- The UI never runs as administrator. Scans that need it go through the helper, which accepts only structured scan requests and runs only the verified nmap.exe.
- Banners and script output are untrusted: always shown as plain text and escaped in HTML reports.
- Scan data stays local. No telemetry.

## 5. Who it is for, and how they use it

Mainly IT and network admins. Pentesters use the same screens; nothing is built only for them in v1.

The centre of the app is a **network (workspace)**, not a single scan. Scans add to it. A one-off scan works without creating a workspace first, and can be saved as one afterwards.

1. **Open a workspace**: targets, exclusions, scans and notes kept together
2. **Discover**: a quick sweep shows what is alive
3. **Triage**: what is there, what is unusual, what is new
4. **Go deeper**: scan only the selected hosts in more detail; results merge in
5. **Record**: expected, needs attention or resolved, plus a note
6. **Rescan**: later scans open on what changed
7. **Report**: everything, or a selection

Steps 3 to 5 are a loop and take most of the time, so the triage screen comes first.

Known limits of network scanning for now:

- Devices are followed by hardware address on the local network. On other networks only the IP address is known, so a device that gets a new one shows as new.
- A stopped scan is kept but not compared, so changes in it are not pointed out.
- No IPv6 yet.
- A device is new only if none of the last 23 scans had it, and gone once it misses 3 in a row. Phones that change their hardware address on the same network will still show as new.
- An old Nmap has an old vendor list, so newer devices have no vendor. A current Nmap brings a current list.

Quick sweep of the same Wi-Fi, 2026-12-25:

| | Nmap looks for devices | Netsonde looks first, once | Netsonde looks twice, then keeps looking |
|---|---|---|---|
| Devices listed | 15 | 11, plus the broadcast address by mistake | 14 |
| Devices with ports checked | 2 | 11 | 14 |
| Nmap's running time | 170 s | 76 s | 82 s |

The time Netsonde needs to look first is not included; it was under 20 s.

Assumed, not confirmed: networks of a few hundred hosts.

### Design rules

- Table-first and dense. Type and spacing carry the hierarchy.
- Colour only carries meaning: changed, needs attention, selected.
- Words over symbols: "Closed since 12 December", not a coloured dot.
- Never imply that more open ports means more danger, as Zenmap's colours do.
- Banned: eyebrow labels, pills, decorative dots, nested cards, gradients, glows, stat tiles, neon on black.
- The exact nmap command is always visible.

Icons: always from one set, always for device types, and paired with a word unless the meaning is obvious and a tooltip exists.

**Chosen design: C and D combined** ("Netsonde: combined" on the design canvas; C and D stay beside it for reference).

- **Header (from D)**: workspace switcher, network range and last scan time, search, Scan network. Search applies to every view.
- **Sidebar (from C)**: Devices, Map, Changes, Scans, Scripts, Reports, Settings.
- **Devices (from C)**: changes-per-scan chart, changes to review, table with a Services grid (devices by ports).
- **Map (from D)**: opened from the sidebar, with zoom. Devices of one type with the same system and open ports are grouped.
- **Detail panel and scan bar (from C)**: the same in every view. The selected device carries over between Devices and Map.

The map groups devices by type behind the gateway. On a flat network Nmap sees every device one hop away, so the map must say that cabling is not shown and must never draw a device behind another.

**Palette**, inspired by Patchstack's site colours:

| Role | Colour |
|---|---|
| Frame (sidebar, status bar) | `#0d0e10` |
| Ground | `#121316` |
| Panel | `#1a1c20` |
| Selected | `#25282d` |
| Text, secondary text, muted text | `#eef0f2`, `#b9c0ca`, `#929aa5` |
| Accent: main button, selection, open port | `#b2e522` |
| Changed | `#ff8f57` |

**Window**: no Windows title bar or border. The header is the title bar: drag it to move, double-click to maximize. Minimize, maximize and close use the same icons, size and hover colour as the rest of the app (close is not red, because colour only carries meaning). Windows still handles moving, snapping and resizing.

**Type**: Onest for the interface, JetBrains Mono for commands. M0 uses the fonts Windows already has (Segoe UI Variable, Cascadia Mono) until the design fonts are added. **Signature**: ports drawn as ethernet sockets, lime when open, orange when new, grey when closed.

## 6. Features

**Core (v1)**
- Workspaces, plus one-off scans
- Live results while scanning
- One inventory merged from many scans
- Deeper scan of a selection
- Filters such as `port:445 windows`
- Change view between any two dates
- Status and notes on hosts
- Export all or a selection: HTML, CSV, JSON, Markdown

**Supporting (v1)**
- Visual command builder with raw editing, and saved profiles
- NSE script browser and readable script results (built)
- Scan queue
- Target list from a file
- Import of Nmap XML, including Zenmap results
- Proper Windows display scaling and adjustable text size

**Secondary:** topology map. Useful on routed networks, little more than a star on a flat LAN.

**Not in v1:** CVE lookup, scheduled scans, SSH/RDP launch, PDF reports, Linux and macOS builds.

## 7. Milestones

Each one ends in something that runs.

| # | Deliverable | Done when |
|---|---|---|
| M0 | Spike: themed window that scans localhost and streams output | One real screen from the chosen design runs; targets and scrolling measured; GPUI confirmed or swapped for Slint |
| | *M0 result, 2026-12-25* | *Done: chosen screen runs on real scans, GPUI confirmed. Parser, runner, cancel, storage and change detection from M1, M2 and M5 are partly in place* |
| | *Network scanning, 2026-12-25* | *Built: network picker, targets, device discovery without administrator rights, hardware addresses and vendors, history per network. Tested on one home Wi-Fi network (a /24 with about 15 devices)* |
| | *Scans screen, 2026-12-25* | *Done: past scans listed with what each changed; open, scan again, copy command, save XML, delete. The latest 200 are listed. Reports, imports and comparing any two scans are not part of it* |
| | *New scan screen, 2026-12-25* | *Done, after design E on the canvas: several targets, addresses to leave out, own port list, scripts, speed, saved scan types. Not part of it: editing the command as text, choosing single scripts, targets from a file. Operating system detection and half-open scans wait for the elevated helper in M4* |
| | *Changes screen, 2026-12-25* | *Done, after designs G and H on the canvas: review list with a mark for each change, all changes, history by scan, comparing any two scans. Covers the latest 200 scans. Unmarked changes stay in the review list through later scans, until they are marked. Not part of it: notes on a change* |
| | *Reports screen, 2026-12-25* | *Done, after design J on the canvas: five ready-made reports in four file types, a look at each before saving, ticked devices only, and the files saved before. Not part of it: choosing sections, a note to the reader, leaving out hardware addresses, script results* |
| | *Scripts screen, 2026-12-25* | *Done, after designs K and L on the canvas: nine ready checks with plain answers, all scripts of the installed Nmap with search, kinds and settings, agreement before risky ones, one device or many. Run for real only on this PC, where file sharing and EternalBlue apply; the other seven are tested with sample output. Not part of it: UDP scripts, several scripts in one run, answers in reports* |
| | *Settings screen, 2026-12-25* | *Done, after design M on the canvas: Nmap folder, scanning, changes, networks and history, reports, display, about. Not part of it: a light theme, checking for updates, moving settings to another PC* |
| | *What a device is, 2026-12-25* | *Done: vendor lookup in the installed Nmap's list, private addresses marked, name, maker, model, type and system from mDNS, UPnP, NetBIOS, ping, web page titles and Windows. Tested on one home Wi-Fi network of 16 devices: the router and this PC were identified fully, 5 devices as Android, the others partly. Printers, TVs, speakers, cameras and Windows computers other than this one were tested with sample answers only. Not part of it: SNMP, single ports of devices noticed late, telling that a device with a new private address is an old one* |
| | *Names and notes, 2026-12-25* | *Done: a name and a note for each device, by hardware address, shown in lists, map, changes, older scans and reports, and found by search. Not part of it: carrying a name over when a device makes up a new address, a list of all names, choosing the type of a device by hand* |
| | *Networks kept apart, 2026-12-25* | *Done: networks recognised by router and Windows' own number, history separate for each, older scans sorted, Wi-Fi name and adapter hardware in the selector, no scan of a network this PC is not on. Changing networks during a scan is tested by its rules only, not by really changing. Not part of it: merging or splitting networks by hand, scanning the far end of a VPN into its own network's history* |
| | *Name and logo, 2026-12-25* | *Done: called Netsonde, logo with depth after a board made by the person, icon in the program file, README for GitHub. The name was checked on GitHub and as a domain, not in trademark registers* |
| | *Portable version, 2026-12-25* | *Done: a zip of about 10 MB that keeps its data beside itself, needs no Visual C++ runtime, and comes with the licence texts of all 372 libraries and checksums. Made by `release\build.ps1`. Not part of it: signing* |
| | *Fast port finding, 2026-12-25* | *Done: open ports found by Netsonde, many at once, and only those given to Nmap; names looked up in parallel. Same open ports as Nmap alone on this PC and on 7 devices of a home network* |
| | *New map, 2026-12-25* | *Done, after design P on the canvas without its boxes: open canvas with zoom, moving around and devices that can be dragged, grouping by type, vendor or system. Tried with 22, 300 and 10,000 sample devices and one home network. Not part of it: real cabling (needs SNMP on managed switches), several subnets on one map* |
| | *Administrator rights, 2026-12-25* | *Done: Windows asks when a scan needs them, only nmap gets them, operating systems and half-open scans can be chosen. Not part of it: UDP, scripts with rights* |
| | *Live results, 2026-12-25* | *Done: devices and ports shown while a scan runs, other networks can be opened meanwhile. With administrator rights, services appear only at the end. Not part of it: several scans at once with a job list, scheduled scans, asking before the window is closed during a scan* |
| | *Installer, 2026-12-25* | *Done: a setup window in Netsonde's own style, 22.6 MB, for one person or for everyone, with updating, uninstalling and a silent mode. Not signed* |
| | *Updates, 2026-12-26* | *Done: looks for a newer release on GitHub, downloads it when asked, checks its checksum, updates and opens again. Tested with a made-up release. The first update from GitHub itself is the one to alpha.3* |
| | *More devices found, 2026-12-26* | *Done: the questions that find devices are spread out, because Wi-Fi dropped many of them when all were sent at once; the search goes on while new devices turn up, and late ones have their ports checked. On one home network 13 devices instead of 7, in 22 seconds instead of 12* |
| | *Several scans, stopping, planned scans, 2026-12-26* | *Done: up to three networks side by side with a waiting list; stopped scans keep what they found; a question before closing; scans planned through Windows' Task Scheduler with notifications. Not part of it: UDP, plans with administrator rights* |
| | *Import, UDP, cabling, 2026-12-26* | *Done: scans from Nmap and Zenmap, sorted by when they were made; 36 UDP ports with changes of their own; cabling read from managed switches over SNMP 2c. The cabling was tested with a made-up switch only. Not part of it: SNMP 3, scripts over UDP* |
| M1 | Core: builder, parser, runner, cancel, storage | Tests pass on real, truncated and malformed XML |
| M2 | Main UI: scan bar, live host list, port table, details | A full scan can be done without the command line |
| M3 | Design pass: theme, icons, empty states, palette | Screens agreed in both themes |
| M4 | Profiles and script browser (both built), elevated helper | SYN and OS scans work with a non-admin UI |
| M5 | Change view, filters, history, topology | Usable with 10,000 imported hosts |
| M6 | Exports, installer, docs | Clean install on a fresh Windows machine |

## 8. Risks

| Risk | Response |
|---|---|
| GPUI uses more memory than expected | Measure in M0 with the real screen; Slint is the fallback |
| Nmap output changes between versions | Rely on XML; treat console text as optional live hints |
| Admin rights and Npcap confuse users | A setup check explains what works and what is missing |
| Topology is unreadable for big networks | Group by subnet, collapse, load detail on zoom |
| GPUI or gpui-kit updates break things | Pin versions, upgrade on purpose |

## 9. The PC it is developed on

- Ready: Rust 1.100.1 (MSVC), VS 2022 Build Tools, Git
- Nmap alone is slow here: a closed port takes Windows 2 seconds to report. Netsonde finds open ports itself since 25 December 2026, so 1,000 ports take under a second and all 65,535 about 4, plus the time Nmap needs to identify services.
- Ready: **Nmap 7.993**
- Ready: **Npcap**, so operating systems and half-open scans work.

## 10. Open decisions

1. Trademark check of the name Netsonde before the first release.
2. Is Windows-only fine for v1? (Assumed yes.)

Scan only networks you own or have permission to test. The app will say so on first run.
